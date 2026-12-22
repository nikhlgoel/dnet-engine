/**
 * The window's state, in one place. Components read it and call its methods; they do not talk to the bridge
 * themselves, so there is one path for every action and one place that decides what a consent needs.
 *
 * Nothing runs while the window is hidden (ADR-0007 R2, design-system §18): the subscription is dropped and
 * the heartbeat timer cleared, and both come back on the first visible moment. A hidden window that kept a
 * timer would defeat the reason the web view is destroyed after a grace period at all.
 */
import type { ActionId, Look } from './describe';
import { look as describe } from './describe';
import { en } from './messages';
import type { Bridge, Outcome } from './bridge';
import { plain } from './sanitize';
import type { ActivityItem, SignalsView, Snapshot } from './model';

export type ViewId =
  | 'status'
  | 'endpoints'
  | 'rules'
  | 'activity'
  | 'notices'
  | 'settings'
  | 'about'
  | 'firstrun'
  | 'wizard'
  | 'join'
  | 'invite';
export type ThemePref = 'system' | 'dark' | 'light';

/** The most Activity lines kept: the service holds the session; this is only what is on screen. */
const ACTIVITY_LIMIT = 200;

const PREFS_KEY = 'dnet.prefs.v1';
const ACKNOWLEDGED_KEY = 'dnet.acceptable-use.v1';
/** When the newest notice the person has looked at was last seen (ms), so only a later sighting counts as new. Time, not the id: ids start again at 1 when the service restarts, and a repeat keeps its id. */
const SEEN_SIGNAL_KEY = 'dnet.seen-notice.v1';
/** How often the notices are read while the window is visible, in seconds. */
const SIGNALS_EVERY_S = 10;
/** The version whose "what's new" the person has seen. */
const SEEN_VERSION_KEY = 'dnet.seen-version.v1';

interface Prefs {
  theme: ThemePref;
  reduceMotion: boolean;
  /** Play the opening (the tunnel drawing itself in) when the window opens. */
  intro: boolean;
  /** Solid surfaces instead of see-through ones: for anyone who finds blur hard to read. */
  solid: boolean;
  /** Keep Servers and Rules open in the bar. */
}

/** Storage can be missing or refuse (a private window, cleared data); the window works without it. */
function read(key: string): string | null {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function write(key: string, value: string): void {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // Nothing to do: the preference lasts until the window closes.
  }
}

function loadPrefs(): Prefs {
  const fallback: Prefs = { theme: 'system', reduceMotion: false, intro: true, solid: false };
  const raw = read(PREFS_KEY);
  if (raw === null) return fallback;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null) return fallback;
    const p = parsed as Record<string, unknown>;
    return {
      theme: p.theme === 'dark' || p.theme === 'light' ? p.theme : 'system',
      reduceMotion: p.reduceMotion === true,
      intro: p.intro !== false,
      solid: p.solid === true,
    };
  } catch {
    return fallback;
  }
}

export class AppState {
  snapshot = $state<Snapshot | null>(null);
  activity = $state<ActivityItem[]>([]);
  view = $state<ViewId>('status');
  /** The server an owner is adding a friend's device to, while the invite page is open (T188). */
  inviteFor = $state<string | null>(null);
  drawerOpen = $state(false);
  switcherOpen = $state(false);
  /** The Tier 2 consent is showing. */
  tier2Prompt = $state(false);
  /** Something the person asked for was refused; the service's reason, to show. */
  notice = $state<string | null>(null);
  /** The window's clock, ticking once a second while it is visible, to age the heartbeat. */
  now = $state(Date.now());
  visible = $state(true);
  theme = $state<ThemePref>('system');
  reduceMotion = $state(false);
  intro = $state(true);
  solid = $state(false);
  /** The acceptable-use acknowledgement has been given (FR-032). */
  acknowledged = $state(false);
  /** What was noticed about an attack on the network, as last read; null until the first read (T222). */
  signals = $state<SignalsView | null>(null);
  /** Why the notices could not be read, in words; null when they could. A failed read is never an empty list. */
  signalsError = $state<string | null>(null);
  /** The latest sighting the person has looked at (ms since 1970); 0 when none. */
  private seenSignal = $state(Number(read(SEEN_SIGNAL_KEY)) || 0);
  /** How many notices were last seen after that: new ones, and old ones that happened again. */
  readonly unseenSignals: number = $derived(this.signals ? this.signals.signals.filter((s) => s.lastAtUnixMs > this.seenSignal).length : 0);
  /** The version of this build, once asked of the program; null until then. */
  version = $state<string | null>(null);
  /** The version whose notes were last shown, read from storage; null if none ever was. */
  private seenVersion = $state<string | null>(read(SEEN_VERSION_KEY));
  /**
   * The notes of a version that is new to this person are showing: this build is not the one they last saw. A first run
   * (the acknowledgement not yet given) is not an upgrade, so it is marked as seen and shows nothing.
   */
  readonly whatsNew: boolean = $derived(this.version !== null && this.acknowledged && this.seenVersion !== this.version);

  readonly look: Look | null = $derived(this.snapshot ? describe(this.snapshot) : null);

  private unsubscribe: (() => void) | null = null;
  private ticker: ReturnType<typeof setInterval> | null = null;

  constructor(readonly bridge: Bridge) {
    const prefs = loadPrefs();
    this.theme = prefs.theme;
    this.reduceMotion = prefs.reduceMotion;
    this.intro = prefs.intro;
    this.solid = prefs.solid;
    this.acknowledged = read(ACKNOWLEDGED_KEY) !== null;
  }

  /** The notice has been seen (dismissed, or the notes were opened): it does not show again for this version. */
  dismissWhatsNew(): void {
    if (this.version === null) return;
    this.seenVersion = this.version;
    write(SEEN_VERSION_KEY, this.version);
  }

  // ------------------------------------------------------------------ lifecycle

  /** Begin listening. Safe to call again; it does nothing while already listening. */
  start(): void {
    if (this.unsubscribe !== null) return;
    void this.bridge.version().then((v) => {
      this.version = v;
      // Someone who has not yet given the acknowledgement is new, not upgrading: nothing to tell them about.
      if (!this.acknowledged) {
        this.seenVersion = v;
        write(SEEN_VERSION_KEY, v);
      }
    });
    this.unsubscribe = this.bridge.subscribe(
      (s) => {
        this.snapshot = s;
      },
      (a) => {
        this.activity = [a, ...this.activity].slice(0, ACTIVITY_LIMIT);
      },
    );
    let seconds = 0;
    this.ticker = setInterval(() => {
      this.now = Date.now();
      seconds += 1;
      if (seconds % SIGNALS_EVERY_S === 0) void this.refreshSignals();
    }, 1000);
    this.now = Date.now();
    void this.refreshSignals();
  }

  stop(): void {
    this.unsubscribe?.();
    this.unsubscribe = null;
    if (this.ticker !== null) clearInterval(this.ticker);
    this.ticker = null;
  }

  /** The window became visible or hidden. Hidden: nothing runs. */
  setVisible(visible: boolean): void {
    this.visible = visible;
    if (visible) this.start();
    else this.stop();
  }

  // ------------------------------------------------------------------ notices (T222)

  /** Read the notices again. A failure is kept as words and the last good list is left as it was. */
  async refreshSignals(): Promise<void> {
    try {
      this.signals = await this.bridge.signals();
      this.signalsError = null;
    } catch (e) {
      this.signalsError = this.reason(e);
    }
  }

  /** The person is looking at the notices: everything up to the newest is no longer new. */
  markSignalsSeen(): void {
    const newest = Math.max(0, ...(this.signals?.signals ?? []).map((s) => s.lastAtUnixMs));
    if (newest <= this.seenSignal) return;
    this.seenSignal = newest;
    write(SEEN_SIGNAL_KEY, String(newest));
  }

  /** Whether a notice was last seen after the latest one the person looked at. */
  isUnseen(lastAtUnixMs: number): boolean {
    return lastAtUnixMs > this.seenSignal;
  }

  // ------------------------------------------------------------------ preferences

  setTheme(theme: ThemePref): void {
    this.theme = theme;
    this.savePrefs();
  }

  setReduceMotion(on: boolean): void {
    this.reduceMotion = on;
    this.savePrefs();
  }

  setIntro(on: boolean): void {
    this.intro = on;
    this.savePrefs();
  }

  setSolid(on: boolean): void {
    this.solid = on;
    this.savePrefs();
  }


  private savePrefs(): void {
    write(
      PREFS_KEY,
      JSON.stringify({
        theme: this.theme,
        reduceMotion: this.reduceMotion,
        intro: this.intro,
        solid: this.solid,
      }),
    );
  }

  /** Record the acknowledgement with the time and the exact text the person saw (design-system §13). */
  acknowledgeAcceptableUse(shown: string): void {
    this.acknowledged = true;
    write(ACKNOWLEDGED_KEY, JSON.stringify({ at: new Date().toISOString(), text: shown }));
  }

  // ------------------------------------------------------------------ actions

  go(view: ViewId): void {
    this.view = view;
    this.drawerOpen = false;
    this.notice = null;
  }

  /** Show what the service refused with, in its words. */
  private refused(outcome: Outcome): boolean {
    if (outcome.ok) return false;
    this.notice = outcome.reason;
    return true;
  }

  /**
   * Why a read from the service failed, in words for a person: the reason the service or the bridge gave, cleaned,
   * or the plain fact that it did not answer. A view shows this where the list would have been, so a failed
   * read is never an empty list.
   */
  reason(error: unknown): string {
    const given = typeof error === 'string' ? error : error instanceof Error ? error.message : '';
    const text = plain(given, 400).trim();
    return text === '' ? en.errors.service : text;
  }

  /** The one control. Turning it off is immediate; turning it on may need the Tier 2 consent first. */
  /**
   * Whether a tunnel is up or being brought up: the changes that would redirect it are locked while so. Not the same as
   * the switch being on: after a failure the switch is on (the service keeps trying) but nothing is up, and the person
   * must still be able to fix the settings that caused the failure.
   */
  get tunnelUp(): boolean {
    const status = this.snapshot?.status;
    return status === 'Connected' || status === 'Probing';
  }

  async toggle(): Promise<void> {
    const on = this.look?.switch.on ?? false;
    this.notice = null;
    if (on) {
      this.refused(await this.bridge.stabilize(false));
      return;
    }
    // Nothing is switched on before the acceptable-use acknowledgement (FR-032).
    if (!this.acknowledged) {
      this.go('firstrun');
      return;
    }
    const outcome = await this.bridge.stabilize(true);
    if (!outcome.ok && outcome.code === 'TierConsentRequired') {
      this.tier2Prompt = true;
      return;
    }
    this.refused(outcome);
  }

  /** The person answered the Tier 2 consent. Declining changes nothing. */
  async answerTier2(accept: boolean): Promise<void> {
    this.tier2Prompt = false;
    if (!accept) return;
    this.refused(await this.bridge.stabilize(true, { acknowledgeTier2: true }));
  }

  /** The one action a failure offers. */
  async act(id: ActionId): Promise<void> {
    switch (id) {
      case 'open-login':
        this.refused(await this.bridge.openLoginPage());
        break;
      case 'open-endpoints':
        this.go('endpoints');
        break;
      case 'open-activity':
        this.go('activity');
        break;
      case 'show-networks':
        this.drawerOpen = true;
        break;
      case 'retry':
        await this.toggle();
        break;
      case 'grant-rights':
        this.notice = en.help.grantRights;
        break;
    }
  }
}
