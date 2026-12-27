/**
 * The window's state, in one place. Components read it and call its methods; they do not talk to the bridge
 * themselves, so there is one path for every action and one place that decides what a consent needs.
 *
 * Nothing runs while the window is hidden (ADR-0007 R2): the subscription is dropped and
 * the heartbeat timer cleared, and both come back on the first visible moment. A hidden window that kept a
 * timer would defeat the reason the web view is destroyed after a grace period at all.
 */
import type { ActionId, Look } from './describe';
import { look as describe, STALE_AFTER_S } from './describe';
import { InviteFlow, JoinFlow, WizardFlow } from './flows.svelte';
import { en } from './messages';
import type { Bridge, Outcome } from './bridge';
import { plain } from './sanitize';
import type { ActivityItem, AppUpdate, GuardView, SignalsView, Snapshot } from './model';

/** An Activity line with a key of the window's own: sequence numbers start again when the service does (T247). */
export type ActivityRow = ActivityItem & { key: number };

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
  | 'invite'
  | 'joincode'
  | 'people';
export type ThemePref = 'system' | 'dark' | 'light';

/** The most Activity lines kept: the service holds the session; this is only what is on screen. */
const ACTIVITY_LIMIT = 200;

const PREFS_KEY = 'dnet.prefs.v1';
const ACKNOWLEDGED_KEY = 'dnet.acceptable-use.v1';
/** When the newest notice the person has looked at was last seen (ms), so only a later sighting counts as new. Time, not the id: ids start again at 1 when the service restarts, and a repeat keeps its id. */
const SEEN_SIGNAL_KEY = 'dnet.seen-notice.v1';
/** How often the notices are read while the window is visible, in seconds. */
const SIGNALS_EVERY_S = 10;
/** How long an install is believed to be running; after that a silent service is said to be silent (T250). */
const INSTALLING_FOR_MS = 5 * 60_000;
/** A gap between two one-second ticks longer than this means the computer slept (T247). */
const SLEPT_AFTER_MS = 5000;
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
  activity = $state<ActivityRow[]>([]);
  private rows = 0;
  /** The program said the service stopped answering, and no reading has arrived since (T247). */
  private reportedDown = $state(false);
  /** Since when the window has been listening, so a reading's age is not counted across a time it was hidden. */
  private listeningSince = $state<number | null>(null);
  /** The service is being started at the person's request; why that did not work. */
  starting = $state(false);
  startError = $state<string | null>(null);
  /** The kill switch, as last read while nothing is connected (T247); null when not read. */
  guard = $state<GuardView | null>(null);
  guardNote = $state<string | null>(null);
  guardError = $state<string | null>(null);
  releasing = $state(false);
  /** The problem report being shown (T247); here so that a change of state on Status does not take it away. */
  report = $state<string | null>(null);
  reportBusy = $state(false);
  reportError = $state<string | null>(null);
  /** The longer flows keep their place here, not in their pages. */
  join = $state.raw(JoinFlow.restore());
  wizard = $state.raw(WizardFlow.restore());
  invite = $state.raw(InviteFlow.restore());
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
  /** Where the program stands with its own updates; null when not read, or the service cannot say (T250). */
  update = $state<AppUpdate | null>(null);
  /** The service's words when it cannot say where updates stand (an older service). */
  updateRefusal = $state<string | null>(null);
  /** Why something asked about updates did not happen. */
  updateError = $state<string | null>(null);
  updateBusy = $state(false);
  private installingSince = $state<number | null>(null);
  /** An update is being installed now: the connection drops and the service stops for a moment, as expected. */
  readonly installing: boolean = $derived(
    this.update?.phase === 'installing' && (this.installingSince === null || this.now - this.installingSince < INSTALLING_FOR_MS),
  );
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

  /**
   * The service is not answering: the program said so, or no reading has arrived for too long. Nothing about the
   * connection is then drawn or claimed (T247).
   */
  readonly serviceDown: boolean = $derived(
    this.reportedDown ||
      (this.listeningSince !== null && this.now - Math.max(this.snapshot?.receivedAtMs ?? 0, this.listeningSince) > STALE_AFTER_S * 1000),
  );

  readonly look: Look | null = $derived(this.snapshot && !this.serviceDown ? describe(this.snapshot) : null);

  /** Whether the kill switch is why nothing gets through: it is, it may be, or nothing is claimed (T247). */
  readonly blocked: 'yes' | 'maybe' | null = $derived.by(() => {
    if (this.serviceDown || !this.snapshot || this.snapshot.status === 'Connected' || !this.guard) return null;
    if (this.guard.guardIn === true) return 'yes';
    return this.guard.guardIn === null && this.guard.killSwitch ? 'maybe' : null;
  });

  private unsubscribe: (() => void) | null = null;
  private unsubscribeUpdate: (() => void) | null = null;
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
    if (this.acknowledged) void this.bridge.acknowledged();
    this.now = Date.now();
    this.listeningSince = this.now;
    // Each subscription is given everything the program still holds, so the list starts again and is not added to.
    this.activity = [];
    this.unsubscribe = this.bridge.subscribe(
      (s) => this.take(s),
      (a) => {
        this.rows += 1;
        this.activity = [{ ...a, key: this.rows }, ...this.activity].slice(0, ACTIVITY_LIMIT);
      },
      (up) => {
        this.reportedDown = !up;
        if (!up) this.tier2Prompt = false;
      },
      () => {
        this.activity = [];
      },
    );
    let seconds = 0;
    this.ticker = setInterval(() => {
      const before = this.now;
      this.now = Date.now();
      // The ticker missed beats: the computer slept. Readings are waited for afresh, not judged stale by the sleep.
      if (this.now - before > SLEPT_AFTER_MS) this.listeningSince = this.now;
      seconds += 1;
      if (seconds % SIGNALS_EVERY_S !== 0) return;
      void this.refreshSignals();
      const status = this.snapshot?.status;
      if (status === 'Disconnected' || status === 'Failed') void this.refreshGuard();
    }, 1000);
    void this.refreshSignals();
    this.unsubscribeUpdate = this.bridge.onAppUpdate((u) => this.takeUpdate(u));
    void this.openUpdate();
  }

  stop(): void {
    this.unsubscribeUpdate?.();
    this.unsubscribeUpdate = null;
    this.unsubscribe?.();
    this.unsubscribe = null;
    if (this.ticker !== null) clearInterval(this.ticker);
    this.ticker = null;
    this.listeningSince = null;
  }

  /** A reading arrived: the service is answering. */
  private take(s: Snapshot): void {
    const before = this.snapshot?.status;
    const wasDown = this.reportedDown;
    this.snapshot = s;
    this.reportedDown = false;
    this.startError = null;
    if (s.status === 'Connected') this.guard = null;
    if (s.status === before && !wasDown) return;
    this.guardNote = null;
    this.guardError = null;
    // A connection being brought up keeps what was last read, so a retry does not make the warning come and go.
    if (s.status === 'Disconnected' || s.status === 'Failed') void this.refreshGuard();
  }

  // ------------------------------------------------------------------ the app's own updates (T250, ADR-0014)

  private takeUpdate(u: AppUpdate): void {
    if (u.phase !== 'installing') this.installingSince = null;
    else if (this.update?.phase !== 'installing') this.installingSince = Date.now();
    this.update = u;
    this.updateRefusal = null;
  }

  /** The window opened: read where updates stand, and look for one only if the person leaves that on. */
  private async openUpdate(): Promise<void> {
    const reply = await this.bridge.appUpdate();
    if (!reply.ok || !reply.update) {
      // A service that is not answering has not said anything about updates; one that refuses has.
      if (!reply.ok && reply.code !== 'ServiceBusy') {
        this.update = null;
        this.updateRefusal = reply.reason;
      }
      return;
    }
    this.takeUpdate(reply.update);
    if (!reply.update.automatic || reply.update.phase === 'installing') return;
    // A background check: a failure here is the service's to record, not an alarm on this page.
    const checked = await this.bridge.checkAppUpdate(false);
    if (checked.ok && checked.update) this.takeUpdate(checked.update);
  }

  /** The About page's button: look, and download and install at once when there is something newer. */
  async checkForUpdates(): Promise<void> {
    this.updateBusy = true;
    this.updateError = null;
    const reply = await this.bridge.checkAppUpdate(true);
    this.updateBusy = false;
    if (reply.ok && reply.update) this.takeUpdate(reply.update);
    else if (!reply.ok) this.updateError = reply.reason;
  }

  /** "Restart to update". */
  async installUpdate(): Promise<void> {
    this.updateBusy = true;
    this.updateError = null;
    const outcome = await this.bridge.installAppUpdate();
    this.updateBusy = false;
    if (!outcome.ok) this.updateError = outcome.reason;
  }

  async setAutomaticUpdates(enabled: boolean): Promise<void> {
    const outcome = await this.bridge.setAutomaticUpdates(enabled);
    this.updateError = outcome.ok ? null : outcome.reason;
    if (outcome.ok && this.update) this.update = { ...this.update, automatic: enabled };
  }

  // ------------------------------------------------------------------ the service and the kill switch (T247)

  async startService(): Promise<void> {
    this.starting = true;
    this.startError = null;
    const outcome = await this.bridge.startService();
    this.starting = false;
    // Running is what a reading shows, not what the request answers: the page changes when one arrives.
    if (!outcome.ok) this.startError = outcome.reason;
  }

  async makeReport(): Promise<void> {
    this.reportBusy = true;
    this.reportError = null;
    const outcome = await this.bridge.problemReport();
    this.reportBusy = false;
    if (outcome.ok && outcome.report !== undefined) this.report = outcome.report;
    else this.reportError = outcome.ok ? en.errors.service : outcome.reason;
  }

  private async refreshGuard(): Promise<void> {
    try {
      this.guard = await this.bridge.guard();
    } catch {
      // Not knowing is not claimed either way.
      this.guard = null;
    }
  }

  async releaseGuard(): Promise<void> {
    this.releasing = true;
    this.guardError = null;
    const outcome = await this.bridge.releaseGuard();
    this.releasing = false;
    if (!outcome.ok) {
      this.guardError = outcome.reason;
      return;
    }
    this.guardNote = outcome.effect ?? null;
    await this.refreshGuard();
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

  /** Record the acknowledgement with the time and the exact text the person saw. */
  acknowledgeAcceptableUse(shown: string): void {
    this.acknowledged = true;
    write(ACKNOWLEDGED_KEY, JSON.stringify({ at: new Date().toISOString(), text: shown }));
    void this.bridge.acknowledged();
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
    const status = this.serviceDown ? undefined : this.snapshot?.status;
    return status === 'Connected' || status === 'Probing';
  }

  async toggle(): Promise<void> {
    // With no service there is nothing to switch; Status says so and offers to start it.
    if (this.serviceDown) {
      this.go('status');
      return;
    }
    if (this.look?.switch.on) {
      this.notice = null;
      this.refused(await this.bridge.stabilize(false));
      return;
    }
    await this.turnOn();
  }

  /** Ask for a connection, whatever the switch shows: what the switch does when off, and what Retry does. */
  private async turnOn(): Promise<void> {
    this.notice = null;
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
    // Busy because it is already trying again by itself is what was asked for, not a failure.
    if (!outcome.ok && outcome.code === 'ServiceBusy' && this.tunnelUp) return;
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
        await this.turnOn();
        break;
      case 'grant-rights':
        this.notice = en.help.grantRights;
        break;
    }
  }
}
