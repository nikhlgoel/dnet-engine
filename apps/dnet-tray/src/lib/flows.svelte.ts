/**
 * T247 — where a person is in the three flows that take longer than one look: joining a friend's server, setting up
 * their own, and adding a friend. Held outside the pages, so going to another page does not start them again.
 *
 * Two lifetimes. In memory: everything, until the web view is destroyed. In storage: only what is not secret — names,
 * the step, the server's address, a user name and the path of a key file, and the friend's request (a name and a
 * public key). What a server printed, an invite and a setup script are never stored.
 */
import type { InvitedDevice, JoinRequest, PreparedDevice, PreparedServer, ServerKind } from './bridge';
import { GUIDES, type GuideId } from './guide';
import { en } from './messages';

const JOIN_KEY = 'dnet.flow.join.v1';
const WIZARD_KEY = 'dnet.flow.wizard.v1';
const INVITE_KEY = 'dnet.flow.invite.v1';

/** Storage can be missing, refuse, or hold something else; a flow then starts from the beginning. */
function load(key: string): Record<string, unknown> {
  try {
    const value: unknown = JSON.parse(window.localStorage.getItem(key) ?? '{}');
    return typeof value === 'object' && value !== null ? (value as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

/** `null` forgets the flow. */
function store(key: string, value: Record<string, unknown> | null): void {
  try {
    if (value === null) window.localStorage.removeItem(key);
    else window.localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // The place is then kept only until the window closes.
  }
}

const text = (value: unknown, fallback: string, max = 1024): string =>
  typeof value === 'string' && value.length <= max ? value : fallback;
const count = (value: unknown): number => (typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : 0);

export class JoinFlow {
  name = $state<string>(en.views.join.defaultName);
  /** The name the waiting key was made under: asking again with it returns the same request. */
  requestedName = $state('');
  /** When that key runs out, in milliseconds since 1970; 0 when none waits. */
  expiresAt = $state(0);
  request = $state.raw<JoinRequest | null>(null);
  /** The pasted invite. Memory only. */
  invite = $state('');
  serverName = $state('');
  busy = $state(false);
  error = $state<string | null>(null);
  /** The server waits for the person's approval (T160); how many servers there were before. */
  held = $state(false);
  before = $state(0);
  dropped = $state(false);
  done = $state(false);
  asked = $state(0);

  static restore(): JoinFlow {
    const flow = new JoinFlow();
    const saved = load(JOIN_KEY);
    flow.name = text(saved.name, flow.name, 32);
    flow.requestedName = text(saved.requestedName, '', 32);
    flow.expiresAt = count(saved.expiresAt);
    flow.held = saved.held === true;
    flow.before = count(saved.before);
    return flow;
  }

  save(): void {
    store(
      JOIN_KEY,
      this.done ? null : { name: this.name, requestedName: this.requestedName, expiresAt: this.expiresAt, held: this.held, before: this.before },
    );
  }
}

export type WizardPhase = 'choose' | 'provider' | 'steps';

export class WizardFlow {
  phase = $state<WizardPhase>('choose');
  guideId = $state<GuideId | null>(null);
  index = $state(0);
  kind = $state<ServerKind | null>(null);
  /** The script and ports the service made. Memory only: it is asked for again, and the same one comes back. */
  prepared = $state.raw<PreparedServer | null>(null);
  /** When the service stops waiting for that setup, in milliseconds since 1970. */
  preparedUntil = $state(0);
  expired = $state(false);
  preparing = $state(false);
  prepareError = $state<string | null>(null);
  address = $state('');
  user = $state<string>(en.wizard.defaultUser);
  keyFile = $state('');
  label = $state<string>(en.wizard.defaultName);
  /** What the server printed. It holds keys: memory only, and dropped once the service has it. */
  report = $state('');
  busy = $state(false);
  error = $state<string | null>(null);
  /** The name of the server that waits for the person's approval (T160), while it does. */
  held = $state<string | null>(null);
  heldDropped = $state(false);

  static restore(): WizardFlow {
    const flow = new WizardFlow();
    const saved = load(WIZARD_KEY);
    const id = saved.guideId;
    if (typeof id === 'string' && Object.hasOwn(GUIDES, id)) flow.guideId = id as GuideId;
    const guide = flow.guideId ? GUIDES[flow.guideId] : null;
    if (saved.phase === 'provider' || (saved.phase === 'steps' && guide)) flow.phase = saved.phase;
    if (guide) flow.index = Math.min(Math.floor(count(saved.index)), guide.steps.length - 1);
    if (saved.kind === 'amd64' || saved.kind === 'arm64') flow.kind = saved.kind;
    flow.preparedUntil = count(saved.preparedUntil);
    flow.address = text(saved.address, '', 64);
    flow.user = text(saved.user, flow.user, 64);
    flow.keyFile = text(saved.keyFile, '');
    flow.label = text(saved.label, flow.label, 64);
    flow.held = typeof saved.held === 'string' && saved.held.length <= 64 ? saved.held : null;
    return flow;
  }

  save(): void {
    store(
      WIZARD_KEY,
      this.phase === 'choose'
        ? null
        : {
            phase: this.phase,
            guideId: this.guideId,
            index: this.index,
            kind: this.kind,
            preparedUntil: this.preparedUntil,
            address: this.address,
            user: this.user,
            keyFile: this.keyFile,
            label: this.label,
            held: this.held,
          },
    );
  }
}

export class InviteFlow {
  serverId = $state('');
  requestText = $state('');
  user = $state('ubuntu');
  /** A path from the list, the "another file" choice, or empty before one was chosen. */
  keyChoice = $state('');
  keyPath = $state('');
  /** Doing it by hand. */
  manual = $state(false);
  /** A script was made for doing it by hand; it is asked for again after the window was destroyed. */
  scripted = $state(false);
  adding = $state(false);
  prepared = $state.raw<PreparedDevice | null>(null);
  /** What the server printed. Memory only. */
  report = $state('');
  /** The invite. It holds the server's access details: memory only. */
  invited = $state.raw<InvitedDevice | null>(null);
  busy = $state(false);
  error = $state<string | null>(null);
  held = $state(false);
  dropped = $state(false);
  asked = $state(0);

  static restore(): InviteFlow {
    const flow = new InviteFlow();
    const saved = load(INVITE_KEY);
    flow.serverId = text(saved.serverId, '', 64);
    flow.requestText = text(saved.requestText, '', 16384);
    flow.user = text(saved.user, flow.user, 32);
    flow.keyChoice = text(saved.keyChoice, '');
    flow.keyPath = text(saved.keyPath, '');
    flow.manual = saved.manual === true;
    flow.scripted = saved.scripted === true;
    return flow;
  }

  save(): void {
    store(INVITE_KEY, {
      serverId: this.serverId,
      // Only a request is kept: anything else pasted there by mistake is not written anywhere.
      requestText: this.requestText.includes('DNET-DEVICE-REQUEST ') ? this.requestText : '',
      user: this.user,
      keyChoice: this.keyChoice,
      keyPath: this.keyPath,
      manual: this.manual,
      scripted: this.scripted,
    });
  }
}
