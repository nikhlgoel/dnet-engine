/** What the phone's page knows and does. The app owns the truth; this keeps the screen in step with it. */
import { plain } from '../lib/sanitize';
import { emptyState, type Bridge } from './bridge';
import type { AppInfo, Page, State } from './types';
import { w } from './words';

/** The four places of the bar; every other page is opened from one of them and goes back to it. */
export const TABS: Page[] = ['home', 'activity', 'servers', 'settings'];

export type Dialog = 'use' | 'dns' | 'reset' | 'removeSecond' | { removeServer: string } | null;

/** A name or address that came in an invite or a file is somebody else's text. */
function cleaned(state: State): State {
  const server = <T extends { label: string; host: string }>(s: T): T => ({ ...s, label: plain(s.label, 48), host: plain(s.host, 253) });
  return {
    ...state,
    connection: { ...state.connection, server: plain(state.connection.server, 48), reason: plain(state.connection.reason, 400), privateDns: plain(state.connection.privateDns, 253) },
    servers: state.servers.map(server),
    draft: state.draft ? server(state.draft) : null,
    second: state.second ? { host: plain(state.second.host, 253), ignored: state.second.ignored.map((line) => plain(line, 40)) } : null,
  };
}

export class Phone {
  state = $state<State>(emptyState());
  ready = $state(false);
  route = $state<Page[]>(['home']);
  /** Which way the page on screen arrived: from the bar, deeper in, or back out. */
  way = $state<'tab' | 'in' | 'out'>('tab');
  dialog = $state<Dialog>(null);
  /** The last thing that did not work, in the app's words. */
  problem = $state('');
  busy = $state('');
  /** The screen that says Android is about to ask its question. */
  before = $state(false);
  /** Where adding a server stands: the first screen, or the request and the three ways to take an invite. */
  adding = $state<'first' | 'request' | 'code'>('first');
  /** A join code as typed or scanned. */
  code = $state('');
  request = $state<{ name: string; text: string } | null>(null);
  note = $state('');
  apps = $state<AppInfo[] | null>(null);

  readonly page = $derived(this.route[this.route.length - 1] ?? 'home');
  readonly tab = $derived(this.route[0] ?? 'home');
  readonly empty = $derived(this.state.servers.length === 0);

  constructor(readonly bridge: Bridge) {}

  start(): () => void {
    const stop = this.bridge.listen((event, value) => this.hear(event, value));
    void this.bridge.call<State>('state').then((state) => this.take(state));
    return stop;
  }

  private take(state: State): void {
    this.state = cleaned(state);
    this.ready = true;
  }

  private hear(event: string, value: unknown): void {
    if (event === 'state') this.take(value as State);
    else if (event === 'back') this.back();
    else if (event === 'scanned') void this.invite(String(value));
    else if (event === 'scanRefused') this.note = w.add.cameraRefused;
    else if (event === 'fileRefused') this.problem = w.add.fileRefused;
    else if (event === 'file') {
      const file = value as { for: string; text: string };
      if (file.for === 'second') void this.run('second_import', { text: file.text });
      else void this.invite(file.text);
    }
  }

  /** Ask the app for something. A refusal is shown; `undefined` says it did not happen. */
  async run<T = unknown>(command: string, args: Record<string, unknown> = {}): Promise<T | undefined> {
    this.problem = '';
    try {
      return await this.bridge.call<T>(command, args);
    } catch (why) {
      this.problem = plain(why instanceof Error ? why.message : String(why), 400);
      return undefined;
    }
  }

  async invite(text: string): Promise<void> {
    this.note = '';
    // A short join code, scanned or pasted, goes to the code screen.
    if (isCode(text)) {
      this.problem = '';
      this.code = text.trim();
      this.adding = 'code';
      if (this.page !== 'add' && !this.empty) this.go('add');
      return;
    }
    // The answer is what was read: showing it does not wait for the next screen update.
    const draft = await this.run<State['draft']>('read_invite', { invite: text.trim() });
    if (!draft) return;
    this.take({ ...this.state, draft });
    if (this.page !== 'add') this.go('add');
  }

  go(page: Page): void {
    this.problem = '';
    this.note = '';
    this.way = TABS.includes(page) ? 'tab' : 'in';
    this.route = TABS.includes(page) ? [page] : [...this.route, page];
  }

  back(): void {
    this.problem = '';
    this.way = 'out';
    if (this.dialog) this.dialog = null;
    else if (this.before) this.before = false;
    else if (this.state.draft) void this.run('forget_invite').then(() => this.take({ ...this.state, draft: null }));
    else if (this.page === 'add' && this.adding !== 'first') this.adding = 'first';
    // With no server left the add screen also stands in for the Servers page (App.svelte).
    else if ((this.page === 'home' || this.page === 'servers') && this.empty && this.adding !== 'first') this.adding = 'first';
    else if (this.route.length > 1) this.route = this.route.slice(0, -1);
    else if (this.page !== 'home') this.route = ['home'];
    else void this.run('exit');
  }

  async startRequest(): Promise<void> {
    this.adding = 'request';
    await this.makeRequest(this.state.device);
  }

  async makeRequest(name: string): Promise<void> {
    const made = await this.run<{ name: string; text: string }>('join_request', { name });
    if (made) this.request = made;
  }

  /** The button on Home: the question about the network's rules once, Android's own once, then connect. */
  async turnOn(): Promise<void> {
    if (!this.state.settings.consentedUse) this.dialog = 'use';
    else if (!this.state.permissions.vpn) this.before = true;
    else await this.run('connect');
  }

  async acceptUse(): Promise<void> {
    this.dialog = null;
    await this.run('set', { key: 'consentedUse', value: true });
    if (!this.state.permissions.vpn) this.before = true;
    else await this.run('connect');
  }

  async loadApps(): Promise<void> {
    const found = await this.run<AppInfo[]>('apps');
    if (found) this.apps = found.map((app) => ({ ...app, label: plain(app.label, 60) }));
  }

  set(key: string, value: unknown): void {
    void this.run('set', { key, value });
  }
}

/** Whether this is a join code: sixteen letters and digits, however they are spaced. An invite is far longer. */
export function isCode(text: string): boolean {
  return /^[0-9a-z]{16}$/i.test(text.replace(/[\s-]/g, ''));
}

/** A rate or an amount, in the units a person reads. */
export function amount(bytes: number): string {
  if (bytes < 1000) return `${Math.round(bytes)} B`;
  if (bytes < 1_000_000) return `${(bytes / 1000).toFixed(bytes < 10_000 ? 1 : 0)} kB`;
  if (bytes < 1_000_000_000) return `${(bytes / 1_000_000).toFixed(bytes < 10_000_000 ? 1 : 0)} MB`;
  return `${(bytes / 1_000_000_000).toFixed(2)} GB`;
}

export function when(at: number, now = Date.now()): string {
  const then = new Date(at);
  const time = then.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
  return new Date(now).toDateString() === then.toDateString() ? time : `${then.toLocaleDateString(undefined, { day: 'numeric', month: 'short' })}, ${time}`;
}

/** The day a moment falls in, as the app writes it in its usage figures. */
export function dayKey(at: number): string {
  const d = new Date(at);
  const two = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}`;
}

/** A length of time, as a person says it. */
export function lasted(seconds: number): string {
  if (seconds < 1) return 'under a second';
  if (seconds < 60) return `${Math.round(seconds)} s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} min`;
  return `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

/** A running time: 1:01:05. */
export function clock(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  const two = (n: number) => String(n).padStart(2, '0');
  return `${Math.floor(s / 3600)}:${two(Math.floor(s / 60) % 60)}:${two(s % 60)}`;
}
