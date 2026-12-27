/**
 * The page's only door (ADR-0007, ADR-0016): named requests to the app, and events back. `nativeBridge` speaks to the
 * Android app; `mockBridge` stands in for it in a browser and in the tests.
 */
import type { AppInfo, Member, State } from './types';

export interface Port {
  postMessage(data: string): void;
  onmessage: ((event: { data: string }) => void) | null;
}

export type Listener = (event: string, value: unknown) => void;

export interface Bridge {
  call<T = unknown>(command: string, args?: Record<string, unknown>): Promise<T>;
  listen(listener: Listener): () => void;
}

export function nativeBridge(port: Port): Bridge {
  let next = 1;
  const waiting = new Map<number, { resolve: (value: unknown) => void; reject: (why: Error) => void }>();
  const listeners = new Set<Listener>();
  port.onmessage = ({ data }) => {
    const message = JSON.parse(data) as { id?: number; ok?: boolean; result?: unknown; reason?: string; event?: string; value?: unknown };
    if (message.event !== undefined) {
      for (const listener of listeners) listener(message.event, message.value);
      return;
    }
    const call = waiting.get(message.id ?? 0);
    if (!call) return;
    waiting.delete(message.id ?? 0);
    if (message.ok) call.resolve(message.result);
    else call.reject(new Error(message.reason ?? 'That did not work.'));
  };
  return {
    call<T>(command: string, args: Record<string, unknown> = {}) {
      return new Promise<T>((resolve, reject) => {
        const id = next++;
        waiting.set(id, { resolve: resolve as (value: unknown) => void, reject });
        port.postMessage(JSON.stringify({ id, command, args }));
      });
    },
    listen(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
  };
}

export function emptyState(): State {
  return {
    connection: {
      state: 'off', since: 0, server: '', method: '', delayMs: 0, down: 0, up: 0, downTotal: 0, upTotal: 0,
      sessionSince: 0, sessionDown: 0, sessionUp: 0, unsavedDown: 0, unsavedUp: 0, refused: 0, reason: '', pausedUntil: 0, lockdown: null, alwaysOn: null, privateDns: '',
    },
    settings: {
      method: 'auto', protection: 'strong', pageFilter: false, encryptedDnsBlock: true, theme: 'system', autoUpdate: true, alertLost: true,
      reduceMotion: false, solid: false, consentedUse: false,
    },
    servers: [],
    selected: '',
    second: null,
    rules: [],
    apps: {},
    activity: [],
    usage: [],
    lists: null,
    pages: { installed: false, browsers: [], unfiltered: [] },
    update: null,
    permissions: { notifications: false, camera: false, install: false, vpn: false, battery: false },
    welcomed: false,
    draft: null,
    version: '0.0.0',
    device: 'This phone',
    splashShift: 0,
  };
}

export interface Mock extends Bridge {
  state: State;
  calls: Array<[string, Record<string, unknown>]>;
  set(change: Partial<State>): void;
  emit(event: string, value?: unknown): void;
}

/** The one join code the pretend phone takes. */
export const MOCK_PASS = 'DNET-PASS-1:example.pass';

const person = (c: string, name: string, owner: boolean, invitedBy: string | null, me: boolean): Member => ({
  key: `${c.repeat(42)}A=`, name, owner, canInvite: owner, invitedBy, me,
});

/** A phone that only pretends: enough for every screen to be seen and tested without an app behind it. */
export function mockBridge(initial: Partial<State> = {}, apps: AppInfo[] = []): Mock {
  const listeners = new Set<Listener>();
  // This phone as the owner, and one friend, until it joins somewhere with a code.
  let roster: Member[] = [person('C', 'first device', true, null, true), person('E', 'Ravi laptop', false, 'first device', false)];
  const emit = (event: string, value: unknown = '') => {
    for (const listener of listeners) listener(event, value);
  };
  const mock: Mock = {
    state: { ...emptyState(), ...initial },
    calls: [],
    set(change) {
      mock.state = { ...mock.state, ...change };
      emit('state', structuredClone(mock.state));
    },
    emit,
    listen(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    async call<T>(command: string, args: Record<string, unknown> = {}): Promise<T> {
      mock.calls.push([command, args]);
      const s = mock.state;
      let result: unknown = null;
      if (command === 'state') result = structuredClone(s);
      if (command === 'apps') result = apps;
      if (command === 'read_invite') {
        if (!String(args.invite).includes('DNET-PASS-1:')) throw new Error('that is not a DNet code');
        const draft = { label: 'Home server', host: '203.0.113.7', methods: ['hy2', 'reality'] };
        // As the app does: the answer comes first, and no screen update is owed before it.
        mock.state = { ...mock.state, draft };
        result = draft;
      }
      if (command === 'add_server' && s.draft) {
        // A phone with no server yet that takes a link is somebody's friend, not the owner.
        if (s.servers.length === 0) roster = [person('C', 'first device', true, null, false), person('I', s.device, false, 'first device', true)];
        mock.set({ servers: [...s.servers, { ...s.draft, id: String(s.servers.length + 1) }], selected: String(s.servers.length + 1), draft: null });
      }
      if (command === 'set') mock.set({ settings: { ...s.settings, [args.key as string]: args.value } });
      if (command === 'connect') mock.set({ connection: { ...s.connection, state: 'connected', server: 'Home server', method: 'hy2', delayMs: 48, lockdown: false } });
      if (command === 'disconnect') mock.set({ connection: { ...s.connection, state: 'off' } });
      const mine = () => roster.find((p) => p.me);
      if (command === 'members') {
        const me = mine();
        if (!me) throw new Error('the server could not be reached');
        result = structuredClone({ me, members: me.owner ? roster : roster.filter((p) => p.me || (me.canInvite && p.invitedBy === me.name)) });
      }
      if (command === 'add_person') {
        if (!mine()?.canInvite) throw new Error('you have not been given the right to add people to this server');
        roster = [...roster, person('P', String(args.name || 'Friend'), false, 'first device', args.canInvite === true)];
        result = { pass: MOCK_PASS, canInvite: args.canInvite === true };
      }
      if (command === 'member_change') {
        if (args.change === 'remove') roster = roster.filter((p) => p.key !== args.key);
        else if (args.change === 'leave') mock.set({ servers: s.servers.filter((x) => x.id !== args.id), selected: '' });
        else roster = roster.map((p) => (p.key === args.key ? { ...p, canInvite: args.change === 'allow' } : p));
      }
      if (command === 'save_certificate') result = 'DNet-filter.crt';
      if (command === 'paste') result = MOCK_PASS;
      return result as T;
    },
  };
  return mock;
}
