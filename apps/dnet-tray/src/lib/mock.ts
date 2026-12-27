/**
 * A stand-in for the service, with every state the real one can be in. It is how the window is developed
 * (no service, no elevation), how it is tested, and how the design is reviewed in a plain browser tab. Its
 * snapshots are built to the same shape and the same consistency rules the real ones obey, and they go through
 * `parseSnapshot` like the real ones, so a mock that drew something the real service cannot say would fail.
 */
import type { Bridge, Capabilities, NewEndpointInput, Outcome, Member } from './bridge';
import type {
  ActivityItem,
  AppUpdate,
  ComponentsView,
  SignalsView,
  EncryptedDnsSetting,
  EndpointView,
  FailureCause,
  GuardView,
  PathView,
  PendingView,
  ProfileView,
  RuleView,
  RulesView,
  Snapshot,
} from './model';
import { parseAppUpdate, parseComponents, parseGuard, parseSignals, parseSnapshot } from './model';
import type { NoticeLevel } from './model';
import { RELEASES } from './whatsnew';

/** The service's rule for a device's name (`dnet_config::invite::valid_name`). */
const DEVICE_NAME = /^(?! )[A-Za-z0-9 ._-]{1,32}(?<! )$/;
/** A public key as the service prints one: 32 bytes in base64, not all zero. */
const MOCK_DEVICE_KEY = 'BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=';
/** The one code the mock service takes. */
export const MOCK_JOIN_CODE = '4K7M-QX2T-9PHD-W3RA';
const memberKey = (c: string): string => `${c.repeat(42)}A=`;

export type MockState = 'off' | 'probe' | 'ok' | 'warn' | 'fail';
export type MockNetworks = 'one' | 'two' | 'three';

/** What each failure says, in the words the service would send (title, detail, action). */
export const MOCK_FAILURES: Record<FailureCause, { title: string; detail: string; action: string }> = {
  NoEndpointReachable: {
    title: 'Can’t reach your server',
    detail: 'DNet Engine couldn’t connect to any of your servers from this network, so nothing is going through it right now.',
    action: 'Check that your server is switched on, or try another network, such as mobile data. If you have a second server, add it under Servers.',
  },
  AllProfilesBlocked: {
    title: 'This network is blocking DNet Engine',
    detail: 'Your server is there, but this network is blocking every way DNet Engine has of talking to it, so nothing can go through.',
    action: 'Try another network, such as mobile data, or look for an update that adds a new way to connect.',
  },
  CaptivePortalUnsatisfied: {
    title: 'Sign in to this network first',
    detail: 'This network is holding all traffic until you sign in on its web page, which also stops DNet Engine from connecting.',
    action: 'Open a browser, finish the network’s sign-in page, then turn DNet Engine on again.',
  },
  InsufficientPrivilege: {
    title: 'DNet Engine needs administrator permission',
    detail: 'The background service doesn’t have the permission it needs to change network settings, so it won’t start a connection.',
    action: 'Restart the DNet Engine service as an administrator, or reinstall DNet Engine, then try again.',
  },
  CoreFailedPersistently: {
    title: 'Part of DNet Engine keeps stopping',
    detail: 'The main connection engine stopped several times in a row, so DNet Engine has stopped restarting it to avoid a loop.',
    action: 'Open Activity to read what it said, then restart the service. If it keeps happening, report the problem.',
  },
  NoUsablePath: {
    title: 'No internet connection DNet Engine can use',
    detail: 'None of this computer’s connections to the internet can be used. DNet Engine needs one that gives an IPv4 address.',
    action: 'Connect to Wi-Fi or mobile data, then try again.',
  },
  ConfigurationInvalid: {
    title: 'A setting can’t be used',
    detail: 'The server’s address is empty. Nothing was changed on this computer.',
    action: 'Check the server’s address and connection details, or add the server again.',
  },
};

const WIFI = { id: '7', kind: 'Wifi', name: 'Hostel-5G' } as const;
const PHONE = { id: '9', kind: 'Cellular', name: 'Pixel 8 · USB' } as const;
const CABLE = { id: '4', kind: 'Ethernet', name: null } as const;

function trace(seed: number, bad: boolean): (number | null)[] {
  let x = seed;
  return Array.from({ length: 40 }, (_, i) => {
    x = (x * 1664525 + 1013904223) % 4294967296;
    const n = x / 4294967296;
    if (bad && n < 0.15) return null;
    return bad ? 120 + n * 200 : 38 + n * 10 + Math.sin(i / 4) * 4;
  });
}

function measured(base: Pick<PathView, 'id' | 'kind' | 'name'>, role: PathView['role'], rtt: number, jitter: number, loss: number, bad: boolean): PathView {
  return {
    ...base,
    role,
    measured: true,
    rttMs: rtt,
    jitterMs: jitter,
    loss,
    traceMs: trace(Number(base.id) * 31 + (bad ? 1 : 0), bad),
    typicalMs: bad ? [40, 48] : [38, 52],
  };
}

function unmeasured(base: Pick<PathView, 'id' | 'kind' | 'name'>, role: PathView['role']): PathView {
  return { ...base, role, measured: false, rttMs: null, jitterMs: null, loss: null, traceMs: [], typicalMs: null };
}

export interface Scenario {
  state: MockState;
  networks: MockNetworks;
  cause: FailureCause;
}

/** A raw snapshot, as the Rust side would send it, for `scenario`. */
export function rawSnapshot(sc: Scenario, nowMs: number): unknown {
  const live = sc.state === 'ok' || sc.state === 'warn';
  const bad = sc.state === 'warn';
  const paths: PathView[] = [];
  const add = (base: Pick<PathView, 'id' | 'kind' | 'name'>, carrying: boolean, standby: boolean, lost: boolean): void => {
    if (lost) paths.push(unmeasured(base, 'Unusable'));
    else if (!live) paths.push(unmeasured(base, 'Standby'));
    else if (carrying) paths.push(measured(base, 'Carrying', bad ? 212 : 43, bad ? 38 : 4, bad ? 0.18 : 0.02, bad));
    else if (standby) paths.push(measured(base, 'Standby', 88, 6, 0, false));
  };
  if (sc.state === 'fail' && sc.cause === 'NoUsablePath') add(WIFI, false, false, true);
  else {
    add(WIFI, true, false, false);
    if (sc.networks !== 'one') add(PHONE, false, true, false);
    if (sc.networks === 'three') add(CABLE, false, false, true);
  }
  const f = MOCK_FAILURES[sc.cause];
  const status = { off: 'Disconnected', probe: 'Probing', ok: 'Connected', warn: 'Connected', fail: 'Failed' }[sc.state];
  return {
    status,
    activeProfile: live ? { id: 'hy2-default', kind: 'Hysteria2', tier: 'Tier2' } : null,
    activeEndpoint: live ? { id: 'e1', label: 'endpoint-1' } : null,
    failure: sc.state === 'fail' ? { cause: sc.cause, ...f } : null,
    warnings: live ? ['Tier2ProfileActive', 'EncryptedDnsOverridden'] : [],
    posture: live ? { kind: 'Tunnelled', tier: 'Tier2' } : { kind: 'FailClosed' },
    paths: {
      asOfMs: nowMs,
      watching: live,
      paths: live || sc.state === 'fail' || sc.state === 'off' || sc.state === 'probe' ? paths : [],
      degraded: bad ? { path: WIFI.id, quality: 'Poor', staying: sc.networks === 'one' ? 'OnlyPath' : 'NoBetterPath' } : null,
    },
    stats: live
      ? {
          connected: true,
          connectedForS: 11520,
          networkChanges: 2,
          changesThatDropConnections: 1,
          methodSwitches: 1,
          endpointSwitches: 0,
          degradedPeriods: bad ? 1 : 0,
          longestDegradedS: bad ? 40 : 0,
          stream: {
            lossPermille: bad ? 52 : 0,
            rttMs: bad ? 140 : 61,
            jitterMs: bad ? 38 : 6,
            samples: 60,
            poorSpells: bad ? 1 : 0,
            poorNow: bad,
          },
        }
      : { connected: false },
    lastBecause: null,
  };
}

export interface MockOptions {
  now?: () => number;
  /** How long "probing" lasts before the mock reports connected. */
  probeMs?: number;
  /** Whether turning the control on first needs the Tier 2 consent (a Tier 1 method is viable). */
  requireTier2Consent?: boolean;
  capabilities?: Partial<Capabilities>;
  initial?: Partial<Scenario>;
  endpoints?: EndpointView[];
  /** Pretend the person has already been through first run. */
  disclosed?: boolean;
  /** The version the mock reports; the newest release by default. */
  version?: string;
  /** Start with aggressive speed mode (Brutal) on for the Hysteria 2 method. */
  brutalOn?: boolean;
  /** Pretend the service is too old to list its parts (it does not know `GetComponents`). */
  noComponents?: boolean;
  /** Pretend the service is too old to report notices (it does not know `GetSignals`). */
  noSignals?: boolean;
  /** Start with a couple of notices, as a design preview of what an attack on the network looks like. */
  withNotices?: boolean;
  /** Start with one watcher unable to see (the firewall would not report attempts at closed ports), as a design preview. */
  blindWatcher?: boolean;
  /** The kill switch's starting point (T161). `supported: false` pretends the service is too old to know it. */
  guard?: Partial<GuardView>;
  /** Pretend this build has no list of server downloads, so setting a server up is unavailable. */
  noServerDownloads?: boolean;
  /** Hold a new server until it is approved, as the installed service does (T160). Off by default here, so the
   * rest of the window can be developed without approving each server first. */
  holdChanges?: boolean;
  /** The server refuses the owner's key when a friend is added over ssh (T233). */
  /** The server has no join codes yet, or cannot be reached (T262). */
  noDoor?: boolean;
  sshFails?: boolean;
  /** Start with the background service not answering (T247). */
  serviceDown?: boolean;
  /** Starting the stopped service does not work. */
  startFails?: boolean;
  /** Whether the tray program starts at sign-in. */
  autostart?: boolean;
  /** Send the state again this often, as the real program does. Off by default, so tests control time. */
  heartbeatMs?: number;
  /** Where the app's own updates stand (T250). Nothing newer, and automatic checks on, by default. */
  update?: Partial<AppUpdate>;
  /** The version a check finds; none by default. */
  newerVersion?: string;
  /** Pretend the service is too old to update itself. */
  noAppUpdate?: boolean;
}

export interface MockController extends Bridge {
  /** Jump to a state, as the design preview's toolbar does. */
  set(scenario: Partial<Scenario>): void;
  readonly scenario: Scenario;
  /** Change the update state and tell the window, as the program's event does. */
  setUpdate(next: Partial<AppUpdate>): void;
  /** Push an event into the Activity view. */
  emit(event: string, because: string): void;
  /** Push lines exactly as given, times and sequence numbers included. */
  replay(items: ActivityItem[]): void;
  /** Stop answering, or answer again, as the background service would. */
  setService(up: boolean): void;
  /** Make the next `stabilize(true)` fail with this reason. */
  failNext(reason: string): void;
  /** Put a change that redirects traffic in the waiting list, as the service does; returns its id. Approving it
   * runs `apply`, as the service applies exactly the change it held. */
  hold(what: string, apply?: () => void): string;
}

const BUILTIN_RULES: RuleView[] = [
  { id: 'b0', kind: 'dns_port', value: '53', precedence: 0, action: 'Capture', reliability: 'Deterministic', builtin: true },
  { id: 'b1', kind: 'ip_cidr', value: '10.0.0.0/8', precedence: 1, action: 'Bypass', reliability: 'Deterministic', builtin: true },
  { id: 'b2', kind: 'ip_cidr', value: '192.168.0.0/16', precedence: 2, action: 'Bypass', reliability: 'Deterministic', builtin: true },
  { id: 'b3', kind: 'encrypted_dns_port', value: '853', precedence: 100, action: 'Reject', reliability: 'Deterministic', builtin: true },
];

export function createMockBridge(options: MockOptions = {}): MockController {
  const now = options.now ?? (() => Date.now());
  const scenario: Scenario = { state: 'off', networks: 'two', cause: 'NoEndpointReachable', ...options.initial };
  const capabilities: Capabilities = { provisioning: false, updates: true, ...options.capabilities };
  let endpoints: EndpointView[] = options.endpoints ?? [
    { id: 'e1', label: 'endpoint-1', address: '203.0.113.9:44443', enabled: true, health: 'Healthy' },
  ];
  let dns: EncryptedDnsSetting = { block: true, needsDisclosure: options.disclosed !== true };
  let noticeLevel: NoticeLevel = 'warning';
  const ALL_RUNNING = options.blindWatcher === true
    ? [
        { watcher: 'Router', state: 'Running', note: '' },
        { watcher: 'Dhcp', state: 'Running', note: '' },
        { watcher: 'Probes', state: 'Degraded', note: 'most of a scan will go unseen' },
      ]
    : [
    { watcher: 'Router', state: 'Running', note: '' },
    { watcher: 'Dhcp', state: 'Running', note: '' },
    { watcher: 'Probes', state: 'Running', note: '' },
  ];
  let guardState: GuardView =
    options.guard?.supported === false
      ? { supported: false, killSwitch: false, guardIn: null }
      : { supported: true, killSwitch: options.guard?.killSwitch ?? false, guardIn: options.guard?.guardIn === undefined ? false : options.guard.guardIn };
  let ownRules: RuleView[] = [];
  let ads = { block: true, names: 431207, updatedUnix: Math.floor(now() / 1000) - 3600 };
  let held: PendingView[] = [];
  let heldCount = 0;
  const heldApply = new Map<string, () => void>();
  let profiles: ProfileView[] = [
    { id: 'awg-default', kind: 'AmneziaWg', tier: 'Tier2', brutal: false },
    { id: 'hy2-default', kind: 'Hysteria2', tier: 'Tier2', brutal: options.brutalOn === true },
    { id: 'reality-default', kind: 'VlessReality', tier: 'Tier2', brutal: false },
  ];
  const snapshotListeners = new Set<(s: Snapshot) => void>();
  const activityListeners = new Set<(a: ActivityItem) => void>();
  const serviceListeners = new Set<(up: boolean) => void>();
  /** What the tray program still holds, replayed to each new subscriber, oldest first. */
  let history: ActivityItem[] = [];
  let up = options.serviceDown !== true;
  let autostart = options.autostart === true;
  let seq = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let failure: string | null = null;

  const build = (): Snapshot => parseSnapshot(rawSnapshot(scenario, now()), now());
  const push = (): void => {
    if (!up) return;
    const s = build();
    for (const l of snapshotListeners) l(s);
  };
  const replay = (items: ActivityItem[]): void => {
    history = [...history, ...items].slice(-256);
    for (const item of items) for (const l of activityListeners) l(item);
  };
  const emit = (event: string, because: string): void => replay([{ seq: (seq += 1), event, because, atMs: now() }]);
  const setService = (next: boolean): void => {
    up = next;
    for (const l of serviceListeners) l(up);
    push();
  };
  const NO_ANSWER = 'The background service did not answer.';
  const version = options.version ?? RELEASES[0]?.version ?? '0.0.0';
  const TOO_OLD = 'The background service is too old to update itself: it does not know this request.';
  const updateListeners = new Set<(u: AppUpdate) => void>();
  let update: AppUpdate = {
    current: version,
    latest: null,
    phase: 'idle',
    percent: null,
    message: null,
    checkedAt: null,
    automatic: true,
    ...options.update,
  };
  const setUpdate = (next: Partial<AppUpdate>): void => {
    update = { ...update, ...next };
    for (const l of updateListeners) l(parseAppUpdate(update));
  };
  const connected = (): boolean => scenario.state === 'ok' || scenario.state === 'warn' || scenario.state === 'probe';
  const refuse = (reason: string, code: 'ServiceBusy' | 'Refused' = 'Refused'): Outcome => ({ ok: false, reason, code });
  const idleOnly = (): Outcome | null =>
    connected() ? refuse('disconnect before changing servers or encrypted-name settings', 'Refused') : null;
  const hold = (what: string, apply?: () => void): string => {
    heldCount += 1;
    const id = `c${heldCount}`;
    held = [...held, { id, what, expiresUnixMs: now() + 10 * 60 * 1000 }];
    if (apply) heldApply.set(id, apply);
    return id;
  };
  /** Apply `apply` now, or, as the service does with a change that sends traffic somewhere new, hold it and say so
   * in the service's words (`dnet_ipc::IpcError::ApprovalRequired`). */
  const applyOrHold = (what: string, apply: () => string): Outcome & { id?: string } => {
    if (options.holdChanges !== true) return { ok: true, id: apply() };
    const change = hold(what, () => void apply());
    return {
      ok: false,
      code: 'ApprovalRequired',
      reason: `${what} waits for approval (change ${change}). Approve it with \`dnetctl approve ${change}\` and answer the Windows prompt; it is dropped after ten minutes`,
    };
  };
  /** A friend's computer that has asked to join, and the devices an owner has made a script for. */
  let joining: { name: string } | null = null;
  const preparedDevices = new Set<string>();
  /** Invites made after an approval and waiting to be asked for once. */
  const readyInvites = new Set<string>();
  /** The answers of approved changes to a server's people, each handed over once (T262). */
  const answers = new Map<string, unknown>();
  /** Who is on each server. A server nobody has touched has this computer, as its owner, and one friend. */
  const roster = new Map<string, Member[]>();
  const people = (endpoint: string): Member[] => {
    const known = roster.get(endpoint);
    if (known) return known;
    const fresh: Member[] = [
      { key: memberKey('C'), name: 'first device', owner: true, canInvite: true, invitedBy: null, me: true },
      { key: memberKey('E'), name: 'Ravi phone', owner: false, canInvite: false, invitedBy: 'first device', me: false },
    ];
    roster.set(endpoint, fresh);
    return fresh;
  };
  const waits = (what: string, change: string): { ok: false; code: 'ApprovalRequired'; reason: string } => ({
    ok: false,
    code: 'ApprovalRequired',
    reason: `${what} waits for approval (change ${change}). Approve it with \`dnetctl approve ${change}\` and answer the Windows prompt; it is dropped after ten minutes`,
  });
  /** `apply` now, or hold it and keep its `result` to be asked for, as the service does for a server's people. */
  const heldOrDone = <T>(what: string, key: string, result: T | (() => T), apply: () => void): T | ReturnType<typeof waits> => {
    const answer = (): T => (typeof result === 'function' ? (result as () => T)() : result);
    if (options.holdChanges !== true) {
      apply();
      return answer();
    }
    const change = hold(what, () => {
      apply();
      answers.set(key, answer());
    });
    return waits(what, change);
  };
  const addServer = (label: string, host: string) => (): string => {
    const id = `e${endpoints.length + 2}`;
    endpoints = [...endpoints, { id, label, address: `${host}:44443`, enabled: true, health: 'Unknown' }];
    return id;
  };

  return {
    capabilities,
    version: async () => version,
    scenario,

    set(next) {
      Object.assign(scenario, next);
      push();
    },
    emit,
    replay,
    setService,
    setUpdate,
    failNext(reason) {
      failure = reason;
    },

    subscribe(onSnapshot, onActivity, onService) {
      snapshotListeners.add(onSnapshot);
      activityListeners.add(onActivity);
      if (onService) serviceListeners.add(onService);
      for (const item of history) onActivity(item);
      queueMicrotask(() => {
        if (up) onSnapshot(build());
        else onService?.(false);
      });
      const beat = options.heartbeatMs === undefined ? undefined : setInterval(push, options.heartbeatMs);
      return (): void => {
        clearInterval(beat);
        snapshotListeners.delete(onSnapshot);
        activityListeners.delete(onActivity);
        if (onService) serviceListeners.delete(onService);
      };
    },

    async startService() {
      if (options.startFails === true) return refuse('The service could not be started. Restart your computer and try again.');
      setService(true);
      return { ok: true };
    },
    async openPage() {
      return { ok: true };
    },
    async problemReport() {
      const lines = history.map((h) => `${h.event}: ${h.because}`);
      return {
        ok: true,
        report: [`DNet Engine ${version} (preview)`, `Service: ${up ? 'answering' : 'not answering'}`, '', 'Latest log lines:', ...lines].join('\n'),
      };
    },
    async acknowledged() {},
    async getAutostart() {
      return autostart;
    },
    async setAutostart(enabled) {
      autostart = enabled;
      return { ok: true };
    },
    async quitCompletely() {
      setService(false);
      return { ok: true };
    },

    async stabilize(on, opts) {
      if (!up) return refuse(NO_ANSWER, 'ServiceBusy');
      clearTimeout(timer);
      if (!on) {
        scenario.state = 'off';
        emit('Disconnected', 'You turned it off, so the tunnel was taken down and your traffic leaves directly.');
        push();
        return { ok: true };
      }
      if (options.requireTier2Consent && opts?.acknowledgeTier2 !== true) {
        return { ok: false, reason: 'a method that drops connections on a network change needs your consent', code: 'TierConsentRequired' };
      }
      if (failure !== null) {
        const reason = failure;
        failure = null;
        scenario.state = 'fail';
        push();
        return { ok: false, reason };
      }
      scenario.state = 'probe';
      emit('ProbeStarted', 'A connection was requested, so each configured method is being tested for usable throughput.');
      push();
      timer = setTimeout(() => {
        scenario.state = 'ok';
        emit('ProfileSelected', 'Hysteria 2 carried 1.2 Mbit/s and AmneziaWG timed out, so Hysteria 2 was chosen.');
        push();
      }, options.probeMs ?? 1500);
      return { ok: true };
    },

    async endpoints() {
      return endpoints.map((e) => ({ ...e }));
    },
    async addEndpoint(input: NewEndpointInput) {
      const blocked = idleOnly();
      if (blocked) return blocked;
      if (endpoints.some((e) => e.label === input.label)) return refuse('a server with that name already exists');
      if (input.credentials.trim() === '') return refuse('`credentials` holds no connection method');
      return applyOrHold(`Adding the server "${input.label}" at ${input.host}`, addServer(input.label, input.host));
    },
    async prepareServer(arch) {
      if (options.noServerDownloads === true) {
        return { ok: false, reason: 'setting up a server is not available in this build: it has no list of server downloads' };
      }
      return {
        ok: true,
        prepared: {
          arch,
          script: `#!/bin/sh\n# mock setup script for ${arch}\necho "DNET-BOOTSTRAP-REPORT {}"\n`,
          ports: [
            { protocol: 'udp', port: 51820 },
            { protocol: 'udp', port: 443 },
            { protocol: 'tcp', port: 443 },
            { protocol: 'udp', port: 32768, lastPort: 60999 },
          ],
          validForMinutes: 360,
        },
      };
    },
    async finishServer(input) {
      const blocked = idleOnly();
      if (blocked) return blocked;
      if (!input.report.includes('DNET-BOOTSTRAP-REPORT')) {
        return refuse('the result cannot be used: the server printed no bootstrap report');
      }
      if (endpoints.some((e) => e.label === input.label)) return refuse('a server with that name already exists');
      return applyOrHold(`Adding the server "${input.label}" at ${input.host} made by the setup guide`, addServer(input.label, input.host));
    },
    async requestJoin(name) {
      if (!DEVICE_NAME.test(name)) {
        return refuse('`name` must be 1 to 32 letters, digits, spaces, dots, dashes or underscores');
      }
      joining = { name };
      return {
        ok: true,
        request: {
          name,
          text: `DNET-DEVICE-REQUEST ${JSON.stringify({ version: 1, name, public_key: MOCK_DEVICE_KEY })}`,
          validForMinutes: 360,
        },
      };
    },
    async acceptInvite(invite, label) {
      const blocked = idleOnly();
      if (blocked) return blocked;
      if (joining === null) return refuse('this computer has not asked to join a server; start from the first step');
      if (!/DNET-INVITE-1:[A-Za-z0-9_-]+/.test(invite)) return refuse('the invite cannot be used: that is not an invite');
      const name = (label ?? '').trim() === '' ? 'Shared server' : (label ?? '').trim();
      if (endpoints.some((e) => e.label === name)) return refuse('a server with that name already exists');
      return applyOrHold(`Adding the server "${name}" at 203.0.113.9 from a friend's invite`, () => {
        joining = null;
        return addServer(name, '203.0.113.9')();
      });
    },
    async prepareDevice(endpoint, request) {
      if (!endpoints.some((e) => e.id === endpoint)) return refuse('there is no server with that id');
      const name = /"name":"([^"]{1,32})"/.exec(request)?.[1];
      if (!request.includes('DNET-DEVICE-REQUEST ') || name === undefined || !DEVICE_NAME.test(name)) {
        return refuse('the request cannot be used: that is not a device request');
      }
      preparedDevices.add(`${endpoint}:${name}`);
      return {
        ok: true,
        prepared: { name, script: `#!/bin/sh\n# mock script: add ${name}\necho "DNET-DEVICE-REPORT {}"\n`, validForMinutes: 360 },
      };
    },
    async addDeviceOverSsh(endpoint, request, user, key) {
      if (!/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}$/.test(user)) return refuse('that is not a user name');
      if (!/^[A-Za-z]:\\|^\//.test(key)) return refuse('give the full path of the key file');
      if (options.sshFails === true) return refuse('the server did not accept that key for the user "' + user + '"');
      const prepared = await this.prepareDevice(endpoint, request);
      if (!prepared.ok) return prepared;
      return { ok: true, report: 'DNET-DEVICE-REPORT {}' };
    },
    async sshKeys() {
      return ['C:\\Users\\me\\.ssh\\id_ed25519', 'C:\\Users\\me\\Downloads\\ssh-key-2026.key'];
    },
    async finishDevice(endpoint, request, report) {
      const name = /"name":"([^"]{1,32})"/.exec(request)?.[1] ?? '';
      const key = `${endpoint}:${name}`;
      const invited = { name, address: '10.9.0.3', invite: 'DNET-INVITE-1:bW9jay1pbnZpdGU' };
      // As the service does: an invite holds the server's access details, so making one waits for approval, and
      // asking again once it is approved returns it.
      if (readyInvites.delete(key)) return { ok: true, invited };
      if (!preparedDevices.has(key)) {
        return refuse('no device is being added with that request on that server; start again from the first step');
      }
      if (!report.includes('DNET-DEVICE-REPORT')) return refuse('the result cannot be used: the server printed no device report');
      const label = endpoints.find((e) => e.id === endpoint)?.label ?? '';
      const make = (): string => {
        preparedDevices.delete(key);
        readyInvites.add(key);
        return key;
      };
      if (options.holdChanges !== true) {
        make();
        readyInvites.delete(key);
        return { ok: true, invited };
      }
      const what = `Making an invite for the device "${name}" on the server "${label}"; it holds that server's access details`;
      const change = hold(what, () => void make());
      return {
        ok: false,
        code: 'ApprovalRequired',
        reason: `${what} waits for approval (change ${change}). Approve it with \`dnetctl approve ${change}\` and answer the Windows prompt; it is dropped after ten minutes`,
      };
    },
    async createJoinCode(endpoint, canInvite) {
      const known = endpoints.find((e) => e.id === endpoint);
      if (!known) return refuse('there is no server with that id');
      if (options.noDoor === true) return refuse('the server could not be reached');
      const mine = people(endpoint);
      const me = mine.find((p) => p.me);
      if (canInvite && !me?.owner) return refuse('only the owner of this server can do that');
      if (!me?.canInvite) return refuse('you have not been given the right to add people to this server');
      const made = { code: MOCK_JOIN_CODE, validForSeconds: 600, canInvite };
      const key = `code:${endpoint}:${canInvite}`;
      if (answers.delete(key)) return { ok: true, made };
      const what = `Making a join code for the server "${known.label}": whoever types it within ten minutes can use that server`;
      return heldOrDone(what, key, { ok: true as const, made }, () => undefined);
    },
    async joinWithCode(code, name) {
      const blocked = idleOnly();
      if (blocked) return blocked;
      if (!DEVICE_NAME.test(name)) return refuse('`name` must be 1 to 32 letters, digits, spaces, dots, dashes or underscores');
      const typed = code.toUpperCase().replace(/[\s-]/g, '');
      if (!/^[0-9A-Z]{16}$/.test(typed)) return refuse('that is not a join code: check it and type it again');
      const key = `join:${typed}:${name}`;
      const waiting = answers.get(key);
      if (waiting !== undefined) {
        answers.delete(key);
        return waiting as { ok: true; id: string } | { ok: false; reason: string };
      }
      if (typed !== MOCK_JOIN_CODE.replaceAll('-', '')) {
        const refusal = refuse('the server did not take the code: it may be mistyped, already used, or older than ten minutes');
        if (options.holdChanges !== true) return refusal;
        const change = hold('Joining the server at 203.0.113.9 with a join code', () => void answers.set(key, refusal));
        return waits('Joining the server at 203.0.113.9 with a join code', change);
      }
      const add = addServer('Shared server', '203.0.113.9');
      let id = '';
      return heldOrDone('Joining the server at 203.0.113.9 with a join code', key, () => ({ ok: true as const, id }), () => {
        id = add();
        roster.set(id, [
          { key: memberKey('C'), name: 'first device', owner: true, canInvite: true, invitedBy: null, me: false },
          { key: memberKey('I'), name, owner: false, canInvite: false, invitedBy: 'first device', me: true },
        ]);
      });
    },
    async members(endpoint) {
      if (!endpoints.some((e) => e.id === endpoint)) return refuse('there is no server with that id');
      if (options.noDoor === true) return refuse('the server could not be reached');
      const list = people(endpoint);
      const me = list.find((p) => p.me);
      if (!me) return refuse('this device is no longer on the server\u2019s list');
      const seen = me.owner ? list : list.filter((p) => p.me || (me.canInvite && p.invitedBy === me.name));
      return { ok: true, list: { me: { ...me }, members: seen.map((p) => ({ ...p })) } };
    },
    async removeMember(endpoint, key) {
      const target = people(endpoint).find((p) => p.key === key);
      if (!target) return refuse('you have not been given the right to add people to this server');
      if (answers.delete(`remove:${key}`)) return { ok: true };
      return heldOrDone(`Taking the device "${target.name}" off the server`, `remove:${key}`, { ok: true as const }, () => {
        roster.set(endpoint, people(endpoint).filter((p) => p.key !== key));
      });
    },
    async setMemberInvite(endpoint, key, allowed) {
      const target = people(endpoint).find((p) => p.key === key);
      if (!target) return refuse('you have not been given the right to add people to this server');
      const apply = () => {
        roster.set(endpoint, people(endpoint).map((p) => (p.key === key ? { ...p, canInvite: allowed } : p)));
      };
      if (!allowed) {
        apply();
        return { ok: true };
      }
      if (answers.delete(`allow:${key}`)) return { ok: true };
      return heldOrDone(`Letting the device "${target.name}" add other people`, `allow:${key}`, { ok: true as const }, apply);
    },
    async leaveServer(endpoint) {
      const blocked = idleOnly();
      if (blocked) return blocked;
      if (people(endpoint).find((p) => p.me)?.owner) return refuse('the owner cannot be removed');
      endpoints = endpoints.filter((e) => e.id !== endpoint);
      return { ok: true };
    },
    async turnOnJoinCodes(_endpoint, user, key) {
      if (!/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}$/.test(user)) return refuse('that is not a user name');
      if (options.sshFails === true) return refuse('the server did not accept that key for the user "' + user + '"');
      if (!/^[A-Za-z]:\\|^\//.test(key)) return refuse('give the full path of the key file');
      options.noDoor = false;
      return { ok: true };
    },
    async removeEndpoint(id) {
      const blocked = idleOnly();
      if (blocked) return blocked;
      if (!endpoints.some((e) => e.id === id)) return refuse('there is no server with that id');
      endpoints = endpoints.filter((e) => e.id !== id);
      return { ok: true };
    },
    async setEndpointEnabled(id, enabled) {
      const blocked = idleOnly();
      if (blocked) return blocked;
      const target = endpoints.find((e) => e.id === id);
      if (!target) return refuse('there is no server with that id');
      const apply = () => {
        endpoints = endpoints.map((e) => (e.id === id ? { ...e, enabled } : e));
        return id;
      };
      // As the service does: turning a server on sends traffic somewhere, so it waits for approval; turning one off
      // does not.
      if (enabled && !target.enabled) return applyOrHold(`Turning on the server "${target.label}"`, apply);
      apply();
      return { ok: true };
    },

    async signals(): Promise<SignalsView> {
      if (options.noSignals === true) return parseSignals({ supported: false, signals: [], watchers: [] });
      if (options.withNotices !== true) return parseSignals({ supported: true, signals: [], watchers: ALL_RUNNING });
      return parseSignals({
        supported: true,
        watchers: ALL_RUNNING,
        signals: [
          {
            id: 2,
            kind: 'GatewayImpersonation',
            level: 'Critical',
            firstAtUnixMs: now() - 90_000,
            lastAtUnixMs: now() - 20_000,
            count: 3,
            title: 'Another device is answering for your router',
            facts: [
              { label: 'Router address', value: '192.168.1.1' },
              { label: 'Remembered hardware address', value: 'aa:bb:cc:00:00:01' },
              { label: 'Now claimed by', value: 'aa:bb:cc:00:00:99' },
            ],
          },
          {
            id: 1,
            kind: 'InboundProbe',
            level: 'Notice',
            firstAtUnixMs: now() - 600_000,
            lastAtUnixMs: now() - 600_000,
            count: 1,
            title: 'A device on this network tried several ports on this computer',
            facts: [{ label: 'From', value: '192.168.1.77' }],
          },
        ],
      });
    },

    async components(): Promise<ComponentsView> {
      if (options.noComponents === true) {
        return parseComponents({ supported: false, asOfUnixMs: null, overall: 'Unknown', parts: [] });
      }
      const part = (kind: string, id: string, state: string, reason: string, ageSeconds: number) => ({ kind, id, state, reason, ageSeconds });
      const parts =
        scenario.state === 'off'
          ? [part('Session', 'session', 'Off', 'Not connected.', 3600)]
          : scenario.state === 'fail'
            ? [part('Session', 'session', 'Failed', 'No network path is usable right now.', 12)]
            : scenario.state === 'probe'
              ? [part('Session', 'session', 'Starting', 'Testing each connection method.', 2)]
              : [
                  // The service names a network part by the system's interface number.
                  part('NetworkPath', `interface-${WIFI.id}`, scenario.state === 'warn' ? 'Degraded' : 'Ok', scenario.state === 'warn' ? 'Wi-Fi: carrying the connection, but lossy or slow' : 'Wi-Fi: carrying the connection', 95),
                  part('NetworkPath', `interface-${CABLE.id}`, 'Ok', 'Ethernet: available, not carrying', 95),
                  part('Session', 'session', 'Ok', 'Carrying traffic.', 94),
                ];
      const overall = scenario.state === 'ok' ? 'Ok' : scenario.state === 'warn' ? 'Degraded' : scenario.state === 'fail' ? 'Failed' : scenario.state === 'probe' ? 'Starting' : 'Off';
      return parseComponents({ supported: true, asOfUnixMs: now(), overall, parts });
    },

    async profiles() {
      return profiles.map((p) => ({ ...p }));
    },
    async setBrutal(profile, bandwidth) {
      const blocked = idleOnly();
      if (blocked) return blocked;
      const target = profiles.find((p) => p.id === profile);
      if (!target) return refuse('there is no connection method with that id');
      if (target.kind !== 'Hysteria2') return refuse('Brutal congestion control applies only to the Hysteria 2 connection method');
      if (bandwidth !== null && (bandwidth.up < 1 || bandwidth.down < 1)) return refuse('`up_mbps` must be a whole number of Mbit/s from 1 to 1000000');
      profiles = profiles.map((p) => (p.id === profile ? { ...p, brutal: bandwidth !== null } : p));
      return { ok: true };
    },

    async rules(): Promise<RulesView> {
      return { rules: [...BUILTIN_RULES, ...ownRules].map((r) => ({ ...r })), encryptedDns: { ...dns }, adBlocking: { ...ads } };
    },
    async setAdBlocking(block) {
      ads = { ...ads, block, names: block ? 431207 : 0 };
      return { ok: true };
    },
    async addRule(rule) {
      const blocked = idleOnly();
      if (blocked) return blocked;
      if (rule.kind === 'ip_cidr' && !/^[0-9a-fA-F:.]+\/\d{1,3}$/.test(rule.value)) {
        return refuse('`value` must be an address range such as 198.51.100.0/24');
      }
      if (rule.value.trim() === '') return refuse('`value` is not a pattern this kind of rule can match');
      const add = (): string => {
        const precedence = Math.max(199, ...ownRules.map((r) => r.precedence)) + 1;
        const id = `r${precedence}`;
        ownRules = [
          ...ownRules,
          { id, kind: rule.kind, value: rule.value, precedence, action: rule.action === 'tunnel' ? 'Tunnel' : 'Bypass', reliability: 'Deterministic', builtin: false },
        ];
        return id;
      };
      // Only a rule that sends traffic around the tunnel is held; one that keeps it in can only make things stricter.
      if (rule.action === 'tunnel') return { ok: true, id: add() };
      const target = rule.kind === 'domain_suffix' ? `${rule.value} and its subdomains` : rule.value;
      return applyOrHold(`Sending traffic to ${target} around the tunnel`, add);
    },
    async removeRule(id) {
      const blocked = idleOnly();
      if (blocked) return blocked;
      if (!ownRules.some((r) => r.id === id)) return refuse('there is no rule with that id');
      ownRules = ownRules.filter((r) => r.id !== id);
      return { ok: true };
    },
    hold,
    async pending() {
      return held.map((h) => ({ ...h }));
    },
    async approveChange(id) {
      if (!held.some((h) => h.id === id)) return refuse('no change is waiting under that name');
      // As the service does: the change is applied, then taken off the list, so a reader never finds it in
      // neither place. One that cannot be applied now (a connection is up) stays held.
      const apply = heldApply.get(id);
      if (apply) {
        const blocked = idleOnly();
        if (blocked) return blocked;
        apply();
      }
      heldApply.delete(id);
      held = held.filter((h) => h.id !== id);
      return { ok: true };
    },
    async rejectChange(id) {
      if (!held.some((h) => h.id === id)) return refuse('no change is waiting under that name');
      heldApply.delete(id);
      held = held.filter((h) => h.id !== id);
      return { ok: true };
    },
    async setEncryptedDns(block) {
      const blocked = idleOnly();
      if (blocked) return blocked;
      dns = { block, needsDisclosure: false };
      return block
        ? { ok: true }
        : {
            ok: true,
            consequence:
              'Rules for sites and domains will not apply to traffic from programs that use their own encrypted lookups. Those programs will be routed by address only.',
          };
    },

    async noticeLevel() {
      return noticeLevel;
    },
    async setNoticeLevel(level) {
      noticeLevel = level;
      return { ok: true };
    },

    async guard() {
      if (!up) throw NO_ANSWER;
      return parseGuard({ ...guardState });
    },
    async setKillSwitch(enabled) {
      if (!guardState.supported) return refuse('the kill switch is not available in this build yet');
      guardState = { ...guardState, killSwitch: enabled };
      if (enabled) return { ok: true, saved: true, effect: 'The guard goes in at the next connection.' };
      if (guardState.guardIn !== false) {
        guardState = { ...guardState, guardIn: false };
        return { ok: true, saved: true, effect: 'The guard is out.' };
      }
      return { ok: true, saved: true, effect: 'No guard was in.' };
    },
    async releaseGuard() {
      if (!guardState.supported) return refuse('the kill switch is not available in this build yet');
      guardState = { ...guardState, guardIn: false };
      return { ok: true, effect: 'The guard is out.' };
    },

    async checkUpdates() {
      if (!capabilities.updates) return refuse('checking for updated definitions is not available in this build yet');
      emit('DefinitionsChanged', 'The place connection method updates are published could not be reached, so the definitions in use are unchanged.');
      return { ok: true, route: connected() ? 'tunnel' : 'physical' };
    },

    async openLoginPage() {
      return { ok: true };
    },

    async appUpdate() {
      if (!up) return refuse(NO_ANSWER, 'ServiceBusy');
      if (options.noAppUpdate === true) return refuse(TOO_OLD);
      return { ok: true, update: parseAppUpdate(update) };
    },
    async checkAppUpdate(install) {
      if (!up) return refuse(NO_ANSWER, 'ServiceBusy');
      if (options.noAppUpdate === true) return refuse(TOO_OLD);
      // A version already downloaded is what a check finds again.
      const found = options.newerVersion ?? (update.phase === 'ready' ? update.latest : null);
      const checkedAt = Math.floor(now() / 1000);
      setUpdate(
        found === null || found === undefined
          ? { phase: 'current', latest: version, percent: null, message: null, checkedAt }
          : { phase: install ? 'installing' : 'ready', latest: found, percent: null, message: null, checkedAt },
      );
      return { ok: true, update: parseAppUpdate(update) };
    },
    async installAppUpdate() {
      if (update.phase !== 'ready') return refuse('there is no downloaded update to install');
      setUpdate({ phase: 'installing' });
      return { ok: true };
    },
    async setAutomaticUpdates(enabled) {
      if (options.noAppUpdate === true) return refuse(TOO_OLD);
      setUpdate({ automatic: enabled });
      return { ok: true };
    },
    onAppUpdate(listener) {
      updateListeners.add(listener);
      return () => void updateListeners.delete(listener);
    },
  } satisfies MockController;
}
