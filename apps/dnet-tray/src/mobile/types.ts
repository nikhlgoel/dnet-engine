/** What the app (Kotlin) tells the page. Keys and passwords are never part of it. */
export type Phase = 'off' | 'finding' | 'connected' | 'failed' | 'paused' | 'revoked';

export interface Connection {
  state: Phase;
  since: number;
  server: string;
  method: string;
  delayMs: number;
  down: number;
  up: number;
  downTotal: number;
  upTotal: number;
  /** Since DNet was turned on: when, and what has passed through. */
  sessionSince: number;
  sessionDown: number;
  sessionUp: number;
  /** The part of the session not yet written into today's figures. */
  unsavedDown: number;
  unsavedUp: number;
  /** Requests for adverts and trackers stopped by the browser filter. */
  refused: number;
  reason: string;
  /** When a pause ends and DNet turns itself back on; 0 when not paused. */
  pausedUntil: number;
  /** Android's "Block connections without VPN" and "Always-on VPN"; null while not known (the tunnel is off). */
  lockdown: boolean | null;
  alwaysOn: boolean | null;
  privateDns: string;
}

export interface Settings {
  method: 'auto' | 'hy2' | 'reality';
  /** How much is blocked by name, in every app. */
  protection: 'off' | 'basic' | 'strong' | 'max';
  /** Ads removed inside web pages, in browsers, once the phone's certificate is installed. */
  pageFilter: boolean;
  encryptedDnsBlock: boolean;
  theme: 'system' | 'light' | 'dark';
  autoUpdate: boolean;
  alertLost: boolean;
  reduceMotion: boolean;
  solid: boolean;
  consentedUse: boolean;
}

export interface Server {
  id: string;
  label: string;
  host: string;
  methods: string[];
}

export type Way = 'tunnel' | 'bypass' | 'second';

export interface Rule {
  kind: 'domain' | 'domain_suffix' | 'ip_cidr';
  value: string;
  action: Way;
}

export interface Entry {
  at: number;
  kind: string;
  title: string;
  detail: string;
  /** How long it took, was away or stayed on, by kind. */
  seconds?: number;
  down?: number;
  up?: number;
  /** Names on the blocking lists. */
  names?: number;
}

export interface Day {
  /** yyyy-MM-dd, in the phone's own time. */
  day: string;
  down: number;
  up: number;
}

export interface Update {
  phase: 'checking' | 'current' | 'downloading' | 'ready' | 'failed';
  version?: string;
  size?: number;
  percent: number;
  reason: string;
}

export interface State {
  connection: Connection;
  settings: Settings;
  servers: Server[];
  selected: string;
  second: { host: string; ignored: string[] } | null;
  rules: Rule[];
  apps: Record<string, 'direct' | 'second'>;
  activity: Entry[];
  usage: Day[];
  lists: { names: number; at: number } | null;
  pages: { installed: boolean; browsers: string[]; unfiltered: string[] };
  update: Update | null;
  permissions: { notifications: boolean; camera: boolean; install: boolean; vpn: boolean; battery: boolean };
  welcomed: boolean;
  draft: Omit<Server, 'id'> | null;
  version: string;
  device: string;
  /** How far the page's middle sits from the screen's, so the opening starts where the splash picture was. */
  splashShift: number;
}

/** One device on a server (T262). */
export interface Member {
  key: string;
  name: string;
  owner: boolean;
  canInvite: boolean;
  invitedBy: string | null;
  me: boolean;
}

export interface MemberList {
  me: Member;
  members: Member[];
}

/** A new person's pass: the text their device scans or pastes (ADR-0019). */
export interface PassMade {
  pass: string;
  canInvite: boolean;
}

export interface AppInfo {
  package: string;
  label: string;
  icon: string;
}

export type Page =
  | 'home'
  | 'servers'
  | 'add'
  | 'people'
  | 'activity'
  | 'settings'
  | 'drop'
  | 'apps'
  | 'second'
  | 'sites'
  | 'ads'
  | 'network'
  | 'battery'
  | 'notifications'
  | 'motion'
  | 'updates'
  | 'help'
  | 'about';
