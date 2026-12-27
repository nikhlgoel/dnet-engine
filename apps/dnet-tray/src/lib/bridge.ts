/**
 * The one door between the window and everything else (ADR-0007 R4).
 *
 * The window never touches the control pipe. The Rust side owns the `dnet-ipc` client, decodes replies with the
 * typed protocol, and hands this side small view-models; this side asks for things through the commands below.
 * Two implementations exist: `tauriBridge` (the real one) and `mockBridge` (development, tests, and the
 * design preview), and the components cannot tell them apart.
 */
import type {
  ActivityItem,
  AppUpdate,
  ComponentsView,
  EncryptedDnsSetting,
  EndpointView,
  GuardView,
  PendingView,
  ProfileView,
  NoticeLevel,
  RulesView,
  SignalsView,
  Snapshot,
} from './model';

export type { AppUpdate, ComponentsView, EncryptedDnsSetting, GuardView, NoticeLevel, PendingView, ProfileView, RulesView, SignalsView };

export type Unsubscribe = () => void;

/** The state of the app's own updates, or the refusal in the service's words (an older service). */
export type UpdateReply = Outcome & { update?: AppUpdate };

export type HelpPage = 'help' | 'releases' | 'readme';

/** What the service has in this build. A feature it lacks is shown as unavailable, never faked. */
export interface Capabilities {
  /**
   * Creating a server through the provider's own programming interface (not built; no cloud credential is
   * ever asked for). The guided setup, where the person works in the provider's pages, does not depend on it.
   */
  provisioning: boolean;
  /** Checking for updated connection methods (T066b). False when the build has no trust anchor. */
  updates: boolean;
}

/** Why something asked for did not happen, as far as the window needs to know. `ApprovalRequired` is not a
 * refusal: the change waits in the service's list until the person approves or drops it (T160). */
export type OutcomeCode = 'TierConsentRequired' | 'ServiceBusy' | 'NotConnected' | 'ApprovalRequired' | 'Refused';

/** The outcome of something the person asked for. A refusal carries the service's own reason. */
export type Outcome = { ok: true } | { ok: false; reason: string; code?: OutcomeCode };

export interface NewEndpointInput {
  label: string;
  host: string;
  /** The connection file's text. It holds keys; it goes straight to the Rust side and is not kept here. */
  credentials: string;
}

/** The kind of processor a server has. */
export type ServerKind = 'amd64' | 'arm64';

/** What the service made for a new setup: the script to run on the server and the ports to open. */
export interface PreparedServer {
  arch: ServerKind;
  script: string;
  ports: { protocol: string; port: number; lastPort?: number }[];
  /** How long the service keeps the keys waiting for the result. */
  validForMinutes: number;
}

export interface FinishServerInput {
  label: string;
  host: string;
  /** What the server printed, pasted. It holds keys; it goes straight to the Rust side and is not kept here. */
  report: string;
}

/** What a friend's computer sends to the owner: a name and the public half of a key made on this computer. */
export interface JoinRequest {
  name: string;
  /** The text to send. It holds no secret. */
  text: string;
  /** How long this computer keeps the key waiting for the invite. */
  validForMinutes: number;
}

/** The script that adds a friend's device to the owner's server. */
export interface PreparedDevice {
  name: string;
  script: string;
  validForMinutes: number;
}

/** What the owner sends back to the friend. */
export interface InvitedDevice {
  name: string;
  /** The address the server gave the device. */
  address: string;
  /** The invite. It holds the server's details, never a private key. */
  invite: string;
}

/** A code that lets one device on to a server (T262). */
export interface JoinCodeMade {
  /** As it is read out: `4K7M-QX2T-9PHD-W3RA`. */
  code: string;
  validForSeconds: number;
  /** Whether whoever uses it may add others. */
  canInvite: boolean;
}

/** One device on a server. */
export interface Member {
  /** Its public key: what a removal names. Not shown. */
  key: string;
  name: string;
  owner: boolean;
  canInvite: boolean;
  invitedBy: string | null;
  /** Whether it is this computer. */
  me: boolean;
}

/** This computer, and everyone on the server it may see (itself among them). */
export interface MemberList {
  me: Member;
  members: Member[];
}

/** A rule a person can add: by site, by a site and its subdomains, or by address range. */
export interface NewRuleInput {
  kind: 'domain' | 'domain_suffix' | 'ip_cidr' | 'application';
  value: string;
  action: 'tunnel' | 'bypass';
}

export interface Bridge {
  readonly capabilities: Capabilities;

  /** The version of this build of the program (one number for the service, the command line and this window). */
  version(): Promise<string>;

  /**
   * The latest state, then every change. The first call returns what the service says right now. The events the
   * service still holds are replayed to each new subscriber, so the caller starts its list again. `onService` is
   * told when the service stops answering (`false`) and when it is back (`true`) (T247).
   */
  subscribe(onSnapshot: (s: Snapshot) => void, onActivity: (a: ActivityItem) => void, onService?: (up: boolean) => void, onActivityReset?: () => void): Unsubscribe;

  /** Start the background service. Windows may ask for an administrator (T247). */
  startService(): Promise<Outcome>;
  /** Open one of the project's pages in the person's browser. The Rust side holds the addresses (T247). */
  openPage(page: HelpPage): Promise<Outcome>;
  /** Text a person can send to whoever helps them: versions, redacted diagnostics and the end of the log (T247). */
  problemReport(): Promise<Outcome & { report?: string }>;
  /** Tell the tray program that the acceptable-use notice was accepted, so its Connect may connect (FR-032, T247). */
  acknowledged(): Promise<void>;
  /** Whether the tray program starts when the person signs in. Throws when that cannot be read (T247). */
  getAutostart(): Promise<boolean>;
  setAutostart(enabled: boolean): Promise<Outcome>;
  /** The tray's "Quit completely": the connection off, the service stopped and the program closed (T247). */
  quitCompletely(): Promise<Outcome>;

  /** Turn the one control on or off. Turning it on may need the Tier 2 consent first. */
  stabilize(on: boolean, options?: { acknowledgeTier2?: boolean }): Promise<Outcome>;

  endpoints(): Promise<EndpointView[]>;
  addEndpoint(input: NewEndpointInput): Promise<Outcome & { id?: string }>;
  removeEndpoint(id: string): Promise<Outcome>;
  setEndpointEnabled(id: string, enabled: boolean): Promise<Outcome>;

  /** Begin setting up the person's own server. The same script comes back until it is used or expires. */
  prepareServer(arch: ServerKind): Promise<Outcome & { prepared?: PreparedServer }>;
  /** Finish it with what the server printed. The service checks it belongs to this setup. */
  finishServer(input: FinishServerInput): Promise<Outcome & { id?: string }>;

  /** A friend's computer asks to join a server: it makes a key of its own and answers with the text to send. */
  requestJoin(name: string): Promise<Outcome & { request?: JoinRequest }>;
  /** The owner's invite, pasted. The server is added after an approval, with this computer's own key. */
  acceptInvite(invite: string, label?: string): Promise<Outcome & { id?: string }>;
  /** The owner adds a friend's device to a server: the script to run on it. */
  prepareDevice(endpoint: string, request: string): Promise<Outcome & { prepared?: PreparedDevice }>;
  /**
   * The owner's computer adds the friend's device to the server over the owner's own ssh: the script is the service's, the
   * address is the server's stored one, and what it printed comes back as `report` for `finishDevice` (T233, ADR-0013).
   */
  addDeviceOverSsh(endpoint: string, request: string, user: string, key: string): Promise<Outcome & { report?: string }>;
  /** Key files on this computer that look like the one used to log in to a server: paths only. */
  sshKeys(): Promise<string[]>;
  /** What that script printed, pasted: the invite to send to the friend. */
  finishDevice(endpoint: string, request: string, report: string): Promise<Outcome & { invited?: InvitedDevice }>;

  /** A code for one device, good for ten minutes. Waits for approval the first time; asked again, hands it over. */
  createJoinCode(endpoint: string, canInvite: boolean): Promise<Outcome & { made?: JoinCodeMade }>;
  /** Join the server a code was made for, as a device called `name`. */
  joinWithCode(code: string, name: string): Promise<Outcome & { id?: string }>;
  /** Who is on the server, as far as this computer may see. */
  members(endpoint: string): Promise<Outcome & { list?: MemberList }>;
  removeMember(endpoint: string, key: string): Promise<Outcome>;
  setMemberInvite(endpoint: string, key: string, allowed: boolean): Promise<Outcome>;
  /** The server forgets this computer, and this computer forgets the server. */
  leaveServer(endpoint: string): Promise<Outcome>;
  /** Turn join codes on for a server set up before them, over the person's own ssh. */
  turnOnJoinCodes(endpoint: string, user: string, key: string): Promise<Outcome>;

  /** The live map of parts. A service too old to know the request answers `supported: false`. */
  components(): Promise<ComponentsView>;

  /** What was noticed about an attack on the network (T222). A service too old to know the request answers `supported: false`. */
  signals(): Promise<SignalsView>;

  profiles(): Promise<ProfileView[]>;
  /**
   * Turn aggressive speed mode (Brutal) on for a Hysteria 2 method with both speeds in Mbit/s, or off with
   * `null`. Call it to turn it on only after the person accepted `brutalWarning`; its revision is sent with it.
   */
  setBrutal(profile: string, bandwidth: { up: number; down: number } | null): Promise<Outcome>;

  rules(): Promise<RulesView>;
  /** Add one of the person's own rules. The service puts it after every built-in rule. */
  addRule(rule: NewRuleInput): Promise<Outcome & { id?: string }>;
  removeRule(id: string): Promise<Outcome>;
  /** `block: false` is the one-action opt-out; the reply carries the consequence to show. */
  setEncryptedDns(block: boolean): Promise<Outcome & { consequence?: string }>;
  /** Block ads and trackers, or stop. Takes effect on a connection that is up. */
  setAdBlocking(block: boolean): Promise<Outcome>;

  /** How serious a notice must be to pop up as a Windows toast; kept by the tray program (T223). */
  noticeLevel(): Promise<NoticeLevel>;
  setNoticeLevel(level: NoticeLevel): Promise<Outcome>;

  /** The kill switch: whether it is on, and whether a guard is in the firewall now (T161). */
  guard(): Promise<GuardView>;
  /** Turn it on or off. The reply carries the service's own sentence about what that does, and whether the choice was saved. */
  setKillSwitch(enabled: boolean): Promise<Outcome & { effect?: string; saved?: boolean }>;
  /** Take the firewall guard out now. The way out when the connection is down and the network is needed. */
  releaseGuard(): Promise<Outcome & { effect?: string }>;

  /** The changes that redirect traffic and wait for approval (T160). Empty when none do, or the service predates them. */
  pending(): Promise<PendingView[]>;
  /**
   * Approve one. The window is not an elevated client, so this opens the approver, which asks Windows and applies the
   * change only when the person types yes in its own window; it comes back when that window is closed.
   */
  approveChange(id: string): Promise<Outcome>;
  /** Drop a waiting change without applying it. */
  rejectChange(id: string): Promise<Outcome>;

  /** Ask the service to check for updated connection methods now. */
  checkUpdates(): Promise<Outcome & { route?: 'tunnel' | 'physical' }>;

  /** Where the program stands with its own updates (T250, ADR-0014). */
  appUpdate(): Promise<UpdateReply>;
  /** Look for a newer version. `install` asks to download and install it at once (the About page's button). */
  checkAppUpdate(install: boolean): Promise<UpdateReply>;
  /** Install the version that is ready. The connection drops and the app restarts. */
  installAppUpdate(): Promise<Outcome>;
  setAutomaticUpdates(enabled: boolean): Promise<Outcome>;
  /** Told each time the update state changes while the window is visible. */
  onAppUpdate(listener: (update: AppUpdate) => void): Unsubscribe;

  /** Open the sign-in page of a captive portal in the person's own browser. The Rust side checks the address. */
  openLoginPage(): Promise<Outcome>;
}

/** The real bridge when running inside Tauri, otherwise the mock (a browser tab, a test). */
export function isTauri(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}
