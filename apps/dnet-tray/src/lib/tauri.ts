/**
 * The real bridge: the window's door to the Rust side inside Tauri (ADR-0007 R4).
 *
 * Everything that crosses is plain JSON. The Rust side owns the `dnet-ipc` client and decodes the service's
 * replies with the typed protocol; what arrives here is checked again by `parseSnapshot` and friends, because the
 * web view is the side that must not trust what it is handed. Nothing in this file touches the control pipe, a
 * file, or the network.
 */
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import type {
  Bridge,
  Capabilities,
  InvitedDevice,
  JoinCodeMade,
  JoinRequest,
  Member,
  MemberList,
  NewEndpointInput,
  Outcome,
  OutcomeCode,
  PreparedDevice,
  PreparedServer,
  UpdateReply,
} from './bridge';
import { brutalWarning } from './messages';
import { plain } from './sanitize';
import { parseVersion } from './whatsnew';
import {
  parseActivity,
  parseAppUpdate,
  parseComponents,
  parseNoticeLevel,
  parseSignals,
  parseEndpoints,
  parseGuard,
  parsePending,
  parseProfiles,
  parseRulesReply,
  parseSnapshot,
  type ActivityItem,
  type Snapshot,
} from './model';

const CODES: ReadonlySet<string> = new Set<OutcomeCode>(['TierConsentRequired', 'ServiceBusy', 'NotConnected', 'ApprovalRequired', 'Refused']);

/** A command's reply as an `Outcome`. Anything that is not clearly a success is a refusal with a reason. */
function outcome(value: unknown): Outcome & Record<string, unknown> {
  if (typeof value === 'object' && value !== null) {
    const v = value as Record<string, unknown>;
    if (v.ok === true) return v as Outcome & Record<string, unknown>;
    // The update commands name the words `detail` (T248); every other command names them `reason`.
    const why = typeof v.reason === 'string' ? v.reason : v.detail;
    if (v.ok === false && typeof why === 'string') {
      const code = typeof v.code === 'string' && CODES.has(v.code) ? (v.code as OutcomeCode) : undefined;
      return { ok: false, reason: plain(why, 1000), ...(code ? { code } : {}) };
    }
  }
  return { ok: false, reason: 'The service gave an answer this window does not understand.', code: 'Refused' };
}

/** A command that failed outright (the Rust side is gone, or refused to run it). */
function failed(error: unknown): Outcome {
  return { ok: false, reason: typeof error === 'string' ? error : 'The background service did not answer.', code: 'ServiceBusy' };
}

async function call(command: string, args?: Record<string, unknown>): Promise<Outcome & Record<string, unknown>> {
  try {
    return outcome(await invoke(command, args));
  } catch (error) {
    return failed(error) as Outcome & Record<string, unknown>;
  }
}

/** A reply that carries the update state, read as untrusted: a state that is not the agreed shape is refused. */
async function updateCall(command: string, args?: Record<string, unknown>): Promise<UpdateReply> {
  const reply = await call(command, args);
  if (!reply.ok) return reply;
  try {
    return { ok: true, update: parseAppUpdate(reply.update) };
  } catch {
    return { ok: false, reason: UNEXPECTED };
  }
}

/** The service's script reply, read as untrusted: anything that is not exactly the promised shape is refused. */
function parsePrepared(value: Record<string, unknown>): PreparedServer | null {
  const { arch, script, ports, validForMinutes } = value;
  if (arch !== 'amd64' && arch !== 'arm64') return null;
  if (typeof script !== 'string' || script.length === 0 || script.length > 65536) return null;
  if (!Array.isArray(ports) || ports.length === 0 || ports.length > 8) return null;
  const checked: { protocol: string; port: number; lastPort?: number }[] = [];
  for (const p of ports) {
    const q = p as { protocol?: unknown; port?: unknown; lastPort?: unknown };
    if (q.protocol !== 'udp' && q.protocol !== 'tcp') return null;
    if (typeof q.port !== 'number' || !Number.isInteger(q.port) || q.port < 1 || q.port > 65535) return null;
    if (q.lastPort === undefined) {
      checked.push({ protocol: q.protocol, port: q.port });
      continue;
    }
    // A range ends above where it starts, at a real port: the service's own rule, checked again on this side of the door.
    if (typeof q.lastPort !== 'number' || !Number.isInteger(q.lastPort) || q.lastPort <= q.port || q.lastPort > 65535) return null;
    checked.push({ protocol: q.protocol, port: q.port, lastPort: q.lastPort });
  }
  if (typeof validForMinutes !== 'number' || !Number.isFinite(validForMinutes) || validForMinutes < 1) return null;
  return { arch, script, ports: checked, validForMinutes: Math.floor(validForMinutes) };
}

/** A name a person may give a device: the service's own rule, checked again on this side of the door. */
const DEVICE_NAME = /^(?! )[A-Za-z0-9 ._-]{1,32}(?<! )$/;

function minutes(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? Math.floor(value) : null;
}

/** The request text a friend sends, read as untrusted: anything but the promised shape is refused. */
function parseJoinRequest(value: Record<string, unknown>): JoinRequest | null {
  const { name, text, validForMinutes } = value;
  const left = minutes(validForMinutes);
  if (typeof name !== 'string' || !DEVICE_NAME.test(name)) return null;
  if (typeof text !== 'string' || !text.startsWith('DNET-DEVICE-REQUEST ') || text.length > 16384) return null;
  if (left === null) return null;
  return { name, text, validForMinutes: left };
}

function parsePreparedDevice(value: Record<string, unknown>): PreparedDevice | null {
  const { name, script, validForMinutes } = value;
  const left = minutes(validForMinutes);
  if (typeof name !== 'string' || !DEVICE_NAME.test(name)) return null;
  if (typeof script !== 'string' || script.length === 0 || script.length > 65536) return null;
  if (left === null) return null;
  return { name, script, validForMinutes: left };
}

function parseInvitedDevice(value: Record<string, unknown>): InvitedDevice | null {
  const { name, address, invite } = value;
  if (typeof name !== 'string' || !DEVICE_NAME.test(name)) return null;
  if (typeof address !== 'string' || !/^\d{1,3}(\.\d{1,3}){3}$/.test(address)) return null;
  if (typeof invite !== 'string' || invite.length > 65536 || !/^DNET-INVITE-1:[A-Za-z0-9_-]+$/.test(invite)) return null;
  return { name, address, invite };
}

const JOIN_CODE = /^[0-9A-Z]{4}(-[0-9A-Z]{4}){3}$/;
const MEMBER_KEY = /^[A-Za-z0-9+/]{43}=$/;

export function parseJoinCode(value: Record<string, unknown>): JoinCodeMade | null {
  const { code, validForSeconds, canInvite } = value;
  if (typeof code !== 'string' || !JOIN_CODE.test(code)) return null;
  if (typeof validForSeconds !== 'number' || !Number.isInteger(validForSeconds) || validForSeconds < 1 || validForSeconds > 600) return null;
  if (typeof canInvite !== 'boolean') return null;
  return { code, validForSeconds, canInvite };
}

function parseMember(value: unknown): Member | null {
  if (typeof value !== 'object' || value === null) return null;
  const { key, name, owner, canInvite, invitedBy, me } = value as Record<string, unknown>;
  if (typeof key !== 'string' || !MEMBER_KEY.test(key)) return null;
  if (typeof name !== 'string' || !DEVICE_NAME.test(name)) return null;
  if (typeof owner !== 'boolean' || typeof canInvite !== 'boolean' || typeof me !== 'boolean') return null;
  if (invitedBy !== null && !(typeof invitedBy === 'string' && DEVICE_NAME.test(invitedBy))) return null;
  return { key, name, owner, canInvite, invitedBy, me };
}

export function parseMembers(value: Record<string, unknown>): MemberList | null {
  const me = parseMember(value.me);
  if (me === null || !Array.isArray(value.members) || value.members.length > 64) return null;
  const members = value.members.map(parseMember);
  if (members.includes(null)) return null;
  return { me, members: members as Member[] };
}

const UNEXPECTED = 'The background service’s answer was not what was expected.';

/** The most of a problem report that is shown, in characters. The end is kept: that is where the newest log lines are. */
const REPORT_MAX = 200_000;

/** The report, cleaned line by line like every other string from the service; its line breaks are kept (T247). */
function cleanReport(report: string): string {
  return report
    .slice(-REPORT_MAX)
    .split(/\r?\n/)
    .map((line) => plain(line.replaceAll('\t', '  '), 2000))
    .join('\n');
}

function capabilitiesFrom(value: unknown): Capabilities {
  const v = (typeof value === 'object' && value !== null ? value : {}) as Record<string, unknown>;
  return { provisioning: v.provisioning === true, updates: v.updates === true };
}

/** Build the bridge. The capabilities are asked once, up front, because the window lays itself out with them. */
export async function createTauriBridge(): Promise<Bridge> {
  let capabilities: Capabilities = { provisioning: false, updates: false };
  try {
    capabilities = capabilitiesFrom(await invoke('capabilities'));
  } catch {
    // The Rust side did not answer: show only what needs nothing from it.
  }

  return {
    capabilities,

    async version() {
      try {
        const v = await invoke('app_version');
        return typeof v === 'string' && parseVersion(v) !== null ? v : '0.0.0';
      } catch {
        return '0.0.0';
      }
    },

    subscribe(onSnapshot, onActivity, onService, onActivityReset) {
      let live = true;
      // Whether any reading has arrived: a first read that fails late must not hide a later one that worked.
      let heard = false;
      const stops: Array<() => void> = [];
      const take = (stop: () => void): void => {
        if (live) stops.push(stop);
        else stop();
      };

      // What happened while the window was closed comes first, oldest first, and then what happens now. An
      // event that arrives while the backlog is still on its way is held and shown unless the backlog had it:
      // the Rust side keeps the events, so the window shows the session and not only its own lifetime.
      let held: ActivityItem[] | null = [];
      const seen = new Set<number>();
      const show = (item: ActivityItem): void => {
        if (item.seq !== null) seen.add(item.seq);
        onActivity(item);
      };

      void listen<unknown>('dnet:snapshot', (event) => {
        try {
          const snapshot = parseSnapshot(event.payload, Date.now());
          heard = true;
          onSnapshot(snapshot);
        } catch {
          // A malformed snapshot is dropped; the heartbeat then shows that updates stopped.
        }
      }).then(take);
      void listen<unknown>('dnet:service', (event) => {
        const up = (event.payload as { up?: unknown } | null)?.up;
        if (typeof up === 'boolean') onService?.(up);
      }).then(take);
      // Reading the list the program keeps: at the start, and again when the program rebuilt it. Live events wait
      // while it is on its way and follow it unless it had them; only the newest reading counts.
      let reading = 0;
      const readBacklog = (rebuilt: boolean): void => {
        const mine = ++reading;
        held ??= [];
        invoke<unknown>('activity_backlog')
          .then((value) => {
            if (!live || mine !== reading || !Array.isArray(value)) return;
            if (rebuilt) {
              onActivityReset?.();
              seen.clear();
            }
            for (const raw of value) {
              try {
                show(parseActivity(raw));
              } catch {
                // An item the window cannot read is skipped, not drawn.
              }
            }
          })
          .catch(() => undefined)
          .finally(() => {
            if (mine !== reading) return;
            const waiting = held ?? [];
            held = null;
            if (!live) return;
            for (const item of waiting) if (item.seq === null || !seen.has(item.seq)) show(item);
          });
      };

      void listen('dnet:backlog', () => readBacklog(true)).then(take);
      void listen<unknown>('dnet:activity', (event) => {
        try {
          const item = parseActivity(event.payload);
          if (held !== null) held.push(item);
          else show(item);
        } catch {
          // Likewise.
        }
      }).then(take);

      readBacklog(false);

      // The state right now, so a window that opens after the service started is not blank.
      invoke<unknown>('snapshot')
        .then(
          (value) => {
            if (!live) return;
            const snapshot = parseSnapshot(value, Date.now());
            heard = true;
            onSnapshot(snapshot);
          },
          // The command failed: the service is not answering.
          () => {
            if (live && !heard) onService?.(false);
          },
        )
        // A reading the window cannot believe is dropped.
        .catch(() => undefined);

      return (): void => {
        live = false;
        for (const stop of stops.splice(0)) stop();
      };
    },

    stabilize: (on, options) => call('stabilize', { on, acknowledgeTier2: options?.acknowledgeTier2 === true }),

    startService: () => call('start_service'),
    openPage: (page) => call('open_page', { page }),
    async problemReport() {
      const reply = await call('problem_report');
      if (!reply.ok) return reply;
      const report = reply.report;
      if (typeof report !== 'string' || report.trim() === '') return { ok: false as const, reason: UNEXPECTED };
      return { ok: true as const, report: cleanReport(report) };
    },
    async acknowledged() {
      // Told again at the next start if it did not arrive.
      await call('acknowledged');
    },
    async getAutostart() {
      const reply = await call('get_autostart');
      if (!reply.ok) throw reply.reason;
      if (typeof reply.enabled !== 'boolean') throw UNEXPECTED;
      return reply.enabled;
    },
    setAutostart: (enabled) => call('set_autostart', { enabled }),
    quitCompletely: () => call('quit_completely'),

    async endpoints() {
      return parseEndpoints(await invoke('list_endpoints'));
    },
    async addEndpoint(input: NewEndpointInput) {
      const reply = await call('add_endpoint', { ...input });
      return reply.ok && typeof reply.id === 'string' ? { ok: true as const, id: reply.id } : reply;
    },
    async prepareServer(arch) {
      const reply = await call('prepare_server', { arch });
      if (!reply.ok) return reply;
      const prepared = parsePrepared(reply);
      return prepared
        ? { ok: true as const, prepared }
        : { ok: false as const, reason: 'The background service’s answer was not what was expected.' };
    },
    async finishServer(input) {
      const reply = await call('finish_server', { ...input });
      return reply.ok && typeof reply.id === 'string' ? { ok: true as const, id: reply.id } : reply;
    },
    async requestJoin(name) {
      const reply = await call('request_join', { name });
      if (!reply.ok) return reply;
      const request = parseJoinRequest(reply);
      return request ? { ok: true as const, request } : { ok: false as const, reason: UNEXPECTED };
    },
    async acceptInvite(invite, label) {
      const reply = await call('accept_invite', { invite, label: label ?? null });
      return reply.ok && typeof reply.id === 'string' ? { ok: true as const, id: reply.id } : reply;
    },
    async prepareDevice(endpoint, request) {
      const reply = await call('prepare_device', { endpoint, text: request });
      if (!reply.ok) return reply;
      const prepared = parsePreparedDevice(reply);
      return prepared ? { ok: true as const, prepared } : { ok: false as const, reason: UNEXPECTED };
    },
    async addDeviceOverSsh(endpoint, request, user, key) {
      const reply = await call('add_device_over_ssh', { endpoint, text: request, user, key });
      if (!reply.ok) return reply;
      const report = reply.report;
      if (typeof report !== 'string' || report.length === 0 || report.length > 65536) {
        return { ok: false as const, reason: UNEXPECTED };
      }
      return { ok: true as const, report };
    },
    async sshKeys() {
      const reply = (await invoke('list_ssh_keys')) as { keys?: unknown };
      if (!Array.isArray(reply.keys) || reply.keys.length > 12) return [];
      // Paths only, each of a sane length and with nothing that could drive a display.
      return reply.keys.filter((k): k is string => typeof k === 'string' && k.length > 0 && k.length <= 1024 && !/[\u0000-\u001f\u007f-\u009f]/.test(k));
    },
    async finishDevice(endpoint, request, report) {
      const reply = await call('finish_device', { endpoint, text: request, report });
      if (!reply.ok) return reply;
      const invited = parseInvitedDevice(reply);
      return invited ? { ok: true as const, invited } : { ok: false as const, reason: UNEXPECTED };
    },
    async createJoinCode(endpoint, canInvite) {
      const reply = await call('create_join_code', { endpoint, canInvite });
      if (!reply.ok) return reply;
      const made = parseJoinCode(reply);
      return made ? { ok: true as const, made } : { ok: false as const, reason: UNEXPECTED };
    },
    async joinWithCode(code, name) {
      const reply = await call('join_with_code', { code, name });
      return reply.ok && typeof reply.id === 'string' ? { ok: true as const, id: reply.id } : reply;
    },
    async members(endpoint) {
      const reply = await call('list_members', { endpoint });
      if (!reply.ok) return reply;
      const list = parseMembers(reply);
      return list ? { ok: true as const, list } : { ok: false as const, reason: UNEXPECTED };
    },
    removeMember: (endpoint, key) => call('remove_member', { endpoint, key }),
    setMemberInvite: (endpoint, key, allowed) => call('set_member_invite', { endpoint, key, allowed }),
    leaveServer: (endpoint) => call('leave_server', { endpoint }),
    turnOnJoinCodes: (endpoint, user, key) => call('turn_on_join_codes', { endpoint, user, key }),
    removeEndpoint: (id) => call('remove_endpoint', { id }),
    setEndpointEnabled: (id, enabled) => call('set_endpoint_enabled', { id, enabled }),

    async components() {
      return parseComponents(await invoke('list_components'));
    },

    async signals() {
      return parseSignals(await invoke('list_signals'));
    },

    async profiles() {
      return parseProfiles(await invoke('list_profiles'));
    },
    setBrutal: (profile, bandwidth) =>
      call('set_brutal', {
        profile,
        up: bandwidth?.up ?? null,
        down: bandwidth?.down ?? null,
        warningRevision: brutalWarning.revision,
      }),

    async addRule(rule) {
      const reply = await call('add_rule', { ...rule });
      return reply.ok && typeof reply.id === 'string' ? { ok: true as const, id: reply.id } : reply;
    },
    removeRule: (id) => call('remove_rule', { id }),

    async rules() {
      return parseRulesReply(await invoke('list_rules'));
    },
    async pending() {
      return parsePending(await invoke('list_pending'));
    },
    approveChange: (id) => call('approve_change', { id }),
    rejectChange: (id) => call('reject_change', { id }),

    setAdBlocking: (block) => call('set_ad_blocking', { block }),

    async setEncryptedDns(block) {
      const reply = await call('set_encrypted_dns', { block });
      return reply.ok && typeof reply.consequence === 'string' ? { ok: true as const, consequence: reply.consequence } : reply;
    },

    async noticeLevel() {
      return parseNoticeLevel(await invoke('get_notice_level'));
    },
    setNoticeLevel: (level) => call('set_notice_level', { level }),

    async guard() {
      return parseGuard(await invoke('get_guard'));
    },
    async setKillSwitch(enabled) {
      const reply = await call('set_kill_switch', { enabled });
      if (!reply.ok) return reply;
      return typeof reply.effect === 'string' && typeof reply.saved === 'boolean'
        ? { ok: true as const, effect: reply.effect, saved: reply.saved }
        : { ok: false as const, reason: UNEXPECTED };
    },
    async releaseGuard() {
      const reply = await call('release_guard');
      if (!reply.ok) return reply;
      return typeof reply.effect === 'string' ? { ok: true as const, effect: reply.effect } : { ok: false as const, reason: UNEXPECTED };
    },

    async checkUpdates() {
      const reply = await call('check_updates');
      if (reply.ok) return { ok: true as const, route: reply.route === 'physical' ? ('physical' as const) : ('tunnel' as const) };
      return reply;
    },

    openLoginPage: () => call('open_login_page'),

    appUpdate: () => updateCall('app_update'),
    checkAppUpdate: (install) => updateCall('check_app_update', { install }),
    installAppUpdate: () => call('install_app_update'),
    setAutomaticUpdates: (enabled) => call('set_automatic_updates', { enabled }),
    onAppUpdate(listener) {
      let live = true;
      let stop: (() => void) | null = null;
      void listen<unknown>('dnet:update', (event) => {
        if (!live) return;
        let update;
        try {
          update = parseAppUpdate(event.payload);
        } catch {
          // A state the window cannot read is dropped, not drawn.
          return;
        }
        listener(update);
      }).then((off) => {
        if (live) stop = off;
        else off();
      });
      return (): void => {
        live = false;
        stop?.();
      };
    },
  };
}

export type { ActivityItem, Snapshot };
