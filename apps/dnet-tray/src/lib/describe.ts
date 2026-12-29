/**
 * What the window says and draws for a snapshot. Pure functions, no DOM: the state is decided by the service
 * (principle 7: the app shows, it does not compute), and this only turns it into words and a form.
 *
 * Nothing here invents a figure. A word, a number or a role on screen comes from the snapshot or from the
 * service's own `because` (principle: no claim without a source).
 */
import { en, fill, plural } from './messages';
import type { FailureCause, Lamp, PathView, Snapshot } from './model';

/** The figure at the centre: its form is the state. */
export type Shape = 'ring' | 'sphere' | 'cube';

export type ActionId =
  | 'open-login'
  | 'open-endpoints'
  | 'retry'
  | 'open-activity'
  | 'show-networks'
  | 'grant-rights';

export interface Look {
  lamp: Lamp;
  shape: Shape;
  headline: string;
  because: string;
  /** What the service says to do about a failure, in its words: a sentence of advice, not a button label. */
  advice: string;
  /** The one plain sentence under the state word: the server and the network, or why it is slow. Empty after a
   * failure, whose words are behind their own control. */
  sentence: string;
  /** How it is connected, for the details; `null` when nothing is carrying. The tier is measured, never intended. */
  facts: Facts | null;
  switch: { on: boolean; busy: boolean; word: string };
  action: { id: ActionId; label: string } | null;
  /** What a screen reader hears when the state changes. */
  announcement: string;
  /** A failure interrupts; everything else waits its turn (WCAG 4.1.3). */
  assertive: boolean;
}

export interface Facts {
  method: string;
  tier: string;
  server: string | null;
  network: string | null;
}

/** The button's label for each action: the window's own words, short, with a verb. */
export const ACTION_LABEL: Record<ActionId, string> = {
  'open-login': en.actions.openLogin,
  'open-endpoints': en.actions.checkEndpoints,
  retry: en.actions.retry,
  'open-activity': en.actions.viewDiagnostics,
  'show-networks': en.actions.showAdapters,
  'grant-rights': en.actions.grantRights,
};

/** What each failure cause offers as its one action. */
export const ACTION_FOR_CAUSE: Record<FailureCause, ActionId> = {
  NoEndpointReachable: 'open-endpoints',
  AllProfilesBlocked: 'retry',
  CaptivePortalUnsatisfied: 'open-login',
  InsufficientPrivilege: 'grant-rights',
  CoreFailedPersistently: 'open-activity',
  NoUsablePath: 'show-networks',
  ConfigurationInvalid: 'open-endpoints',
};

/** The carrying network's latest measurement, for the figure: only what the service measured, and only while connected. */
export function liveFrom(s: Snapshot): { rttMs: number | null; jitterMs: number | null; loss: number | null; asOfMs: number } | null {
  if (s.status !== 'Connected') return null;
  const path = carryingPath(s);
  if (!path || !path.measured) return null;
  return { rttMs: path.rttMs, jitterMs: path.jitterMs, loss: path.loss, asOfMs: s.paths.asOfMs };
}

export function networkTitle(path: PathView): string {
  return path.name ?? en.network[path.kind];
}

function carryingPath(s: Snapshot): PathView | undefined {
  return s.paths.paths.find((p) => p.role === 'Carrying');
}

function tierWord(tier: 'Tier1' | 'Tier2'): string {
  return tier === 'Tier1' ? en.facts.tier1 : en.facts.tier2;
}

function degradedBecause(s: Snapshot, network: string): string {
  switch (s.paths.degraded?.staying) {
    case 'OnlyPath':
      return fill(en.because.warnOnlyPath, { network });
    case 'NoBetterPath':
      return fill(en.because.warnNoBetter, { network });
    case 'Proving':
      return en.because.warnProving;
    case 'Dwell':
      return en.because.warnDwell;
    case 'Budget':
      return en.because.warnBudget;
    default:
      return fill(en.because.warn, { network });
  }
}

export function look(s: Snapshot): Look {
  switch (s.status) {
    case 'Disconnected':
      return {
        lamp: 'off',
        shape: 'ring',
        headline: en.state.off,
        // Never an earlier event's reason: there is no event for turning off, so the latest one is from the session
        // that just ended (T247).
        because: en.because.off,
        advice: '',
        sentence: en.because.off,
        facts: null,
        switch: { on: false, busy: false, word: en.switch.off },
        action: null,
        announcement: `${en.state.off}. ${en.because.off}`,
        assertive: false,
      };
    case 'Probing':
      return {
        lamp: 'probe',
        shape: 'ring',
        headline: en.state.probe,
        because: s.lastBecause ?? en.because.probe,
        advice: '',
        sentence: s.lastBecause ?? en.because.probe,
        facts: null,
        switch: { on: true, busy: true, word: en.switch.busy },
        action: null,
        announcement: `${en.state.probe}. ${s.lastBecause ?? en.because.probe}`,
        assertive: false,
      };
    case 'Connected': {
      const path = carryingPath(s);
      const method = en.method[s.activeProfile?.kind ?? 'Hysteria2'];
      const tier = s.activeProfile ? tierWord(s.activeProfile.tier) : '';
      const network = path ? networkTitle(path) : null;
      const server = s.activeEndpoint?.label ?? null;
      const degraded = s.paths.degraded !== null;
      const headline = degraded ? en.state.warn : en.state.ok;
      const fallback = degraded
        ? degradedBecause(s, network ?? en.network.Other)
        : network
          ? fill(en.because.ok, { network, endpoint: s.activeEndpoint?.label ?? '', method })
          : fill(en.because.okNoNetwork, { endpoint: s.activeEndpoint?.label ?? '', method });
      const because = s.lastBecause ?? fallback;
      return {
        lamp: degraded ? 'warn' : 'ok',
        shape: 'sphere',
        headline,
        because,
        advice: '',
        // The server is named: which of the person's servers is carrying them is a fact they can check against what
        // they set up. A slow line says why instead (the service's reason when it has one).
        sentence:
          degraded || server === null
            ? because
            : network === null
              ? fill(en.sentence.okNoNetwork, { server })
              : fill(en.sentence.ok, { server, network }),
        facts: { method, tier, server, network },
        switch: { on: true, busy: false, word: en.switch.on },
        action: null,
        announcement: `${headline}. ${because}`,
        assertive: false,
      };
    }
    case 'Failed': {
      const failure = s.failure;
      // `parseSnapshot` refuses a failed state with no cause; this is for a caller that did not parse.
      const cause: FailureCause = failure?.cause ?? 'ConfigurationInvalid';
      const headline = failure?.title ?? en.state.off;
      const because = failure?.detail ?? '';
      const advice = failure?.action ?? '';
      return {
        lamp: 'fail',
        shape: 'cube',
        headline,
        because,
        advice,
        sentence: '',
        facts: null,
        // The service keeps trying after a failure until the person turns it off (it was left on), so the switch is ON
        // and says so; turning it off stops the trying. Showing it off while the service retries was the lie.
        switch: { on: true, busy: false, word: en.switch.retrying },
        action: failure ? { id: ACTION_FOR_CAUSE[cause], label: ACTION_LABEL[ACTION_FOR_CAUSE[cause]] } : null,
        announcement: [headline, because, advice].filter((part) => part !== '').join('. '),
        assertive: true,
      };
    }
  }
}

// ------------------------------------------------------------------ the networks

export type ChipRole = 'carry' | 'standby' | 'avail' | 'lost';

export interface Chip {
  id: string;
  title: string;
  kind: PathView['kind'];
  role: ChipRole;
  roleText: string;
  metrics: string;
}

/** Which role to draw: with nothing connected, a usable network is merely available (it is not standing by). */
export function chipRole(path: PathView, status: Snapshot['status']): ChipRole {
  if (path.role === 'Unusable') return 'lost';
  if (status !== 'Connected') return 'avail';
  return path.role === 'Carrying' ? 'carry' : 'standby';
}

export function formatMs(value: number | null): string {
  return value === null ? '—' : String(Math.round(value));
}

export function formatLoss(loss: number | null): string {
  return loss === null ? '—' : String(Math.round(loss * 100));
}

export function chips(s: Snapshot): Chip[] {
  // Only the networks that are there: one that is unavailable (a cable that is not plugged in, a Wi-Fi that is off) says nothing the
  // person can use, and listing it made the panel look broken (the owner, 2026-12-21).
  // Up to four chips fit; the rest are in the drawer.
  return s.paths.paths
    .filter((p) => p.role !== 'Unusable')
    .slice(0, 4)
    .map((p): Chip => {
    const role = chipRole(p, s.status);
    const roleText =
      role === 'carry' ? en.role.Carrying : role === 'standby' ? en.role.Standby : role === 'lost' ? en.role.Unusable : en.role.Available;
    const metrics =
      role === 'lost'
        ? en.metrics.unavailable
        : p.measured
          ? fill(en.metrics.measured, { rtt: formatMs(p.rttMs), loss: formatLoss(p.loss) })
          : en.metrics.notMeasured;
    return { id: p.id, title: networkTitle(p), kind: p.kind, role, roleText, metrics };
  });
}

// ------------------------------------------------------------------ the heartbeat

/** After this long without a reading the window says "last update", and the figure freezes (§12). */
export const STALE_AFTER_S = 15;

export interface Freshness {
  live: boolean;
  text: string;
}

export function freshness(s: Snapshot | null, nowMs: number): Freshness {
  if (s === null) return { live: false, text: en.heartbeat.none };
  const seconds = Math.max(0, Math.round((nowMs - s.receivedAtMs) / 1000));
  // While readings arrive the pill only says the service is running: the age of a reading that refreshes every second
  // reads 0 or 1 forever and tells no one anything. The number is shown when it is news, once readings have stopped.
  return seconds > STALE_AFTER_S
    ? { live: false, text: fill(en.heartbeat.stale, { seconds }) }
    : { live: true, text: en.heartbeat.live };
}

// ------------------------------------------------------------------ the strip

export interface Cell {
  key: 'ping' | 'jitter' | 'loss' | 'stability';
  label: string;
  value: string;
  unit: string;
  context: string;
  trace: (number | null)[];
  /** True when there is no measurement, so the value must not read as fine. */
  none: boolean;
  /** The accessible name: states the meaning, not the decoration. */
  name: string;
  /** True when the figure was measured through the tunnel; false when it is the network probe's own. */
  inTunnel?: boolean;
  /** The stream through the tunnel is poor at this moment (the stability cell only). */
  poorNow?: boolean;
  /** The number behind `value`, for the display to ease toward it; `null` when there is none. */
  raw: number | null;
  /** How many decimals `value` shows, so the easing shows the same number of places. */
  decimals: number;
}

function typicalLine(path: PathView): string {
  return path.typicalMs
    ? fill(en.instruments.typical, { low: Math.round(path.typicalMs[0]), high: Math.round(path.typicalMs[1]) })
    : '';
}

export function formatDuration(totalSeconds: number): string {
  const s = Math.max(0, Math.round(totalSeconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (h > 0) return `${h} h ${String(m).padStart(2, '0')} m`;
  if (m > 0) return `${m} m ${String(s % 60).padStart(2, '0')} s`;
  return `${s} s`;
}

/** A time in milliseconds as the strip shows it: a decimal below ten (where a tenth is a lot), whole numbers above. */
export function formatPing(ms: number): string {
  return ms < 10 ? ms.toFixed(1) : String(Math.round(ms));
}

export function strip(s: Snapshot): Cell[] {
  const path = s.status === 'Connected' ? carryingPath(s) : undefined;
  const measured = path !== undefined && path.measured;
  const none = en.instruments.none;
  const stats = s.stats;
  // A steady stream of small packets sent through the tunnel is what a call or a game feels, so it is what ping, jitter and loss
  // are when it has a reading. Before that (or from a service that does not send one) they are the network probe's, and say so.
  const stream = stats.connected && stats.stream && stats.stream.samples > 0 ? stats.stream : null;

  const cell = (
    key: Cell['key'],
    label: string,
    unit: string,
    raw: number | null,
    decimals: number,
    context: string,
    trace: (number | null)[],
  ): Cell => {
    const has = raw !== null;
    const shown = has ? (decimals > 0 && raw < 10 ? raw.toFixed(decimals) : String(Math.round(raw))) : '—';
    return {
      key,
      label,
      value: shown,
      unit: has ? unit : '',
      context: has ? context : none,
      trace: has ? trace : [],
      none: !has,
      raw,
      decimals,
      name: has ? `${label} ${shown} ${unit === 'ms' ? 'milliseconds' : 'percent'}${context ? `, ${context}` : ''}` : `${label}: ${none}`,
    };
  };

  const fromNetwork = (value: number | null | undefined): number | null => (measured && value !== undefined ? value : null);

  const ping = stream
    ? cell('ping', en.instruments.ping, 'ms', stream.rttMs, 1, en.instruments.throughTunnelFeel, [])
    : cell(
        'ping',
        en.instruments.ping,
        'ms',
        fromNetwork(path?.rttMs),
        1,
        [en.instruments.notThroughTunnel, path ? typicalLine(path) : ''].filter(Boolean).join(', '),
        path?.traceMs ?? [],
      );
  const jitter = stream
    ? cell('jitter', en.instruments.jitter, 'ms', stream.jitterMs, 1, en.instruments.throughTunnel, [])
    : cell('jitter', en.instruments.jitter, 'ms', fromNetwork(path?.jitterMs), 1, en.instruments.notThroughTunnel, []);
  const loss = stream
    ? cell('loss', en.instruments.loss, '%', stream.lossPermille / 10, 1, fill(en.instruments.streamContext, { probes: stream.samples }), [])
    : cell('loss', en.instruments.lossNetwork, '%', measured && path?.loss != null ? path.loss * 100 : null, 0, en.instruments.notThroughTunnel, []);

  const poor = stats.connected ? (stream ? stream.poorSpells : stats.degradedPeriods) : 0;
  const stability: Cell = stats.connected
    ? {
        key: 'stability',
        label: en.instruments.stability,
        value: plural(en.instruments.poorSpells, poor),
        unit: '',
        context:
          (stream?.poorNow ? `${en.instruments.poorNow}, ` : '') +
          fill(en.instruments.session, {
            duration: formatDuration(stats.connectedForS),
            changes: plural(en.instruments.changes, stats.networkChanges),
          }),
        trace: [],
        none: false,
        raw: null,
        decimals: 0,
        name: `${en.instruments.stability}: ${plural(en.instruments.poorSpells, poor)}${stream?.poorNow ? `, ${en.instruments.poorNow}` : ''}`,
        poorNow: stream?.poorNow === true,
      }
    : {
        key: 'stability',
        label: en.instruments.stability,
        value: '—',
        unit: '',
        context: none,
        trace: [],
        none: true,
        raw: null,
        decimals: 0,
        name: `${en.instruments.stability}: ${none}`,
      };

  const inTunnel = stream !== null;
  return [{ ...ping, inTunnel }, { ...jitter, inTunnel }, { ...loss, inTunnel }, stability];
}
