/**
 * The other half of the contract with the Rust side. `crates/dnet-view/tests/fixtures` holds what the window is
 * sent for each situation, pinned by a Rust test; this reads the same files with the window's own parser, so a
 * field renamed, retyped or dropped on either side fails a test on one of them (ADR-0007 R4).
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ACTION_FOR_CAUSE, ACTION_LABEL, chips, look, strip } from '../src/lib/describe';
import { parseJoinCode, parseMembers } from '../src/lib/tauri';
import {
  FAILURE_CAUSES,
  parseComponents,
  parseEndpoints,
  parsePending,
  parseRulesReply,
  parseSignals,
  parseSnapshot,
} from '../src/lib/model';

const DIR = join(__dirname, '..', '..', '..', 'crates', 'dnet-view', 'tests', 'fixtures');
const read = (name: string): unknown => JSON.parse(readFileSync(join(DIR, `${name}.json`), 'utf8'));
const NAMES = readdirSync(DIR).map((f) => f.replace(/\.json$/, ''));
const SNAPSHOTS = NAMES.filter((n) => n.startsWith('snapshot-'));

describe('what the Rust side sends', () => {
  it('has the fixtures it is meant to', () => {
    expect(SNAPSHOTS.length).toBe(4 + FAILURE_CAUSES.length);
    expect(NAMES).toContain('endpoints');
    expect(NAMES).toContain('rules');
    expect(NAMES).toContain('components');
    expect(NAMES).toContain('signals');
    expect(NAMES).toContain('signals-unsupported');
  });

  for (const name of SNAPSHOTS) {
    it(`${name}: parses, and every part of it can be drawn`, () => {
      const snapshot = parseSnapshot(read(name), 0);
      const l = look(snapshot);
      expect(l.headline.length).toBeGreaterThan(0);
      expect(l.announcement.length).toBeGreaterThan(0);
      expect(strip(snapshot)).toHaveLength(4);
      expect(() => chips(snapshot)).not.toThrow();
    });
  }

  it('a connected snapshot says what carries the connection, from the service’s own numbers', () => {
    const s = parseSnapshot(read('snapshot-connected'), 0);
    expect(s.status).toBe('Connected');
    expect(s.activeProfile).toEqual({ id: 'hy2-default', kind: 'Hysteria2', tier: 'Tier2' });
    expect(s.paths.paths.map((p) => p.role)).toEqual(['Carrying', 'Standby', 'Unusable']);
    expect(s.paths.paths[0]).toMatchObject({ name: 'Hostel-5G', rttMs: 43.3, loss: 0.023, measured: true });
    expect(s.paths.paths[2]).toMatchObject({ measured: false, rttMs: null });
    expect(s.lastBecause).toMatch(/Hysteria 2 carried/);
    expect(look(s).because).toBe(s.lastBecause);
  });

  it('a slow connection is drawn as such, with the reason it is staying put', () => {
    const l = look(parseSnapshot(read('snapshot-degraded'), 0));
    expect(l.lamp).toBe('warn');
    expect(l.because).toMatch(/no other network is better/);
  });

  it('an older service’s answer is shown as not measured, never as fine', () => {
    const s = parseSnapshot(read('snapshot-older-service'), 0);
    for (const cell of strip(s)) expect(cell.none).toBe(true);
    expect(look(s).lamp).toBe('ok');
  });

  for (const cause of FAILURE_CAUSES) {
    it(`failure ${cause}: its own words, whole, and its one action`, () => {
      const s = parseSnapshot(read(`snapshot-failed-${cause.toLowerCase()}`), 0);
      expect(s.failure?.cause).toBe(cause);
      const l = look(s);
      expect(l.lamp).toBe('fail');
      expect(l.assertive).toBe(true);
      expect(l.headline).toBe(s.failure?.title);
      expect(l.because).toBe(s.failure?.detail);
      // The advice is the service's sentence, uncut; the button is the window's short label.
      expect(l.advice).toBe(s.failure?.action);
      expect(l.advice.endsWith('…')).toBe(false);
      expect(l.advice.length).toBeGreaterThan(20);
      expect(l.action).toEqual({ id: ACTION_FOR_CAUSE[cause], label: ACTION_LABEL[ACTION_FOR_CAUSE[cause]] });
      expect(l.action?.label.length).toBeLessThan(30);
      expect(l.announcement).toContain(l.advice);
    });
  }

  it('the seven failures do not share a headline', () => {
    const titles = FAILURE_CAUSES.map((c) => parseSnapshot(read(`snapshot-failed-${c.toLowerCase()}`), 0).failure?.title);
    expect(new Set(titles).size).toBe(7);
  });

  it('the endpoint list parses, and only the fields the window shows are in it', () => {
    const raw = read('endpoints') as { endpoints: Array<Record<string, unknown>> };
    const list = parseEndpoints(raw);
    expect(list.map((e) => e.label)).toEqual(['oracle-mumbai', 'spare']);
    expect(list[0]).toEqual({
      id: '5b1f0c1e-8a43-4c51-9a79-0f6d1a9c2f10',
      label: 'oracle-mumbai',
      address: '203.0.113.9:44443',
      enabled: true,
      health: 'Healthy',
    });
    for (const item of raw.endpoints) expect(Object.keys(item).sort()).toEqual(['address', 'enabled', 'health', 'id', 'label']);
  });

  it('the rules parse, with the encrypted-name setting in the window’s own names', () => {
    const view = parseRulesReply(read('rules'));
    expect(view.rules.map((r) => [r.precedence, r.reliability, r.builtin, r.kind, r.value])).toEqual([
      [1, 'Deterministic', true, 'ip_cidr', '10.0.0.0/8'],
      [200, 'BestEffort', false, 'application', 'C:\\Apps\\app.exe?'],
    ]);
    expect(view.rules[1]?.id).toBe('21111111-2222-4333-8444-555555555555');
    expect(view.encryptedDns).toEqual({ block: true, needsDisclosure: false });
    expect(view.adBlocking).toEqual({ block: true, names: 431207, updatedUnix: 1798200000 });
  });
});

describe('the waiting changes', () => {
  it('parse, with an extra field dropped and the text cleaned on the Rust side', () => {
    const raw = read('pending') as { pending: Array<Record<string, unknown>> };
    const view = parsePending(raw);
    expect(view.map((p) => [p.id, p.what, p.expiresUnixMs])).toEqual([
      ['a1b2c3d4', 'Adding the server "home" at 203.0.113.9', 601000],
      ['0f9e8d7c', 'Sending example.com? around the tunnel', 602000],
    ]);
    for (const item of raw.pending) expect(Object.keys(item).sort()).toEqual(['expiresUnixMs', 'id', 'what']);
  });

  it('the map of parts parses, in the window’s own names, with a missing measurement left missing', () => {
    const view = parseComponents(read('components'));
    expect(view.supported).toBe(true);
    expect(view.overall).toBe('Blocked');
    expect(view.parts.map((p) => [p.kind, p.id, p.state])).toEqual([
      ['NetworkPath', 'ethernet', 'Ok'],
      ['NetworkPath', 'wi-fi', 'Degraded'],
      ['Session', 'session', 'Ok'],
      ['CaptivePortal', 'portal', 'Blocked'],
    ]);
    const wifi = view.parts[1]!;
    expect([wifi.latencyMs, wifi.lossPermille, wifi.restarts]).toEqual([180, 80, null]);
    const portal = view.parts[3]!;
    expect([portal.latencyMs, portal.lossPermille, portal.restarts]).toEqual([null, null, null]);
    expect(wifi.reason).toBe('Lossy: 8% of probes were lost.');
  });

  it('what was noticed parses, newest first, with every detail kept as text', () => {
    const view = parseSignals(read('signals'));
    expect(view.supported).toBe(true);
    expect(view.watchers.map((w) => [w.watcher, w.state])).toEqual([
      ['Router', 'Running'],
      ['Dhcp', 'Running'],
      ['Probes', 'Degraded'],
    ]);
    expect(view.watchers[2]!.note).toContain('most of a scan will go unseen');
    expect(view.signals.map((s) => [s.id, s.kind, s.level, s.count])).toEqual([
      [4, 'GatewayImpersonation', 'Critical', 3],
      [2, 'InboundProbe', 'Notice', 1],
    ]);
    expect(view.signals[0]!.facts).toEqual([
      { label: 'Router’s address'.replace('’', "'"), value: '192.168.1.1' },
      { label: 'Now claimed by', value: 'aa:bb:cc:00:00:99' },
    ]);
  });

  it('a service too old to report notices is never shown as having noticed nothing', () => {
    const view = parseSignals(read('signals-unsupported'));
    expect(view).toEqual({ supported: false, signals: [], watchers: [] });
  });

  it('notices that are not believable are refused, and what they said is not repeated', () => {
    const good = read('signals') as { signals: Array<Record<string, unknown>> };
    const first = good.signals[0]!;
    const second = good.signals[1]!;
    const broken: unknown[] = [
      null,
      {},
      { supported: true, signals: 'SENTINEL' },
      { supported: true, signals: [], watchers: [{ watcher: 'Router', state: 'Stopped', note: '' }] },
      { supported: true, signals: [], watchers: [{ watcher: 'Nope', state: 'Running', note: '' }] },
      { supported: false, signals: [], watchers: [{ watcher: 'Router', state: 'Running', note: '' }] },
      { supported: true, signals: [{ ...first, kind: 'SENTINEL' }] },
      { supported: true, signals: [{ ...first, level: 'SENTINEL' }] },
      { supported: true, signals: [second, first] },
      { supported: true, signals: [{ ...first, id: 0 }] },
      { supported: true, signals: [{ ...first, count: 0 }] },
      { supported: true, signals: [{ ...first, firstAtUnixMs: first.lastAtUnixMs as number + 1 }] },
      { supported: true, signals: [{ ...first, title: '  ' }] },
      { supported: true, signals: [{ ...first, facts: [{ label: '', value: 'SENTINEL' }] }] },
      { supported: true, signals: [{ ...first, facts: Array.from({ length: 13 }, () => ({ label: 'a', value: 'b' })) }] },
      { supported: false, signals: [first] },
      { supported: true, signals: Array.from({ length: 201 }, (_, i) => ({ ...first, id: 300 - i })) },
    ];
    for (const value of broken) {
      let message = '';
      try {
        parseSignals(value);
      } catch (e) {
        message = String((e as Error).message);
      }
      expect(message, JSON.stringify(value)?.slice(0, 80)).not.toBe('');
      expect(message).not.toContain('SENTINEL');
    }
  });

  it('a map that is not believable is refused, and what it said is not repeated', () => {
    const good = read('components') as { parts: Array<Record<string, unknown>> };
    const broken: unknown[] = [
      null,
      {},
      { ...good, parts: 'SENTINEL' },
      { ...good, overall: 'Fine' },
      { ...good, parts: [{ ...good.parts[0], kind: 'SENTINEL' }] },
      { ...good, parts: [{ ...good.parts[0], state: 'SENTINEL' }] },
      { ...good, parts: [{ ...good.parts[0], ageSeconds: -1 }] },
      { ...good, parts: [{ ...good.parts[0], lossPermille: 1001 }] },
      { ...good, parts: Array.from({ length: 129 }, (_, i) => ({ ...good.parts[0], id: `p${i}` })) },
    ];
    for (const value of broken) {
      let message = '';
      try {
        parseComponents(value);
      } catch (e) {
        message = String(e);
      }
      expect(message, JSON.stringify(value)?.slice(0, 60)).not.toBe('');
      expect(message).not.toContain('SENTINEL');
    }
  });

  it('a service too old to list its parts is not shown as having none, or as fine', () => {
    const view = parseComponents({ supported: false, asOfUnixMs: null, overall: 'Unknown', parts: [] });
    expect(view.supported).toBe(false);
    expect(view.overall).toBe('Unknown');
    expect(view.parts).toEqual([]);
  });
});

describe('join codes (T262)', () => {
  const sent = (name: string): Record<string, unknown> => read(name) as Record<string, unknown>;

  it('reads who is on a server, the owner and the friend', () => {
    const list = parseMembers(sent('members'));
    expect(list?.me.owner).toBe(true);
    expect(list?.members.map((m) => [m.name, m.owner, m.canInvite, m.invitedBy, m.me])).toEqual([
      ['first device', true, true, null, true],
      ['Ravi phone', false, false, 'first device', false],
    ]);
  });

  it('reads a code, and refuses anything that is not one', () => {
    expect(parseJoinCode(sent('join-code'))).toEqual({ code: '4K7M-QX2T-9PHD-W3RA', validForSeconds: 600, canInvite: false });
    expect(parseJoinCode({ ...sent('join-code'), code: '<b>' })).toBeNull();
    expect(parseJoinCode({ ...sent('join-code'), validForSeconds: 6000 })).toBeNull();
    expect(parseMembers({ ...sent('members'), me: { name: 'x' } })).toBeNull();
  });
});
