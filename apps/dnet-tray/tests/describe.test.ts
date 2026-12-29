import { describe, expect, it } from 'vitest';
import {
  ACTION_FOR_CAUSE,
  chips,
  formatDuration,
  freshness,
  look,
  strip,
} from '../src/lib/describe';
import { FAILURE_CAUSES, parseSnapshot, type FailureCause, type Snapshot } from '../src/lib/model';
import { rawSnapshot, type MockNetworks, type MockState } from '../src/lib/mock';

function snap(state: MockState, networks: MockNetworks = 'two', cause: FailureCause = FAILURE_CAUSES[0], at = 1_000): Snapshot {
  return parseSnapshot(rawSnapshot({ state, networks, cause }, at), at);
}

describe('look: every state says what it is and why (principle 3)', () => {
  const expected: Record<MockState, { lamp: string; shape: string }> = {
    off: { lamp: 'off', shape: 'ring' },
    probe: { lamp: 'probe', shape: 'ring' },
    ok: { lamp: 'ok', shape: 'sphere' },
    warn: { lamp: 'warn', shape: 'sphere' },
    fail: { lamp: 'fail', shape: 'cube' },
  };

  for (const state of Object.keys(expected) as MockState[]) {
    it(`${state}: lamp, shape, words and an announcement`, () => {
      const l = look(snap(state));
      expect(l.lamp).toBe(expected[state].lamp);
      expect(l.shape).toBe(expected[state].shape);
      expect(l.headline.length).toBeGreaterThan(0);
      expect(l.because.length).toBeGreaterThan(0);
      expect(l.announcement).toContain(l.headline);
    });
  }

  it('state is never carried by colour alone: each lamp has its own shape or its own words', () => {
    const seen = new Set(
      (['off', 'probe', 'ok', 'warn', 'fail'] as MockState[]).map((s) => {
        const l = look(snap(s));
        return `${l.shape}|${l.headline}`;
      }),
    );
    expect(seen.size).toBe(5);
  });

  it('the switch reflects the state', () => {
    expect(look(snap('off')).switch).toMatchObject({ on: false, busy: false, word: 'Stabilize' });
    expect(look(snap('probe')).switch).toMatchObject({ on: true, busy: true });
    expect(look(snap('ok')).switch).toMatchObject({ on: true, busy: false, word: 'Stabilized' });
    expect(look(snap('fail')).switch.on).toBe(true);
  });

  it('only a failure interrupts a screen reader, and only a failure offers an action', () => {
    for (const state of ['off', 'probe', 'ok', 'warn'] as MockState[]) {
      const l = look(snap(state));
      expect(l.assertive).toBe(false);
      expect(l.action).toBeNull();
    }
    const failed = look(snap('fail'));
    expect(failed.assertive).toBe(true);
    expect(failed.action).not.toBeNull();
  });

  it('each of the seven failure causes offers its own one action', () => {
    expect(Object.keys(ACTION_FOR_CAUSE).sort()).toEqual([...FAILURE_CAUSES].sort());
    for (const cause of FAILURE_CAUSES) {
      expect(look(snap('fail', 'two', cause)).action?.id).toBe(ACTION_FOR_CAUSE[cause]);
    }
  });

  it('a degraded connection says why it is staying put', () => {
    expect(look(snap('warn', 'one')).because).toMatch(/only network available/);
    expect(look(snap('warn', 'two')).because).toMatch(/no other network is better/);
  });

  it("uses the service's own words for the latest reason when it has them", () => {
    const base = snap('ok');
    expect(look({ ...base, lastBecause: 'It moved because of this.' }).because).toBe('It moved because of this.');
  });

  it('names the method, the tier, the server and the carrying network', () => {
    expect(look(snap('ok')).facts).toEqual({ method: 'Hysteria 2', tier: 'Tier 2', server: 'endpoint-1', network: 'Hostel-5G' });
    // Home's one sentence names the server and the network; method and tier are in the details.
    expect(look(snap('ok')).sentence).toBe('Your traffic goes through endpoint-1 over Hostel-5G.');
  });
});

describe('chips', () => {
  it('lists the networks with their roles', () => {
    const rows = chips(snap('ok', 'three'));
    // A network that is unavailable is not listed: it says nothing the person can use (2026-12-21).
    expect(rows.map((r) => r.role)).toEqual(['carry', 'standby']);
    expect(rows.every((r) => r.role !== 'lost')).toBe(true);
  });

  it('with every network unavailable, there is nothing to list', () => {
    const s = snap('ok', 'three');
    const none = { ...s, paths: { ...s.paths, paths: s.paths.paths.map((p) => ({ ...p, role: 'Unusable' as const })) } };
    expect(chips(none)).toEqual([]);
  });

  it('with nothing connected, a usable network is available and not standing by', () => {
    for (const row of chips(snap('off', 'two'))) expect(row.role).not.toBe('standby');
  });

  it('an unmeasured network says so and never shows a number', () => {
    for (const row of chips(snap('off', 'two'))) expect(row.metrics).not.toMatch(/\d/);
  });
});

describe('strip', () => {
  it('has four cells and shows no number it did not measure', () => {
    const cells = strip(snap('off'));
    expect(cells).toHaveLength(4);
    for (const c of cells) {
      expect(c.none).toBe(true);
      expect(c.value).toBe('—');
    }
  });

  it('shows rounded figures once connected', () => {
    const [ping, jitter, loss, stability] = strip(snap('ok'));
    expect(ping).toMatchObject({ key: 'ping', label: 'Ping', unit: 'ms', none: false });
    expect(jitter).toMatchObject({ key: 'jitter', unit: 'ms', none: false });
    expect(loss).toMatchObject({ value: '0.0', unit: '%', label: 'Loss' });
    expect(stability?.value).toBe('0 poor spells');
  });

  it('ping is the round trip through the tunnel when the stream has a reading, and says so', () => {
    const s = snap('ok');
    const stream = { lossPermille: 0, rttMs: 8.4, jitterMs: 1.26, samples: 30, poorSpells: 0, poorNow: false };
    const [ping, jitter] = strip({ ...s, stats: { ...s.stats, connected: true, stream } as typeof s.stats });
    expect(ping).toMatchObject({ value: '8.4', unit: 'ms', raw: 8.4, context: 'round trip through the tunnel' });
    expect(jitter).toMatchObject({ value: '1.3', unit: 'ms', context: 'through the tunnel' });
    // At ten and above it is whole milliseconds.
    const slow = { ...stream, rttMs: 42.6 };
    expect(strip({ ...s, stats: { ...s.stats, connected: true, stream: slow } as typeof s.stats })[0]).toMatchObject({ value: '43' });
  });

  it('ping falls back to the network probe, and says it is not through the tunnel', () => {
    const s = snap('ok');
    const [ping] = strip({ ...s, stats: { ...s.stats, connected: true, stream: null } as typeof s.stats });
    expect(ping?.value).toBe('43');
    expect(ping?.context).toContain('not through the tunnel');
    expect(ping?.raw).toBe(43);
  });

  it('a stream with no samples yet is not a reading', () => {
    const s = snap('ok');
    const stream = { lossPermille: 0, rttMs: 0, jitterMs: 0, samples: 0, poorSpells: 0, poorNow: false };
    const [ping] = strip({ ...s, stats: { ...s.stats, connected: true, stream } as typeof s.stats });
    expect(ping?.context).toContain('not through the tunnel');
  });

  it('loss and poor spells are the stream sent through the tunnel when there is one (T239), and say so', () => {
    const [, , loss, stability] = strip(snap('warn'));
    expect(loss).toMatchObject({ value: '5.2', unit: '%', label: 'Loss', none: false });
    expect(loss?.context).toBe('through the tunnel, last 60 probes');
    expect(loss?.name).toContain('through the tunnel');
    expect(stability?.value).toBe('1 poor spell');
    expect(stability?.context).toMatch(/^poor right now, /);
    expect(stability?.name).toContain('poor right now');
  });

  it('ten percent and more is shown whole, below that to a tenth', () => {
    const s = snap('warn');
    if (!s.stats.connected || !s.stats.stream) throw new Error('the scene has a stream');
    s.stats.stream.lossPermille = 124;
    expect(strip(s)[2]?.value).toBe('12');
    s.stats.stream.lossPermille = 99;
    expect(strip(s)[2]?.value).toBe('9.9');
    s.stats.stream.lossPermille = 0;
    expect(strip(s)[2]?.value).toBe('0.0');
  });

  it('without a stream reading (an older service, or the first seconds) loss is the network probe’s, and says it is not through the tunnel', () => {
    const s = snap('ok');
    if (!s.stats.connected) throw new Error('connected');
    s.stats.stream = null;
    const [, , loss, stability] = strip(s);
    expect(loss).toMatchObject({ value: '2', unit: '%', label: 'Loss, this network' });
    expect(loss?.context).toBe('not through the tunnel');
    // The spell count is then the network's own.
    s.stats.degradedPeriods = 3;
    expect(strip(s)[3]?.value).toBe('3 poor spells');
    expect(stability?.context).not.toMatch(/poor right now/);
  });

  it('every cell has an accessible name that says what it measured', () => {
    for (const c of strip(snap('warn'))) expect(c.name.length).toBeGreaterThan(c.label.length);
  });
});

describe('formatDuration', () => {
  it('uses seconds, minutes and hours without ambiguity', () => {
    expect(formatDuration(0)).toBe('0 s');
    expect(formatDuration(59)).toBe('59 s');
    expect(formatDuration(60)).toBe('1 m 00 s');
    expect(formatDuration(3600 + 5 * 60)).toBe('1 h 05 m');
  });
});

describe('freshness: the pill shows a number only when updates have stopped', () => {
  const s = snap('ok', 'two', FAILURE_CAUSES[0], 10_000);

  it('says the service is running while readings arrive, with no counter that only ever reads 0 or 1', () => {
    for (const now of [10_000, 11_000, 13_000, 20_000]) {
      expect(freshness(s, now)).toEqual({ live: true, text: 'Service running' });
    }
  });

  it('goes stale and says so instead of pretending', () => {
    const f = freshness(s, 10_000 + 60_000);
    expect(f.live).toBe(false);
    expect(f.text).toBe('No update for 60 s');
  });

  it('waits for the service when it has heard nothing', () => {
    expect(freshness(null, 0)).toEqual({ live: false, text: 'Waiting for the service' });
  });
});
