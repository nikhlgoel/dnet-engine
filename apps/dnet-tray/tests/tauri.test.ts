/**
 * The real bridge, against a stand-in for the Rust side (`mockIPC`): which command each call makes with which
 * arguments, how an answer that is not what the contract says is treated, and how the window catches up on what
 * it missed while it was closed.
 */
import { emit } from '@tauri-apps/api/event';
import { clearMocks, mockIPC } from '@tauri-apps/api/mocks';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Bridge } from '../src/lib/bridge';
import { createTauriBridge } from '../src/lib/tauri';
import type { ActivityItem, Snapshot } from '../src/lib/model';
import { rawSnapshot } from '../src/lib/mock';
import { brutalWarning } from '../src/lib/messages';

type Handler = (command: string, args: Record<string, unknown>) => unknown;

interface Calls {
  list: Array<[string, Record<string, unknown>]>;
}

/** Install a Rust side that answers from `handler`, and remember what it was asked. */
function rust(handler: Handler): Calls {
  const calls: Calls = { list: [] };
  mockIPC(
    (command, payload) => {
      if (command.startsWith('plugin:event|')) return undefined;
      const args = (payload ?? {}) as Record<string, unknown>;
      calls.list.push([command, args]);
      return handler(command, args);
    },
    { shouldMockEvents: true },
  );
  return calls;
}

const answers: Record<string, unknown> = {
  capabilities: { provisioning: false, updates: true },
  snapshot: rawSnapshot({ state: 'ok', networks: 'two', cause: 'NoEndpointReachable' }, 1),
  activity_backlog: [],
};

async function bridge(handler: Handler = (c) => answers[c]): Promise<{ b: Bridge; calls: Calls }> {
  const calls = rust(handler);
  return { b: await createTauriBridge(), calls };
}

afterEach(() => {
  clearMocks();
});

describe('capabilities', () => {
  it('are asked once, up front', async () => {
    const { b, calls } = await bridge();
    expect(b.capabilities).toEqual({ provisioning: false, updates: true });
    expect(calls.list.filter(([c]) => c === 'capabilities')).toHaveLength(1);
  });

  it('are the least when the Rust side does not answer', async () => {
    const { b } = await bridge(() => {
      throw new Error('gone');
    });
    expect(b.capabilities).toEqual({ provisioning: false, updates: false });
  });

  it('read only what is plainly true', async () => {
    const { b } = await bridge(() => ({ provisioning: 'yes', updates: 1 }));
    expect(b.capabilities).toEqual({ provisioning: false, updates: false });
  });
});

describe('commands', () => {
  it('stabilize sends the switch and the consent, and never a consent that was not given', async () => {
    const { b, calls } = await bridge(() => ({ ok: true }));
    await b.stabilize(true);
    await b.stabilize(true, { acknowledgeTier2: true });
    await b.stabilize(false);
    expect(calls.list.filter(([c]) => c === 'stabilize').map(([, a]) => a)).toEqual([
      { on: true, acknowledgeTier2: false },
      { on: true, acknowledgeTier2: true },
      { on: false, acknowledgeTier2: false },
    ]);
  });

  it('a refusal keeps the service’s reason and its code', async () => {
    const { b } = await bridge(() => ({ ok: false, reason: 'a method that drops connections needs your consent', code: 'TierConsentRequired' }));
    expect(await b.stabilize(true)).toEqual({ ok: false, reason: 'a method that drops connections needs your consent', code: 'TierConsentRequired' });
  });

  it('a change held for approval keeps its own code, so the window does not show it as a refusal', async () => {
    const { b } = await bridge(() => ({ ok: false, reason: 'Adding the server "home" waits for approval (change c1)', code: 'ApprovalRequired' }));
    expect(await b.stabilize(true)).toEqual({ ok: false, reason: 'Adding the server "home" waits for approval (change c1)', code: 'ApprovalRequired' });
  });

  it('a code it does not know is dropped, and the reason stays', async () => {
    const { b } = await bridge(() => ({ ok: false, reason: 'because', code: 'Mystery' }));
    expect(await b.stabilize(true)).toEqual({ ok: false, reason: 'because' });
  });

  it('an answer that is not an outcome is a refusal, never a success', async () => {
    for (const odd of [null, 'ok', 7, {}, { ok: 'true' }, { ok: false }, { ok: false, reason: 5 }]) {
      const { b } = await bridge(() => odd);
      const out = await b.stabilize(true);
      expect(out.ok, JSON.stringify(odd)).toBe(false);
    }
  });

  it('a command that fails outright is the service being unavailable, in its own words when it gave some', async () => {
    const { b } = await bridge((c) => {
      if (c === 'capabilities') return answers.capabilities;
      throw 'the control pipe could not be opened';
    });
    expect(await b.stabilize(true)).toEqual({ ok: false, reason: 'the control pipe could not be opened', code: 'ServiceBusy' });
    const { b: b2 } = await bridge((c) => {
      if (c === 'capabilities') return answers.capabilities;
      throw new Error('not a string');
    });
    expect(await b2.stabilize(true)).toEqual({ ok: false, reason: 'The background service did not answer.', code: 'ServiceBusy' });
  });

  it('adding an endpoint sends the file’s text once and gets back only an id', async () => {
    const { b, calls } = await bridge((c) => (c === 'add_endpoint' ? { ok: true, id: 'abc' } : answers[c]));
    const out = await b.addEndpoint({ label: 'home', host: '203.0.113.9', credentials: '{"secret":"x"}' });
    expect(out).toEqual({ ok: true, id: 'abc' });
    expect(calls.list.find(([c]) => c === 'add_endpoint')?.[1]).toEqual({ label: 'home', host: '203.0.113.9', credentials: '{"secret":"x"}' });
    expect(JSON.stringify(out)).not.toContain('secret');
  });

  it('removing and switching name the endpoint by id', async () => {
    const { b, calls } = await bridge((c) => (c === 'remove_endpoint' || c === 'set_endpoint_enabled' ? { ok: true } : answers[c]));
    await b.removeEndpoint('e1');
    await b.setEndpointEnabled('e1', false);
    expect(calls.list.filter(([c]) => c.endsWith('endpoint') || c === 'set_endpoint_enabled').map(([c, a]) => [c, a])).toEqual([
      ['remove_endpoint', { id: 'e1' }],
      ['set_endpoint_enabled', { id: 'e1', enabled: false }],
    ]);
  });

  it('opting out of the encrypted-name block carries the consequence, and only the service’s', async () => {
    const { b } = await bridge((c) => (c === 'set_encrypted_dns' ? { ok: true, consequence: 'Rules for sites will not apply.' } : answers[c]));
    expect(await b.setEncryptedDns(false)).toEqual({ ok: true, consequence: 'Rules for sites will not apply.' });
  });

  it('the kill switch is read strictly, and a state that is not one is refused rather than guessed at', async () => {
    const { b } = await bridge((c) => (c === 'get_guard' ? { supported: true, killSwitch: true, guardIn: null } : answers[c]));
    expect(await b.guard()).toEqual({ supported: true, killSwitch: true, guardIn: null });
    for (const odd of [null, {}, { supported: true }, { supported: true, killSwitch: 'yes', guardIn: false }, { supported: true, killSwitch: true, guardIn: 'no' }, { supported: false, killSwitch: true, guardIn: false }]) {
      const { b: bad } = await bridge((c) => (c === 'get_guard' ? odd : answers[c]));
      await expect(bad.guard(), JSON.stringify(odd)).rejects.toThrow();
    }
  });

  it('turning the kill switch on or off, and releasing the guard, carry the service’s own sentence', async () => {
    const { b, calls } = await bridge((c) => {
      if (c === 'set_kill_switch') return { ok: true, effect: 'The guard goes in at the next connection.', saved: true };
      if (c === 'release_guard') return { ok: true, effect: 'The guard is out.' };
      return answers[c];
    });
    expect(await b.setKillSwitch(true)).toEqual({ ok: true, effect: 'The guard goes in at the next connection.', saved: true });
    expect(calls.list.find(([c]) => c === 'set_kill_switch')?.[1]).toEqual({ enabled: true });
    expect(await b.releaseGuard()).toEqual({ ok: true, effect: 'The guard is out.' });
    // An answer that says ok but not what happened is not reported as done.
    const { b: vague } = await bridge((c) => (c === 'set_kill_switch' || c === 'release_guard' ? { ok: true } : answers[c]));
    expect((await vague.setKillSwitch(true)).ok).toBe(false);
    expect((await vague.releaseGuard()).ok).toBe(false);
  });

  it('a check for updates says which network it uses, and defaults to the safer reading', async () => {
    const { b } = await bridge((c) => (c === 'check_updates' ? { ok: true, route: 'physical' } : answers[c]));
    expect(await b.checkUpdates()).toEqual({ ok: true, route: 'physical' });
    const { b: b2 } = await bridge((c) => (c === 'check_updates' ? { ok: true, route: 'elsewhere' } : answers[c]));
    expect(await b2.checkUpdates()).toEqual({ ok: true, route: 'tunnel' });
  });

  it('the lists are parsed by the window’s own parsers, which refuse what is not a list', async () => {
    const { b } = await bridge((c) => {
      if (c === 'list_endpoints') return { endpoints: [{ id: 'e1', label: 'a', address: 'x:1', enabled: true, health: 'Healthy' }] };
      if (c === 'list_rules') return { rules: [], encryptedDns: { block: true, needsDisclosure: false } };
      return answers[c];
    });
    expect((await b.endpoints()).map((e) => e.label)).toEqual(['a']);
    expect((await b.rules()).encryptedDns.block).toBe(true);

    const { b: bad } = await bridge((c) => (c === 'list_endpoints' ? { endpoints: 'many' } : answers[c]));
    await expect(bad.endpoints()).rejects.toThrow();
  });
});

describe('subscribe', () => {
  const tick = (): Promise<void> => new Promise((r) => setTimeout(r, 10));

  it('shows the state right now, then each change', async () => {
    const { b } = await bridge();
    const seen: Snapshot[] = [];
    const stop = b.subscribe((s) => seen.push(s), () => undefined);
    await vi.waitFor(() => expect(seen).toHaveLength(1));
    expect(seen[0]?.status).toBe('Connected');

    await emit('dnet:snapshot', rawSnapshot({ state: 'off', networks: 'one', cause: 'NoEndpointReachable' }, 1));
    await vi.waitFor(() => expect(seen).toHaveLength(2));
    expect(seen[1]?.status).toBe('Disconnected');
    stop();
  });

  it('drops a snapshot it cannot believe and keeps going', async () => {
    const { b } = await bridge();
    const seen: Snapshot[] = [];
    const stop = b.subscribe((s) => seen.push(s), () => undefined);
    await vi.waitFor(() => expect(seen).toHaveLength(1));
    await emit('dnet:snapshot', { status: 'Connected' });
    await tick();
    expect(seen).toHaveLength(1);
    await emit('dnet:snapshot', rawSnapshot({ state: 'warn', networks: 'two', cause: 'NoEndpointReachable' }, 1));
    await vi.waitFor(() => expect(seen).toHaveLength(2));
    stop();
  });

  it('catches up on what happened while the window was closed, oldest first', async () => {
    const { b } = await bridge((c) =>
      c === 'activity_backlog'
        ? [
            { seq: 1, event: 'ProbeStarted', because: 'first' },
            { seq: 2, event: 'ProfileSelected', because: 'second' },
          ]
        : answers[c],
    );
    const seen: ActivityItem[] = [];
    const stop = b.subscribe(() => undefined, (a) => seen.push(a));
    await vi.waitFor(() => expect(seen).toHaveLength(2));
    expect(seen.map((a) => a.because)).toEqual(['first', 'second']);
    stop();
  });

  it('reads the list again from the start when the program says it was rebuilt', async () => {
    let backlog = [{ seq: 1, event: 'ProbeStarted', because: 'before the restart' }];
    const { b } = await bridge((c) => (c === 'activity_backlog' ? backlog : answers[c]));
    let seen: ActivityItem[] = [];
    const stop = b.subscribe(
      () => undefined,
      (a) => seen.push(a),
      undefined,
      () => {
        seen = [];
      },
    );
    await vi.waitFor(() => expect(seen).toHaveLength(1));
    backlog = [{ seq: 1, event: 'ProbeStarted', because: 'after the restart' }];
    await emit('dnet:backlog');
    await vi.waitFor(() => expect(seen.map((a) => a.because)).toEqual(['after the restart']));
    stop();
  });

  it('keeps an event that arrives while the rebuilt list is on its way', async () => {
    let answer: Promise<unknown> = Promise.resolve([]);
    const { b } = await bridge((c) => (c === 'activity_backlog' ? answer : answers[c]));
    let seen: ActivityItem[] = [];
    const stop = b.subscribe(
      () => undefined,
      (a) => seen.push(a),
      undefined,
      () => {
        seen = [];
      },
    );
    await tick();
    let release: (value: unknown) => void = () => undefined;
    answer = new Promise((resolve) => {
      release = resolve;
    });
    await emit('dnet:backlog');
    await emit('dnet:activity', { seq: 2, event: 'Degraded', because: 'just now' });
    release([{ seq: 1, event: 'ProbeStarted', because: 'rebuilt' }]);
    await vi.waitFor(() => expect(seen.map((a) => a.because)).toEqual(['rebuilt', 'just now']));
    stop();
  });

  it('does not show an event twice when it arrives while the backlog is on its way', async () => {
    let release: (value: unknown) => void = () => undefined;
    const backlog = new Promise((resolve) => {
      release = resolve;
    });
    const { b } = await bridge((c) => (c === 'activity_backlog' ? backlog : answers[c]));
    const seen: ActivityItem[] = [];
    const stop = b.subscribe(() => undefined, (a) => seen.push(a));

    await tick();
    // Seen live (seq 2 is also in the backlog; seq 3 is not).
    await emit('dnet:activity', { seq: 2, event: 'ProfileSelected', because: 'second' });
    await emit('dnet:activity', { seq: 3, event: 'Degraded', because: 'third' });
    await tick();
    expect(seen).toHaveLength(0);

    release([
      { seq: 1, event: 'ProbeStarted', because: 'first' },
      { seq: 2, event: 'ProfileSelected', because: 'second' },
    ]);
    await vi.waitFor(() => expect(seen).toHaveLength(3));
    expect(seen.map((a) => a.seq)).toEqual([1, 2, 3]);

    // After that, events pass straight through.
    await emit('dnet:activity', { seq: 4, event: 'Recovered', because: 'fourth' });
    await vi.waitFor(() => expect(seen).toHaveLength(4));
    stop();
  });

  it('skips an activity item it cannot read, in the backlog and live', async () => {
    const { b } = await bridge((c) => (c === 'activity_backlog' ? [{ seq: 1, event: 'Fine', because: 'ok' }, { nonsense: true }, 7] : answers[c]));
    const seen: ActivityItem[] = [];
    const stop = b.subscribe(() => undefined, (a) => seen.push(a));
    await vi.waitFor(() => expect(seen).toHaveLength(1));
    await emit('dnet:activity', { event: '' });
    await tick();
    expect(seen).toHaveLength(1);
    stop();
  });

  it('delivers nothing that was still on its way when the window stopped asking', async () => {
    let release: (value: unknown) => void = () => undefined;
    const backlog = new Promise((resolve) => {
      release = resolve;
    });
    const { b } = await bridge((c) => (c === 'activity_backlog' ? backlog : answers[c]));
    const seen: ActivityItem[] = [];
    const stop = b.subscribe(() => undefined, (a) => seen.push(a));
    stop();
    release([{ seq: 1, event: 'Late', because: 'arrived after the window closed' }]);
    await tick();
    expect(seen).toEqual([]);
  });

  it('stops listening when the window stops asking', async () => {
    const { b } = await bridge();
    const seen: Snapshot[] = [];
    const stop = b.subscribe((s) => seen.push(s), () => undefined);
    await vi.waitFor(() => expect(seen).toHaveLength(1));
    stop();
    await emit('dnet:snapshot', rawSnapshot({ state: 'off', networks: 'one', cause: 'NoEndpointReachable' }, 1));
    await tick();
    expect(seen).toHaveLength(1);
  });
});

describe('aggressive speed mode (Brutal, T105)', () => {
  it('reads the methods, and turns the mode on with both figures and the revision of the warning shown', async () => {
    const { b, calls } = await bridge((c) =>
      c === 'list_profiles'
        ? { profiles: [{ id: 'hy2-default', kind: 'Hysteria2', tier: 'Tier2', brutal: false }] }
        : c === 'set_brutal'
          ? { ok: true }
          : answers[c],
    );
    expect(await b.profiles()).toEqual([{ id: 'hy2-default', kind: 'Hysteria2', tier: 'Tier2', brutal: false }]);
    expect(await b.setBrutal('hy2-default', { up: 50, down: 200 })).toEqual({ ok: true });
    expect(await b.setBrutal('hy2-default', null)).toEqual({ ok: true });
    expect(calls.list.filter(([c]) => c === 'set_brutal').map(([, a]) => a)).toEqual([
      { profile: 'hy2-default', up: 50, down: 200, warningRevision: brutalWarning.revision },
      { profile: 'hy2-default', up: null, down: null, warningRevision: brutalWarning.revision },
    ]);
  });

  it('a method list it cannot read is an error, not an empty list', async () => {
    const { b } = await bridge((c) => (c === 'list_profiles' ? { profiles: [{ id: 'x', kind: 'Telepathy', tier: 'Tier2' }] } : answers[c]));
    await expect(b.profiles()).rejects.toBeTruthy();
  });
});

describe('rules (T108)', () => {
  it('adds a rule by what it matches and removes one by id', async () => {
    const { b, calls } = await bridge((c) =>
      c === 'add_rule' ? { ok: true, id: 'r1' } : c === 'remove_rule' ? { ok: true } : answers[c],
    );
    expect(await b.addRule({ kind: 'domain_suffix', value: 'example.com', action: 'bypass' })).toEqual({ ok: true, id: 'r1' });
    expect(await b.removeRule('r1')).toEqual({ ok: true });
    expect(calls.list.filter(([c]) => c.endsWith('_rule')).map(([c, a]) => [c, a])).toEqual([
      ['add_rule', { kind: 'domain_suffix', value: 'example.com', action: 'bypass' }],
      ['remove_rule', { id: 'r1' }],
    ]);
  });
});

describe('changes waiting for approval (T160)', () => {
  it('reads the waiting list, approves and drops by name, and asks for nothing else', async () => {
    const { b, calls } = await bridge((c) =>
      c === 'list_pending'
        ? { pending: [{ id: 'a1b2c3d4', what: 'Adding the server "home"', expiresUnixMs: 601000 }] }
        : c === 'approve_change' || c === 'reject_change'
          ? { ok: true }
          : answers[c],
    );
    expect((await b.pending()).map((p) => [p.id, p.what])).toEqual([['a1b2c3d4', 'Adding the server "home"']]);
    expect(await b.approveChange('a1b2c3d4')).toEqual({ ok: true });
    expect(await b.rejectChange('a1b2c3d4')).toEqual({ ok: true });
    expect(calls.list.filter(([c]) => c.endsWith('_pending') || c.endsWith('_change'))).toEqual([
      ['list_pending', {}],
      ['approve_change', { id: 'a1b2c3d4' }],
      ['reject_change', { id: 'a1b2c3d4' }],
    ]);
  });

  it('refuses a waiting list that is not a list', async () => {
    const { b } = await bridge((c) => (c === 'list_pending' ? { pending: 'some' } : answers[c]));
    await expect(b.pending()).rejects.toThrow();
  });

  it('shows a refused approval with the reason it was given', async () => {
    const { b } = await bridge((c) =>
      c === 'approve_change' ? { ok: false, reason: 'Not approved. Nothing was changed.', code: 'Refused' } : answers[c],
    );
    expect(await b.approveChange('a1')).toEqual({ ok: false, reason: 'Not approved. Nothing was changed.', code: 'Refused' });
  });
});

describe('a friend’s device (T188)', () => {
  const KEY = 'BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=';
  const REQUEST = `DNET-DEVICE-REQUEST {"version":1,"name":"Ravi","public_key":"${KEY}"}`;

  it('asks each command with exactly its own arguments and reads each answer', async () => {
    const { b, calls } = await bridge((c) => {
      if (c === 'request_join') return { ok: true, name: 'Ravi', text: REQUEST, validForMinutes: 360 };
      if (c === 'accept_invite') return { ok: true, id: 'e2' };
      if (c === 'prepare_device') return { ok: true, name: 'Ravi', script: '#!/bin/sh\n', validForMinutes: 360 };
      if (c === 'finish_device') return { ok: true, name: 'Ravi', address: '10.9.0.3', invite: 'DNET-INVITE-1:abc-_1' };
      return answers[c];
    });
    expect(await b.requestJoin('Ravi')).toEqual({ ok: true, request: { name: 'Ravi', text: REQUEST, validForMinutes: 360 } });
    expect(await b.acceptInvite('DNET-INVITE-1:abc', 'Mine')).toEqual({ ok: true, id: 'e2' });
    expect(await b.acceptInvite('DNET-INVITE-1:abc')).toEqual({ ok: true, id: 'e2' });
    expect(await b.prepareDevice('e1', REQUEST)).toEqual({
      ok: true,
      prepared: { name: 'Ravi', script: '#!/bin/sh\n', validForMinutes: 360 },
    });
    expect(await b.finishDevice('e1', REQUEST, 'DNET-DEVICE-REPORT {}')).toEqual({
      ok: true,
      invited: { name: 'Ravi', address: '10.9.0.3', invite: 'DNET-INVITE-1:abc-_1' },
    });
    expect(calls.list.filter(([c]) => /join|invite|device/.test(c))).toEqual([
      ['request_join', { name: 'Ravi' }],
      ['accept_invite', { invite: 'DNET-INVITE-1:abc', label: 'Mine' }],
      ['accept_invite', { invite: 'DNET-INVITE-1:abc', label: null }],
      ['prepare_device', { endpoint: 'e1', text: REQUEST }],
      ['finish_device', { endpoint: 'e1', text: REQUEST, report: 'DNET-DEVICE-REPORT {}' }],
    ]);
  });

  it('refuses an answer that is not what the contract says, and shows none of it', async () => {
    const wrong: Array<[string, Record<string, unknown>]> = [
      ['request_join', { ok: true, name: 'Ravi', text: 'nope', validForMinutes: 1 }],
      ['request_join', { ok: true, name: "Rav'i", text: REQUEST, validForMinutes: 1 }],
      ['request_join', { ok: true, name: 'Ravi', text: REQUEST }],
      ['prepare_device', { ok: true, name: 'Ravi', script: '', validForMinutes: 1 }],
      ['prepare_device', { ok: true, name: 'Ravi', script: 'x'.repeat(70000), validForMinutes: 1 }],
      ['finish_device', { ok: true, name: 'Ravi', address: 'x', invite: 'DNET-INVITE-1:abc' }],
      ['finish_device', { ok: true, name: 'Ravi', address: '10.9.0.3', invite: 'DNET-INVITE-1:a b' }],
      ['finish_device', { ok: true, name: 'Ravi', address: '10.9.0.3', invite: 'hello' }],
    ];
    for (const [command, reply] of wrong) {
      const { b } = await bridge((c) => (c === command ? reply : answers[c]));
      const out =
        command === 'request_join'
          ? await b.requestJoin('Ravi')
          : command === 'prepare_device'
            ? await b.prepareDevice('e1', REQUEST)
            : await b.finishDevice('e1', REQUEST, 'r');
      expect(out.ok, `${command} ${JSON.stringify(reply)}`).toBe(false);
      expect(JSON.stringify(out)).not.toMatch(/DNET-INVITE|DNET-DEVICE-REQUEST|#!\/bin\/sh/);
      clearMocks();
    }
  });

  it('passes a refusal through with the service’s reason and code', async () => {
    const refusal = { ok: false, reason: 'Not now.', code: 'ApprovalRequired' };
    const { b } = await bridge((c) => (c === 'accept_invite' || c === 'finish_device' ? refusal : answers[c]));
    expect(await b.acceptInvite('DNET-INVITE-1:abc')).toEqual(refusal);
    expect(await b.finishDevice('e1', REQUEST, 'r')).toEqual(refusal);
  });
});
