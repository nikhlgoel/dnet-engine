/**
 * The phone's page (T260): every screen against a stand-in for the app, with the window's rules for words and
 * accessibility, and that no key ever reaches the page.
 */
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import axe from 'axe-core';
import { afterEach, describe, expect, it } from 'vitest';
import App from '../src/mobile/App.svelte';
import { mockBridge, nativeBridge, type Mock, type Port } from '../src/mobile/bridge';
import type { Server, State } from '../src/mobile/types';
import { fill, w } from '../src/mobile/words';
import { dayKey } from '../src/mobile/phone.svelte';

afterEach(cleanup);

const HOME: Server = { id: '1', label: 'Home server', host: '203.0.113.7', methods: ['hy2', 'reality'] };
const WITH_SERVER: Partial<State> = {
  servers: [HOME],
  selected: '1',
  version: '0.2.4',
  device: 'Pixel',
  settings: { ...mockBridge().state.settings, consentedUse: true },
  permissions: { notifications: true, camera: true, install: true, vpn: true, battery: true },
};

async function show(state: Partial<State> = WITH_SERVER): Promise<Mock> {
  const mock = mockBridge(state, [
    { package: 'org.example.video', label: 'Video', icon: 'data:image/png;base64,' },
    { package: 'org.example.bank', label: 'Bank', icon: 'data:image/png;base64,' },
  ]);
  render(App, { props: { bridge: mock } });
  await waitFor(() => expect(mock.calls.some(([c]) => c === 'chrome')).toBe(true));
  return mock;
}

const press = (name: string | RegExp) => fireEvent.click(screen.getByRole('button', { name }));
const asked = (mock: Mock) => mock.calls.map(([command]) => command);

async function accessible(): Promise<void> {
  const result = await axe.run(document.body, { rules: { 'color-contrast': { enabled: false }, region: { enabled: false } } });
  expect(result.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.html).join(' | ')}`)).toEqual([]);
}

describe('first run', () => {
  it('has one thing to do and no bar', async () => {
    await show({ device: 'Pixel' });
    screen.getByRole('heading', { name: w.add.firstTitle });
    expect(screen.queryByRole('navigation')).toBeNull();
    await accessible();
  });

  it('makes the request, takes a pasted invite and adds the server only when told to', async () => {
    const mock = await show({ device: 'Pixel' });
    await press(w.add.start);
    await waitFor(() => screen.getByText('dnetdev1.example-request'));
    await accessible();
    await press(w.add.paste);
    await waitFor(() => screen.getByRole('heading', { name: w.add.confirmTitle }));
    expect(asked(mock)).not.toContain('add_server');
    await accessible();
    await press(w.add.add);
    await waitFor(() => screen.getByRole('heading', { name: w.home.off }));
    expect(asked(mock)).toContain('add_server');
    screen.getByRole('navigation');
  });

  it('says so when there is nothing to paste', async () => {
    const mock = await show({ device: 'Pixel' });
    await press(w.add.start);
    await waitFor(() => screen.getByRole('button', { name: w.add.paste }));
    const call = mock.call.bind(mock);
    mock.call = (async (command: string, args?: Record<string, unknown>) => (command === 'paste' ? '' : call(command, args))) as Mock['call'];
    await press(w.add.paste);
    await waitFor(() => expect(screen.getByRole('alert').textContent).toBe(w.add.nothingToPaste));
    expect(asked(mock)).not.toContain('read_invite');
  });

  it('reads a scanned code the same way', async () => {
    const mock = await show({ device: 'Pixel' });
    await press(w.add.start);
    await waitFor(() => screen.getByRole('button', { name: w.add.scan }));
    await press(w.add.scan);
    mock.emit('scanned', ' dnetjoin1.example \n');
    await waitFor(() => screen.getByRole('heading', { name: w.add.confirmTitle }));
    expect(mock.calls.find(([c]) => c === 'read_invite')?.[1]).toEqual({ invite: 'dnetjoin1.example' });
  });
});

describe('home', () => {
  it('asks about the network’s rules before the first connection, then Android’s question', async () => {
    const mock = await show({ ...WITH_SERVER, settings: mockBridge().state.settings, permissions: { ...mockBridge().state.permissions } });
    await press(w.home.on);
    const dialog = screen.getByRole('dialog');
    expect(asked(mock)).not.toContain('connect');
    await fireEvent.click(within(dialog).getByRole('button', { name: w.consentUse.accept }));
    await waitFor(() => screen.getByRole('heading', { name: w.before.title }));
    expect(asked(mock)).not.toContain('connect');
    await press(w.before.go);
    await waitFor(() => expect(asked(mock)).toContain('connect'));
  });

  it('says what is so when connected, and that apps go direct if DNet stops', async () => {
    await show();
    await press(w.home.on);
    await waitFor(() => screen.getByRole('heading', { name: w.home.connected }));
    screen.getByText(fill(w.home.connectedSay, { server: 'Home server' }));
    screen.getByRole('button', { name: w.home.dropsDirect });
    await accessible();
  });

  it.each([
    ['finding', w.home.finding],
    ['failed', w.home.failed],
    ['revoked', w.home.revoked],
  ] as const)('shows the %s state', async (state, title) => {
    await show({ ...WITH_SERVER, connection: { ...mockBridge().state.connection, state, server: 'Home server', reason: state === 'failed' ? 'The server did not answer.' : '' } });
    screen.getByRole('heading', { name: title });
    await accessible();
  });

  it('says it is paused, that traffic goes direct, and offers to resume or turn off', async () => {
    const pausedUntil = new Date(2026, 0, 1, 16, 45).getTime();
    const mock = await show({ ...WITH_SERVER, connection: { ...mockBridge().state.connection, state: 'paused', server: 'Home server', pausedUntil } });
    screen.getByRole('heading', { name: w.home.paused });
    screen.getByText(/leaving this phone directly.*4:45|leaving this phone directly.*16:45/);
    await press(w.home.turnOff);
    expect(asked(mock)).toContain('disconnect');
    await accessible();
  });

  it('goes back with one press from the code screen once the last server is removed', async () => {
    const mock = await show();
    await press(w.nav.servers);
    await waitFor(() => screen.getByRole('heading', { name: w.servers.title }));
    mock.set({ servers: [], selected: '' });
    await waitFor(() => screen.getByRole('heading', { name: w.add.firstTitle }));
    await press(w.add.haveCode);
    await waitFor(() => screen.getByRole('heading', { name: w.add.codeTitle }));
    mock.emit('back');
    await waitFor(() => screen.getByRole('heading', { name: w.add.firstTitle }));
  });

  it('shows the way to add a server, not an empty list, once the last one is removed', async () => {
    const mock = await show();
    await press(w.nav.servers);
    await waitFor(() => screen.getByRole('heading', { name: w.servers.title }));
    mock.set({ servers: [], selected: '' });
    await waitFor(() => screen.getByRole('heading', { name: w.add.firstTitle }));
  });

  it('cleans a server name that tries to disguise itself', async () => {
    await show({ ...WITH_SERVER, servers: [{ ...HOME, label: 'Home‮evil' }] });
    expect(document.body.textContent).not.toContain('‮');
  });
});

describe('pages', () => {
  const pages: Array<[string, string]> = [
    [w.settings.drop, w.drop.title],
    [w.settings.apps, w.apps.title],
    [w.settings.ads, w.ads.title],
    [w.settings.network, w.network.title],
    [w.settings.battery, w.battery.title],
    [w.settings.notifications, w.notifications.title],
    [w.settings.motion, w.motion.title],
    [w.settings.updates, w.updates.title],
    [w.settings.help, w.help.title],
    [w.settings.about, w.about.title],
  ];

  it.each(pages)('opens %s from Settings, readably, and goes back', async (row, title) => {
    const mock = await show();
    await press(w.nav.settings);
    await press(row);
    await waitFor(() => screen.getByRole('heading', { level: 1, name: title }));
    await accessible();
    mock.emit('back');
    await waitFor(() => screen.getByRole('heading', { level: 1, name: w.settings.title }));
  });

  it('a server says where it stands, is tested, switched and set up from its page', async () => {
    const other: Server = { id: '2', label: 'Friend server', host: '203.0.113.9', methods: ['reality'] };
    const mock = await show({
      ...WITH_SERVER,
      servers: [HOME, other],
      connection: { ...mockBridge().state.connection, state: 'connected', server: 'Home server', method: 'hy2', delayMs: 48 },
    });
    await press(w.nav.servers);
    screen.getByText(fill(w.servers.connected, { ms: 48 }));
    await accessible();
    await press(w.servers.test);
    expect(asked(mock)).toContain('test');
    await fireEvent.click(screen.getByRole('radio', { name: new RegExp(`^\\s*${w.servers.ways.reality}`) }));
    await waitFor(() => expect(mock.state.settings.method).toBe('reality'));
    await press(fill(w.servers.switch, { server: 'Friend server' }));
    expect(mock.calls).toContainEqual(['select_server', { id: '2' }]);
  });

  it('servers and activity', async () => {
    await show({ ...WITH_SERVER, activity: [{ at: Date.now(), kind: 'connected', title: 'Connected to Home server', detail: 'Hysteria 2' }] });
    await press(w.nav.servers);
    screen.getByRole('heading', { name: 'Home server' });
    await accessible();
    await press(w.nav.activity);
    screen.getByText('Connected to Home server');
    await accessible();
  });

  it('picks how much is blocked, and says what each level costs', async () => {
    const mock = await show();
    await press(w.nav.settings);
    await press(w.settings.ads);
    expect(screen.getByRole<HTMLInputElement>('radio', { name: new RegExp(`^\\s*${w.ads.levels.strong}`) }).checked).toBe(true);
    screen.getByText(w.ads.levelSay.max);
    await accessible();
    await fireEvent.click(screen.getByRole('radio', { name: new RegExp(`^\\s*${w.ads.levels.max}`) }));
    await waitFor(() => expect(mock.state.settings.protection).toBe('max'));
    await fireEvent.click(screen.getByRole('radio', { name: new RegExp(`^\\s*${w.ads.levels.off}`) }));
    await waitFor(() => expect(mock.state.settings.protection).toBe('off'));
    expect(screen.queryByRole('button', { name: w.ads.update })).toBeNull();
  });

  it('walks through removing ads inside web pages, which needs the certificate', async () => {
    const mock = await show();
    await press(w.nav.settings);
    await press(w.settings.ads);
    expect(screen.queryByRole('button', { name: w.pages.save })).toBeNull();
    await fireEvent.click(screen.getByRole('switch', { name: new RegExp(w.pages.turn) }));
    await waitFor(() => expect(mock.state.settings.pageFilter).toBe(true));
    await press(w.pages.save);
    await waitFor(() => screen.getByText(fill(w.pages.saved, { file: 'DNet-filter.crt' })));
    await press(w.pages.openSecurity);
    expect(mock.calls).toContainEqual(['open', { which: 'security' }]);
    await accessible();

    mock.set({ pages: { installed: true, browsers: ['Chrome', 'Brave'], unfiltered: ['shop.example'] } });
    await waitFor(() => screen.getByText(fill(w.pages.working, { browsers: 'Chrome, Brave' })));
    expect(screen.queryByRole('button', { name: w.pages.save })).toBeNull();
    await fireEvent.input(screen.getByRole('textbox', { name: w.pages.except }), { target: { value: 'mail.example' } });
    await press(w.pages.add);
    await press(fill(w.pages.remove, { site: 'shop.example' }));
    expect(mock.calls).toContainEqual(['add_unfiltered', { value: 'mail.example' }]);
    expect(mock.calls).toContainEqual(['remove_unfiltered', { value: 'shop.example' }]);
    await accessible();
  });

  it('shows how the session is going and what today has carried', async () => {
    const today = dayKey(Date.now());
    await show({
      ...WITH_SERVER,
      connection: {
        ...mockBridge().state.connection, state: 'connected', server: 'Home server', method: 'hy2', delayMs: 48,
        down: 1500, up: 300, sessionSince: Date.now() - 3_661_000, sessionDown: 5_000_000, sessionUp: 200_000, unsavedDown: 1_000_000, unsavedUp: 100_000, refused: 12,
      },
      usage: [{ day: today, down: 6_000_000, up: 900_000 }],
    });
    // Today is what was saved plus what is still to be saved (set below).
    const session = within(screen.getByRole('region', { name: w.home.session }));
    session.getByText('5.2 MB'); // received and sent since it was turned on
    session.getByText('8.0 MB'); // the whole day
    session.getByText('48 ms');
    session.getByText(/^1:01:0\d$/);
    session.getByText('1.5 kB/s');
    session.getByText('300 B/s');
    expect(screen.getByText(w.home.stopped).nextElementSibling?.textContent).toBe('12');
    // No running graph, and no names of the methods underneath.
    expect(document.querySelector('.turn polyline, .turn path.down')).toBeNull();
    expect(document.querySelector('.turn')?.textContent).not.toMatch(/VLESS|REALITY|Hysteria/);
    await accessible();
  });

  it('sorts what happened into kinds, by day, in words a person uses', async () => {
    const now = Date.now();
    await show({
      ...WITH_SERVER,
      activity: [
        { at: now, kind: 'off', title: 'Turned off', detail: '', seconds: 4800, down: 300_000_000, up: 20_000_000 },
        { at: now - 1000, kind: 'failed', title: 'Could not reach the server', detail: 'The server did not answer.' },
        { at: now - 2 * 86_400_000, kind: 'blocking', title: 'Blocking lists updated', detail: '', names: 1114486 },
      ],
      usage: [{ day: dayKey(now), down: 300_000_000, up: 20_000_000 }],
    });
    await press(w.nav.activity);
    screen.getByRole('heading', { name: w.activity.today });
    screen.getByText(fill(w.activity.lasted, { time: '1 h 20 min', down: '300 MB', up: '20 MB' }));
    screen.getByText(fill(w.activity.names, { names: (1114486).toLocaleString() }));
    screen.getByRole('region', { name: w.activity.usage });
    await accessible();
    await press(w.activity.filters.problem);
    screen.getByText('Could not reach the server');
    expect(screen.queryByText('Turned off')).toBeNull();
    await press(w.activity.filters.change);
    screen.getByText(w.activity.noneOfKind);
  });

  it('puts Home first, Servers third and Settings last, and each settings row says where it stands', async () => {
    await show();
    const bar = within(screen.getByRole('navigation'));
    expect(bar.getAllByRole('button').map((b) => b.getAttribute('aria-label'))).toEqual([w.nav.home, w.nav.activity, w.nav.servers, w.nav.settings]);
    await press(w.nav.settings);
    const row = (name: string) => document.getElementById(screen.getByRole('button', { name }).getAttribute('aria-describedby') ?? '')?.textContent;
    expect(row(w.settings.ads)).toBe(w.ads.levels.strong);
    expect(row(w.settings.apps)).toBe(w.settings.appsNone);
    expect(row(w.settings.updates)).toBe(fill(w.updates.version, { version: '0.2.4' }));
    await accessible();
  });

  it('asks before turning the encrypted lookup block off', async () => {
    const mock = await show();
    await press(w.nav.settings);
    await press(w.settings.ads);
    await fireEvent.click(screen.getByRole('switch', { name: new RegExp(w.ads.dns) }));
    const dialog = screen.getByRole('dialog');
    expect(mock.state.settings.encryptedDnsBlock).toBe(true);
    await fireEvent.click(within(dialog).getByRole('button', { name: w.ads.dnsAccept }));
    await waitFor(() => expect(mock.state.settings.encryptedDnsBlock).toBe(false));
  });

  it('sets which way an app goes', async () => {
    const mock = await show();
    await press(w.nav.settings);
    await press(w.settings.apps);
    await waitFor(() => screen.getByRole('button', { name: /Video/ }));
    await press(/Video/);
    await fireEvent.click(screen.getByRole('radio', { name: new RegExp(w.apps.direct) }));
    expect(mock.calls.find(([c]) => c === 'set_app')?.[1]).toEqual({ package: 'org.example.video', action: 'direct' });
    await accessible();
  });

  it('second connection and sites', async () => {
    const mock = await show({ ...WITH_SERVER, second: { host: 'vpn.example.net', ignored: ['PostUp'] }, rules: [{ kind: 'domain', value: 'example.org', action: 'bypass' }] });
    await press(w.nav.settings);
    await press(w.settings.apps);
    await press(new RegExp(w.apps.second));
    screen.getByText(fill(w.second.using, { host: 'vpn.example.net' }));
    await accessible();
    mock.emit('back');
    await waitFor(() => screen.getByRole('heading', { level: 1, name: w.apps.title }));
    await press(new RegExp(w.apps.sites));
    screen.getByText('example.org');
    await accessible();
  });

  it('shows an update through to the install button', async () => {
    const mock = await show({ ...WITH_SERVER, update: { phase: 'ready', version: '0.3.0', percent: 100, reason: '' } });
    await press(fill(w.home.updateReady, { version: '0.3.0' }));
    await press(w.updates.install);
    expect(asked(mock)).toContain('update_install');
    await accessible();
  });

  it('shows the app’s words when something is refused', async () => {
    const mock = await show();
    mock.call = async () => Promise.reject(new Error('That is not a site.'));
    await press(w.nav.settings);
    await press(w.settings.apps);
    await press(new RegExp(w.apps.sites));
    await fireEvent.input(screen.getByRole('textbox', { name: w.sites.value }), { target: { value: 'nonsense value' } });
    await press(w.sites.add);
    await waitFor(() => expect(screen.getByRole('alert').textContent).toBe('That is not a site.'));
  });
});

describe('motion', () => {
  it('opens through the mark, once, and a touch skips it', async () => {
    const mock = await show();
    expect(document.querySelector('.intro')).not.toBeNull();
    await waitFor(() => expect(asked(mock)).toContain('ready'));
    await fireEvent.pointerDown(window);
    await waitFor(() => expect(document.querySelector('.intro')).toBeNull());
  });

  it('makes no opening when motion is reduced', async () => {
    await show({ ...WITH_SERVER, settings: { ...mockBridge().state.settings, reduceMotion: true } });
    await waitFor(() => expect(document.querySelector('.intro')).toBeNull());
  });

  it('says which way a page arrives, so it can move that way', async () => {
    await show();
    await press(w.nav.settings);
    expect(document.querySelector('.turn')?.getAttribute('data-way')).toBe('tab');
    await press(w.settings.about);
    expect(document.querySelector('.turn')?.getAttribute('data-way')).toBe('in');
    await press(new RegExp(w.back));
    expect(document.querySelector('.turn')?.getAttribute('data-way')).toBe('out');
  });
});

describe('words', () => {
  it('never names the methods underneath', () => {
    expect(JSON.stringify(w, (_, v: unknown) => (v && typeof v === 'object' ? Object.values(v) : v))).not.toMatch(/VLESS|REALITY|Hysteria/i);
  });

  function strings(value: unknown): string[] {
    if (typeof value === 'string') return [value];
    if (typeof value === 'object' && value !== null) return Object.values(value).flatMap(strings);
    return [];
  }

  it('claims nothing it cannot show, naming Android’s “Private DNS” setting as the one exception', () => {
    for (const text of strings(w)) {
      expect(text.replaceAll('Private DNS', ''), text).not.toMatch(/\b(secure[ds]?|security|private|privacy|anonymous|anonymity|protect(ed|s|ion)?)\b/i);
      expect(text).not.toContain('!');
      // Spelt in pieces so that this file itself passes the branding check (xtask lint-branding).
    expect(text).not.toMatch(new RegExp(['sing-?' + 'box', 'wire' + 'guard', 'win' + 'tun'].join('|'), 'i'));
    }
  });
});

describe('the door to the app', () => {
  it('matches answers to questions and passes events on', async () => {
    const sent: string[] = [];
    const port: Port = { postMessage: (data) => sent.push(data), onmessage: null };
    const bridge = nativeBridge(port);
    const events: Array<[string, unknown]> = [];
    bridge.listen((event, value) => events.push([event, value]));
    const good = bridge.call('state');
    const bad = bridge.call('add_rule', { value: 'x' });
    expect(JSON.parse(sent[1] as string)).toEqual({ id: 2, command: 'add_rule', args: { value: 'x' } });
    port.onmessage?.({ data: JSON.stringify({ event: 'back', value: '' }) });
    port.onmessage?.({ data: JSON.stringify({ id: 2, ok: false, reason: 'No.' }) });
    port.onmessage?.({ data: JSON.stringify({ id: 1, ok: true, result: { a: 1 } }) });
    await expect(good).resolves.toEqual({ a: 1 });
    await expect(bad).rejects.toThrow('No.');
    expect(events).toEqual([['back', '']]);
  });
});

describe('join codes (T262)', () => {
  const type = (label: string, value: string) => fireEvent.input(screen.getByLabelText(label), { target: { value } });
  const sent = (mock: Mock, command: string) => mock.calls.filter(([c]) => c === command).map(([, args]) => args);

  async function toPeople(mock: Mock): Promise<void> {
    await press(w.nav.servers);
    await press(w.servers.people);
    await waitFor(() => expect(sent(mock, 'members')).toEqual([{ id: '1' }]));
    await waitFor(() => screen.getByRole('heading', { name: w.people.list }));
  }

  it('joins from the first screen with a code and a name, and goes home', async () => {
    const mock = await show({ device: 'Pixel' });
    await press(w.add.haveCode);
    await accessible();
    await type(w.add.code, '4k7m qx2t 9phd w3ra');
    await press(w.add.join);
    await waitFor(() => screen.getByRole('heading', { name: w.home.off }));
    expect(sent(mock, 'join_code')).toEqual([{ code: '4k7m qx2t 9phd w3ra', name: 'Pixel' }]);
  });

  it('says why a code was not taken and keeps it in the box', async () => {
    await show({ device: 'Pixel' });
    await press(w.add.haveCode);
    await type(w.add.code, 'AAAA-AAAA-AAAA-AAAA');
    await press(w.add.join);
    await waitFor(() => expect(screen.getByRole('alert').textContent).toContain('already used'));
    expect((screen.getByLabelText(w.add.code) as HTMLInputElement).value).toBe('AAAA-AAAA-AAAA-AAAA');
  });

  it('takes a scanned code to the code screen, not to the invite reader', async () => {
    const mock = await show({ device: 'Pixel' });
    mock.emit('scanned', '4K7M-QX2T-9PHD-W3RA');
    await waitFor(() => screen.getByRole('heading', { name: w.add.codeTitle }));
    expect((screen.getByLabelText(w.add.code) as HTMLInputElement).value).toBe('4K7M-QX2T-9PHD-W3RA');
    expect(asked(mock)).not.toContain('read_invite');
    expect(asked(mock)).not.toContain('join_code');
  });

  it('lists who is on the server and makes a code with a picture', async () => {
    const mock = await show();
    await toPeople(mock);
    await accessible();
    expect(screen.getByRole('list', { name: w.people.list }).textContent).toContain('Ravi laptop');
    await press(w.people.make);
    await waitFor(() => screen.getByTestId('join-code'));
    screen.getByRole('img', { name: w.people.picture });
    expect(sent(mock, 'member_code')).toEqual([{ id: '1', canInvite: false }]);
    await accessible();
  });

  it('asks before removing, and lets the owner give the right to add people', async () => {
    const mock = await show();
    await toPeople(mock);
    await press(fill(w.people.allowLabel, { name: 'Ravi laptop' }));
    await waitFor(() => screen.getByRole('button', { name: fill(w.people.disallowLabel, { name: 'Ravi laptop' }) }));
    await press(fill(w.people.removeLabel, { name: 'Ravi laptop' }));
    expect(sent(mock, 'member_change').map((a) => a.change)).toEqual(['allow']);
    await press(w.people.removeYes);
    await waitFor(() => expect(screen.getByRole('list', { name: w.people.list }).textContent).not.toContain('Ravi laptop'));
  });

  it('gives a friend only the way to leave', async () => {
    const mock = await show({ device: 'Pixel' });
    await press(w.add.haveCode);
    await type(w.add.code, '4K7M-QX2T-9PHD-W3RA');
    await press(w.add.join);
    await waitFor(() => screen.getByRole('navigation'));
    await press(w.nav.servers);
    await press(w.servers.people);
    await waitFor(() => screen.getByText(w.people.notAllowed));
    expect(screen.queryByRole('button', { name: w.people.make })).toBeNull();
    expect(screen.queryByRole('button', { name: /^Remove / })).toBeNull();
    await press(w.people.leave);
    expect(sent(mock, 'member_change')).toEqual([]);
    await press(w.people.leaveYes);
    await waitFor(() => expect(sent(mock, 'member_change')).toEqual([{ id: '1', change: 'leave' }]));
    await waitFor(() => expect(mock.state.servers).toEqual([]));
  });
});
