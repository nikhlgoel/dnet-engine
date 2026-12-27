/**
 * T247: what a non-technical person meets when something is wrong, or when they look away and come back. Driven
 * through the mock bridge; the shell's own behaviour is tested in Rust.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import axe from 'axe-core';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { emit } from '@tauri-apps/api/event';
import { clearMocks, mockIPC } from '@tauri-apps/api/mocks';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../src/App.svelte';
import { filterActivity, NO_FILTERS } from '../src/lib/activity';
import { AppState } from '../src/lib/app.svelte';
import { look } from '../src/lib/describe';
import { en, words } from '../src/lib/messages';
import { createMockBridge, rawSnapshot, type MockController, type MockOptions } from '../src/lib/mock';
import { parseActivity, parseSnapshot } from '../src/lib/model';
import { createTauriBridge } from '../src/lib/tauri';

const ACK = 'dnet.acceptable-use.v1';

function mount(options: MockOptions = {}, acknowledged = true, mock?: MockController): MockController {
  if (acknowledged) window.localStorage.setItem(ACK, '{}');
  const bridge = mock ?? createMockBridge({ probeMs: 5, disclosed: true, ...options });
  render(App, { props: { bridge } });
  return bridge;
}

async function violations(): Promise<string[]> {
  const result = await axe.run(document.body, {
    rules: { 'color-contrast': { enabled: false }, region: { enabled: false } },
  });
  return result.violations.map((v) => `${v.id}: ${v.help} (${v.nodes.map((n) => n.target.join(' ')).join(' | ')})`);
}

const click = (name: string | RegExp) => fireEvent.click(screen.getByRole('button', { name }));
const go = (name: string) => fireEvent.click(screen.getByRole('link', { name }));
const headline = () => screen.getByRole('heading', { level: 1 }).textContent;
const page = () => document.body.textContent ?? '';
const paste = (label: string | RegExp, text: string) => fireEvent.input(screen.getByLabelText(label), { target: { value: text } });
const settled = (check: () => boolean): Promise<void> => vi.waitFor(() => expect(check()).toBe(true), { timeout: 2000 });

beforeEach(() => {
  window.localStorage.clear();
});
afterEach(() => {
  cleanup();
  clearMocks();
  vi.restoreAllMocks();
});

/** The longer way to add a friend: from the server's People page (T262). `before` runs once that page is read. */
async function toInvite(server: string, before?: () => void): Promise<void> {
  await click(`People on ${server}`);
  const longer = screen.getByRole('button', { name: 'Add with a request and an invite instead' }) as HTMLButtonElement;
  await vi.waitFor(() => expect(longer.disabled).toBe(false));
  before?.();
  await fireEvent.click(longer);
}

describe('Retry on a blocked network (#0)', () => {
  it('asks to connect, never to disconnect', async () => {
    const mock = createMockBridge({ probeMs: 5, disclosed: true, initial: { state: 'fail', cause: 'AllProfilesBlocked' } });
    const stabilize = vi.spyOn(mock, 'stabilize');
    mount({}, true, mock);
    await fireEvent.click(await screen.findByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(stabilize).toHaveBeenCalled());
    expect(stabilize.mock.calls.map(([on]) => on)).toEqual([true]);
    await waitFor(() => expect(headline()).toBe('Connected'));
  });

  it('keeps the acknowledgement and the Tier 2 consent', async () => {
    const mock = createMockBridge({ requireTier2Consent: true, initial: { state: 'fail', cause: 'AllProfilesBlocked' } });
    const stabilize = vi.spyOn(mock, 'stabilize');
    const app = new AppState(mock);
    app.start();
    await settled(() => app.snapshot !== null);
    await app.act('retry');
    expect(stabilize).not.toHaveBeenCalled();
    expect(app.view).toBe('firstrun');

    app.acknowledgeAcceptableUse('words');
    await app.act('retry');
    expect(app.tier2Prompt).toBe(true);
    app.stop();
  });
});

describe('the service is not answering (#1)', () => {
  it('stops looking connected, says so, and offers to start it', async () => {
    const mock = mount({ initial: { state: 'ok' } });
    const start = vi.spyOn(mock, 'startService');
    await screen.findByRole('heading', { level: 1, name: 'Connected' });

    mock.setService(false);
    await screen.findByRole('heading', { level: 1, name: en.down.title });
    expect(screen.queryByText('Connected')).toBeNull();
    expect(screen.queryByRole('switch')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Details' })).toBeNull();
    expect(page()).not.toContain('Service running');
    expect(document.querySelector('[role="alert"][aria-live="assertive"]')?.textContent).toContain(en.down.title);
    expect(await violations()).toEqual([]);

    await click(words.start);
    expect(start).toHaveBeenCalledTimes(1);
    await screen.findByRole('switch');
  });

  it('shows the reason when starting it did not work', async () => {
    mount({ serviceDown: true, startFails: true });
    await screen.findByRole('button', { name: words.start });
    await click(words.start);
    const main = screen.getByRole('main');
    expect((await within(main).findByRole('alert')).textContent).toContain('could not be started');
  });

  it('is said at once to a window that opens while it is down', async () => {
    mount({ serviceDown: true });
    await screen.findByRole('heading', { level: 1, name: en.down.title });
    expect(screen.queryByText(en.heartbeat.none)).toBeNull();
  });

  it('is assumed when readings stop, and forgotten when one arrives', async () => {
    vi.useFakeTimers();
    try {
      const mock = createMockBridge({ initial: { state: 'ok' } });
      const app = new AppState(mock);
      app.start();
      await vi.advanceTimersByTimeAsync(1000);
      expect(app.serviceDown).toBe(false);
      expect(app.look?.headline).toBe('Connected');

      await vi.advanceTimersByTimeAsync(20_000);
      expect(app.serviceDown).toBe(true);
      expect(app.look).toBeNull();
      expect(app.tunnelUp).toBe(false);

      mock.set({ state: 'ok' });
      expect(app.serviceDown).toBe(false);
      app.stop();
    } finally {
      vi.useRealTimers();
    }
  });

  it('is assumed when no reading ever arrives', async () => {
    vi.useFakeTimers();
    try {
      const mock = createMockBridge();
      vi.spyOn(mock, 'subscribe').mockReturnValue(() => undefined);
      const app = new AppState(mock);
      app.start();
      await vi.advanceTimersByTimeAsync(5000);
      expect(app.serviceDown).toBe(false);
      await vi.advanceTimersByTimeAsync(15_000);
      expect(app.serviceDown).toBe(true);
      app.stop();
    } finally {
      vi.useRealTimers();
    }
  });

  it('is not shown just because the computer slept with the window open', async () => {
    vi.useFakeTimers();
    try {
      const mock = createMockBridge({ initial: { state: 'ok' } });
      const app = new AppState(mock);
      app.start();
      await vi.advanceTimersByTimeAsync(1000);
      // The clock jumps and the ticker runs before the next reading has arrived.
      vi.setSystemTime(Date.now() + 3_600_000);
      await vi.advanceTimersByTimeAsync(1000);
      expect(app.serviceDown).toBe(false);
      // A service that really is gone is still noticed.
      await vi.advanceTimersByTimeAsync(20_000);
      expect(app.serviceDown).toBe(true);
      app.stop();
    } finally {
      vi.useRealTimers();
    }
  });

  it('is not shown for the old reading of a window that was only hidden', async () => {
    vi.useFakeTimers();
    try {
      const app = new AppState(createMockBridge({ initial: { state: 'ok' } }));
      app.start();
      await vi.advanceTimersByTimeAsync(1000);
      app.setVisible(false);
      vi.setSystemTime(Date.now() + 3_600_000);
      app.setVisible(true);
      expect(app.serviceDown).toBe(false);
      app.stop();
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('off is explained as off (#2)', () => {
  it('never borrows the reason of an earlier event', () => {
    const raw = rawSnapshot({ state: 'off', networks: 'two', cause: 'NoEndpointReachable' }, 0) as Record<string, unknown>;
    const l = look(parseSnapshot({ ...raw, lastBecause: 'Hysteria 2 carried the most, so it was chosen.' }, 0));
    expect(l.because).toBe(en.because.off);
  });
});

describe('a friend with an invite (#3)', () => {
  it('has a first-run choice that leads to Join', async () => {
    mount({}, false);
    await waitFor(() => expect(document.querySelector('dialog[open]')).not.toBeNull());
    await fireEvent.click(screen.getByRole('button', { name: 'I understand', hidden: true }));
    await fireEvent.click(await screen.findByRole('button', { name: 'Continue' }));
    await click(en.firstRun.friend);
    await screen.findByRole('heading', { level: 1, name: en.views.join.title });
  });

  it('finds Join first on an empty Servers page', async () => {
    mount({ endpoints: [] });
    await screen.findByRole('switch');
    await go('Servers');
    await screen.findByText(en.views.endpoints.empty);
    // The ways in are inside the empty state, not repeated beside the title.
    expect(document.querySelectorAll('.head-row .btn')).toHaveLength(0);
    const buttons = [...document.querySelectorAll('.nothing .btn')];
    expect(buttons[0]?.textContent).toBe(en.views.endpoints.join);
    expect(buttons[0]?.classList.contains('primary')).toBe(true);
    expect(buttons.filter((b) => b.classList.contains('primary'))).toHaveLength(1);
  });
});

const REQUEST = 'DNET-DEVICE-REQUEST {"version":1,"name":"Ravi laptop","public_key":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="}';
const REPORT = 'DNET-BOOTSTRAP-REPORT {"secret":"do-not-keep-me"}';

async function openServers(options: MockOptions = {}, mock?: MockController): Promise<MockController> {
  const bridge = mount(options, true, mock);
  await screen.findByRole('switch');
  await go('Servers');
  await screen.findByRole('heading', { level: 1, name: 'Servers' });
  return bridge;
}

/** The guide, from its first screen to the step that takes what the server printed. */
async function toPasteStep(): Promise<void> {
  await click(en.views.endpoints.setup);
  await click(/Use my own server/);
  await click(/Oracle Cloud, free/);
  await click('Continue');
  for (let i = 0; i < 12; i++) {
    if (screen.queryByLabelText(en.wizard.reportLabel)) return;
    const radio = screen.queryByRole('radio', { name: /Arm/ });
    if (radio) {
      await fireEvent.click(radio);
      await waitFor(() => expect((screen.getByRole('button', { name: 'Next' }) as HTMLButtonElement).disabled).toBe(false));
    }
    if (screen.queryByLabelText(en.wizard.userLabel)) await paste(en.wizard.addressLabel, '198.51.100.7');
    await click('Next');
  }
  throw new Error('never reached the paste step');
}

describe('a flow keeps its place (#4)', () => {
  it('Join keeps the name and the request when the person looks away', async () => {
    await openServers();
    await click(en.views.endpoints.join);
    await click(en.views.joinCode.inviteInstead);
    await paste('A name for this computer', 'Ravi laptop');
    await click('Make my request');
    const sent = (await screen.findByTestId('join-request')).textContent;
    await go('Home');
    await go('Servers');
    await click(en.views.endpoints.join);
    await click(en.views.joinCode.inviteInstead);
    expect((await screen.findByTestId('join-request')).textContent).toBe(sent);
    expect((screen.getByLabelText('A name for this computer') as HTMLInputElement).value).toBe('Ravi laptop');
  });

  it('Join asks for the same request again after the window was destroyed', async () => {
    const mock = await openServers();
    await click(en.views.endpoints.join);
    await click(en.views.joinCode.inviteInstead);
    await paste('A name for this computer', 'Ravi laptop');
    await click('Make my request');
    await screen.findByTestId('join-request');
    await paste('The invite', 'DNET-INVITE-1:bW9jay1pbnZpdGU');
    cleanup();
    expect(JSON.stringify(window.localStorage)).not.toContain('DNET-INVITE');

    const ask = vi.spyOn(mock, 'requestJoin');
    await openServers({}, mock);
    await click(en.views.endpoints.join);
    await click(en.views.joinCode.inviteInstead);
    await screen.findByTestId('join-request');
    expect(ask).toHaveBeenCalledWith('Ravi laptop');
  });

  it('the setup guide comes back to its step, with what was typed, and never stores what the server printed', async () => {
    const mock = await openServers();
    await toPasteStep();
    await paste(en.wizard.nameLabel, 'Mumbai');
    await paste(en.wizard.reportLabel, REPORT);
    await go('Home');
    await go('Servers');
    await click(en.views.endpoints.setup);
    expect((screen.getByLabelText(en.wizard.nameLabel) as HTMLInputElement).value).toBe('Mumbai');
    expect((screen.getByLabelText(en.wizard.addressLabel) as HTMLInputElement).value).toBe('198.51.100.7');
    expect(JSON.stringify(window.localStorage)).not.toContain('do-not-keep-me');

    cleanup();
    const prepare = vi.spyOn(mock, 'prepareServer');
    await openServers({}, mock);
    await click(en.views.endpoints.setup);
    expect(screen.getByLabelText(en.wizard.reportLabel)).toBeTruthy();
    expect((screen.getByLabelText(en.wizard.addressLabel) as HTMLInputElement).value).toBe('198.51.100.7');
    expect(prepare).toHaveBeenCalledWith('arm64');
    expect(JSON.stringify(window.localStorage)).not.toContain('do-not-keep-me');

    await click(en.wizard.startOver);
    expect(screen.getByRole('button', { name: /Use my own server/ })).toBeTruthy();
  });

  it('says to run the new block when the saved setup has run out', async () => {
    const mock = await openServers();
    await toPasteStep();
    await go('Home');
    cleanup();
    vi.spyOn(Date, 'now').mockReturnValue(Date.now() + 24 * 3_600_000);
    await openServers({}, mock);
    await click(en.views.endpoints.setup);
    expect(await screen.findByText(en.wizard.expired)).toBeTruthy();
  });

  it('does not carry one server’s request to another after the list could not be read once', async () => {
    const two = [
      { id: 'e1', label: 'endpoint-1', address: '203.0.113.9:44443', enabled: true, health: 'Healthy' as const },
      { id: 'e2', label: 'endpoint-2', address: '203.0.113.10:44443', enabled: true, health: 'Healthy' as const },
    ];
    const mock = await openServers({ endpoints: two });
    await toInvite('endpoint-1');
    await screen.findByLabelText('Your key file');
    await paste('Your friend’s request', REQUEST);
    await go('Home');
    await go('Servers');
    await screen.findByRole('button', { name: 'People on endpoint-1' });
    await toInvite('endpoint-1', () => vi.spyOn(mock, 'endpoints').mockRejectedValueOnce(new Error('busy')));
    await screen.findByRole('alert');
    await go('Home');
    await go('Servers');
    await toInvite('endpoint-2');
    const box = (await screen.findByLabelText('Your friend’s request')) as HTMLTextAreaElement;
    expect(box.value).toBe('');
  });

  it('adding a friend keeps the request and the invite when the person looks away', async () => {
    await openServers();
    await toInvite('endpoint-1');
    await screen.findByLabelText('Your key file');
    await paste('Your friend’s request', REQUEST);
    await go('Home');
    await go('Servers');
    await toInvite('endpoint-1');
    expect(((await screen.findByLabelText('Your friend’s request')) as HTMLTextAreaElement).value).toBe(REQUEST);
    await click('Add my friend');
    const invite = (await screen.findByTestId('invite-text')).textContent;
    await go('Home');
    await go('Servers');
    await toInvite('endpoint-1');
    expect((await screen.findByTestId('invite-text')).textContent).toBe(invite);
    expect(JSON.stringify(window.localStorage)).not.toContain('DNET-INVITE');
    expect(JSON.stringify(window.localStorage)).not.toContain('DNET-DEVICE-REPORT');
  });
});

describe('Activity (#5)', () => {
  it('reads the service’s time, and calls a missing or impossible one unknown', () => {
    const line = { seq: 1, event: 'Failed', because: 'why' };
    expect(parseActivity({ ...line, atMs: 1_700_000_000_000 }).atMs).toBe(1_700_000_000_000);
    for (const atMs of [undefined, null, 'yesterday', -1, 0, Number.NaN, 1e20]) {
      expect(parseActivity({ ...line, atMs }).atMs, String(atMs)).toBeNull();
    }
  });

  it('does not count an unknown time as recent', () => {
    const items = [
      { seq: 1, event: 'Failed', because: 'x', atMs: null },
      { seq: 2, event: 'Recovered', because: 'y', atMs: 1000 },
    ];
    expect(filterActivity(items, { ...NO_FILTERS, window: 'ten' }, 2000).map((i) => i.seq)).toEqual([2]);
    expect(filterActivity(items, NO_FILTERS, 2000)).toHaveLength(2);
    // A person searches for the words they can see.
    expect(filterActivity(items, { ...NO_FILTERS, text: en.events.Recovered }, 2000).map((i) => i.seq)).toEqual([2]);
  });

  it('shows plain titles and says when the time is not known', async () => {
    const mock = mount();
    await screen.findByRole('switch');
    mock.replay([{ seq: 1, event: 'ProfileSelected', because: 'chosen', atMs: null }]);
    mock.emit('PathChanged', 'moved');
    await go('Activity');
    await screen.findByText(en.events.ProfileSelected);
    expect(screen.getByText(en.events.PathChanged)).toBeTruthy();
    expect(screen.queryByText('ProfileSelected')).toBeNull();
    expect(screen.getByText(en.views.activity.timeUnknown)).toBeTruthy();
    expect(await violations()).toEqual([]);
  });

  it('is replaced, not doubled, when the window is hidden and shown again', async () => {
    const mock = createMockBridge();
    const app = new AppState(mock);
    app.start();
    mock.emit('ProbeStarted', 'first');
    mock.emit('ProfileSelected', 'second');
    app.setVisible(false);
    app.setVisible(true);
    expect(app.activity.map((a) => a.because)).toEqual(['second', 'first']);
    app.stop();
  });

  it('draws two lines with one sequence number (the service restarted)', async () => {
    const mock = mount();
    await screen.findByRole('switch');
    mock.replay([
      { seq: 1, event: 'ProbeStarted', because: 'before the restart', atMs: null },
      { seq: 1, event: 'ProbeStarted', because: 'after the restart', atMs: null },
    ]);
    await go('Activity');
    expect(await screen.findByText('before the restart')).toBeTruthy();
    expect(screen.getByText('after the restart')).toBeTruthy();
  });
});

describe('a problem report (#6)', () => {
  it('is shown first, says nothing is sent, and is copied only on request', async () => {
    const written: string[] = [];
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async (t: string) => void written.push(t) } });
    mount();
    await screen.findByRole('switch');
    await click('About DNet Engine');
    await click(en.help.report);
    const box = (await screen.findByLabelText(en.help.reportLabel)) as HTMLTextAreaElement;
    expect(box.value).toContain('DNet Engine');
    expect(page()).toContain('Nothing is sent anywhere');
    expect(written).toEqual([]);
    expect(await violations()).toEqual([]);
    await click(en.help.copyReport);
    await waitFor(() => expect(written).toEqual([box.value]));
  });

  it('can be made while the service is down', async () => {
    mount({ serviceDown: true });
    await screen.findByRole('button', { name: en.help.report });
    await click(en.help.report);
    expect(((await screen.findByLabelText(en.help.reportLabel)) as HTMLTextAreaElement).value).toContain('not answering');
  });
});

describe('help and new versions (#7)', () => {
  it('About opens each page by name, never by address', async () => {
    const mock = mount();
    const open = vi.spyOn(mock, 'openPage');
    await screen.findByRole('switch');
    await click('About DNet Engine');
    await click(en.help.getHelp);
    await click(en.help.newer);
    await click(en.help.guide);
    expect(open.mock.calls.map(([p]) => p)).toEqual(['help', 'releases', 'readme']);
  });

  it('is offered where a failure is shown, without adding a second main button', async () => {
    mount({ initial: { state: 'fail', cause: 'NoEndpointReachable' } });
    await screen.findByRole('button', { name: en.help.getHelp });
    expect(screen.getByRole('button', { name: en.help.report })).toBeTruthy();
    expect(document.querySelectorAll('.row-actions .btn.primary')).toHaveLength(1);
    expect(document.querySelectorAll('.helpbar .btn.primary')).toHaveLength(0);
    expect(await violations()).toEqual([]);
  });

  it('is not put in front of a person whose connection works', async () => {
    mount({ initial: { state: 'ok' } });
    await screen.findByRole('heading', { level: 1, name: 'Connected' });
    expect(screen.queryByRole('button', { name: en.help.getHelp })).toBeNull();
  });
});

describe('the kill switch is why they are offline (#8)', () => {
  it('says so on Status and lets the guard be taken out', async () => {
    const mock = mount({ initial: { state: 'fail', cause: 'NoEndpointReachable' }, guard: { killSwitch: true, guardIn: true } });
    const release = vi.spyOn(mock, 'releaseGuard');
    await screen.findByText(en.blocked.title);
    expect(await violations()).toEqual([]);
    await click(en.blocked.release);
    expect(release).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(screen.queryByText(en.blocked.title)).toBeNull());
    expect(page()).toContain('The guard is out.');
  });

  it('says so when the connection is off', async () => {
    mount({ guard: { killSwitch: true, guardIn: true } });
    await screen.findByText(en.blocked.title);
  });

  it('puts the way out first, with nothing competing with it', async () => {
    window.localStorage.setItem('dnet.seen-version.v1', '0.0.1');
    mount({ initial: { state: 'fail', cause: 'NoUsablePath' }, guard: { killSwitch: true, guardIn: true } });
    const title = await screen.findByText(en.blocked.title);
    const headline = screen.getByRole('heading', { level: 1 });
    expect(title.compareDocumentPosition(headline) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(screen.queryByRole('region', { name: 'Connection quality' })).toBeNull();
    expect(screen.queryByRole('button', { name: en.whatsNew.dismiss })).toBeNull();
    // The way out is the one main button of the page: the caption's button stands back.
    const main = [...(document.querySelector('main') as HTMLElement).querySelectorAll('.btn.primary')];
    expect(main.map((b) => b.textContent?.trim())).toEqual([en.blocked.release]);
    // What the statistics bar opened is still one button away.
    await click(en.actions.showAdapters);
    await screen.findByRole('region', { name: en.drawer.networks });
  });

  it('keeps what is new out of the way while the details are open', async () => {
    window.localStorage.setItem('dnet.seen-version.v1', '0.0.1');
    mount({ initial: { state: 'ok' } });
    await screen.findByRole('button', { name: en.whatsNew.dismiss });
    await click(en.instruments.details);
    await screen.findByRole('region', { name: en.drawer.networks });
    expect(screen.queryByRole('button', { name: en.whatsNew.dismiss })).toBeNull();
  });

  it('claims only what it knows: nothing with no guard in, "may be" when the firewall cannot say', async () => {
    mount({ initial: { state: 'fail', cause: 'NoEndpointReachable' }, guard: { killSwitch: true, guardIn: false } });
    await screen.findByRole('button', { name: en.help.getHelp });
    expect(screen.queryByText(en.blocked.title)).toBeNull();
    cleanup();
    mount({ initial: { state: 'fail', cause: 'NoEndpointReachable' }, guard: { killSwitch: true, guardIn: null } });
    await screen.findByText(en.blocked.maybeTitle);
    expect(screen.queryByText(en.blocked.title)).toBeNull();
  });

  it('is not said while connected', async () => {
    mount({ initial: { state: 'ok' }, guard: { killSwitch: true, guardIn: true } });
    await screen.findByRole('heading', { level: 1, name: 'Connected' });
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.queryByText(en.blocked.title)).toBeNull();
  });
});

describe('Settings: starting and quitting (#11)', () => {
  it('shows and changes whether DNet starts at sign-in', async () => {
    const mock = mount({ autostart: true });
    const set = vi.spyOn(mock, 'setAutostart');
    await screen.findByRole('switch');
    await go('Settings');
    const box = (await screen.findByRole('switch', { name: en.views.settings.autostart })) as HTMLInputElement;
    expect(box.checked).toBe(true);
    await fireEvent.click(box);
    await waitFor(() => expect(set).toHaveBeenCalledWith(false));
    await waitFor(() => expect(box.checked).toBe(false));
  });

  it('leaves the switch where it was when the change did not happen', async () => {
    const mock = mount({ autostart: true });
    vi.spyOn(mock, 'setAutostart').mockResolvedValue({ ok: false, reason: 'Windows would not allow it.' });
    await screen.findByRole('switch');
    await go('Settings');
    const box = (await screen.findByRole('switch', { name: en.views.settings.autostart })) as HTMLInputElement;
    await fireEvent.click(box);
    await screen.findByText('Windows would not allow it.');
    expect(box.checked).toBe(true);
  });

  it('quits completely only after asking', async () => {
    const mock = mount();
    const quit = vi.spyOn(mock, 'quitCompletely');
    await screen.findByRole('switch');
    await go('Settings');
    await click(words.quitAll);
    expect(quit).not.toHaveBeenCalled();
    const dialog = document.querySelector('dialog[open]') as HTMLElement;
    await fireEvent.click(within(dialog).getByRole('button', { name: en.consent.quit.accept, hidden: true }));
    await waitFor(() => expect(quit).toHaveBeenCalledTimes(1));
  });

  it('the Status page scrolls rather than cutting off what does not fit', () => {
    const app = readFileSync(join(__dirname, '..', 'src', 'App.svelte'), 'utf8').replaceAll('\r\n', '\n');
    expect(/\n {2}\.stage \{([^}]*)\}/.exec(app)?.[1]).toMatch(/overflow:\s*hidden auto/);
  });
});

describe('the encrypted-name switch (#18)', () => {
  it('stays off when turning the block on fails', async () => {
    const mock = createMockBridge({ disclosed: true });
    await mock.setEncryptedDns(false);
    vi.spyOn(mock, 'setEncryptedDns').mockResolvedValue({ ok: false, reason: 'Not now.' });
    mount({}, true, mock);
    await screen.findByRole('switch');
    await go('Settings');
    const box = (await screen.findByRole('switch', { name: /encrypted name lookups/i })) as HTMLInputElement;
    await waitFor(() => expect(box.disabled).toBe(false));
    expect(box.checked).toBe(false);
    await fireEvent.click(box);
    await screen.findByText('Not now.');
    expect(box.checked).toBe(false);
  });
});

describe('the tray program is told of the acknowledgement (#19)', () => {
  it('when it is given, and again at start when it was given before', () => {
    const mock = createMockBridge();
    const told = vi.spyOn(mock, 'acknowledged');
    const app = new AppState(mock);
    app.start();
    expect(told).not.toHaveBeenCalled();
    app.acknowledgeAcceptableUse('words');
    expect(told).toHaveBeenCalledTimes(1);
    app.stop();

    const again = new AppState(mock);
    again.start();
    expect(told).toHaveBeenCalledTimes(2);
    again.stop();
  });
});

describe('About names every change to the bundled programs (#41)', () => {
  it('gives both changes and their dates', async () => {
    mount();
    await screen.findByRole('switch');
    await click('About DNet Engine');
    expect(page()).toContain('2026-09-11');
    expect(page()).toContain('2026-12-18');
    expect(page()).toContain('two changes');
  });
});

describe('the real bridge’s new commands', () => {
  type Handler = (command: string, args: Record<string, unknown>) => unknown;

  async function bridge(handler: Handler) {
    const calls: Array<[string, Record<string, unknown>]> = [];
    mockIPC(
      (command, payload) => {
        if (command.startsWith('plugin:event|')) return undefined;
        const args = (payload ?? {}) as Record<string, unknown>;
        calls.push([command, args]);
        return handler(command, args);
      },
      { shouldMockEvents: true },
    );
    return { b: await createTauriBridge(), calls };
  }

  it('calls each by the agreed name with the agreed arguments', async () => {
    const { b, calls } = await bridge((c) =>
      c === 'problem_report' ? { ok: true, report: 'line one\r\nline\u202etwo' } : c === 'get_autostart' ? { ok: true, enabled: true } : { ok: true },
    );
    await b.startService();
    await b.openPage('releases');
    expect(await b.problemReport()).toEqual({ ok: true, report: 'line one\nline?two' });
    await b.acknowledged();
    expect(await b.getAutostart()).toBe(true);
    await b.setAutostart(false);
    await b.quitCompletely();
    expect(calls.filter(([c]) => c !== 'capabilities')).toEqual([
      ['start_service', {}],
      ['open_page', { page: 'releases' }],
      ['problem_report', {}],
      ['acknowledged', {}],
      ['get_autostart', {}],
      ['set_autostart', { enabled: false }],
      ['quit_completely', {}],
    ]);
  });

  it('refuses answers that are not what was agreed', async () => {
    const { b } = await bridge(() => ({ ok: true }));
    expect((await b.problemReport()).ok).toBe(false);
    await expect(b.getAutostart()).rejects.toBeTruthy();
  });

  it('reports the service going down and coming back', async () => {
    const { b } = await bridge((c) => {
      if (c === 'snapshot') return rawSnapshot({ state: 'ok', networks: 'one', cause: 'NoEndpointReachable' }, 1);
      return c === 'activity_backlog' ? [] : { ok: true };
    });
    const seen: boolean[] = [];
    const stop = b.subscribe(() => undefined, () => undefined, (up) => seen.push(up));
    await new Promise((r) => setTimeout(r, 10));
    await emit('dnet:service', { up: false });
    await emit('dnet:service', { up: 'yes' });
    await emit('dnet:service', { up: true });
    await vi.waitFor(() => expect(seen).toEqual([false, true]));
    stop();
  });

  it('counts a failing first read as down', async () => {
    const { b } = await bridge((c) => {
      if (c === 'snapshot') throw 'the control pipe could not be opened';
      return c === 'activity_backlog' ? [] : { ok: true };
    });
    const seen: boolean[] = [];
    const stop = b.subscribe(() => undefined, () => undefined, (up) => seen.push(up));
    await vi.waitFor(() => expect(seen).toEqual([false]));
    stop();
  });
});
