/**
 * The app's own updates as a person meets them (T250, ADR-0014): the state is read from the agreed shape (the same
 * golden file the Rust side tests against), a downloaded version is offered once above the navigation, About looks
 * and installs on request, Settings holds the one switch, and a service too old to say gets no update controls.
 */
import { emit } from '@tauri-apps/api/event';
import { clearMocks, mockIPC } from '@tauri-apps/api/mocks';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../src/App.svelte';
import { en, fill } from '../src/lib/messages';
import { createMockBridge, type MockController, type MockOptions } from '../src/lib/mock';
import { parseAppUpdate, type AppUpdate } from '../src/lib/model';
import { createTauriBridge } from '../src/lib/tauri';

const golden = JSON.parse(
  readFileSync(join(__dirname, '../../../crates/dnet-view/tests/fixtures/app-update.json'), 'utf8'),
) as Record<string, unknown>;

const ACK = 'dnet.acceptable-use.v1';

function mount(options: MockOptions = {}): MockController {
  window.localStorage.setItem(ACK, '{}');
  const bridge = createMockBridge({ probeMs: 5, disclosed: true, version: '0.3.0', ...options });
  render(App, { props: { bridge } });
  return bridge;
}

const ready: Partial<AppUpdate> = { phase: 'ready', latest: '0.3.1' };
const readyWords = fill(en.update.ready, { version: '0.3.1' });
const restart = (): HTMLElement | null => screen.queryByRole('button', { name: en.update.restart });
const openAbout = async (): Promise<void> => {
  await screen.findByRole('switch');
  await fireEvent.click(screen.getByRole('button', { name: 'About DNet Engine' }));
  await screen.findByRole('heading', { level: 1, name: en.views.about.title });
};

beforeEach(() => window.localStorage.clear());
afterEach(() => {
  cleanup();
  clearMocks();
  vi.restoreAllMocks();
});

describe('the update state', () => {
  it('is read exactly as the golden file writes it', () => {
    expect(parseAppUpdate(golden)).toEqual(golden);
  });

  it('refuses a state that is not the agreed shape', () => {
    const bad: Record<string, unknown>[] = [
      { phase: 'soon' },
      { latest: null },
      { latest: '' },
      { percent: 101 },
      { percent: -1 },
      { checkedAt: -5 },
      { checkedAt: 1e20 },
      { automatic: 'yes' },
      { current: 3 },
    ];
    for (const change of bad) expect(() => parseAppUpdate({ ...golden, ...change }), JSON.stringify(change)).toThrow();
  });
});

describe('the bridge to the shell', () => {
  function rust(reply: unknown): Array<[string, unknown]> {
    const calls: Array<[string, unknown]> = [];
    mockIPC(
      (command, payload) => {
        if (command.startsWith('plugin:event|')) return undefined;
        if (command === 'capabilities') return { provisioning: false, updates: true };
        calls.push([command, payload]);
        return reply;
      },
      { shouldMockEvents: true },
    );
    return calls;
  }

  it('calls the four commands with their arguments', async () => {
    const calls = rust({ ok: true, update: golden });
    const bridge = await createTauriBridge();
    expect(await bridge.appUpdate()).toEqual({ ok: true, update: golden });
    await bridge.checkAppUpdate(true);
    await bridge.installAppUpdate();
    await bridge.setAutomaticUpdates(false);
    expect(calls.map(([c]) => c)).toEqual(['app_update', 'check_app_update', 'install_app_update', 'set_automatic_updates']);
    expect(calls[1]?.[1]).toEqual({ install: true });
    expect(calls[3]?.[1]).toEqual({ enabled: false });
  });

  it('shows a refusal in the service’s words, and refuses a state it cannot read', async () => {
    rust({ ok: false, detail: 'This service does not know that request.', code: 'Refused' });
    const bridge = await createTauriBridge();
    expect(await bridge.appUpdate()).toEqual({ ok: false, reason: 'This service does not know that request.', code: 'Refused' });
    clearMocks();
    rust({ ok: true, update: { ...golden, phase: 'soon' } });
    expect((await (await createTauriBridge()).appUpdate()).ok).toBe(false);
  });

  it('passes on each readable “dnet:update” and drops the rest', async () => {
    rust({ ok: true });
    const bridge = await createTauriBridge();
    const heard: AppUpdate[] = [];
    const stop = bridge.onAppUpdate((u) => heard.push(u));
    await new Promise((r) => setTimeout(r, 0));
    await emit('dnet:update', { nonsense: true });
    await emit('dnet:update', golden);
    await waitFor(() => expect(heard).toEqual([golden]));
    stop();
  });
});

describe('opening the window', () => {
  it('looks for a newer version only when the person leaves that on', async () => {
    const on = createMockBridge({ probeMs: 5, disclosed: true });
    const check = vi.spyOn(on, 'checkAppUpdate');
    window.localStorage.setItem(ACK, '{}');
    render(App, { props: { bridge: on } });
    await waitFor(() => expect(check).toHaveBeenCalledWith(false));
    cleanup();

    const off = createMockBridge({ probeMs: 5, disclosed: true, update: { automatic: false } });
    const none = vi.spyOn(off, 'checkAppUpdate');
    const read = vi.spyOn(off, 'appUpdate');
    render(App, { props: { bridge: off } });
    await waitFor(() => expect(read).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 20));
    expect(none).not.toHaveBeenCalled();
  });
});

describe('a downloaded update', () => {
  it('is offered once, above the navigation, and says calmly that it is installing', async () => {
    const mock = mount({ initial: { state: 'ok' }, update: ready });
    const install = vi.spyOn(mock, 'installAppUpdate');
    await screen.findByText(readyWords);
    await fireEvent.click(screen.getByRole('button', { name: en.update.restart }));
    expect(install).toHaveBeenCalledTimes(1);
    await screen.findByText(fill(en.update.installing, { version: '0.3.1' }));
    expect(restart()).toBeNull();
  });

  it('arrives by the event while the window is open', async () => {
    const mock = mount({ initial: { state: 'ok' } });
    await screen.findByRole('switch');
    expect(screen.queryByText(readyWords)).toBeNull();
    mock.setUpdate(ready);
    await screen.findByText(readyWords);
  });

  it('does not stand beside the way out when something is wrong on Home', async () => {
    mount({ initial: { state: 'fail', cause: 'NoEndpointReachable' }, update: ready });
    await screen.findByRole('button', { name: en.help.getHelp });
    expect(restart()).toBeNull();
    // Away from Home it is still offered.
    await fireEvent.click(screen.getByRole('link', { name: 'Settings' }));
    await screen.findByText(readyWords);
  });

  it('does not call the service’s stop during an install trouble', async () => {
    const mock = mount({ initial: { state: 'ok' }, update: ready });
    await screen.findByText(readyWords);
    await fireEvent.click(screen.getByRole('button', { name: en.update.restart }));
    mock.setService(false);
    await screen.findAllByText(fill(en.update.installing, { version: '0.3.1' }));
    expect(screen.queryByText(en.down.title)).toBeNull();
  });
});

describe('About', () => {
  it('says the version and when it last looked, and looks and installs on request', async () => {
    const mock = mount({ newerVersion: '0.3.1', update: { automatic: false } });
    const check = vi.spyOn(mock, 'checkAppUpdate');
    await openAbout();
    expect(screen.getByText(fill(en.views.about.version, { version: '0.3.0' }))).toBeTruthy();
    expect(screen.getByText(en.update.neverChecked)).toBeTruthy();
    // What the button does is said beneath it, before it is pressed.
    expect(screen.getByText(en.update.checkHelp)).toBeTruthy();
    await fireEvent.click(screen.getByRole('button', { name: en.update.check }));
    expect(check).toHaveBeenCalledWith(true);
    await screen.findByText(fill(en.update.installing, { version: '0.3.1' }));
  });

  it('shows how far a download has got, and offers the restart itself when ready', async () => {
    const mock = mount({ update: { phase: 'downloading', latest: '0.3.1', percent: 40, automatic: false } });
    await openAbout();
    expect(screen.getByText(fill(en.update.downloadingPercent, { version: '0.3.1', percent: 40 }))).toBeTruthy();
    expect(screen.getByRole('progressbar', { name: en.update.progress }).getAttribute('value')).toBe('40');
    mock.setUpdate(ready);
    await screen.findByText(readyWords);
    // One restart button, not one here and one in the banner.
    expect(screen.getAllByRole('button', { name: en.update.restart })).toHaveLength(1);
  });

  it('shows the service’s words about a failed update whole', async () => {
    const message = 'The download did not match its signature, so it was thrown away.';
    mount({ update: { phase: 'failed', latest: '0.3.1', message, automatic: false } });
    await openAbout();
    expect(screen.getByText(en.update.failed)).toBeTruthy();
    expect(screen.getByText(message)).toBeTruthy();
  });
});

describe('Settings and a service too old to update itself', () => {
  it('holds the switch for automatic checks, separate from the connection methods', async () => {
    const mock = mount();
    const set = vi.spyOn(mock, 'setAutomaticUpdates');
    await screen.findByRole('switch');
    await fireEvent.click(screen.getByRole('link', { name: 'Settings' }));
    const box = (await screen.findByRole('switch', { name: en.views.settings.automatic })) as HTMLInputElement;
    expect(box.checked).toBe(true);
    expect(screen.getByRole('button', { name: en.views.settings.checkNow }).textContent).not.toBe(en.update.check);
    await fireEvent.click(box);
    expect(set).toHaveBeenCalledWith(false);
    await waitFor(() => expect(box.checked).toBe(false));
  });

  it('shows no update controls, and About carries the refusal’s words', async () => {
    mount({ noAppUpdate: true });
    await screen.findByRole('switch');
    await fireEvent.click(screen.getByRole('link', { name: 'Settings' }));
    await screen.findByRole('heading', { level: 1, name: 'Settings' });
    expect(screen.queryByRole('switch', { name: en.views.settings.automatic })).toBeNull();
    expect(restart()).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: 'About' }));
    const about = (await screen.findByRole('heading', { level: 1, name: en.views.about.title })).closest('section') as HTMLElement;
    expect(within(about).getByText(/too old to update itself/)).toBeTruthy();
    expect(within(about).queryByRole('button', { name: en.update.check })).toBeNull();
  });
});
