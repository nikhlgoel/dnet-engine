/**
 * What was noticed about an attack on the network (T222, ADR-0011), as a person meets it: a bell with a count of what is new,
 * a page that says exactly what was seen and that nothing was sent to anyone, and honest words when the service cannot say.
 */
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import App from '../src/App.svelte';
import { createMockBridge, type MockOptions } from '../src/lib/mock';

const ACK = 'dnet.acceptable-use.v1';

function mount(options: MockOptions = {}): void {
  window.localStorage.setItem(ACK, '{}');
  render(App, { props: { bridge: createMockBridge({ probeMs: 5, disclosed: true, ...options }) } });
}

/** The notices are in the top bar, beside the service state; they are not one of the navigation's places. */
const bell = (): HTMLElement => within(document.querySelector('header') as HTMLElement).getByRole('link', { name: /^Notices/ });

beforeEach(() => window.localStorage.clear());
afterEach(() => cleanup());

describe('the notices', () => {
  it('say plainly that nothing was noticed, and no count shows on the bell', async () => {
    mount();
    await screen.findByRole('switch');
    expect(bell().getAttribute('aria-label')).toBe('Notices');
    await fireEvent.click(bell());
    expect(await screen.findByText(/nothing suspicious has been noticed/i)).toBeTruthy();
    // The page says what the product does and does not do about it.
    expect(screen.getByText(/nothing is ever sent to the other device/i)).toBeTruthy();
  });

  it('put a count on the bell for what is new, and clear it once the page has been looked at', async () => {
    mount({ withNotices: true });
    await screen.findByRole('switch');
    await waitFor(() => expect(bell().getAttribute('aria-label')).toBe('Notices, 2 new'));
    await fireEvent.click(bell());
    expect(await screen.findByText('Another device is answering for your router')).toBeTruthy();
    // Leave and come back: what was seen is no longer new.
    await fireEvent.click(screen.getByRole('link', { name: 'Servers' }));
    await waitFor(() => expect(bell().getAttribute('aria-label')).toBe('Notices'));
    expect(Number(window.localStorage.getItem('dnet.seen-notice.v1'))).toBeGreaterThan(0);
  });

  it('show the details behind a disclosure, as text, with the times', async () => {
    mount({ withNotices: true });
    await screen.findByRole('switch');
    await fireEvent.click(bell());
    await screen.findByText('Another device is answering for your router');
    expect(screen.getAllByText('Details')).toHaveLength(2);
    expect(screen.getByText('Now claimed by')).toBeTruthy();
    expect(screen.getByText('aa:bb:cc:00:00:99')).toBeTruthy();
    expect(screen.getByText(/seen 3 times in a row/)).toBeTruthy();
  });

  it('are not shown as "nothing noticed" when the service is too old to say', async () => {
    mount({ noSignals: true });
    await screen.findByRole('switch');
    await fireEvent.click(bell());
    expect(await screen.findByText(/too old to report notices/i)).toBeTruthy();
    expect(screen.queryByText(/nothing suspicious has been noticed/i)).toBeNull();
  });

  it('count a sighting that happened after the last look as new, even with the same number as before', async () => {
    // Looked at 100 s ago: the notice last seen 20 s ago is new, the one last seen 600 s ago is not. (Ids start again at 1
    // when the service restarts, and a repeat keeps its id, so time is what is compared.)
    window.localStorage.setItem('dnet.seen-notice.v1', String(Date.now() - 100_000));
    mount({ withNotices: true });
    await screen.findByRole('switch');
    await waitFor(() => expect(bell().getAttribute('aria-label')).toBe('Notices, 1 new'));
  });
});

describe('the choice of which notices pop up as a Windows notice', () => {
  it('is offered in Settings, starts at the default, and is kept when changed', async () => {
    const mock = createMockBridge({ probeMs: 5, disclosed: true });
    window.localStorage.setItem(ACK, '{}');
    render(App, { props: { bridge: mock } });
    await screen.findByRole('switch', { name: 'Stabilize this connection' });
    await fireEvent.click(screen.getByRole('link', { name: 'Settings' }));
    const choice = (await screen.findByLabelText('Pop up a Windows notice')) as HTMLSelectElement;
    expect(choice.value).toBe('warning');
    expect([...choice.options].map((o) => o.value)).toEqual(['off', 'critical', 'warning', 'notice']);
    await fireEvent.change(choice, { target: { value: 'off' } });
    await waitFor(async () => expect(await mock.noticeLevel()).toBe('off'));
  });
});

describe('a watcher that cannot see', () => {
  it('is said before "nothing noticed", and "nothing noticed" is not claimed as all clear', async () => {
    mount({ blindWatcher: true });
    await screen.findByRole('switch');
    await fireEvent.click(bell());
    expect(await screen.findByText(/Connection attempts the firewall refused: watching only in part \(most of a scan will go unseen\)/)).toBeTruthy();
    expect(screen.getByText(/does not mean nothing happened/i)).toBeTruthy();
    expect(screen.queryByText('Nothing suspicious has been noticed on this network.')).toBeNull();
  });
});
