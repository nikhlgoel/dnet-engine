/**
 * The bottom bar, the diagnostics drawer, the failure details and the new settings, as a person meets them.
 */
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import App from '../src/App.svelte';
import { createMockBridge, type MockOptions } from '../src/lib/mock';

const ACK = 'dnet.acceptable-use.v1';

function mount(options: MockOptions = {}): void {
  window.localStorage.setItem(ACK, '{}');
  render(App, { props: { bridge: createMockBridge({ probeMs: 5, disclosed: true, ...options }) } });
}

const go = async (name: string): Promise<void> => {
  await fireEvent.click(screen.getByRole('link', { name }));
};

beforeEach(() => window.localStorage.clear());
afterEach(() => cleanup());

describe('the one navigation', () => {
  it('has five places, each with its word, Home in the middle', async () => {
    mount();
    await screen.findByRole('switch');
    // One navigation in the whole window: nothing else lists the places a second time.
    expect(screen.getAllByRole('navigation')).toHaveLength(1);
    const nav = screen.getByRole('navigation');
    const links = within(nav).getAllByRole('link');
    expect(links.map((a) => a.textContent?.trim())).toEqual(['Servers', 'Rules', 'Home', 'Activity', 'Settings']);
    for (const link of links) expect(link.querySelector('svg')?.closest('[aria-hidden="true"]')).not.toBeNull();
    // No handle, no folded parts: nothing in the bar is a button.
    expect(within(nav).queryAllByRole('button')).toHaveLength(0);
    for (const name of ['Servers', 'Rules', 'Home', 'Activity', 'Settings']) expect(screen.getAllByRole('link', { name })).toHaveLength(1);
  });

  it('lights the place you are on, and keeps Servers lit on the pages that belong to it', async () => {
    mount();
    await screen.findByRole('switch');
    const nav = screen.getByRole('navigation');
    const current = (): string[] => within(nav).getAllByRole('link').filter((a) => a.getAttribute('aria-current') === 'page').map((a) => a.textContent?.trim() ?? '');
    expect(current()).toEqual(['Home']);
    await go('Rules');
    await screen.findByRole('heading', { level: 1, name: /rules/i });
    expect(current()).toEqual(['Rules']);
    await go('Servers');
    await fireEvent.click(await screen.findByRole('button', { name: 'Set up a server for me' }));
    await screen.findByRole('heading', { level: 1, name: /set up your server/i });
    expect(current()).toEqual(['Servers']);
  });

  it('leaves the notices and the service state to the top bar', async () => {
    mount();
    await screen.findByRole('switch');
    const top = document.querySelector('header') as HTMLElement;
    expect(within(top).getByRole('link', { name: 'Notices' })).toBeTruthy();
    expect(within(top).getByText('Service running')).toBeTruthy();
    expect(within(screen.getByRole('navigation')).queryByRole('link', { name: /Notices/ })).toBeNull();
  });
});

describe('Home has one switch and one button', () => {
  it('the orb and the labelled button both turn the connection, and there is no second switch', async () => {
    mount({ initial: { state: 'ok' } });
    const toggle = await screen.findByRole('switch', { name: 'Stabilize this connection' });
    expect(screen.getAllByRole('switch', { name: 'Stabilize this connection' })).toHaveLength(1);
    expect(toggle.getAttribute('aria-checked')).toBe('true');
    expect(toggle.getAttribute('aria-description')).toBe('Click the orb to turn off');
    expect(document.querySelector('.pill')).toBeNull();
    expect(document.querySelectorAll('.row-actions button')).toHaveLength(1);
    await fireEvent.click(screen.getByRole('button', { name: 'Turn off' }));
    await waitFor(() => expect(toggle.getAttribute('aria-checked')).toBe('false'));
    expect(toggle.getAttribute('aria-description')).toBe('Click the orb to turn on');
    await fireEvent.click(screen.getByRole('button', { name: 'Turn on' }));
    await waitFor(() => expect(toggle.getAttribute('aria-checked')).toBe('true'));
  });

  it('says one plain sentence naming the server and the network, with no meta line of method and tier', async () => {
    mount({ initial: { state: 'ok' } });
    await screen.findByText('Your traffic goes through endpoint-1 over Hostel-5G.');
    const caption = document.querySelector('.caption')?.textContent ?? '';
    expect(caption).not.toMatch(/ · /);
    expect(caption).not.toMatch(/Tier|Hysteria/);
    // The method and the measured tier are one press away, in the details.
    await fireEvent.click(screen.getByRole('button', { name: 'Details' }));
    const drawer = screen.getByRole('region', { name: 'Your networks' });
    expect(within(drawer).getByText('Tier 2')).toBeTruthy();
    expect(within(drawer).getByText('Hysteria 2')).toBeTruthy();
    // What changes what to expect stays on Home; a setting working as chosen is in the details.
    expect(caption).toMatch(/drops open connections when your network changes/);
    expect(caption).not.toMatch(/name lookups/);
    expect(within(drawer).getByText(/own encrypted name lookups are blocked/)).toBeTruthy();
  });
});

describe('the title bar', () => {
  it('shows the name once at most: the bar itself carries no text', async () => {
    mount();
    await screen.findByRole('switch');
    const found = (document.body.textContent ?? '').match(/DNET ENGINE/gi) ?? [];
    expect(found.length).toBeLessThanOrEqual(1);
  });
});

describe('the diagnostics drawer', () => {
  it('opens from the arrow, closes on a second press, and closes on a press anywhere outside it', async () => {
    mount({ initial: { state: 'ok' } });
    await screen.findByRole('heading', { level: 1, name: 'Connected' });
    const arrow = screen.getByRole('button', { name: 'Details' });
    await fireEvent.click(arrow);
    expect(document.querySelector('#drawer')).not.toBeNull();
    await fireEvent.click(arrow);
    await waitFor(() => expect(document.querySelector('#drawer')).toBeNull());

    await fireEvent.click(arrow);
    expect(document.querySelector('#drawer')).not.toBeNull();
    await fireEvent.pointerDown(document.querySelector('main') as HTMLElement);
    await waitFor(() => expect(document.querySelector('#drawer')).toBeNull());
    // and it opens again afterwards
    await fireEvent.click(screen.getByRole('button', { name: 'Details' }));
    expect(document.querySelector('#drawer')).not.toBeNull();
  });
});

describe('a failure in plain words', () => {
  it('shows the title, keeps the rest behind one control, and starts closed', async () => {
    mount({ initial: { state: 'fail', cause: 'NoEndpointReachable' } });
    const h1 = await screen.findByRole('heading', { level: 1 });
    expect(h1.textContent).toMatch(/^Can.t reach your server$/);
    const more = screen.getByRole('button', { name: /Why, and what to try/ });
    const card = document.getElementById('failure-details') as HTMLElement;
    expect(more.getAttribute('aria-expanded')).toBe('false');
    expect(card.hidden).toBe(true);
    await fireEvent.click(more);
    expect(more.getAttribute('aria-expanded')).toBe('true');
    expect(card.hidden).toBe(false);
    expect(card.textContent).toContain('What to try');
  });

  it('keeps the details open when the service sends the same failure again', async () => {
    const bridge = createMockBridge({ probeMs: 5, disclosed: true, initial: { state: 'fail', cause: 'NoEndpointReachable' } });
    window.localStorage.setItem(ACK, '{}');
    render(App, { props: { bridge } });
    const more = await screen.findByRole('button', { name: /Why, and what to try/ });
    await fireEvent.click(more);
    expect(more.getAttribute('aria-expanded')).toBe('true');
    // The same failure again, as a new snapshot: the card must stay as the person left it.
    bridge.set({ state: 'fail', cause: 'NoEndpointReachable' });
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.getByRole('button', { name: /Hide details/ }).getAttribute('aria-expanded')).toBe('true');
  });

  it('keeps the switch on and enabled while the service is trying again, so it can be turned off', async () => {
    mount({ initial: { state: 'fail', cause: 'NoEndpointReachable' } });
    const toggle = await screen.findByRole('switch');
    expect(toggle.getAttribute('aria-checked')).toBe('true');
    expect((toggle as HTMLButtonElement).disabled).toBe(false);
  });
});

describe('Settings: About and the new switches', () => {
  it('puts About beside the title as an icon button, and not as a word at the bottom', async () => {
    mount();
    await screen.findByRole('switch');
    await go('Settings');
    const about = await screen.findByRole('button', { name: 'About' });
    expect(about.textContent?.trim()).toBe('');
    expect(about.closest('.head-row')?.querySelector('h1')?.textContent).toBe('Settings');
    await fireEvent.click(about);
    await screen.findByRole('heading', { level: 1, name: /About/ });
  });

  it('turns solid surfaces on and off as an attribute of the root', async () => {
    mount();
    await screen.findByRole('switch');
    await go('Settings');
    const solid = await screen.findByRole('switch', { name: 'Solid surfaces' });
    await fireEvent.click(solid);
    expect(document.documentElement.hasAttribute('data-solid')).toBe(true);
    await fireEvent.click(solid);
    expect(document.documentElement.hasAttribute('data-solid')).toBe(false);
  });

  it('lets the opening animation be switched off', async () => {
    mount();
    await screen.findByRole('switch');
    await go('Settings');
    const intro = await screen.findByRole('switch', { name: 'Opening animation' });
    expect((intro as HTMLInputElement).checked).toBe(true);
    await fireEvent.click(intro);
    expect((intro as HTMLInputElement).checked).toBe(false);
  });
});

describe('solid surfaces cover every see-through panel', () => {
  it('names each component that blurs what is behind it in the solid rule of app.css', () => {
    const css = readFileSync(join(__dirname, '../src/app.css'), 'utf8');
    const rule = css.slice(css.indexOf(':root[data-solid]'));
    const dir = join(__dirname, '../src/components');
    for (const file of readdirSync(dir).filter((f) => f.endsWith('.svelte'))) {
      const lines = readFileSync(join(dir, file), 'utf8').split('\n');
      lines.forEach((line, i) => {
        if (!/backdrop-filter:\s*blur/.test(line) || line.includes('-webkit-')) return;
        let j = i;
        while (j >= 0 && !/^\s{2}[^\s].*\{\s*$/.test(lines[j] ?? '')) j -= 1;
        const selector = (lines[j] ?? '').trim().replace(/\s*\{$/, '');
        const cls = selector.match(/\.[a-z-]+/)?.[0] ?? selector;
        expect(rule, `${file}: ${selector} blurs but is missing from the solid rule`).toContain(cls);
      });
    }
  });
});
