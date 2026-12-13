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

describe('the bottom bar', () => {
  it('has exactly three stations, Activity, Status and Settings, with Status in the middle', async () => {
    mount();
    await screen.findByRole('switch');
    const nav = screen.getByRole('navigation');
    const names = within(nav).getAllByRole('link').map((a) => a.getAttribute('aria-label'));
    expect(names).toEqual(['Activity', 'Status', 'Settings']);
    // No handle, no folded parts: nothing in the bar is a button.
    expect(within(nav).queryAllByRole('button')).toHaveLength(0);
  });

  it('puts Servers and Rules in the top bar, and lights the one you are on', async () => {
    mount();
    await screen.findByRole('switch');
    const group = screen.getByRole('group', { name: 'Manage' });
    expect(within(group).getAllByRole('link').map((a) => a.getAttribute('aria-label'))).toEqual(['Servers', 'Rules', 'Notices']);
    await go('Rules');
    await screen.findByRole('heading', { level: 1, name: /rules/i });
    expect(within(group).getByRole('link', { name: 'Rules' }).getAttribute('aria-current')).toBe('page');
    expect(within(group).getByRole('link', { name: 'Servers' }).getAttribute('aria-current')).toBeNull();
  });
});

describe('the orb is the switch', () => {
  it('is one labelled switch, there is no second one on the page, and pressing it turns the connection off', async () => {
    mount({ initial: { state: 'ok' } });
    const toggle = await screen.findByRole('switch', { name: 'Stabilize this connection' });
    expect(screen.getAllByRole('switch', { name: 'Stabilize this connection' })).toHaveLength(1);
    expect(toggle.getAttribute('aria-checked')).toBe('true');
    expect(document.querySelector('.pill')).toBeNull();
    expect(screen.getByText('Click the orb to turn off')).toBeTruthy();
    await fireEvent.click(toggle);
    await waitFor(() => expect(screen.getByRole('switch', { name: 'Stabilize this connection' }).getAttribute('aria-checked')).toBe('false'));
    expect(screen.getByText('Click the orb to turn on')).toBeTruthy();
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
