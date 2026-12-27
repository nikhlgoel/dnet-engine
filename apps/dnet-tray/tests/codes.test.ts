/**
 * Join codes as a person meets them (T262): the owner makes a short code, a friend types it, and each side sees who
 * is on the server. Mounted with the mock bridge and driven by its buttons; what the server allows is tested in Rust
 * and on the lab server.
 */
import axe from 'axe-core';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../src/App.svelte';
import { en } from '../src/lib/messages';
import { createMockBridge, MOCK_JOIN_CODE, type MockController, type MockOptions } from '../src/lib/mock';

const joining = en.views.joinCode;
const people = en.views.people;

function mount(options: MockOptions = {}): MockController {
  window.localStorage.setItem('dnet.acceptable-use.v1', '{}');
  const bridge = createMockBridge({ probeMs: 5, disclosed: true, ...options });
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
const press = async (name: string | RegExp) => fireEvent.click(await screen.findByRole('button', { name }));
const type = (label: string, value: string) => fireEvent.input(screen.getByLabelText(label), { target: { value } });
const view = () => within(document.querySelector('section.view') as HTMLElement);

async function onServers(options: MockOptions = {}): Promise<MockController> {
  const mock = mount(options);
  await screen.findByRole('switch');
  await fireEvent.click(screen.getByRole('link', { name: 'Servers' }));
  await screen.findByRole('heading', { level: 1, name: 'Servers' });
  return mock;
}

async function openJoin(options: MockOptions = {}): Promise<MockController> {
  const mock = await onServers(options);
  await click(en.views.endpoints.join);
  await screen.findByRole('heading', { level: 1, name: joining.title });
  return mock;
}

async function openPeople(options: MockOptions = {}): Promise<MockController> {
  const mock = await onServers(options);
  await click('People on endpoint-1');
  await screen.findByRole('heading', { level: 1, name: people.title });
  return mock;
}

async function typeCode(code: string = MOCK_JOIN_CODE): Promise<void> {
  await type(joining.codeLabel, code);
  await type(joining.nameLabel, 'Ravi laptop');
  await click(joining.join);
}

beforeEach(() => {
  window.localStorage.clear();
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('joining with a code', () => {
  it('adds the server from the code and a name, and keeps neither in the window’s storage', async () => {
    const mock = await openJoin();
    expect(await violations()).toEqual([]);
    await typeCode(' 4k7m qx2t-9phd w3ra ');
    await screen.findByRole('heading', { name: joining.doneTitle });
    expect((await mock.endpoints()).map((e) => e.label)).toContain('Shared server');
    expect(JSON.stringify(window.localStorage)).not.toContain('4K7M');
    await click(joining.toServers);
    await screen.findByRole('heading', { level: 1, name: 'Servers' });
  });

  it('says why a code was not taken, in the service’s words, and keeps what was typed', async () => {
    const mock = await openJoin();
    await typeCode('AAAA-AAAA-AAAA-AAAA');
    expect((await view().findByRole('alert')).textContent).toContain('already used, or older than ten minutes');
    expect((screen.getByLabelText(joining.codeLabel) as HTMLInputElement).value).toBe('AAAA-AAAA-AAAA-AAAA');
    expect((await mock.endpoints()).map((e) => e.label)).not.toContain('Shared server');
  });

  it('waits for the approval, and adds the server once it is given', async () => {
    const mock = await openJoin({ holdChanges: true });
    await typeCode();
    expect(await screen.findByText(joining.held)).toBeTruthy();
    expect((await mock.endpoints()).map((e) => e.label)).not.toContain('Shared server');
    await press(/^Approve: Joining the server/);
    await screen.findByRole('heading', { name: joining.doneTitle });
    expect((await mock.endpoints()).map((e) => e.label)).toContain('Shared server');
  });

  it('adds nothing when the approval is dropped', async () => {
    const mock = await openJoin({ holdChanges: true });
    await typeCode();
    await press(/^Drop: Joining the server/);
    expect(await screen.findByText(joining.dropped)).toBeTruthy();
    expect((await mock.endpoints()).map((e) => e.label)).not.toContain('Shared server');
  });

  it('leaves the long invite one click away', async () => {
    await openJoin();
    await click(joining.inviteInstead);
    await screen.findByRole('heading', { level: 1, name: 'Join a friend’s server' });
  });
});

describe('the people on your server', () => {
  it('lists them, and makes a code with the time it has left', async () => {
    await openPeople();
    const list = await screen.findByRole('list', { name: people.listHeading });
    expect(list.textContent).toContain('Ravi phone');
    expect(list.textContent).toContain('Added by first device');
    expect(await violations()).toEqual([]);
    await click(people.make);
    expect((await screen.findByTestId('join-code')).textContent).toBe(MOCK_JOIN_CODE);
    expect(screen.getByText(/^Works once, for (10:00|9:5\d) more\.$/)).toBeTruthy();
    expect(screen.getByRole('img', { name: people.codeLabel })).toBeTruthy();
    expect(await violations()).toEqual([]);
  });

  it('stops showing a code once its ten minutes are over', async () => {
    await openPeople();
    await press(people.make);
    await screen.findByTestId('join-code');
    vi.spyOn(Date, 'now').mockReturnValue(Date.now() + 601_000);
    await vi.waitFor(() => expect(screen.queryByTestId('join-code')).toBeNull(), { timeout: 3000 });
    expect(screen.getByText(people.expired)).toBeTruthy();
  });

  it('asks before removing someone, and removes them', async () => {
    await openPeople();
    await press('Remove Ravi phone');
    expect(screen.getByText('Ravi phone will stop being able to use this server.')).toBeTruthy();
    await click(people.keep);
    await click('Remove Ravi phone');
    await click(people.removeYes);
    await vi.waitFor(() => expect(view().queryByText('Ravi phone')).toBeNull());
  });

  it('lets the owner give and take back the right to add people', async () => {
    await openPeople();
    await press('Let Ravi phone add people');
    await screen.findByRole('button', { name: 'Stop Ravi phone adding people' });
    expect(view().getByText(/Can add people/)).toBeTruthy();
    await click('Stop Ravi phone adding people');
    await screen.findByRole('button', { name: 'Let Ravi phone add people' });
  });

  it('shows the code only after the approval it waits for', async () => {
    await openPeople({ holdChanges: true });
    await press(people.make);
    expect(await screen.findByText(people.held)).toBeTruthy();
    expect(screen.queryByTestId('join-code')).toBeNull();
    await press(/^Approve: Making a join code/);
    expect((await screen.findByTestId('join-code')).textContent).toBe(MOCK_JOIN_CODE);
  });

  it('makes no code when the approval is dropped', async () => {
    await openPeople({ holdChanges: true });
    await press(people.make);
    await press(/^Drop: Making a join code/);
    expect(await screen.findByText(people.dropped)).toBeTruthy();
    expect(screen.queryByTestId('join-code')).toBeNull();
  });

  it('gives a friend no way to add or remove, only to leave', async () => {
    const mock = await openJoin();
    await typeCode();
    await press(joining.toServers);
    await press('People on Shared server');
    expect(await screen.findByText(people.notAllowed)).toBeTruthy();
    expect(screen.queryByRole('button', { name: people.make })).toBeNull();
    expect(screen.queryByRole('button', { name: /^Remove / })).toBeNull();
    expect(view().queryByText('first device')).toBeNull();
    await click(people.leave);
    await click(people.leaveYes);
    await screen.findByRole('heading', { level: 1, name: 'Servers' });
    expect((await mock.endpoints()).map((e) => e.label)).not.toContain('Shared server');
  });

  it('offers to turn join codes on for a server that does not answer, and says why that failed', async () => {
    await openPeople({ noDoor: true, sshFails: true });
    expect((await view().findByRole('alert')).textContent).toContain('could not be reached');
    await click(people.turnOn);
    expect(await screen.findByText(/did not accept that key/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: people.make })).toBeNull();
    expect(await violations()).toEqual([]);
  });

  it('reads the list once join codes are on', async () => {
    await openPeople({ noDoor: true });
    await press(people.turnOn);
    await screen.findByRole('button', { name: people.make });
  });
});
