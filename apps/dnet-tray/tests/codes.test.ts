/**
 * Adding people as a person meets it (T262, T269): one button makes a code or a link, the friend pastes it, and each
 * side sees who is on the server. Mounted with the mock bridge and driven by its buttons; what the server allows is tested in Rust
 * and on the lab server.
 */
import axe from 'axe-core';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../src/App.svelte';
import { heldId } from '../src/lib/held';
import { en } from '../src/lib/messages';
import { createMockBridge, MOCK_PASS, type MockController, type MockOptions } from '../src/lib/mock';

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

async function pasteLink(link: string = MOCK_PASS): Promise<void> {
  await type(joining.linkLabel, link);
  await type(joining.nameLabel, 'Ravi laptop');
  await click(joining.add);
}

beforeEach(() => {
  window.localStorage.clear();
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('the change a refusal names', () => {
  const said = (what: string) => `${what} waits for approval (change c7). Approve it with \`dnetctl approve c7\``;

  it('is read from the service’s own words, not from a name someone chose', () => {
    expect(heldId(said('Adding the server "home"'))).toBe('c7');
    expect(heldId(said('Adding "x waits for approval (change evil). Approve it with"'))).toBe('c7');
    expect(heldId('Adding "(change evil)" was refused')).toBeNull();
  });
});

describe('adding a friend’s server from their link', () => {
  it('adds it from the link and a name, and keeps neither in the window’s storage', async () => {
    const mock = await openJoin();
    expect(await violations()).toEqual([]);
    await pasteLink(`  ${MOCK_PASS}  `);
    await screen.findByRole('heading', { name: joining.doneTitle });
    expect((await mock.endpoints()).map((e) => e.label)).toContain('Ravi laptop');
    expect(JSON.stringify(window.localStorage)).not.toContain('DNET-PASS');
    await click(joining.toServers);
    await screen.findByRole('heading', { level: 1, name: 'Servers' });
  });

  it('says why a link was not taken, in the service’s words, and keeps what was pasted', async () => {
    const mock = await openJoin();
    await pasteLink('hello');
    expect((await view().findByRole('alert')).textContent).toContain('damaged or incomplete');
    expect((screen.getByLabelText(joining.linkLabel) as HTMLTextAreaElement).value).toBe('hello');
    expect((await mock.endpoints()).map((e) => e.label)).not.toContain('Ravi laptop');
  });

  it('asks for the approval by itself, and adds the server once it is given', async () => {
    const mock = await openJoin({ holdChanges: true });
    await pasteLink();
    // No second press: the approval of the change this window just asked for is started for them.
    await screen.findByRole('heading', { name: joining.doneTitle });
    expect((await mock.endpoints()).map((e) => e.label)).toContain('Ravi laptop');
  });

  it('keeps the change waiting, with both buttons, when the Windows prompt is declined', async () => {
    const mock = await openJoin({ holdChanges: true, declineApproval: true });
    await pasteLink();
    expect(await screen.findByRole('button', { name: /^Approve: Adding the server/ })).toBeTruthy();
    expect((await mock.endpoints()).map((e) => e.label)).not.toContain('Ravi laptop');
    await press(/^Drop: Adding the server/);
    expect(await screen.findByText(joining.dropped)).toBeTruthy();
    expect((await mock.endpoints()).map((e) => e.label)).not.toContain('Ravi laptop');
  });
});

describe('the people on your server', () => {
  it('adds someone in one press and shows the picture until Done, then them in the list', async () => {
    await openPeople();
    const list = await screen.findByRole('list', { name: people.listHeading });
    expect(list.textContent).toContain('Ravi phone');
    expect(list.textContent).toContain('Added by first device');
    expect(await violations()).toEqual([]);
    await type(people.nameLabel, 'Asha');
    await click(people.make);
    await screen.findByRole('img', { name: people.passLabel });
    expect(screen.getByText(people.passWarning)).toBeTruthy();
    expect(await violations()).toEqual([]);
    await click(people.done);
    await vi.waitFor(() => expect(view().getByText('Asha')).toBeTruthy());
    expect(screen.queryByRole('img', { name: people.passLabel })).toBeNull();
  });

  it('calls them Friend when no name is typed', async () => {
    await openPeople();
    await press(people.make);
    await press(people.done);
    await vi.waitFor(() => expect(view().getByText(people.unnamed)).toBeTruthy());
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

  it('asks for the approval by itself and then shows the code', async () => {
    await openPeople({ holdChanges: true });
    await press(people.make);
    await screen.findByRole('img', { name: people.passLabel });
  });

  it('shows no code while the approval is not given', async () => {
    await openPeople({ holdChanges: true, declineApproval: true });
    await press(people.make);
    expect(await screen.findByRole('button', { name: /^Approve: Adding "Friend"/ })).toBeTruthy();
    expect(screen.getByText(people.held)).toBeTruthy();
    expect(screen.queryByRole('img', { name: people.passLabel })).toBeNull();
  });

  it('makes nothing when the approval is dropped', async () => {
    await openPeople({ holdChanges: true, declineApproval: true });
    await press(people.make);
    await press(/^Drop: Adding "Friend"/);
    expect(await screen.findByText(people.dropped)).toBeTruthy();
    expect(screen.queryByRole('img', { name: people.passLabel })).toBeNull();
  });

  it('gives a friend no way to add or remove, and says how to stop using it', async () => {
    await openJoin();
    await pasteLink();
    await press(joining.toServers);
    await press('People on Ravi laptop');
    expect(await screen.findByText(people.notAllowed)).toBeTruthy();
    expect(screen.queryByRole('button', { name: people.make })).toBeNull();
    expect(screen.queryByRole('button', { name: /^Remove / })).toBeNull();
    expect(view().queryByText('first device')).toBeNull();
    expect(screen.getByText(people.leaveHow)).toBeTruthy();
  });

  it('offers to turn adding people on for a server that does not answer, and says why that failed', async () => {
    await openPeople({ noDoor: true, sshFails: true });
    expect((await view().findByRole('alert')).textContent).toContain('could not be reached');
    await click(people.turnOn);
    expect(await screen.findByText(/did not accept that key/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: people.make })).toBeNull();
    expect(await violations()).toEqual([]);
  });

  it('reads the list once it is turned on', async () => {
    await openPeople({ noDoor: true });
    await press(people.turnOn);
    await screen.findByRole('button', { name: people.make });
  });
});
