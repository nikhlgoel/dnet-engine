/**
 * T249 — the setup window against a stand-in program: each screen, what it sends, one primary button per screen,
 * nothing irreversible without being asked for, and the licence of the product readable before installing.
 */
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import axe from 'axe-core';
import Setup from '../src/setup/Setup.svelte';
import type { SetupBridge } from '../src/setup/bridge';
import type { Outcome, SetupState, Stage } from '../src/setup/model';

afterEach(cleanup);

const done: Outcome = { ok: true, opened: true, notes: [] };

interface Fake extends SetupBridge {
  stage(stage: Stage): void;
  finish(outcome: Outcome): void;
}

function fake(state: SetupState | null): Fake {
  let listener: (stage: Stage) => void = () => undefined;
  let finish: (outcome: Outcome) => void = () => undefined;
  const job = (): Promise<Outcome> => new Promise((resolve) => (finish = resolve));
  return {
    state: vi.fn(async () => state),
    install: vi.fn(job),
    remove: vi.fn(job),
    openApp: vi.fn(async () => true),
    openLog: vi.fn(async () => true),
    onStage: vi.fn(async (next) => {
      listener = next;
      return () => undefined;
    }),
    minimize: vi.fn(async () => undefined),
    startDrag: vi.fn(async () => undefined),
    close: vi.fn(async () => undefined),
    ready: vi.fn(async () => undefined),
    stage: (stage) => listener(stage),
    finish: (outcome) => finish(outcome),
  };
}

const at = (screenName: SetupState['screen'], installed: string | null = null): SetupState => ({
  screen: screenName,
  version: '0.2.3',
  installed,
});

async function open(state: SetupState | null): Promise<Fake> {
  const bridge = fake(state);
  render(Setup, { props: { bridge, licence: 'GNU GENERAL PUBLIC LICENSE\nVersion 3' } });
  await vi.waitFor(() => expect(screen.queryByRole('heading', { level: 1 })).not.toBeNull());
  return bridge;
}

const heading = (): string => screen.getByRole('heading', { level: 1 }).textContent?.trim() ?? '';
const button = (name: string): HTMLButtonElement => screen.getByRole('button', { name }) as HTMLButtonElement;
const primaries = (): number => document.querySelectorAll('.btn.primary').length;
const tick = (name: string): HTMLInputElement => screen.getByRole('checkbox', { name }) as HTMLInputElement;

async function accessible(): Promise<void> {
  const result = await axe.run(document.body, {
    runOnly: ['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'],
    rules: { 'color-contrast': { enabled: false } },
  });
  expect(result.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`)).toEqual([]);
}

describe('welcome', () => {
  it('offers to install, with the three choices on, and says it is ready', async () => {
    const bridge = await open(at('welcome'));
    expect(heading()).toBe('Install DNet Engine');
    expect(tick('Start DNet Engine when I sign in').checked).toBe(true);
    expect(tick('Add a desktop shortcut').checked).toBe(true);
    expect(tick('Open it when setup finishes').checked).toBe(true);
    expect(primaries()).toBe(1);
    expect(bridge.ready).toHaveBeenCalledOnce();
    await accessible();
  });

  it('sends the choices as they were left', async () => {
    const bridge = await open(at('welcome'));
    await fireEvent.click(tick('Add a desktop shortcut'));
    await fireEvent.click(button('Install'));
    expect(bridge.install).toHaveBeenCalledExactlyOnceWith({ autostart: true, desktopShortcut: false, openWhenDone: true });
  });

  it('shows the licence on request and goes back', async () => {
    await open(at('welcome'));
    await fireEvent.click(button('Licence (GPL-3.0)'));
    expect(heading()).toBe('Licence');
    expect(document.body.textContent).toContain('GNU GENERAL PUBLIC LICENSE');
    await accessible();
    await fireEvent.click(button('Back'));
    expect(heading()).toBe('Install DNet Engine');
  });
});

describe('over an installed version', () => {
  it('says from which version to which, and keeps the person’s choices out of it', async () => {
    const bridge = await open(at('update', '0.2.2'));
    expect(heading()).toBe('Update DNet Engine');
    expect(document.body.textContent).toContain('From version 0.2.2 to 0.2.3.');
    expect(screen.queryByRole('checkbox', { name: 'Start DNet Engine when I sign in' })).toBeNull();
    expect(screen.queryByRole('checkbox', { name: 'Add a desktop shortcut' })).toBeNull();
    await fireEvent.click(button('Update'));
    expect(bridge.install).toHaveBeenCalledOnce();
    expect(heading()).toBe('Updating DNet Engine');
    bridge.finish(done);
    await vi.waitFor(() => expect(heading()).toBe('DNet Engine is updated'));
  });

  it('offers to install the same version again', async () => {
    await open(at('reinstall', '0.2.3'));
    expect(button('Reinstall')).toBeTruthy();
    expect(primaries()).toBe(1);
  });

  it('calls putting the same version on again installing, not updating', async () => {
    const bridge = await open(at('reinstall', '0.2.3'));
    await fireEvent.click(button('Reinstall'));
    expect(heading()).toBe('Installing DNet Engine');
    bridge.finish(done);
    await vi.waitFor(() => expect(heading()).toBe('DNet Engine is installed'));
  });

  it('changes nothing over a newer version', async () => {
    const bridge = await open(at('newer', '0.3.0'));
    expect(heading()).toBe('A newer version is installed');
    await fireEvent.click(button('Close'));
    expect(bridge.close).toHaveBeenCalledOnce();
    expect(bridge.install).not.toHaveBeenCalled();
  });
});

describe('while installing', () => {
  it('names the real steps, marks where it is, shows no percentage and cannot be closed', async () => {
    const bridge = await open(at('welcome'));
    await fireEvent.click(button('Install'));
    bridge.stage('install');
    await vi.waitFor(() => expect(screen.getByText('Installing the app and its service').closest('li')?.dataset.state).toBe('now'));
    expect(screen.getByText('Unpacking the files').closest('li')?.dataset.state).toBe('done');
    expect(screen.getByText('Finishing up').closest('li')?.dataset.state).toBe('waiting');
    expect(document.body.textContent).not.toContain('%');
    expect(screen.queryByRole('progressbar')).toBeNull();
    expect(button('Close window').disabled).toBe(true);
    expect(primaries()).toBe(0);
    await accessible();
  });

  it('starts the job once however often the button is pressed', async () => {
    const bridge = await open(at('welcome'));
    const install = button('Install');
    await Promise.all([fireEvent.click(install), fireEvent.click(install)]);
    expect(bridge.install).toHaveBeenCalledOnce();
  });
});

describe('when it is done', () => {
  it('closes with the one button when the app is opening', async () => {
    const bridge = await open(at('welcome'));
    await fireEvent.click(button('Install'));
    bridge.finish(done);
    await vi.waitFor(() => expect(heading()).toBe('DNet Engine is installed'));
    expect(document.body.textContent).toContain('It is opening now.');
    expect(primaries()).toBe(1);
    await accessible();
  });

  it('offers to open it when it was not asked to', async () => {
    const bridge = await open(at('welcome'));
    await fireEvent.click(tick('Open it when setup finishes'));
    await fireEvent.click(button('Install'));
    bridge.finish({ ok: true, opened: false, notes: [] });
    await vi.waitFor(() => expect(button('Open DNet Engine')).toBeTruthy());
    expect(primaries()).toBe(1);
    await fireEvent.click(button('Open DNet Engine'));
    expect(bridge.openApp).toHaveBeenCalledOnce();
    await vi.waitFor(() => expect(bridge.close).toHaveBeenCalledOnce());
  });

  it('says so when it could not be opened', async () => {
    const bridge = await open(at('welcome'));
    await fireEvent.click(button('Install'));
    bridge.finish({ ok: true, opened: false, notes: ['not-opened'] });
    await vi.waitFor(() => expect(document.body.textContent).toContain('Open it from the Start menu.'));
    expect(screen.queryByRole('button', { name: 'Open DNet Engine' })).toBeNull();
  });
});

describe('when it fails', () => {
  const failure: Outcome = { ok: false, code: 'installer', exit: 2, detail: 'the installer exited with code 2', hasLog: true };

  it('says what happened and what to do, whole, and opens the log', async () => {
    const bridge = await open(at('welcome'));
    await fireEvent.click(button('Install'));
    bridge.finish(failure);
    await vi.waitFor(() => expect(heading()).toBe('Setup did not finish'));
    expect(document.body.textContent).toContain('The installer stopped before it finished (code 2).');
    expect(document.body.textContent).toContain('Restart Windows and run this setup again.');
    expect(primaries()).toBe(1);
    await fireEvent.click(button('Open the log'));
    expect(bridge.openLog).toHaveBeenCalledOnce();
    await accessible();
  });

  it('runs the same job again with the same choices', async () => {
    const bridge = await open(at('welcome'));
    await fireEvent.click(tick('Add a desktop shortcut'));
    await fireEvent.click(button('Install'));
    bridge.finish(failure);
    await vi.waitFor(() => expect(button('Try again')).toBeTruthy());
    await fireEvent.click(button('Try again'));
    expect(bridge.install).toHaveBeenLastCalledWith({ autostart: true, desktopShortcut: false, openWhenDone: true });
    expect(bridge.install).toHaveBeenCalledTimes(2);
  });

  it('shows no log button when there is no log', async () => {
    const bridge = await open(at('welcome'));
    await fireEvent.click(button('Install'));
    bridge.finish({ ...failure, hasLog: false });
    await vi.waitFor(() => expect(heading()).toBe('Setup did not finish'));
    expect(screen.queryByRole('button', { name: 'Open the log' })).toBeNull();
  });
});

describe('removing', () => {
  it('keeps the saved servers unless asked, and says what deleting means', async () => {
    const bridge = await open(at('remove', '0.2.3'));
    expect(heading()).toBe('Remove DNet Engine');
    const box = tick('Also delete my saved servers and keys');
    expect(box.checked).toBe(false);
    expect(document.body.textContent).not.toContain('cannot be undone');
    await accessible();

    await fireEvent.click(button('Remove'));
    expect(bridge.remove).toHaveBeenCalledExactlyOnceWith(false);
    bridge.stage('remove');
    await vi.waitFor(() => expect(heading()).toBe('Removing DNet Engine'));
    expect(button('Close window').disabled).toBe(true);
    bridge.finish({ ok: true, opened: false, notes: ['cleared-at-restart'] });
    await vi.waitFor(() => expect(heading()).toBe('DNet Engine is removed'));
    expect(document.body.textContent).toContain('were kept');
    expect(document.body.textContent).toContain('next time Windows starts');
    expect(primaries()).toBe(1);
  });

  it('warns before deleting, and the button says it deletes', async () => {
    const bridge = await open(at('remove', '0.2.3'));
    await fireEvent.click(tick('Also delete my saved servers and keys'));
    expect(document.body.textContent).toContain('This cannot be undone.');
    await fireEvent.click(button('Remove and delete'));
    expect(bridge.remove).toHaveBeenCalledExactlyOnceWith(true);
    bridge.finish({ ok: true, opened: false, notes: [] });
    await vi.waitFor(() => expect(document.body.textContent).toContain('were deleted'));
  });

  it('puts the keyboard on Cancel, not on Remove', async () => {
    const bridge = await open(at('remove', '0.2.3'));
    await vi.waitFor(() => expect(document.activeElement).toBe(button('Cancel')));
    await fireEvent.click(button('Cancel'));
    expect(bridge.close).toHaveBeenCalledOnce();
    expect(bridge.remove).not.toHaveBeenCalled();
  });
});

describe('an answer that is not understood', () => {
  it('offers only to close', async () => {
    await open(null);
    expect(heading()).toBe('Setup could not start');
    expect(screen.queryByRole('button', { name: 'Install' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Remove' })).toBeNull();
  });
});
