/** T249 — every word the setup window says. Sentence case; what happened, then what to do. */
import type { FailureCode, Job, Note, Stage } from './model';

export const words = {
  window: { label: 'Window', title: 'DNet Engine setup', minimize: 'Minimize', close: 'Close window', closeBusy: 'Wait until this has finished' },
  figure: 'DNet Engine',
  version: (version: string): string => `Version ${version}`,

  welcome: {
    title: 'Install DNet Engine',
    lede: 'It keeps your connection working on restrictive and unreliable networks.',
    adds: 'Setup adds a background service, a tray icon and a window.',
    autostart: 'Start DNet Engine when I sign in',
    shortcut: 'Add a desktop shortcut',
    open: 'Open it when setup finishes',
    action: 'Install',
    licence: 'Licence (GPL-3.0)',
  },
  update: {
    title: 'Update DNet Engine',
    lede: (from: string, to: string): string => `From version ${from} to ${to}.`,
    keeps: 'Your saved servers and settings are kept. If you are connected, the connection drops while it updates.',
    action: 'Update',
  },
  reinstall: {
    title: 'Install it again',
    lede: (version: string): string => `Version ${version} is already installed.`,
    keeps: 'Installing it again replaces its files and keeps your saved servers and settings. The connection drops meanwhile.',
    action: 'Reinstall',
  },
  newer: {
    title: 'A newer version is installed',
    lede: (installed: string, setup: string): string =>
      `This computer has version ${installed}. This setup is version ${setup}, which is older, so nothing was changed.`,
    how: 'To go back to the older version, remove DNet Engine first.',
  },
  nothing: { title: 'DNet Engine is not installed', lede: 'There is nothing to remove.' },

  remove: {
    title: 'Remove DNet Engine',
    lede: 'The app and its background service are removed, and your network settings are put back.',
    delete: 'Also delete my saved servers and keys',
    kept: 'Left unticked, they stay on this computer for next time.',
    warning: 'This cannot be undone. To use those servers again you will need their details or a new invite.',
    action: 'Remove',
    actionDelete: 'Remove and delete',
    cancel: 'Cancel',
  },

  working: {
    install: 'Installing DNet Engine',
    update: 'Updating DNet Engine',
    remove: 'Removing DNet Engine',
    stay: 'Keep this window open until it has finished.',
    steps: 'Steps',
    done: 'done',
    now: 'in progress',
    waiting: 'waiting',
  },
  stages: {
    install: { unpack: 'Unpacking the files', install: 'Installing the app and its service', finish: 'Finishing up', remove: '' },
    update: { unpack: 'Unpacking the files', install: 'Updating the app and its service', finish: 'Finishing up', remove: '' },
    remove: { remove: 'Removing the app and its service', finish: 'Clearing up', unpack: '', install: '' },
  } satisfies Record<'install' | 'update' | 'remove', Record<Stage, string>>,

  done: {
    installed: 'DNet Engine is installed',
    updated: 'DNet Engine is updated',
    removed: 'DNet Engine is removed',
    opening: 'It is opening now.',
    findIt: 'You can open it from the Start menu.',
    kept: 'Your saved servers and keys were kept on this computer.',
    deleted: 'Your saved servers and keys were deleted.',
    open: 'Open DNet Engine',
    close: 'Close',
  },
  notes: {
    'autostart-not-saved': 'Your choice about starting at sign-in could not be saved. Change it in the app, under Settings.',
    'shortcut-kept': 'The desktop shortcut could not be removed. You can delete it yourself.',
    'not-opened': 'It could not be opened from here. Open it from the Start menu.',
    'cleared-at-restart': 'A few setup files are cleared the next time Windows starts.',
  } satisfies Record<Note, string>,

  failed: {
    title: { install: 'Setup did not finish', update: 'DNet Engine was not updated', remove: 'DNet Engine was not removed' },
    happened: 'What happened',
    todo: 'What to do',
    again: 'Try again',
    log: 'Open the log',
    logFailed: 'The log could not be opened.',
  },
  problems: {
    write: {
      what: () => 'Setup could not write its files under Program Files.',
      todo: 'Check that the disk has free space and that security software is not blocking setup, then try again.',
    },
    start: {
      what: () => 'The installer could not be started.',
      todo: 'Security software may have blocked it. Check the file you downloaded, then try again.',
    },
    installer: {
      what: (exit: number | null) => `The installer stopped before it finished${code(exit)}.`,
      todo: 'Your saved servers are not affected. Restart Windows and run this setup again. If it fails again, open the log and report it.',
    },
    uninstaller: {
      what: (exit: number | null) => `The uninstaller stopped before it finished${code(exit)}.`,
      todo: 'It may not have been able to restore your network settings. Restart Windows, then remove it again.',
    },
    'uninstaller-missing': {
      what: () => 'The uninstaller is not in the install folder.',
      todo: 'Install DNet Engine again with its setup, then remove it.',
    },
    location: {
      what: () => 'The recorded install folder is not inside Program Files, so nothing in it was run.',
      todo: 'Install DNet Engine again with its setup, then remove it.',
    },
    unknown: {
      what: () => 'Something went wrong.',
      todo: 'Try again. If it fails again, restart Windows.',
    },
  } satisfies Record<FailureCode, { what: (exit: number | null) => string; todo: string }>,

  broken: { title: 'Setup could not start', lede: 'Close this window and run setup again.' },

  licence: { title: 'Licence', back: 'Back' },
} as const;

function code(exit: number | null): string {
  return exit === null ? '' : ` (code ${exit})`;
}

export const jobName = (job: Job, update: boolean): 'install' | 'update' | 'remove' =>
  job === 'remove' ? 'remove' : update ? 'update' : 'install';
