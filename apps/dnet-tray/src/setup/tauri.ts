/** T249 — the real bridge: the program's commands (apps/dnet-setup/src/shell.rs). Every answer is checked. */
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import type { SetupBridge } from './bridge';
import { parseOutcome, parseStage, parseState, type Outcome } from './model';

/** A command that could not be run is a failed job, never a finished one. */
async function job(command: string, args: Record<string, unknown>): Promise<Outcome> {
  try {
    return parseOutcome(await invoke<unknown>(command, args));
  } catch (error) {
    return parseOutcome({ ok: false, detail: String(error) });
  }
}

async function ask(command: string): Promise<boolean> {
  try {
    return (await invoke<unknown>(command)) !== false;
  } catch {
    return false;
  }
}

export function createSetupBridge(): SetupBridge {
  return {
    state: async () => {
      try {
        return parseState(await invoke<unknown>('setup_state'));
      } catch {
        return null;
      }
    },
    install: (options) => job('setup_install', { options }),
    remove: (deleteData) => job('setup_remove', { deleteData }),
    openApp: () => ask('setup_open_app'),
    openLog: () => ask('setup_open_log'),
    onStage: (listener) =>
      listen<unknown>('dnet-setup:stage', (event) => {
        const stage = parseStage(event.payload);
        if (stage !== null) listener(stage);
      }),
    minimize: async () => void (await ask('window_minimize')),
    startDrag: async () => void (await ask('window_start_drag')),
    close: async () => void (await ask('window_close')),
    ready: async () => void (await ask('window_ready')),
  };
}
