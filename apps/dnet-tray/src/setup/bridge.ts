/**
 * T249 (ADR-0015) — everything the setup window may ask of the program (apps/dnet-setup). Nine named commands and
 * one event, and nothing wider: the page names no path, no program and no argument.
 */
import type { Outcome, SetupState, Stage } from './model';

export interface InstallOptions {
  autostart: boolean;
  desktopShortcut: boolean;
  openWhenDone: boolean;
}

export interface SetupBridge {
  /** What the program opens on; `null` when the answer is not understood. */
  state(): Promise<SetupState | null>;
  install(options: InstallOptions): Promise<Outcome>;
  remove(deleteData: boolean): Promise<Outcome>;
  /** Open the installed app as the signed-in person, not elevated. */
  openApp(): Promise<boolean>;
  openLog(): Promise<boolean>;
  onStage(listener: (stage: Stage) => void): Promise<() => void>;
  minimize(): Promise<void>;
  startDrag(): Promise<void>;
  /** The program refuses while it is installing or removing. */
  close(): Promise<void>;
  /** The page is drawn; without this the program shows the NSIS installer instead of a blank window. */
  ready(): Promise<void>;
}
