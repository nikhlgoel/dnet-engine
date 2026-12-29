/**
 * T249 (ADR-0015) — what the setup window shows, decided without a window.
 *
 * Everything from the program is checked before it is believed: an answer that is not understood is a failure,
 * never a success, and an unknown state shows no screen with a button on it.
 */
import type { Shape } from '../lib/describe';
import type { Lamp } from '../lib/model';

/** The screen the program opens on. It decides this from what is installed and from its own payload. */
export type Screen = 'welcome' | 'update' | 'reinstall' | 'newer' | 'remove' | 'nothing';
export type Job = 'install' | 'remove';
/** The steps the program really takes. Nothing here is a percentage. */
export type Stage = 'unpack' | 'install' | 'remove' | 'finish';
export type FailureCode = 'write' | 'start' | 'installer' | 'uninstaller' | 'uninstaller-missing' | 'location' | 'unknown';
/** Something that did not go to plan in a job that still succeeded. */
export type Note = 'autostart-not-saved' | 'shortcut-kept' | 'not-opened' | 'cleared-at-restart';

export interface SetupState {
  screen: Screen;
  /** The version this setup carries (or, when removing, its own). */
  version: string;
  /** The version Windows lists as installed, if any. */
  installed: string | null;
}

export interface Failure {
  ok: false;
  code: FailureCode;
  /** The exit code of the program that failed, when it ran. */
  exit: number | null;
  detail: string;
  hasLog: boolean;
}

export type Outcome = { ok: true; opened: boolean; notes: Note[] } | Failure;

export type View =
  | { at: 'choose'; screen: Screen }
  | { at: 'working'; job: Job; stage: Stage }
  | { at: 'done'; job: Job; opened: boolean; notes: Note[] }
  | { at: 'failed'; job: Job; code: FailureCode; exit: number | null; detail: string; hasLog: boolean };

const SCREENS: readonly Screen[] = ['welcome', 'update', 'reinstall', 'newer', 'remove', 'nothing'];
const STAGES: readonly Stage[] = ['unpack', 'install', 'remove', 'finish'];
const CODES: readonly FailureCode[] = ['write', 'start', 'installer', 'uninstaller', 'uninstaller-missing', 'location', 'unknown'];
const NOTES: readonly Note[] = ['autostart-not-saved', 'shortcut-kept', 'not-opened', 'cleared-at-restart'];

const object = (raw: unknown): Record<string, unknown> =>
  typeof raw === 'object' && raw !== null ? (raw as Record<string, unknown>) : {};

const oneOf = <T extends string>(list: readonly T[], raw: unknown): T | null => list.find((item) => item === raw) ?? null;

export function parseState(raw: unknown): SetupState | null {
  const o = object(raw);
  const screen = oneOf(SCREENS, o.screen);
  if (screen === null || typeof o.version !== 'string') return null;
  return { screen, version: o.version, installed: typeof o.installed === 'string' ? o.installed : null };
}

export function parseStage(raw: unknown): Stage | null {
  return oneOf(STAGES, raw);
}

export function parseOutcome(raw: unknown): Outcome {
  const o = object(raw);
  if (o.ok === true) {
    const notes = Array.isArray(o.notes) ? o.notes.flatMap((n) => oneOf(NOTES, n) ?? []) : [];
    return { ok: true, opened: o.opened === true, notes };
  }
  return {
    ok: false,
    code: oneOf(CODES, o.code) ?? 'unknown',
    exit: typeof o.exit === 'number' && Number.isFinite(o.exit) ? o.exit : null,
    detail: typeof o.detail === 'string' ? o.detail : '',
    hasLog: o.hasLog === true,
  };
}

export function stagesFor(job: Job): readonly Stage[] {
  return job === 'install' ? ['unpack', 'install', 'finish'] : ['remove', 'finish'];
}

/**
 * The dot figure, the product's signature: a ring while DNet Engine is not on this computer, closing into a sphere
 * once it is; the ring with its sweeping arc while working; the broken cube when something failed.
 */
export function figureFor(view: View): { shape: Shape; lamp: Lamp } {
  switch (view.at) {
    case 'choose':
      return view.screen === 'welcome' || view.screen === 'nothing'
        ? { shape: 'ring', lamp: 'ok' }
        : { shape: 'sphere', lamp: 'ok' };
    case 'working':
      return { shape: 'ring', lamp: 'probe' };
    case 'done':
      return view.job === 'install' ? { shape: 'sphere', lamp: 'ok' } : { shape: 'ring', lamp: 'off' };
    case 'failed':
      return { shape: 'cube', lamp: 'fail' };
  }
}
