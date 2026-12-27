/**
 * T249 — a stand-in for the program, so the window can be looked at in a browser. The address chooses the scene:
 * `?screen=welcome|update|reinstall|newer|remove|nothing`, `&end=fail|done` (otherwise a job stays working),
 * `&code=installer|write|…`, `&open=no`. Never reached inside the real program.
 */
import type { SetupBridge } from './bridge';
import { parseOutcome, parseState, stagesFor, type Job, type Outcome, type Stage } from './model';

export function createMockSetup(query: URLSearchParams): SetupBridge {
  const screen = query.get('screen') ?? 'welcome';
  let listener: (stage: Stage) => void = () => undefined;

  function job(kind: Job): Promise<Outcome> {
    const stages = stagesFor(kind);
    const end = query.get('end');
    return new Promise((resolve) => {
      if (end === null) {
        // Stops on the longest step, which is the one worth looking at.
        setTimeout(() => listener(stages[kind === 'install' ? 1 : 0] as Stage), 100);
        return;
      }
      setTimeout(() => {
        resolve(
          parseOutcome(
            end === 'fail'
              ? {
                  ok: false,
                  code: query.get('code') ?? 'installer',
                  exit: 2,
                  detail: 'the installer exited with code 2; service: STOPPED',
                  hasLog: true,
                }
              : { ok: true, opened: query.get('open') !== 'no', notes: kind === 'remove' ? ['cleared-at-restart'] : [] },
          ),
        );
      }, 300);
    });
  }

  return {
    state: async () =>
      parseState({
        screen,
        version: '0.2.3',
        installed: { update: '0.2.2', reinstall: '0.2.3', newer: '0.3.0', remove: '0.2.3' }[screen] ?? null,
      }),
    install: () => job('install'),
    remove: () => job('remove'),
    openApp: async () => true,
    openLog: async () => true,
    onStage: async (next) => {
      listener = next;
      return () => undefined;
    },
    minimize: async () => undefined,
    startDrag: async () => undefined,
    close: async () => undefined,
    ready: async () => undefined,
  };
}
