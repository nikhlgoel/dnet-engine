/**
 * T249 — what the setup window makes of the program's answers. The shapes are golden files under
 * apps/dnet-setup/core/tests/fixtures: the program's own tests write the same ones.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { figureFor, parseOutcome, parseStage, parseState, stagesFor, type View } from '../src/setup/model';

const fixture = (name: string): unknown =>
  JSON.parse(readFileSync(join(__dirname, '..', '..', 'dnet-setup', 'core', 'tests', 'fixtures', name), 'utf8'));

describe('the state the program reports', () => {
  it('reads the golden file', () => {
    expect(parseState(fixture('state.json'))).toEqual({ screen: 'update', version: '0.2.3', installed: '0.2.2' });
  });

  it('refuses anything it does not know, rather than guessing a screen', () => {
    for (const raw of [null, 'welcome', {}, { screen: 'format-disk', version: '1.0.0', installed: null }, { screen: 'welcome' }]) {
      expect(parseState(raw)).toBeNull();
    }
    expect(parseState({ screen: 'welcome', version: '1.0.0', installed: 7 })?.installed).toBeNull();
  });
});

describe('the outcome of an install or a removal', () => {
  it('reads the golden files', () => {
    expect(parseOutcome(fixture('outcome-done.json'))).toEqual({ ok: true, opened: false, notes: ['not-opened'] });
    expect(parseOutcome(fixture('outcome-failed.json'))).toEqual({
      ok: false,
      code: 'installer',
      exit: 2,
      detail: 'the installer exited with code 2',
      hasLog: true,
    });
  });

  it('treats a shapeless answer as a failure, never as success', () => {
    for (const raw of [undefined, null, {}, { ok: 'true' }, 'done']) {
      expect(parseOutcome(raw)).toMatchObject({ ok: false, code: 'unknown' });
    }
  });

  it('drops notes and codes it does not know', () => {
    expect(parseOutcome({ ok: true, opened: true, notes: ['nonsense', 'autostart-not-saved'] })).toEqual({
      ok: true,
      opened: true,
      notes: ['autostart-not-saved'],
    });
    expect(parseOutcome({ ok: false, code: 'nonsense' })).toMatchObject({ code: 'unknown', exit: null, hasLog: false });
  });
});

describe('stages', () => {
  it('are the real steps of each job, in order', () => {
    expect(stagesFor('install')).toEqual(['unpack', 'install', 'finish']);
    expect(stagesFor('remove')).toEqual(['remove', 'finish']);
    expect(parseStage('install')).toBe('install');
    expect(parseStage('99 %')).toBeNull();
  });
});

describe('the figure says where things stand', () => {
  const view = (v: View) => figureFor(v);

  it('is a ring while nothing is installed, a sphere once it is, and a cube when something failed', () => {
    expect(view({ at: 'choose', screen: 'welcome' })).toEqual({ shape: 'ring', lamp: 'ok' });
    expect(view({ at: 'choose', screen: 'update' })).toEqual({ shape: 'sphere', lamp: 'ok' });
    expect(view({ at: 'choose', screen: 'remove' })).toEqual({ shape: 'sphere', lamp: 'ok' });
    expect(view({ at: 'working', job: 'install', stage: 'install' })).toEqual({ shape: 'ring', lamp: 'probe' });
    expect(view({ at: 'done', job: 'install', opened: true, notes: [] })).toEqual({ shape: 'sphere', lamp: 'ok' });
    expect(view({ at: 'done', job: 'remove', opened: false, notes: [] })).toEqual({ shape: 'ring', lamp: 'off' });
    expect(view({ at: 'failed', job: 'install', code: 'write', exit: null, detail: '', hasLog: false })).toEqual({
      shape: 'cube',
      lamp: 'fail',
    });
  });
});
