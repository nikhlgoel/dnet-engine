/**
 * T249 — the setup window is elevated, and the person at the keyboard may not be the one who gave the password. The
 * web view's own menu and shortcuts lead to file dialogs, from which anything can be started as administrator.
 */
import { describe, expect, it } from 'vitest';
import { guard } from '../src/setup/guard';

const key = (name: string, more: KeyboardEventInit = {}): KeyboardEvent =>
  new KeyboardEvent('keydown', { key: name, cancelable: true, bubbles: true, ...more });

describe('the elevated window’s guard', () => {
  const page = new EventTarget();
  guard(page);
  const stopped = (event: Event): boolean => {
    page.dispatchEvent(event);
    return event.defaultPrevented;
  };

  it('has no context menu', () => {
    expect(stopped(new MouseEvent('contextmenu', { cancelable: true }))).toBe(true);
  });

  it('blocks every shortcut of the web view', () => {
    for (const name of ['p', 's', 'o', 'u', 'j', 'f', 'g', 'h', 'r']) expect(stopped(key(name, { ctrlKey: true })), name).toBe(true);
    expect(stopped(key('P', { ctrlKey: true, shiftKey: true }))).toBe(true);
    for (const name of ['F1', 'F3', 'F5', 'F7', 'F12', 'BrowserBack']) expect(stopped(key(name)), name).toBe(true);
    expect(stopped(key('ArrowLeft', { altKey: true }))).toBe(true);
  });

  it('leaves the keys a person needs', () => {
    for (const name of ['Tab', 'Enter', ' ', 'Escape', 'ArrowDown', 'PageDown', 'a']) expect(stopped(key(name)), name).toBe(false);
    expect(stopped(key('c', { ctrlKey: true }))).toBe(false);
    expect(stopped(key('a', { ctrlKey: true }))).toBe(false);
  });

  it('takes no dropped file or link', () => {
    for (const name of ['dragover', 'drop']) expect(stopped(new Event(name, { cancelable: true })), name).toBe(true);
  });
});
