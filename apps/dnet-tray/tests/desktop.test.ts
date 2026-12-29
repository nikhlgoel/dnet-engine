/**
 * T250 — the app is a program, not a web page: the web view's own menu and browser shortcuts are off. Typing,
 * copying and pasting stay, because people paste invites and copy error messages.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { desktop } from '../src/lib/desktop';

const key = (name: string, more: KeyboardEventInit = {}): KeyboardEvent =>
  new KeyboardEvent('keydown', { key: name, cancelable: true, bubbles: true, ...more });
const menu = (): MouseEvent => new MouseEvent('contextmenu', { cancelable: true, bubbles: true });

describe('the app window behaves like a program', () => {
  desktop(window);
  const stopped = (event: Event, on: EventTarget = document.body): boolean => {
    on.dispatchEvent(event);
    return event.defaultPrevented;
  };
  const added = <T extends HTMLElement>(element: T): T => document.body.appendChild(element);
  afterEach(() => {
    window.getSelection()?.removeAllRanges();
    document.body.replaceChildren();
  });

  it('has no browser menu on the page', () => {
    expect(stopped(menu(), added(document.createElement('div')))).toBe(true);
  });

  it('keeps the menu where there is something to paste into', () => {
    const field = added(document.createElement('textarea'));
    expect(stopped(menu(), field)).toBe(false);
    expect(stopped(menu(), added(document.createElement('input')))).toBe(false);
    const box = added(document.createElement('input'));
    box.type = 'checkbox';
    expect(stopped(menu(), box)).toBe(true);
  });

  it('keeps the menu on text the person has selected', () => {
    const words = added(document.createElement('p'));
    words.textContent = 'The server did not answer.';
    window.getSelection()?.selectAllChildren(words);
    expect(stopped(menu(), words)).toBe(false);
  });

  it('has no reload, print, save, find or history shortcuts', () => {
    for (const name of ['r', 'p', 's', 'o', 'u', 'j', 'g', 'f', 'h']) expect(stopped(key(name, { ctrlKey: true })), name).toBe(true);
    expect(stopped(key('R', { ctrlKey: true, shiftKey: true }))).toBe(true);
    for (const name of ['F1', 'F3', 'F5', 'F7', 'BrowserBack']) expect(stopped(key(name)), name).toBe(true);
    expect(stopped(key('ArrowLeft', { altKey: true }))).toBe(true);
  });

  it('leaves typing, editing and zoom alone', () => {
    for (const name of ['c', 'v', 'x', 'z', 'y', 'a', '+', '-', '0', 'k', 'ArrowLeft', 'Backspace']) {
      expect(stopped(key(name, { ctrlKey: true })), name).toBe(false);
    }
    for (const name of ['Tab', 'Enter', ' ', 'Escape', 'ArrowDown', 'r', 'F11']) expect(stopped(key(name)), name).toBe(false);
  });

  it('takes no dropped file or link, which would replace the page', () => {
    for (const name of ['dragover', 'drop']) expect(stopped(new Event(name, { cancelable: true, bubbles: true })), name).toBe(true);
  });
});
