/**
 * T250 — the app's own tooltip in place of the system's: shown for the pointer and for the keyboard, read out by a
 * screen reader, and never left behind.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { tip } from '../src/lib/tip';

const bubble = (): HTMLElement | null => document.querySelector('.tip');

describe('the tooltip', () => {
  afterEach(() => document.body.replaceChildren());

  const button = (): HTMLButtonElement => document.body.appendChild(document.createElement('button'));

  it('describes its control without a system title', () => {
    const at = button();
    tip(at, 'About DNet Engine');
    expect(at.getAttribute('aria-description')).toBe('About DNet Engine');
    expect(at.hasAttribute('title')).toBe(false);
    expect(bubble()).toBeNull();
  });

  for (const [open, shut] of [['pointerenter', 'pointerleave'], ['focus', 'blur'], ['pointerenter', 'pointerdown']] as const) {
    it(`appears on ${open} and goes on ${shut}`, () => {
      const at = button();
      tip(at, 'Click to turn on');
      at.dispatchEvent(new Event(open));
      expect(bubble()?.textContent).toBe('Click to turn on');
      at.dispatchEvent(new Event(shut));
      expect(bubble()).toBeNull();
    });
  }

  it('goes on Escape', () => {
    const at = button();
    tip(at, 'Words');
    at.dispatchEvent(new Event('focus'));
    at.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    expect(bubble()).toBeNull();
  });

  it('keeps one bubble, follows new words, and leaves with its control', () => {
    const at = button();
    const action = tip(at, 'First');
    at.dispatchEvent(new Event('focus'));
    at.dispatchEvent(new Event('pointerenter'));
    expect(document.querySelectorAll('.tip')).toHaveLength(1);
    action.update('Second');
    expect(bubble()?.textContent).toBe('Second');
    expect(at.getAttribute('aria-description')).toBe('Second');
    action.destroy();
    expect(bubble()).toBeNull();
  });

  it('says nothing when there are no words', () => {
    const at = button();
    tip(at, undefined);
    at.dispatchEvent(new Event('pointerenter'));
    expect(bubble()).toBeNull();
    expect(at.hasAttribute('aria-description')).toBe(false);
  });
});
