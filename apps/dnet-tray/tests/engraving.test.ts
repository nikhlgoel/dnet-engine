/**
 * T250 — the engraved tunnel mouth behind the window: drawn from numbers, the same every time, and small enough not
 * to weigh the page down.
 */
import { render } from '@testing-library/svelte';
import { describe, expect, it } from 'vitest';
import Engraving from '../src/components/Engraving.svelte';
import { HEIGHT, WIDTH, engraving } from '../src/lib/engraving';

describe('the engraving', () => {
  const layers = engraving();
  const all = Object.values(layers);
  const numbers = (path: string): number[] => (path.match(/-?\d+(\.\d+)?/g) ?? []).map(Number);

  it('is the same picture every time', () => {
    expect(engraving()).toEqual(layers);
  });

  it('has masonry, shading, the vault behind and the ground', () => {
    expect(Object.keys(layers).sort()).toEqual(['ground', 'hatch', 'ring', 'vault', 'wall']);
    for (const [name, path] of Object.entries(layers)) expect(path.length, name).toBeGreaterThan(200);
  });

  it('is made of finite numbers near the picture', () => {
    for (const path of all) {
      expect(path).not.toMatch(/NaN|Infinity|undefined/);
      for (const n of numbers(path)) expect(Math.abs(n)).toBeLessThanOrEqual(Math.max(WIDTH, HEIGHT) * 1.2);
    }
  });

  it('stays light', () => {
    expect(all.join('').length).toBeLessThan(150_000);
  });

  it('is decoration to a screen reader, and can be shown faintly', () => {
    const { container } = render(Engraving, { faint: true });
    const svg = container.querySelector('svg') as SVGSVGElement;
    expect(svg.getAttribute('aria-hidden')).toBe('true');
    expect(svg.classList.contains('faint')).toBe(true);
    expect(svg.querySelectorAll('path').length).toBeGreaterThanOrEqual(5);
  });
});
