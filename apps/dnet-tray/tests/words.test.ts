// SPDX-License-Identifier: GPL-3.0-or-later
//
// T250 — the window's words (design-system.md §"Words"): written for someone who has never heard of an endpoint.

import { describe, expect, it } from 'vitest';
import { en } from '../src/lib/messages';

/** Every sentence in the list, with a stand-in for whatever a function is filled with. */
function sentences(value: unknown, at: string): [string, string][] {
  if (typeof value === 'string') return [[at, value]];
  if (typeof value === 'function') return sentences((value as (...args: unknown[]) => unknown)(2, 2, 2), at);
  if (value !== null && typeof value === 'object') {
    return Object.entries(value).flatMap(([key, inner]) => sentences(inner, at === '' ? key : `${at}.${key}`));
  }
  return [];
}

describe('the words a person reads', () => {
  it('never say endpoint: they are servers', () => {
    const all = sentences(en, '');
    expect(all.length).toBeGreaterThan(200);
    // `{endpoint}` is where a server's own name goes, not a word anyone sees.
    const bad = all.filter(([, text]) => /endpoint/i.test(text.replaceAll('{endpoint}', '')));
    expect(bad).toEqual([]);
  });
});
