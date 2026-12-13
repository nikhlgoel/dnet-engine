/**
 * The release notes, and the notice that follows an upgrade: it shows once per version, to someone who is upgrading and
 * not to someone new, and the notes are plain, ordered and about the version that is running.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AppState } from '../src/lib/app.svelte';
import { createMockBridge } from '../src/lib/mock';
import { RELEASES, parseVersion, releaseFor } from '../src/lib/whatsnew';

const ACK = 'dnet.acceptable-use.v1';
const SEEN = 'dnet.seen-version.v1';

const settled = async (check: () => boolean): Promise<void> => vi.waitFor(() => expect(check()).toBe(true), { timeout: 2000 });

beforeEach(() => {
  window.localStorage.clear();
});

describe('the release notes', () => {
  it('start with the newest version, and every version parses and is listed once, newest first', () => {
    const numbers = RELEASES.map((r) => parseVersion(r.version));
    expect(numbers.every((n) => n !== null)).toBe(true);
    for (let i = 1; i < numbers.length; i += 1) {
      const [a, b] = [numbers[i - 1]!, numbers[i]!];
      const newer = a[0] - b[0] || a[1] - b[1] || a[2] - b[2];
      expect(newer).toBeGreaterThan(0);
    }
    expect(new Set(RELEASES.map((r) => r.version)).size).toBe(RELEASES.length);
  });

  it('say, for every version, a headline and at least one thing a person will notice, in plain text', () => {
    for (const r of RELEASES) {
      expect(r.headline.length).toBeGreaterThan(8);
      expect(r.date).toMatch(/^\d{4}-\d{2}-\d{2}$/);
      expect(r.items.length).toBeGreaterThan(0);
      for (const item of r.items) {
        expect(item.title.trim().length).toBeGreaterThan(3);
        expect(item.body.trim().length).toBeGreaterThan(10);
        // Plain text only: the window never renders markup from a string (no {@html}).
        expect(`${item.title}${item.body}`).not.toMatch(/[<>]/);
      }
    }
  });

  it('have an entry for the version the mock (and so the window under test) reports', async () => {
    const reported = await createMockBridge().version();
    expect(releaseFor(reported)).not.toBeNull();
  });

  it('read a version only when it is one: anything else from outside is not trusted as a version', () => {
    expect(parseVersion('0.2.0')).toEqual([0, 2, 0]);
    expect(parseVersion('1.12.345-rc.1')).toEqual([1, 12, 345]);
    for (const bad of ['', '0.2', 'v0.2.0', '0.2.0.1', '<b>1.0.0</b>', '1.0.0 ', 'latest']) {
      expect(parseVersion(bad), bad).toBeNull();
    }
  });
});

describe('the notice after an upgrade', () => {
  function started(seen: string | null, acknowledged = true): AppState {
    if (acknowledged) window.localStorage.setItem(ACK, '{}');
    if (seen !== null) window.localStorage.setItem(SEEN, seen);
    const app = new AppState(createMockBridge({ probeMs: 5, disclosed: true, version: '0.2.0' }));
    app.start();
    return app;
  }

  it('shows to someone upgrading from a version they last saw', async () => {
    const app = started('0.1.0');
    await settled(() => app.version !== null);
    expect(app.whatsNew).toBe(true);
    app.stop();
  });

  it('shows to someone who has used the program but never had a version recorded (the build before this one)', async () => {
    const app = started(null);
    await settled(() => app.version !== null);
    expect(app.whatsNew).toBe(true);
    app.stop();
  });

  it('does not show to someone brand new: they have not acknowledged the use terms yet, so it is a first run, not an upgrade', async () => {
    const app = started(null, false);
    await settled(() => app.version !== null);
    expect(app.whatsNew).toBe(false);
    expect(window.localStorage.getItem(SEEN)).toBe('0.2.0');
    app.stop();
  });

  it('does not show again for the same version once it was seen or dismissed, even after the window is reopened', async () => {
    const app = started('0.1.0');
    await settled(() => app.whatsNew);
    app.dismissWhatsNew();
    expect(app.whatsNew).toBe(false);
    expect(window.localStorage.getItem(SEEN)).toBe('0.2.0');
    app.stop();

    const again = new AppState(createMockBridge({ version: '0.2.0' }));
    again.start();
    await settled(() => again.version !== null);
    expect(again.whatsNew).toBe(false);
    again.stop();
  });

  it('shows again for the next version', async () => {
    window.localStorage.setItem(ACK, '{}');
    window.localStorage.setItem(SEEN, '0.2.0');
    const app = new AppState(createMockBridge({ version: '0.3.0' }));
    app.start();
    await settled(() => app.version !== null);
    expect(app.whatsNew).toBe(true);
    app.stop();
  });
});
