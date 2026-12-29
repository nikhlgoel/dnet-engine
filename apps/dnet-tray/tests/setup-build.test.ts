/** T249 — the setup page is held to the app window's rules: the same policy, no inline script, its own output. */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const read = (name: string): string => readFileSync(join(__dirname, '..', name), 'utf8');
const policy = (config: string): string => /const policy = \[([\s\S]*?)\]/.exec(config)?.[1]?.replace(/\s+/g, '') ?? '';

describe('the setup page’s build', () => {
  it('has the same Content-Security-Policy as the app window', () => {
    expect(policy(read('vite.setup.config.ts'))).toBe(policy(read('vite.config.ts')));
    expect(policy(read('vite.setup.config.ts'))).toContain("default-src'self'");
    expect(read('setup.html')).toContain('<!--csp-->');
  });

  it('loads one module and no inline script', () => {
    const scripts = [...read('setup.html').matchAll(/<script([^>]*)>([\s\S]*?)<\/script>/g)];
    expect(scripts).toHaveLength(1);
    expect(scripts[0]?.[1]).toContain('src="/src/setup/main.ts"');
    expect(scripts[0]?.[2]?.trim()).toBe('');
  });

  it('is built apart from the app, and the app’s build does not take it in', () => {
    expect(read('vite.setup.config.ts')).toContain("outDir: 'dist-setup'");
    expect(read('vite.config.ts')).not.toContain('setup.html');
  });
});
