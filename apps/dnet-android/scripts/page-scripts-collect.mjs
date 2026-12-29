// T261 — turns the pinned uBlock Origin scriptlets into the form the ad rules engine reads, on standard output.
// Run by page-scripts.mjs, with no right to write files or start programs.
import { pathToFileURL } from 'node:url';
import { join } from 'node:path';

const resources = pathToFileURL(join(process.argv[2], 'src', 'js', 'resources') + '/');
await import(new URL('scriptlets.js', resources));
const { registeredScriptlets } = await import(new URL('base.js', resources));

process.stdout.write(
  JSON.stringify(
    registeredScriptlets.map((s) => ({
      name: s.name,
      aliases: s.aliases ?? [],
      kind: { mime: s.name.endsWith('.fn') ? 'fn/javascript' : 'application/javascript' },
      content: Buffer.from(s.fn.toString()).toString('base64'),
      dependencies: s.dependencies ?? [],
      // Only uBlock Origin's own lists may call these.
      permission: s.requiresTrust || s.name.startsWith('trusted-') ? 1 : 0,
    })),
  ),
);
