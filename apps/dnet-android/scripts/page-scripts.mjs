// T261 — builds page-scripts.json: the scripts the block rules refer to by name, from two pinned sources. Nothing of
// this is downloaded when the app runs.
//
//   node page-scripts.mjs <work folder> <output file>
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

// uBlock Origin 1.78.2 (GPL-3.0): the scriptlets.
const UBO = '6e0acf8de00de87d8982f14ae58a4fdcab258b19';
// Brave's resources (MPL-2.0): the harmless stand-ins served in place of a blocked file.
const STAND_INS = 'https://raw.githubusercontent.com/brave/adblock-resources/f86113be156df2728634820d8b53fbda6d7da84f/dist/resources.json';
const STAND_INS_SHA256 = 'c7e90e504479d8769778798ac7dec4fd6c386956271ed7ce14355daff7ffab6a';

const [work, out] = process.argv.slice(2).map((p) => resolve(p));
const here = dirname(fileURLToPath(import.meta.url));
const ubo = join(work, 'ubo-' + UBO.slice(0, 12));
const git = (...args) => execFileSync('git', ['-C', ubo, ...args], { encoding: 'utf8' }).trim();

if (!existsSync(join(ubo, 'src', 'js'))) {
  mkdirSync(ubo, { recursive: true });
  git('init', '-q');
  git('remote', 'add', 'origin', 'https://github.com/gorhill/uBlock.git');
  git('sparse-checkout', 'set', 'src/js');
  git('fetch', '-q', '--depth', '1', 'origin', UBO);
  git('-c', 'advice.detachedHead=false', 'checkout', '-q', 'FETCH_HEAD');
}
if (git('rev-parse', 'HEAD') !== UBO) throw new Error('the uBlock Origin checkout is not the pinned commit');

const scriptlets = JSON.parse(
  execFileSync(
    process.execPath,
    ['--permission', '--allow-fs-read=' + here, '--allow-fs-read=' + ubo, join(here, 'page-scripts-collect.mjs'), ubo],
    { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 },
  ),
);

const bytes = Buffer.from(await (await fetch(STAND_INS)).arrayBuffer());
if (createHash('sha256').update(bytes).digest('hex') !== STAND_INS_SHA256) throw new Error('the stand-ins file has changed');

const names = new Set(scriptlets.map((s) => s.name));
const standIns = JSON.parse(bytes.toString('utf8')).filter((r) => !names.has(r.name));
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, JSON.stringify([...scriptlets, ...standIns]));
console.log(`${scriptlets.length} scriptlets and ${standIns.length} stand-ins -> ${out}`);
