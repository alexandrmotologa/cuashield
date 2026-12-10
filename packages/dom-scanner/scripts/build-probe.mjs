import { build } from 'esbuild';
import { statSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const entry = resolve(here, '../dist/index.js');
const outfile = resolve(here, '../dist/probe.iife.js');

await build({
  entryPoints: [entry],
  outfile,
  bundle: true,
  minify: true,
  format: 'iife',
  globalName: '__cuashield',
  footer: {
    js: 'globalThis.__cuashield = __cuashield;',
  },
  target: ['es2020'],
  platform: 'browser',
});

const size = statSync(outfile).size;
console.log(`Built @cuashield/dom-scanner browser probe (${size} bytes)`);
