// KernelForge similar-bugs audit regression tests by A.R.J (2026-12-17, group 6).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const engine = require('../engine.js');
const read = f => fs.readFileSync(new URL(`../${f}`, import.meta.url), 'utf8');

test('export guard realpaths a symlinked final component; settings tmp is wx', () => {
  const main = read('main.js');
  assert.match(main, /lst\.isSymbolicLink\(\)[\s\S]*?realpath\(resolved\)/,
    'final-component symlink into /proc,/sys,/dev cannot bypass the parent check');
  assert.match(main, /flag: 'wx'/, 'unique settings tmp opened exclusively');
  assert.doesNotMatch(main + read('engine.js') + read('app.js'), /\.unref\(\)/);
});

test('boot scan does not sample away kernel files behind unrelated entries', async () => {
  const boot = fs.mkdtempSync(path.join(os.tmpdir(), 'kf-boot-'));
  for (let i = 0; i < 1100; i++) fs.writeFileSync(path.join(boot, `unrelated-${i}.txt`), 'x');
  fs.writeFileSync(path.join(boot, 'vmlinuz-6.8.0-45-generic'), 'kernel');
  fs.writeFileSync(path.join(boot, 'initrd.img-6.8.0-45-generic'), 'initrd');
  const r = await engine.installedKernels({ bootDir: boot }, '6.8.0-45-generic');
  assert.equal(r.kernels.length, 1);
  assert.equal(r.kernels[0].version, '6.8.0-45-generic');
  assert.equal(r.kernels[0].hasKernelImage, true);
  assert.equal(r.kernels[0].hasInitrd, true);
});
