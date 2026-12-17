// Permanent-test audit regression tests by A.R.J (2026-12-17, group D):
// truncated flags everywhere a cap exists; snapshot job coalescing.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const core = require('../core.js');
const engine = require('../engine.js');

test('module caps are flagged truncated with totals', () => {
  const lsmod = ['Module Size Used by',
    ...Array.from({ length: 8200 }, (_, i) => `mod${i} 16384 0 -`)].join('\n');
  const rows = core.parseLsmod(lsmod);
  assert.equal(rows.length, 8192);
  assert.equal(rows.truncated, true);
  assert.equal(rows.total, 8200);
  const proc = Array.from({ length: 8200 }, (_, i) =>
    `mod${i} 16384 0 - Live 0x0000000000000000`).join('\n');
  const rows2 = core.parseProcModules(proc);
  assert.equal(rows2.truncated, true);
  assert.equal(rows2.total, 8200);
});

test('cmdline and other-boot caps are flagged truncated', () => {
  const cmd = core.sanitizeCmdline(
    Array.from({ length: 140 }, (_, i) => 'p' + i + '=1').join(' '));
  assert.equal(cmd.truncated, true);
  assert.equal(cmd.totalTokens, 140);
  assert.equal(cmd.tokens.length, 128);
  const entries = Array.from({ length: 200 }, (_, i) =>
    ({ name: 'file' + i, kind: 'other', version: null, size: 1, mtimeMs: 0 }));
  const grouped = core.groupInstalledKernels(entries, '6.8.0');
  assert.equal(grouped.other.length, 128);
  assert.equal(grouped.otherTruncated, true);
  assert.equal(grouped.otherTotal, 200);
});

test('concurrent snapshots coalesce into one in-flight scan', async () => {
  const a = engine.snapshot();
  const b = engine.snapshot();
  assert.equal(a, b, 'same promise: no duplicate uname/lsmod/dmesg spawns');
  const snap = await a;
  assert.ok(snap.running);
  assert.equal(typeof snap.bootTruncated, 'boolean');
  assert.equal(typeof snap.modules.truncated, 'boolean');
  // After settling, a fresh snapshot is a new scan.
  const c = engine.snapshot();
  assert.notEqual(c, a);
  await c;
});

test('boot scan above cap reports bootTruncated', async () => {
  const boot = fs.mkdtempSync(path.join(os.tmpdir(), 'kf-audit-'));
  for (let i = 0; i < 1100; i++) {
    fs.writeFileSync(path.join(boot, `config-6.8.0-${i}`), 'x');
  }
  const r = await engine.installedKernels({ bootDir: boot }, '6.8.0-1');
  assert.equal(r.bootTruncated, true);
});
