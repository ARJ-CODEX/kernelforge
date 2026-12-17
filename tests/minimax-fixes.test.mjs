// KernelForge MiniMax-pattern regression tests by A.R.J.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const core = require('../core.js');
const engine = require('../engine.js');
const alive = pid => { try { process.kill(pid, 0); return true; } catch (e) { return e && e.code === 'EPERM'; } };
const waitDead = async pid => { for (let i = 0; i < 50 && alive(pid); i++) await new Promise(r => setTimeout(r, 60)); return !alive(pid); };

test('real spawn: grandchild holding pipes cannot hang or orphan', async () => {
  const started = Date.now();
  const r = await engine.run('/bin/sh', ['-c', 'sleep 30 & echo $!'], { timeoutMs: 5000 });
  assert.ok(Date.now() - started < 4000, 'settled on exit, not pipe close');
  const gc = Number(String(r.out).trim());
  assert.ok(gc > 1, `grandchild pid reported: ${r.out}`);
  assert.equal(await waitDead(gc), true, 'grandchild group killed');
  assert.equal(engine.activeChildCount(), 0);
});

test('real spawn: timeout kills the whole process group', async () => {
  const started = Date.now();
  const r = await engine.run('/bin/sh', ['-c', 'sleep 30 & echo $!; wait'], { timeoutMs: 400 });
  assert.equal(r.timedOut, true);
  assert.ok(Date.now() - started < 6000, 'hard settle bound');
  const gc = Number(String(r.out).trim());
  assert.ok(gc > 1);
  assert.equal(await waitDead(gc), true, 'no orphaned grandchild');
});

test('system-path guard resolves .. before the check', () => {
  assert.equal(core.isForbiddenSystemPath('/home/u/../../proc/self/x'), true);
  assert.equal(core.isForbiddenSystemPath('/tmp/../sys/kernel/x'), true);
  assert.equal(core.isForbiddenSystemPath('/dev/null'), true);
  assert.equal(core.isForbiddenSystemPath('/home/u/Documents/report.json'), false);
  assert.equal(core.isForbiddenSystemPath('relative/path'), true);
});

test('CSP stays strict and no inline style attributes exist', () => {
  const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const app = fs.readFileSync(new URL('../app.js', import.meta.url), 'utf8');
  assert.match(html, /style-src 'self'/);
  assert.doesNotMatch(html, /unsafe-inline/);
  assert.doesNotMatch(html + app, /\sstyle\s*=/);
  assert.doesNotMatch(app, /\.style\.(width|transform)/);
});
