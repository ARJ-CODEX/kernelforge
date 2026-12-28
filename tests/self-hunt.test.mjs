// KernelForge self-hunt regression tests — A.R.J (2026-12-25): every bug
// below was verified against the real source with a probe before fixing.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const core = require('../core.js');
const engine = require('../engine.js');
const read = f => fs.readFileSync(new URL(`../${f}`, import.meta.url), 'utf8');
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'kf-selfhunt-'));

test('UTF-8 split across pipe chunks is not corrupted; caps are byte-exact and flagged', async () => {
  const dir = tmp();
  const helper = path.join(dir, 'helper.js');
  fs.writeFileSync(helper,
    "const b=Buffer.from('héllo→wörld','utf8');" +
    'process.stdout.write(b.subarray(0,2));' +
    'setTimeout(()=>{process.stdout.write(b.subarray(2,9));' +
    'setTimeout(()=>process.stdout.write(b.subarray(9)),30)},30);');
  const r = await engine.run(process.execPath, [helper]);
  assert.equal(r.out, 'héllo→wörld');
  assert.equal(r.truncated, false);
  fs.writeFileSync(helper, "process.stdout.write('x'.repeat(300000))");
  const capped = await engine.run(process.execPath, [helper], { outputCap: 1000 });
  assert.equal(capped.out.length, 1000);
  assert.equal(capped.truncated, true);
});

test('children get fixed PATH and no loader-injection variables', async () => {
  const dir = tmp();
  const helper = path.join(dir, 'env.js');
  fs.writeFileSync(helper,
    "console.log(process.env.LD_PRELOAD||'none', process.env.NODE_OPTIONS||'none', process.env.PATH)");
  process.env.LD_PRELOAD = '/tmp/evil.so';
  process.env.NODE_OPTIONS = '--require /tmp/evil.js';
  try {
    const r = await engine.run(process.execPath, [helper]);
    assert.match(r.out, /^none none \/usr\/local\/sbin:/);
    assert.doesNotMatch(r.out, /evil/);
  } finally {
    delete process.env.LD_PRELOAD;
    delete process.env.NODE_OPTIONS;
  }
});

test('helper resolution rejects user-writable copies, accepts system uname', () => {
  const dir = tmp();
  const fake = path.join(dir, 'uname');
  fs.writeFileSync(fake, '#!/bin/sh\necho hi\n', { mode: 0o777 });
  fs.chmodSync(fake, 0o777); // umask may strip the write bits we are testing
  assert.equal(engine.isTrustedHelper(fake), false);
  assert.equal(engine.which([fake]), null);
  const link = path.join(dir, 'uname-link');
  fs.symlinkSync(fake, link);
  assert.equal(engine.which([link]), null, 'symlink judged by real target');
  assert.ok(engine.which(['/usr/bin/uname', '/bin/uname']),
    'root-owned system uname resolves');
});

test('dmesg tail cap keeps truly recent lines and discloses minimum count', async () => {
  const dir = tmp();
  const fake = path.join(dir, 'dmesg');
  fs.writeFileSync(fake, '#!/bin/sh\n' +
    'i=0; while [ $i -lt 20000 ]; do echo "line $i padding padding padding padding"; i=$((i+1)); done\n',
    { mode: 0o755 });
  const dm = await engine.dmesgAccess(
    { bootDir: dir, procDir: dir, sysctlRoot: dir, dmesgPath: fake });
  assert.equal(dm.accessible, true);
  assert.equal(dm.truncated, true);
  assert.equal(dm.lineCountIsMinimum, true);
  assert.match(dm.recent[dm.recent.length - 1], /^line 19999 /);
  assert.match(dm.note, /minimum/);
});

test('empty dmesg success is readable-and-quiet, not restricted', () => {
  const d = core.classifyDmesg({ code: 0, out: '', err: '', restrictValue: '0' });
  assert.equal(d.accessible, true);
  assert.equal(d.lineCount, 0);
  assert.match(d.note, /no warning-and-above lines/);
});

test('cmdline redaction covers segment names and quoted values, spares innocent names', () => {
  for (const s of ['access_token=abc123 quiet', 'secret_key=abc', 'rd.luks.key=abc',
    'cryptkey=abc', 'luks.password=abc', 'wireguard.private_key=abc', 'api-key=abc']) {
    assert.doesNotMatch(core.sanitizeCmdline(s).text, /abc/, s);
  }
  const quoted = core.sanitizeCmdline('password="a b c" quiet');
  assert.doesNotMatch(quoted.text, /\bb\b|\bc"/);
  assert.match(quoted.text, /quiet/);
  assert.equal(core.sanitizeCmdline('keyboard=us monkey=see').text, 'keyboard=us monkey=see');
});

test('cleanText strips bidi/C1 spoofing; version compare is exact for huge numbers', () => {
  assert.equal(core.cleanText('a\u202Egnp.exe\u0085b').includes('\u202E'), false);
  assert.equal(core.compareKernelVersion(
    '6.0-99999999999999999998', '6.0-99999999999999999999'), -1);
});

test('module parsing: strict integers, dedupe, used-by truncation flagged', () => {
  const rows = core.parseLsmod([
    'good 1024 0 -',
    'good 1024 0 -',
    'huge 99999999999999999999 0 -',
    'expo 1e9 0 -',
    'hex 0x1000 0 -',
    'many 2048 1 ' + Array.from({ length: 70 }, (_, i) => 'user' + i).join(','),
  ].join('\n'));
  assert.deepEqual(rows.map(r => r.name), ['good', 'many']);
  assert.equal(rows[1].usedBy.length, 64);
  assert.equal(rows[1].usedByTruncated, true);
  assert.equal(Number.isFinite(core.summarizeModules(rows).totalBytes), true);
});

test('cleanup fallback must be bootable; newer-than-running is not called older', () => {
  const c = core.analyzeCleanup([
    { version: '6.9.0', running: false, hasKernelImage: false, totalBytes: 10 },
    { version: '6.8.0', running: false, hasKernelImage: true, totalBytes: 20 },
    { version: '6.7.0', running: true, hasKernelImage: true, totalBytes: 30 },
  ], '6.7.0');
  assert.deepEqual(c.keepVersions, ['6.7.0', '6.8.0']);
  assert.deepEqual(c.candidateVersions, ['6.9.0']);
  assert.doesNotMatch(c.summary, /older kernel/);
  assert.doesNotMatch(c.previewText, /Older kernels/);
});

test('boot scan: directory is not a kernel, symlink size is the link, totals are true', async () => {
  const dir = tmp();
  const boot = path.join(dir, 'boot');
  fs.mkdirSync(boot);
  fs.writeFileSync(path.join(dir, 'big'), Buffer.alloc(5000));
  fs.symlinkSync(path.join(dir, 'big'), path.join(boot, 'vmlinuz-6.8.0'));
  fs.mkdirSync(path.join(boot, 'vmlinuz-9.9'));
  fs.mkdirSync(path.join(boot, 'initrd.img-9.9'));
  const ik = await engine.installedKernels(
    { bootDir: boot, procDir: dir, sysctlRoot: dir }, null);
  assert.deepEqual(ik.kernels.map(k => k.version), ['6.8.0']);
  assert.ok(ik.kernels[0].totalBytes < 5000, 'target size not counted');
  assert.equal(ik.other.length, 2, 'kernel-named folders are other entries');
});

test('boot scan: other-files starved by cap still report true total; hostile names counted', async () => {
  const dir = tmp();
  const boot = path.join(dir, 'boot');
  fs.mkdirSync(boot);
  for (let i = 0; i < 1030; i++) fs.writeFileSync(path.join(boot, `vmlinuz-6.${i}.0`), 'x');
  for (let i = 0; i < 50; i++) fs.writeFileSync(path.join(boot, `other${i}.txt`), 'x');
  fs.writeFileSync(path.join(boot, 'bad..name'), 'x');
  const ik = await engine.installedKernels(
    { bootDir: boot, procDir: dir, sysctlRoot: dir }, null);
  assert.equal(ik.bootTruncated, true);
  assert.equal(ik.otherTotal, 50);
  assert.equal(ik.otherTruncated, true);
  assert.equal(ik.skippedBootNames, 1);
});

test('sysctl interpretation rejects garbage numerics', () => {
  const shaped = core.shapeSysctl({ 'vm.swappiness': '60junk' });
  assert.equal(shaped[0].interpretation, '');
});

test('report discloses truncation in JSON fields and text', () => {
  const rep = engine.buildReport({
    at: Date.now(), hostname: 'h', running: {}, procVersion: null,
    cmdline: { text: '' }, kernels: [], otherBootFiles: [], bootBytes: 0,
    bootTruncated: true, otherTruncated: true, otherTotal: 999,
    skippedBootNames: 2, bootReadable: false, bootError: 'denied',
    modules: { rows: [], count: 0, truncated: true, total: 9999 },
    sysctl: [], dmesg: { accessible: true, lineCount: 5, lineCountIsMinimum: true, note: 'n' },
    cleanup: {},
  });
  assert.equal(rep.bootTruncated, true);
  assert.equal(rep.otherTotal, 999);
  const text = core.buildReportText(rep);
  assert.match(text, /size cap/);
  assert.match(text, /unusable names were hidden/);
  assert.match(text, /module list was truncated/);
  assert.match(text, /at least 5 warning-and-above/);
  assert.match(text, /\/boot folder could not be read/);
});

test('package.json scripts/devDeps/build restored and in sync with lockfile', () => {
  const pkg = JSON.parse(read('package.json'));
  const lock = JSON.parse(read('package-lock.json'));
  assert.equal(pkg.scripts.test, 'node --test tests/*.test.mjs');
  assert.ok(pkg.scripts.start && pkg.scripts.simulate && pkg.scripts['dist:linux']);
  assert.deepEqual(pkg.devDependencies, lock.packages[''].devDependencies);
  assert.equal(pkg.build.appId, 'com.arj.kernelforge');
  assert.equal(pkg.version, lock.version);
  const ignore = read('.gitignore');
  for (const pat of ['release/', '.tmp-build/', '*.AppImage', '*.deb']) {
    assert.ok(ignore.includes(pat), pat);
  }
  assert.match(read('.github/workflows/test.yml'), /npm ci/);
});

test('main process guards: IPC sender, permissions, atomic export, settings commit order', () => {
  const main = read('main.js');
  assert.match(main, /event\.sender !== win\.webContents/);
  assert.match(main, /senderFrame !== win\.webContents\.mainFrame/);
  assert.match(main, /setPermissionRequestHandler/);
  assert.match(main, /will-attach-webview/);
  assert.match(main, /await fsp\.rename\(tmp, filePath\)/, 'export is atomic rename');
  assert.match(main, /exportInFlight/);
  assert.match(main, /engine\.shutdown\(\)/);
  const commit = main.indexOf('settings = validated;');
  const verify = main.indexOf('Settings read-back verification failed');
  assert.ok(verify > 0 && commit > verify,
    'in-memory settings commit only after read-back verification');
  assert.match(main, /\.corrupt-/, 'corrupt settings preserved');
  const app = read('app.js');
  assert.match(app, /refreshQueued/, 'refresh during scan is queued, not dropped');
  assert.match(app, /setLive\(false, 'Kernel data could not be read'\)/);
  assert.match(app, /Settings could not be saved/);
  assert.match(read('index.html'), /object-src 'none'; base-uri 'none'; form-action 'none'/);
});

test('shutdown refuses new spawns so quit cannot orphan a late helper', async () => {
  const dir = tmp();
  const script = path.join(dir, 'shutdown.js');
  fs.writeFileSync(script,
    "const e=require(process.argv[2]); e.shutdown();" +
    "e.run('/bin/echo',['hi']).then(r=>console.log(r.code, JSON.stringify(r.out)));");
  const enginePath = new URL('../engine.js', import.meta.url).pathname;
  const r = await engine.run(process.execPath, [script, enginePath]);
  assert.match(r.out, /^-1 ""/);
});
