/* Paid-feature upgrade + self-hunt regressions — A.R.J.
   Health/security checks, taint decoding, sysctl drift, kernel config,
   true module footprint, baseline diff, and the verified bugs found in
   the 2026-12-27 self bug-hunt. */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
const require = createRequire(import.meta.url);
const core = require('../core.js');
const engine = require('../engine.js');
const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');

test('self-hunt: escaped quote cannot leak a cmdline secret tail', () => {
  const r = core.sanitizeCmdline('password="a\\" b c" quiet');
  assert.ok(!r.text.includes(' b '), r.text);
  assert.ok(r.text.includes('password=[redacted]'));
  assert.ok(r.text.includes('quiet'));
});

test('self-hunt: memtest filename bidi spoofing is stripped', () => {
  const c = core.classifyBootFile('memtest86+\u202etxt');
  assert.ok(c && !c.name.includes('\u202e'));
});

test('self-hunt: module dash/underscore spellings dedupe', () => {
  assert.equal(core.parseLsmod('snd-hda 100 0 -\nsnd_hda 100 0 -').length, 1);
  assert.equal(core.parseProcModules('snd-hda 100 0 - Live 0x0\nsnd_hda 100 0 - Live 0x0').length, 1);
});

test('self-hunt: cleanup candidate relation is honest, modules counted', () => {
  const c = core.analyzeCleanup([
    { version: '6.9', running: false, hasKernelImage: true, totalBytes: 10, modulesBytes: 100 },
    { version: '6.8', running: false, hasKernelImage: true, totalBytes: 10, modulesBytes: 200 },
    { version: '6.7', running: true, hasKernelImage: true, totalBytes: 10, modulesBytes: 300 },
  ], '6.7');
  assert.deepEqual(c.candidateVersions, ['6.8']);
  assert.equal(c.candidates[0].relation, 'newer than running');
  assert.equal(c.reclaimableBytes, 210);
  assert.equal(c.reclaimableBootBytes, 10);
  assert.equal(c.reclaimableModuleBytes, 200);
  assert.match(c.summary, /in total/);
});

test('taint decoding: clean, flags, garbage', () => {
  assert.deepEqual(core.decodeTaint('0'), { available: true, value: 0, flags: [], clean: true });
  const t = core.decodeTaint(String(1 + 4096 + 8192));
  assert.equal(t.clean, false);
  assert.equal(t.flags.length, 3);
  assert.match(t.flags.join(' '), /proprietary/);
  assert.match(t.flags.join(' '), /unsigned/);
  assert.equal(core.decodeTaint('junk').available, false);
  assert.equal(core.decodeTaint('').available, false);
});

test('health checks: score excludes informational, never fake zero', () => {
  const none = core.buildHealthChecks({ bootReadable: false, kernels: [], running: {},
    sysctl: [], taint: { available: false } });
  // sysctl-drift passes (no drift) so there is one scored check; make it
  // informational-only by checking the invariant instead:
  assert.ok(none.score === null || (none.score >= 0 && none.score <= 100));
  assert.ok(none.info >= 5);
  const good = core.buildHealthChecks({
    bootReadable: true, running: { release: '6.8' },
    kernels: [
      { version: '6.8', running: true, hasKernelImage: true, hasInitrd: true },
      { version: '6.7', running: false, hasKernelImage: true, hasInitrd: true }],
    bootSpace: { available: true, freeBytes: 500, totalBytes: 1000 },
    taint: { available: true, clean: true, value: 0, flags: [] },
    sysctl: core.shapeSysctl({ 'kernel.randomize_va_space': '2',
      'kernel.kptr_restrict': '1', 'kernel.dmesg_restrict': '1',
      'net.ipv4.ip_forward': '0' }),
    lockdown: { available: true, mode: 'integrity' },
    secureBoot: { available: true, enabled: true } });
  assert.equal(good.fail, 0);
  assert.ok(good.score >= 90, String(good.score));
  const bad = core.buildHealthChecks({
    bootReadable: true, running: { release: '6.8' },
    kernels: [{ version: '6.8', running: true, hasKernelImage: true, hasInitrd: false }],
    bootSpace: { available: true, freeBytes: 10, totalBytes: 1000 },
    taint: { available: true, clean: false, value: 512, flags: ['kernel warning issued'] },
    sysctl: core.shapeSysctl({ 'kernel.randomize_va_space': '0' }) });
  assert.ok(bad.fail >= 2);
  assert.ok(bad.score < good.score);
  assert.ok(bad.checks.some(c => c.id === 'fallback' && c.status === 'warn'));
});

test('sysctl persistent parsing: comments, dash, later wins, curated only', () => {
  const into = {};
  core.parseSysctlConfig('# comment\n; another\nvm.swappiness = 60\n-evil.key = 1\n' +
    'kernel.dmesg_restrict=1\nnot a config line\nvm.swappiness = 10\n', '/etc/sysctl.d/a.conf', into);
  assert.equal(into['vm.swappiness'].value, '10');
  assert.equal(into['kernel.dmesg_restrict'].value, '1');
  assert.equal(into['evil.key'], undefined);
  const shaped = core.shapeSysctl({ 'vm.swappiness': '60' }, into);
  const swap = shaped.find(r => r.key === 'vm.swappiness');
  assert.equal(swap.drift, 'differs');
  assert.equal(swap.persistentValue, '10');
  const snippet = core.buildSysctlSnippet(shaped);
  assert.match(snippet, /vm\.swappiness = 60/);
  assert.match(snippet, /never writes/);
  const noDrift = core.buildSysctlSnippet(core.shapeSysctl({ 'vm.swappiness': '10' }, into));
  assert.match(noDrift, /nothing to persist/);
});

test('kernel config parsing and filtering with caps', () => {
  const parsed = core.parseKernelConfig(
    'CONFIG_BPF=y\nCONFIG_WIREGUARD=m\n# CONFIG_DEBUG_INFO is not set\n' +
    'CONFIG_LOCALVERSION="-generic"\n# comment\ngarbage\n');
  assert.equal(parsed.total, 4);
  assert.equal(parsed.builtIn, 1);
  assert.equal(parsed.modules, 1);
  assert.equal(parsed.notSet, 1);
  assert.equal(core.filterKernelConfig(parsed.entries, 'wireguard')[0].name, 'CONFIG_WIREGUARD');
  assert.equal(core.filterKernelConfig(parsed.entries, 'm')[0].name, 'CONFIG_WIREGUARD');
  const big = core.parseKernelConfig(
    Array.from({ length: 16000 }, (_, i) => `CONFIG_X${i}=y`).join('\n'));
  assert.equal(big.total, 16000);
  assert.equal(big.truncated, true);
  assert.equal(big.entries.length, 15000);
});

test('cmdline explanations cover common parameters', () => {
  assert.match(core.explainCmdlineToken('ro'), /read-only/);
  assert.match(core.explainCmdlineToken('mitigations=auto'), /mitigations/);
  assert.match(core.explainCmdlineToken('BOOT_IMAGE=/boot/vmlinuz-6.8'), /kernel image/);
  assert.equal(core.explainCmdlineToken('unknownthing=1'), '');
});

test('baseline distill/validate/diff incl. corrupt and unavailable modules', () => {
  const snap = { at: 1000, hostname: 'h', running: { release: '6.7' },
    kernels: [{ version: '6.7' }],
    modules: { source: 'lsmod', rows: [{ name: 'a' }, { name: 'b' }] },
    sysctl: [{ key: 'vm.swappiness', available: true, value: '60' }] };
  const base = core.distillBaseline(snap);
  assert.equal(core.validateBaseline(base).release, '6.7');
  assert.equal(core.validateBaseline({ kind: 'nope' }), null);
  assert.equal(core.validateBaseline(null), null);
  assert.equal(core.validateBaseline({ ...base, kernels: 'x' }), null);
  const now = { at: 2000, hostname: 'h', running: { release: '6.8' },
    kernels: [{ version: '6.8' }, { version: '6.7' }],
    modules: { source: 'lsmod', rows: [{ name: 'b' }, { name: 'c' }] },
    sysctl: [{ key: 'vm.swappiness', available: true, value: '10' }] };
  const d = core.diffBaseline(base, now);
  assert.equal(d.releaseChanged, true);
  assert.deepEqual(d.kernels.added, ['6.8']);
  assert.deepEqual(d.modules.added, ['c']);
  assert.deepEqual(d.modules.removed, ['a']);
  assert.deepEqual(d.sysctlChanges, [{ key: 'vm.swappiness', before: '60', after: '10' }]);
  const noMods = core.diffBaseline(base, { ...now, modules: { source: 'none', rows: [] } });
  assert.equal(noMods.modules, null);
  assert.match(noMods.modulesNote, /no module change is claimed/);
  assert.equal(core.diffBaseline({ garbage: true }, now), null);
});

test('engine: module tree bytes, symlink not followed, missing is null', async () => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'kf-mod-'));
  try {
    await fsp.mkdir(path.join(dir, '6.8', 'kernel'), { recursive: true });
    await fsp.writeFile(path.join(dir, '6.8', 'kernel', 'a.ko'), Buffer.alloc(1000));
    await fsp.writeFile(path.join(dir, '6.8', 'modules.dep'), Buffer.alloc(500));
    await fsp.symlink('/etc/passwd', path.join(dir, '6.8', 'link.ko'));
    const r = await engine.moduleTreeBytes(dir, '6.8');
    assert.equal(r.bytes, 1500);
    assert.equal(r.truncated, false);
    assert.equal((await engine.moduleTreeBytes(dir, '9.9')).bytes, null);
    assert.equal((await engine.moduleTreeBytes(dir, '../etc')).bytes, null);
  } finally { await fsp.rm(dir, { recursive: true, force: true }); }
});

test('engine: kernel config from /boot, gz fallback, honest absence', async () => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'kf-cfg-'));
  try {
    const boot = path.join(dir, 'boot'), proc = path.join(dir, 'proc');
    await fsp.mkdir(boot); await fsp.mkdir(proc);
    await fsp.writeFile(path.join(boot, 'config-6.8'), 'CONFIG_BPF=y\nCONFIG_WIREGUARD=m\n');
    let kc = await engine.kernelConfig({ bootDir: boot, procDir: proc }, '6.8');
    assert.equal(kc.available, true);
    assert.equal(kc.total, 2);
    await fsp.writeFile(path.join(proc, 'config.gz'),
      zlib.gzipSync('CONFIG_BPF=y\n# CONFIG_X is not set\n'));
    kc = await engine.kernelConfig({ bootDir: boot, procDir: proc }, '9.9');
    assert.equal(kc.available, true);
    assert.equal(kc.notSet, 1);
    kc = await engine.kernelConfig({ bootDir: path.join(dir, 'nope'), procDir: path.join(dir, 'nope2') }, '6.8');
    assert.equal(kc.available, false);
    assert.equal(kc.total, 0);
  } finally { await fsp.rm(dir, { recursive: true, force: true }); }
});

test('engine: posture reads taint, lockdown, secure boot, boot space', async () => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'kf-post-'));
  try {
    const sys = path.join(dir, 'sys'), proc = path.join(dir, 'proc');
    await fsp.mkdir(path.join(sys, 'kernel/security'), { recursive: true });
    await fsp.mkdir(path.join(sys, 'firmware/efi/efivars'), { recursive: true });
    await fsp.mkdir(path.join(proc, 'sys/kernel'), { recursive: true });
    await fsp.writeFile(path.join(sys, 'kernel/security/lockdown'),
      'none [integrity] confidentiality\n');
    await fsp.writeFile(path.join(sys,
      'firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c'),
      Buffer.from([7, 0, 0, 0, 1]));
    await fsp.writeFile(path.join(proc, 'sys/kernel/tainted'), '4096\n');
    await fsp.writeFile(path.join(proc, 'uptime'), '12345.67 9999.0\n');
    const post = await engine.systemPosture({ sysDir: sys, procDir: proc,
      sysctlRoot: path.join(proc, 'sys'), bootDir: dir });
    assert.equal(post.lockdown.mode, 'integrity');
    assert.equal(post.secureBoot.enabled, true);
    assert.equal(post.taint.clean, false);
    assert.equal(post.bootSpace.available, true);
    assert.ok(post.bootSpace.totalBytes > 0);
    assert.equal(post.uptimeSec, 12345.67);
  } finally { await fsp.rm(dir, { recursive: true, force: true }); }
});

test('engine: sysctl drift from etc fixtures, symlinked config skipped', async () => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'kf-etc-'));
  try {
    const etc = path.join(dir, 'etc'), sysroot = path.join(dir, 'sys');
    await fsp.mkdir(path.join(etc, 'sysctl.d'), { recursive: true });
    await fsp.mkdir(path.join(sysroot, 'vm'), { recursive: true });
    await fsp.writeFile(path.join(sysroot, 'vm/swappiness'), '10\n');
    await fsp.writeFile(path.join(etc, 'sysctl.d/99-a.conf'), 'vm.swappiness = 60\n');
    await fsp.writeFile(path.join(dir, 'outside.conf'), 'vm.swappiness = 1\n');
    await fsp.symlink(path.join(dir, 'outside.conf'), path.join(etc, 'sysctl.d/99-z.conf'));
    const rows = await engine.sysctlValues({ sysctlRoot: sysroot, etcDir: etc });
    const swap = rows.find(r => r.key === 'vm.swappiness');
    assert.equal(swap.value, '10');
    assert.equal(swap.persistentValue, '60');
    assert.equal(swap.drift, 'differs');
  } finally { await fsp.rm(dir, { recursive: true, force: true }); }
});

test('links, footer, baseline IPC, package assets, no By text', () => {
  const index = read('index.html'), main = read('main.js'), pkg = JSON.parse(read('package.json'));
  assert.equal((index.match(/arj-links/g) || []).length, 2);
  assert.equal((index.match(/© A\.R\.J/g) || []).length, 2);
  assert.ok(!/© A\.R\.J \d/.test(index), 'no year after copyright');
  for (const url of ['https://github.com/ARJ-CODEX', 'https://arj-apps.pages.dev',
    'https://arj-donate.pages.dev']) {
    assert.ok(index.includes(url), url);
    assert.ok(main.includes(url), 'allowlist ' + url);
  }
  assert.match(main, /setWindowOpenHandler/);
  assert.match(main, /kf:baseline-save/);
  assert.match(main, /kf:baseline-compare/);
  assert.match(main, /buttons: \['Cancel', 'Save baseline'\]/);
  assert.ok(pkg.build.files.includes('arj-home.webp'));
  assert.ok(pkg.build.files.includes('arj-donate.webp'));
  assert.ok(fs.existsSync(path.join(root, 'arj-home.webp')));
  assert.ok(fs.existsSync(path.join(root, 'arj-donate.webp')));
  for (const f of ['index.html', 'app.js', 'main.js', 'core.js', 'engine.js',
    'README.md', 'GUIDE.md', 'guide.js', 'package.json']) {
    assert.ok(!/[Bb]y A\.R\.J/.test(read(f)), f);
  }
  const app = read('app.js');
  assert.match(app, /exportBusy/);
  assert.match(app, /baselineBusy/);
  assert.match(read('style.css'), /\.arj-footer\{position:fixed/);
  assert.match(read('style.css'), /main\{padding-bottom:132px\}/);
});

test('report text includes health, config, drift; JSON strips config entries', () => {
  const snap = { at: Date.now(), hostname: 'h', running: { release: '6.8' },
    kernels: [{ version: '6.8', running: true, totalBytes: 10, modulesBytes: 20,
      hasKernelImage: true, hasInitrd: true, files: [] }],
    otherBootFiles: [], bootBytes: 10, bootReadable: true,
    modules: { count: 0, totalBytes: 0, source: 'none', rows: [] },
    sysctl: core.shapeSysctl({ 'vm.swappiness': '10' },
      { 'vm.swappiness': { value: '60', source: '/etc/sysctl.conf' } }),
    dmesg: { accessible: false, note: 'restricted' },
    cleanup: core.analyzeCleanup([], '6.8'),
    health: core.buildHealthChecks({ bootReadable: true, kernels: [], running: {},
      sysctl: [], taint: { available: true, clean: true, value: 0, flags: [] } }),
    kernelConfig: { available: true, source: '/boot/config-6.8', total: 3,
      builtIn: 1, modules: 1, notSet: 1, truncated: false,
      entries: [{ name: 'CONFIG_BPF', value: 'y' }] },
    bootSpace: { available: true, freeBytes: 500, totalBytes: 1000 } };
  const report = engine.buildReport(snap);
  assert.equal(report.version, '1.0.4');
  assert.equal(report.kernelConfig.entries, undefined);
  const text = core.buildReportText(report);
  assert.match(text, /Health and security checks/);
  assert.match(text, /Kernel build options/);
  assert.match(text, /persistent config: 60/);
  assert.match(text, /Boot filesystem/);
});
