// KernelForge unit tests — A.R.J. Run: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const core = createRequire(import.meta.url)('../core.js');

test('parseUname extracts release, version, machine', () => {
  const u = core.parseUname('Linux myhost 6.8.0-45-generic #45-Ubuntu SMP PREEMPT_DYNAMIC Fri Aug 30 12:00:00 UTC 2024 x86_64 x86_64 x86_64 GNU/Linux');
  assert.equal(u.sysname, 'Linux');
  assert.equal(u.hostname, 'myhost');
  assert.equal(u.release, '6.8.0-45-generic');
  assert.equal(u.machine, 'x86_64');
  assert.match(u.version, /#45-Ubuntu/);
  assert.equal(core.parseUname(''), null);
  assert.equal(core.parseUname('Linux only').release, '');
});

test('parseProcVersion', () => {
  const v = core.parseProcVersion('Linux version 6.8.0-45-generic (buildd@host) (gcc-13) #45-Ubuntu SMP');
  assert.equal(v.release, '6.8.0-45-generic');
  assert.match(v.detail, /gcc-13/);
  assert.equal(core.parseProcVersion(''), null);
});

test('sanitizeCmdline redacts sensitive values and strips controls', () => {
  const c = core.sanitizeCmdline('BOOT_IMAGE=/vmlinuz root=UUID=abc ro quiet password=hunter2 token=xyz\x01 splash');
  assert.match(c.text, /password=\[redacted\]/);
  assert.match(c.text, /token=\[redacted\]/);
  assert.doesNotMatch(c.text, /hunter2|xyz/);
  assert.equal(c.redacted, 2);
  assert.match(c.text, /root=UUID=abc/);
  assert.deepEqual(core.sanitizeCmdline(''),
    { text: '', tokens: [], redacted: 0, truncated: false });
  const many = core.sanitizeCmdline(Array.from({ length: 500 }, (_, i) => 'p' + i).join(' '));
  assert.equal(many.tokens.length, 128);
});

test('classifyBootFile kinds, versions, hostile rejection', () => {
  assert.deepEqual(core.classifyBootFile('vmlinuz-6.8.0-45-generic'),
    { name: 'vmlinuz-6.8.0-45-generic', kind: 'kernel image', version: '6.8.0-45-generic' });
  assert.equal(core.classifyBootFile('initrd.img-6.8.0-45-generic').kind, 'initial RAM disk');
  assert.equal(core.classifyBootFile('config-6.8.0-45-generic').kind, 'build configuration');
  assert.equal(core.classifyBootFile('System.map-6.8.0-45-generic').kind, 'symbol map');
  assert.equal(core.classifyBootFile('memtest86+x64.bin').kind, 'memory test');
  assert.equal(core.classifyBootFile('grub').kind, 'directory');
  // Hostile names are rejected, never displayed raw.
  for (const bad of ['../etc/passwd', 'vmlinuz-../../etc', 'a/b', 'a\\b', '..', '.', '', 'x\x00y', 'vmlinuz-6.8..0']) {
    assert.equal(core.classifyBootFile(bad), null, JSON.stringify(bad));
  }
  // Unusual but safe names are kept cleaned for escaped display.
  const odd = core.classifyBootFile('<script>alert(1)</script>');
  assert.equal(odd, null); // contains a slash
  const odd2 = core.classifyBootFile('<img src=x onerror=alert(1)>');
  assert.equal(odd2.kind, 'other');
  assert.equal(core.escapeHtml(odd2.name), '&lt;img src=x onerror=alert(1)&gt;');
  // A vmlinuz with an invalid version is not grouped as a kernel.
  assert.equal(core.classifyBootFile('vmlinuz-;rm -rf').version, null);
});

test('compareKernelVersion is numeric-aware', () => {
  assert.ok(core.compareKernelVersion('6.8.0-45-generic', '6.8.0-9-generic') > 0);
  assert.ok(core.compareKernelVersion('5.15.0-100-generic', '6.8.0-9-generic') < 0);
  assert.equal(core.compareKernelVersion('6.8.0-45-generic', '6.8.0-45-generic'), 0);
  const sorted = ['6.8.0-9-generic', '6.8.0-45-generic', '5.15.0-100-generic']
    .sort((a, b) => core.compareKernelVersion(b, a));
  assert.deepEqual(sorted, ['6.8.0-45-generic', '6.8.0-9-generic', '5.15.0-100-generic']);
});

test('groupInstalledKernels groups, marks running, totals', () => {
  const entries = [
    { name: 'vmlinuz-6.8.0-45-generic', kind: 'kernel image', version: '6.8.0-45-generic', size: 100, mtimeMs: 2000 },
    { name: 'initrd.img-6.8.0-45-generic', kind: 'initial RAM disk', version: '6.8.0-45-generic', size: 300, mtimeMs: 3000 },
    { name: 'vmlinuz-6.8.0-41-generic', kind: 'kernel image', version: '6.8.0-41-generic', size: 90, mtimeMs: 1000 },
    { name: 'grub', kind: 'directory', version: null, size: 0, mtimeMs: 500 },
    { name: 'efi', kind: 'directory', version: null, size: 0, mtimeMs: 500 },
  ];
  const g = core.groupInstalledKernels(entries, '6.8.0-45-generic');
  assert.equal(g.kernels.length, 2);
  assert.equal(g.kernels[0].version, '6.8.0-45-generic');
  assert.equal(g.kernels[0].running, true);
  assert.equal(g.kernels[0].totalBytes, 400);
  assert.equal(g.kernels[0].hasInitrd, true);
  assert.equal(g.kernels[1].hasInitrd, false);
  assert.equal(g.other.length, 2);
  assert.equal(g.bootBytes, 490);
});

test('parseLsmod and parseProcModules', () => {
  const lsmod = ['Module                  Size  Used by',
    'snd_hda_intel          61440  2',
    'snd_hda_codec         176128  1 snd_hda_intel',
    'cfg80211             1376256  3 iwlmvm,iwlwifi,mac80211',
    'bad;name               12345  0',
    'negmod                  -5  0',
    ''].join('\n');
  const rows = core.parseLsmod(lsmod);
  assert.equal(rows.length, 3);
  assert.deepEqual(rows[2].usedBy, ['iwlmvm', 'iwlwifi', 'mac80211']);
  assert.equal(rows[0].usedBy.length, 0);
  const proc = core.parseProcModules(
    'snd_hda_intel 61440 2 - Live 0xffffffffc0000000\n' +
    'cfg80211 1376256 3 iwlmvm,iwlwifi, Live 0xffffffffc1000000\n' +
    'garbage line\n');
  assert.equal(proc.length, 2);
  assert.equal(proc[0].state, 'live');
  assert.deepEqual(proc[1].usedBy, ['iwlmvm', 'iwlwifi']);
  const s = core.summarizeModules(rows);
  assert.equal(s.count, 3);
  assert.equal(s.inUse, 3);
  assert.equal(s.largest[0].name, 'cfg80211');
});

test('filterModules search by name and user, hostile query safe', () => {
  const rows = core.parseLsmod('Module Size Used by\nsnd 100 1 snd_hda_intel\nvideo 200 0\n');
  assert.equal(core.filterModules(rows, 'snd').length, 1);
  assert.equal(core.filterModules(rows, 'SND_HDA').length, 1);
  assert.equal(core.filterModules(rows, '').length, 2);
  assert.equal(core.filterModules(rows, '<script>').length, 0);
  assert.equal(core.validateSearchQuery('a\x00b').ok, false);
  assert.equal(core.validateSearchQuery(42).ok, false);
  assert.equal(core.validateSearchQuery(null).ok, true);
});

test('sysctl allowlist, shaping, interpretation', () => {
  assert.equal(core.isCuratedSysctlKey('vm.swappiness'), true);
  assert.equal(core.isCuratedSysctlKey('vm.drop_caches'), false);
  assert.equal(core.isCuratedSysctlKey('../../etc/passwd'), false);
  assert.equal(core.isCuratedSysctlKey('kernel.hostname'), false);
  const shaped = core.shapeSysctl({ 'vm.swappiness': '10\n', 'kernel.dmesg_restrict': '1' });
  const swap = shaped.find(s => s.key === 'vm.swappiness');
  assert.equal(swap.value, '10');
  assert.match(swap.interpretation, /reluctant to swap/);
  assert.match(swap.explain, /swap/);
  const missing = shaped.find(s => s.key === 'fs.file-max');
  assert.equal(missing.available, false);
  assert.equal(missing.value, null);
  assert.match(core.interpretSysctl('kernel.randomize_va_space', '2'), /Full ASLR/);
  assert.match(core.interpretSysctl('net.ipv4.ip_forward', '0'), /Forwarding is off/);
  assert.equal(shaped.length, core.SYSCTL_CURATED.length);
  assert.ok(shaped.length >= 14);
});

test('classifyDmesg honest restricted vs accessible', () => {
  const ok = core.classifyDmesg({ code: 0, out: 'line one\nline two\n', err: '', restrictValue: '0' });
  assert.equal(ok.accessible, true);
  assert.equal(ok.lineCount, 2);
  const denied = core.classifyDmesg({ code: 1, out: '', err: 'dmesg: read kernel buffer failed: Operation not permitted', restrictValue: '1' });
  assert.equal(denied.accessible, false);
  assert.equal(denied.restricted, true);
  assert.match(denied.note, /never runs sudo/);
  const many = core.classifyDmesg({ code: 0, out: Array.from({ length: 100 }, (_, i) => 'l' + i).join('\n'), err: '', restrictValue: '0' });
  assert.equal(many.recent.length, 20);
  assert.equal(many.recent[19], 'l99');
});

test('analyzeCleanup keeps running + fallback, candidates older', () => {
  const kernels = [
    { version: '6.8.0-45-generic', running: true, totalBytes: 100 },
    { version: '6.8.0-44-generic', running: false, totalBytes: 100 },
    { version: '6.8.0-41-generic', running: false, totalBytes: 90 },
    { version: '6.8.0-40-generic', running: false, totalBytes: 80 },
  ];
  const c = core.analyzeCleanup(kernels, '6.8.0-45-generic');
  assert.deepEqual(c.keepVersions, ['6.8.0-45-generic', '6.8.0-44-generic']);
  assert.deepEqual(c.candidateVersions, ['6.8.0-41-generic', '6.8.0-40-generic']);
  assert.equal(c.reclaimableBytes, 170);
  assert.match(c.previewText, /sudo apt autoremove --purge --dry-run/);
  assert.match(c.previewText, /never deletes kernels/);
  // Running kernel is not the newest (just updated, not yet rebooted):
  // keep running + newest other, still never candidate the running one.
  const c2 = core.analyzeCleanup([
    { version: '6.8.0-45-generic', running: false, totalBytes: 100 },
    { version: '6.8.0-44-generic', running: true, totalBytes: 100 },
    { version: '6.8.0-41-generic', running: false, totalBytes: 90 },
  ], '6.8.0-44-generic');
  assert.deepEqual(c2.keepVersions, ['6.8.0-44-generic', '6.8.0-45-generic']);
  assert.deepEqual(c2.candidateVersions, ['6.8.0-41-generic']);
  const none = core.analyzeCleanup([], null);
  assert.equal(none.candidateVersions.length, 0);
  assert.match(none.summary, /nothing to clean up/i);
  const two = core.analyzeCleanup(kernels.slice(0, 2), '6.8.0-45-generic');
  assert.match(two.summary, /Nothing to clean up/);
});

test('apt preview text is copy-only guidance with dry run first', () => {
  const t = core.buildAptPreviewText(['6.8.0-41-generic', 'bad; rm -rf /']);
  assert.ok(t.indexOf('--dry-run') < t.indexOf('sudo apt autoremove --purge\n'));
  assert.doesNotMatch(t, /rm -rf/);
  assert.match(t, /#   6\.8\.0-41-generic/);
});

test('settings validation is strict', () => {
  assert.deepEqual(core.validateSettings(null), { reducedMotion: false, showOtherBootFiles: true });
  assert.deepEqual(core.validateSettings({ reducedMotion: 'yes', showOtherBootFiles: false }),
    { reducedMotion: false, showOtherBootFiles: false });
  assert.deepEqual(core.validateSettings({ reducedMotion: true, evil: 1 }),
    { reducedMotion: true, showOtherBootFiles: true });
  assert.deepEqual(core.validateSettings([1, 2]), { reducedMotion: false, showOtherBootFiles: true });
});

test('escapeHtml and formatBytes', () => {
  assert.equal(core.escapeHtml('<a href="x">\'&\'</a>'),
    '&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;');
  assert.equal(core.formatBytes(0), '0 B');
  assert.equal(core.formatBytes(1536), '1.5 KB');
  // Invalid sizes are honestly 'not reported', never a fake zero.
  assert.equal(core.formatBytes(-5), 'not reported');
  assert.equal(core.formatBytes(NaN), 'not reported');
  assert.equal(core.formatBytes(Infinity), 'not reported');
});

test('buildReportText includes all sections, no secrets', () => {
  const report = {
    generatedAt: '2026-12-16T00:00:00.000Z', hostname: 'myhost',
    running: { release: '6.8.0-45-generic', machine: 'x86_64', version: '#45-Ubuntu SMP' },
    procVersion: { release: '6.8.0-45-generic', detail: '(gcc) #45' },
    cmdline: core.sanitizeCmdline('ro quiet password=hunter2'),
    kernels: [{ version: '6.8.0-45-generic', running: true, totalBytes: 400,
      hasKernelImage: true, hasInitrd: true,
      files: [{ name: 'vmlinuz-6.8.0-45-generic', kind: 'kernel image', size: 100 }] }],
    bootBytes: 400,
    modules: { count: 1, totalBytes: 100, source: 'lsmod',
      rows: [{ name: 'snd', size: 100, usedCount: 1, usedBy: ['snd_hda_intel'] }] },
    sysctl: core.shapeSysctl({ 'vm.swappiness': '60' }),
    dmesg: core.classifyDmesg({ code: 1, out: '', err: 'Operation not permitted', restrictValue: '1' }),
    cleanup: core.analyzeCleanup([{ version: '6.8.0-45-generic', running: true, totalBytes: 400 }], '6.8.0-45-generic'),
  };
  const text = core.buildReportText(report);
  assert.match(text, /KernelForge report/);
  assert.match(text, /Running kernel: 6\.8\.0-45-generic/);
  assert.match(text, /\[running\]/);
  assert.match(text, /vm\.swappiness = 60/);
  assert.match(text, /restricted or unavailable/);
  assert.doesNotMatch(text, /hunter2/);
  assert.match(text, /never deletes kernels/);
});
