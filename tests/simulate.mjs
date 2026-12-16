// KernelForge simulation by A.R.J: mock /boot + /proc + sysctl trees and
// fixture uname/lsmod/dmesg binaries, hostile filenames, search, report,
// cleanup analysis, plus an honest real-system snapshot.
// Run: node tests/simulate.mjs   (run 3x for the heavy-test protocol)
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
const core = createRequire(import.meta.url)('../core.js');
const engine = createRequire(import.meta.url)('../engine.js');
const results = [];
const check = (name, ok, detail = '') => {
  results.push({ name, ok, detail });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ' — ' + detail : ''}`);
};
const t0 = Date.now();

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'kernelforge-sim-'));
const boot = path.join(root, 'boot');
const proc = path.join(root, 'proc');
const sysctl = path.join(root, 'sysctl');
const bin = path.join(root, 'bin');
for (const d of [boot, proc, sysctl, bin, path.join(boot, 'grub'),
  path.join(proc, 'sys/kernel'), path.join(sysctl, 'vm'), path.join(sysctl, 'kernel'),
  path.join(sysctl, 'fs/inotify'), path.join(sysctl, 'net/core'),
  path.join(sysctl, 'net/ipv4')]) fs.mkdirSync(d, { recursive: true });

/* Mock /boot: four kernel versions, one missing its initrd, hostile names. */
const versions = ['6.8.0-45-generic', '6.8.0-44-generic', '6.8.0-41-generic', '5.15.0-100-generic'];
for (const [i, v] of versions.entries()) {
  fs.writeFileSync(path.join(boot, `vmlinuz-${v}`), Buffer.alloc(12_000_000 - i * 100_000, 65));
  if (v !== '5.15.0-100-generic') {
    fs.writeFileSync(path.join(boot, `initrd.img-${v}`), Buffer.alloc(70_000_000 - i * 1_000_000, 66));
  }
  fs.writeFileSync(path.join(boot, `config-${v}`), Buffer.alloc(240_000, 67));
  fs.writeFileSync(path.join(boot, `System.map-${v}`), Buffer.alloc(6_000_000, 68));
}
fs.writeFileSync(path.join(boot, 'memtest86+x64.bin'), Buffer.alloc(1_000_000, 69));
fs.writeFileSync(path.join(boot, '<img src=x onerror=alert(1)>'), 'hostile');
fs.writeFileSync(path.join(boot, 'vmlinuz-;rm -rf'), 'hostile version');
try { fs.symlinkSync('vmlinuz-6.8.0-45-generic', path.join(boot, 'vmlinuz')); } catch {}

/* Mock /proc */
fs.writeFileSync(path.join(proc, 'version'),
  'Linux version 6.8.0-45-generic (buildd@host) (gcc-13.2.0) #45-Ubuntu SMP PREEMPT_DYNAMIC\n');
fs.writeFileSync(path.join(proc, 'cmdline'),
  'BOOT_IMAGE=/boot/vmlinuz-6.8.0-45-generic root=UUID=1234 ro quiet splash password=hunter2\n');
fs.writeFileSync(path.join(proc, 'sys/kernel/osrelease'), '6.8.0-45-generic\n');
fs.writeFileSync(path.join(proc, 'sys/kernel/ostype'), 'Linux\n');
fs.writeFileSync(path.join(proc, 'modules'),
  'snd_hda_intel 61440 2 - Live 0xffffffffc0000000\n' +
  'cfg80211 1376256 3 iwlmvm,iwlwifi,mac80211, Live 0xffffffffc1000000\n');

/* Mock sysctl tree (curated keys only are read) */
const sysctlFixture = {
  'vm/swappiness': '10', 'vm/dirty_ratio': '20', 'vm/dirty_background_ratio': '10',
  'vm/overcommit_memory': '0', 'vm/max_map_count': '65530', 'vm/mmap_min_addr': '65536',
  'kernel/dmesg_restrict': '1', 'kernel/kptr_restrict': '1',
  'kernel/randomize_va_space': '2', 'kernel/pid_max': '4194304',
  'fs/inotify/max_user_watches': '65536', 'net/core/somaxconn': '4096',
  'net/ipv4/ip_forward': '0', 'net/ipv4/tcp_syncookies': '1',
};
for (const [rel, val] of Object.entries(sysctlFixture)) {
  const p = path.join(sysctl, rel);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, val + '\n');
}
// A non-curated key present in the tree must never be read or reported.
fs.mkdirSync(path.join(sysctl, 'kernel'), { recursive: true });
fs.writeFileSync(path.join(sysctl, 'kernel/hostname'), 'secret-host\n');

/* Fixture binaries (execFile targets with fixed argument arrays) */
function fixtureBin(name, body) {
  const p = path.join(bin, name);
  fs.writeFileSync(p, '#!/usr/bin/env node\n' + body, { mode: 0o755 });
  return p;
}
const unamePath = fixtureBin('uname',
  "console.log('Linux simhost 6.8.0-45-generic #45-Ubuntu SMP PREEMPT_DYNAMIC Fri Aug 30 12:00:00 UTC 2024 x86_64 GNU/Linux');\n");
const lsmodRows = ['Module                  Size  Used by'];
for (let i = 0; i < 180; i++) {
  lsmodRows.push(`mod_${i} ${10000 + i * 137} ${i % 5} ${i % 3 === 0 ? 'cfg80211,snd' : '-'}`);
}
lsmodRows.push('cfg80211 1376256 3 iwlmvm,iwlwifi,mac80211');
lsmodRows.push('snd_hda_intel 61440 2 snd_hda_codec');
const lsmodPath = fixtureBin('lsmod',
  `console.log(${JSON.stringify(lsmodRows.join('\n'))});\n`);
const dmesgDeniedPath = fixtureBin('dmesg-denied',
  "console.error('dmesg: read kernel buffer failed: Operation not permitted'); process.exit(1);\n");
const dmesgOkPath = fixtureBin('dmesg-ok',
  "for (let i = 0; i < 40; i++) console.log('[Wed Dec 16 10:00:0' + (i % 10) + ' 2026] kernel: warning line ' + i);\n");

const mockOpts = { bootDir: boot, procDir: proc, sysctlRoot: sysctl,
  unamePath, lsmodPath, dmesgPath: dmesgDeniedPath };

/* 1) Mock snapshot: running kernel, cmdline sanitization */
let snap = await engine.snapshot(mockOpts);
check('running kernel from uname + osrelease',
  snap.running.release === '6.8.0-45-generic' && snap.running.machine === 'x86_64' &&
  snap.hostname === 'simhost', `${snap.running.release} ${snap.running.machine}`);
check('proc version parsed', snap.procVersion.release === '6.8.0-45-generic');
check('cmdline sanitized, password redacted',
  !snap.cmdline.text.includes('hunter2') && snap.cmdline.redacted === 1 &&
  snap.cmdline.text.includes('root=UUID=1234'), snap.cmdline.text);

/* 2) Installed kernels: grouping, running mark, sizes, missing initrd */
check('four installed kernels grouped newest-first',
  snap.kernels.length === 4 && snap.kernels[0].version === '6.8.0-45-generic' &&
  snap.kernels[3].version === '5.15.0-100-generic',
  snap.kernels.map(k => k.version).join(', '));
check('running kernel marked, others not',
  snap.kernels[0].running === true && snap.kernels.slice(1).every(k => !k.running));
check('kernel sizes and dates reported',
  snap.kernels[0].totalBytes > 80_000_000 && snap.kernels[0].files.every(f => f.date && f.size > 0),
  `${core.formatBytes(snap.kernels[0].totalBytes)} boot total ${core.formatBytes(snap.bootBytes)}`);
check('missing initrd flagged on oldest kernel',
  snap.kernels[3].hasKernelImage === true && snap.kernels[3].hasInitrd === false);
check('hostile boot filenames never grouped as kernels',
  snap.kernels.every(k => core.isKernelRelease(k.version)) &&
  snap.otherBootFiles.some(f => f.name.includes('<img')) &&
  snap.otherBootFiles.some(f => f.name === 'vmlinuz-;rm -rf'));
check('hostile filename escapes cleanly for display',
  core.escapeHtml('<img src=x onerror=alert(1)>').includes('&lt;img') &&
  !core.escapeHtml('<img src=x onerror=alert(1)>').includes('<img'));
check('other boot files include grub folder and memtest',
  snap.otherBootFiles.some(f => f.name === 'grub' && f.isDirectory) &&
  snap.otherBootFiles.some(f => f.kind === 'memory test'));

/* 3) Modules from fixture lsmod + search */
check('modules parsed from lsmod fixture',
  snap.modules.source === 'lsmod' && snap.modules.count === 182,
  `count=${snap.modules.count} total=${core.formatBytes(snap.modules.totalBytes)}`);
check('module search by name', core.filterModules(snap.modules.rows, 'cfg80211').length >= 1 &&
  core.filterModules(snap.modules.rows, 'cfg80211').some(r => r.name === 'cfg80211'));
check('module search by user', core.filterModules(snap.modules.rows, 'iwlwifi')
  .some(r => r.name === 'cfg80211'));
check('module search hostile query matches nothing, no crash',
  core.filterModules(snap.modules.rows, '<script>alert(1)</script>').length === 0);
check('module summary largest first', snap.modules.largest[0].name === 'cfg80211');

/* 4) Sysctl curated values + explanations, non-curated never read */
const swap = snap.sysctl.find(s => s.key === 'vm.swappiness');
check('sysctl swappiness value + explanation + interpretation',
  swap.value === '10' && /swap/i.test(swap.explain) && /reluctant/i.test(swap.interpretation));
check('sysctl all curated keys shaped, missing labelled',
  snap.sysctl.length === core.SYSCTL_CURATED.length &&
  snap.sysctl.filter(s => !s.available).every(s => s.value === null),
  `${snap.sysctl.filter(s => s.available).length}/${snap.sysctl.length} available`);
check('non-curated sysctl key never reported',
  !JSON.stringify(snap.sysctl).includes('secret-host') &&
  !snap.sysctl.some(s => s.key === 'kernel.hostname'));

/* 5) dmesg restricted honestly, then accessible variant */
check('dmesg restricted reported honestly, no sudo',
  snap.dmesg.accessible === false && snap.dmesg.restricted === true &&
  /never runs sudo/.test(snap.dmesg.note) &&
  snap.dmesg.manualCommand.startsWith('sudo dmesg'));
const snapOk = await engine.snapshot({ ...mockOpts, dmesgPath: dmesgOkPath });
check('dmesg accessible variant shows recent lines capped at 20',
  snapOk.dmesg.accessible === true && snapOk.dmesg.lineCount === 40 &&
  snapOk.dmesg.recent.length === 20);

/* 6) Cleanup guidance: keep running + fallback, copy-only preview */
check('cleanup keeps running + fallback, candidates are older two',
  JSON.stringify(snap.cleanup.keepVersions) === JSON.stringify(['6.8.0-45-generic', '6.8.0-44-generic']) &&
  JSON.stringify(snap.cleanup.candidateVersions) === JSON.stringify(['6.8.0-41-generic', '5.15.0-100-generic']),
  snap.cleanup.summary);
check('cleanup reclaimable bytes counted from /boot files',
  snap.cleanup.reclaimableBytes > 50_000_000,
  core.formatBytes(snap.cleanup.reclaimableBytes));
check('apt preview is dry-run first, copy-only wording',
  snap.cleanup.previewText.includes('sudo apt autoremove --purge --dry-run') &&
  snap.cleanup.previewText.indexOf('--dry-run') <
    snap.cleanup.previewText.lastIndexOf('sudo apt autoremove --purge') &&
  /never deletes kernels/.test(snap.cleanup.previewText));

/* 7) Report export shape (text + JSON), no secrets */
const report = engine.buildReport(snap);
const text = core.buildReportText(report);
const json = JSON.stringify(report);
check('text report complete and secret-free',
  /KernelForge report/.test(text) && /6\.8\.0-45-generic/.test(text) &&
  /vm\.swappiness = 10/.test(text) && !text.includes('hunter2') &&
  /never deletes kernels/.test(text), `${text.length} chars`);
check('JSON report complete and secret-free',
  report.app === 'KernelForge' && report.owner === 'A.R.J' &&
  report.kernels.length === 4 && report.modules.count === 182 &&
  !json.includes('hunter2') && !json.includes('secret-host'));

/* 8) Fallbacks: /proc/modules when lsmod fails, empty /boot */
const snapProc = await engine.snapshot({ ...mockOpts, lsmodPath: path.join(bin, 'does-not-exist') });
check('modules fall back to /proc/modules',
  snapProc.modules.source === '/proc/modules' && snapProc.modules.count === 2,
  `source=${snapProc.modules.source}`);
const emptyBoot = path.join(root, 'empty-boot');
fs.mkdirSync(emptyBoot);
const snapEmpty = await engine.snapshot({ ...mockOpts, bootDir: emptyBoot });
check('empty /boot handled honestly',
  snapEmpty.kernels.length === 0 && snapEmpty.bootReadable === true &&
  /nothing to clean up/i.test(snapEmpty.cleanup.summary));
const snapNoBoot = await engine.snapshot({ ...mockOpts, bootDir: path.join(root, 'no-such-dir') });
check('unreadable /boot handled honestly',
  snapNoBoot.kernels.length === 0 && snapNoBoot.bootReadable === false && !!snapNoBoot.bootError);

/* 9) Repeated mock snapshots: stable results, no leaked children */
const perfStart = Date.now();
for (let i = 0; i < 30; i++) snap = await engine.snapshot(mockOpts);
const avgMs = (Date.now() - perfStart) / 30;
check('30 repeated mock snapshots stable', snap.kernels.length === 4 && snap.modules.count === 182,
  `avg ${avgMs.toFixed(1)}ms per snapshot`);
check('no child processes left running', engine.activeChildCount() === 0,
  `active=${engine.activeChildCount()}`);

/* 10) Real system snapshot: honest shapes in this environment */
const real = await engine.snapshot();
check('real running kernel reported',
  !!real.running.release && !!real.running.machine,
  `${real.running.release} ${real.running.machine} host=${real.hostname}`);
check('real /boot shape honest (kernels or plainly none)',
  Array.isArray(real.kernels) && typeof real.bootReadable === 'boolean',
  `kernels=${real.kernels.length} readable=${real.bootReadable} bootBytes=${core.formatBytes(real.bootBytes)}`);
check('real modules shape honest (list or plainly unavailable)',
  typeof real.modules.count === 'number' &&
  (real.modules.count > 0 || /unavailable/i.test(real.modules.note)),
  `source=${real.modules.source} count=${real.modules.count}`);
check('real sysctl curated values read',
  real.sysctl.length === core.SYSCTL_CURATED.length &&
  real.sysctl.some(s => s.key === 'vm.swappiness' && s.available),
  real.sysctl.filter(s => s.available).map(s => `${s.key}=${s.value}`).slice(0, 4).join(' '));
check('real dmesg access honest',
  typeof real.dmesg.accessible === 'boolean' && /sudo/.test(real.dmesg.note + real.dmesg.manualCommand),
  `accessible=${real.dmesg.accessible} restricted=${real.dmesg.restricted}`);
check('real cleanup never candidates the running kernel',
  !real.cleanup.candidateVersions.includes(real.running.release));
check('no children after real snapshot', engine.activeChildCount() === 0);

fs.rmSync(root, { recursive: true, force: true });
const failed = results.filter(r => !r.ok);
console.log(`\nSimulation: ${results.length - failed.length}/${results.length} checks passed in ${Date.now() - t0}ms`);
if (failed.length) { console.log('FAILURES: ' + failed.map(f => f.name).join('; ')); process.exit(1); }
