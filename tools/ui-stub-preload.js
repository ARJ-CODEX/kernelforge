'use strict';
/* KernelForge UI-smoke stub preload — A.R.J. Serves hostile seeded data
   through the same narrow bridge shape as preload.js, so rendering,
   escaping, search, and navigation can be tested without system state. */
const { contextBridge } = require('electron');

const snap = {
  at: Date.now(), hostname: '<script>alert(1)</script>',
  running: { sysname: 'Linux', hostname: 'simhost', release: '6.8.0-45-generic',
    version: '#45-Ubuntu SMP PREEMPT_DYNAMIC', machine: 'x86_64',
    unameRaw: 'Linux simhost 6.8.0-45-generic', unameAvailable: true },
  procVersion: { release: '6.8.0-45-generic', detail: '(buildd@host) (gcc-13) #45-Ubuntu SMP' },
  cmdline: { text: 'BOOT_IMAGE=/boot/vmlinuz-6.8.0-45-generic root=UUID=1234 ro quiet password=[redacted]',
    tokens: ['BOOT_IMAGE=/boot/vmlinuz-6.8.0-45-generic', 'root=UUID=1234', 'ro', 'quiet', 'password=[redacted]'],
    redacted: 1 },
  kernels: [
    { version: '6.8.0-45-generic', running: true, totalBytes: 88_000_000, modulesBytes: 240_000_000, modulesTruncated: false,
      hasKernelImage: true, hasInitrd: true, newestMtime: Date.now(),
      files: [
        { name: 'vmlinuz-6.8.0-45-generic', kind: 'kernel image', version: '6.8.0-45-generic', size: 12_000_000, date: '2026-12-01T00:00:00.000Z', isSymlink: false, linkTarget: null, isDirectory: false },
        { name: 'initrd.img-6.8.0-45-generic', kind: 'initial RAM disk', version: '6.8.0-45-generic', size: 70_000_000, date: '2026-12-01T00:00:00.000Z', isSymlink: false, linkTarget: null, isDirectory: false },
      ] },
    { version: '6.8.0-41-generic', running: false, totalBytes: 82_000_000, modulesBytes: 230_000_000, modulesTruncated: false,
      hasKernelImage: true, hasInitrd: false, newestMtime: Date.now(),
      files: [
        { name: 'vmlinuz-6.8.0-41-generic', kind: 'kernel image', version: '6.8.0-41-generic', size: 12_000_000, date: '2026-11-01T00:00:00.000Z', isSymlink: false, linkTarget: null, isDirectory: false },
      ] },
  ],
  otherBootFiles: [
    { name: '<img src=x onerror=alert(1)>', kind: 'other', version: null, size: 7, date: '2026-12-01T00:00:00.000Z', isSymlink: false, linkTarget: null, isDirectory: false },
    { name: 'grub', kind: 'directory', version: null, size: 0, date: '2026-12-01T00:00:00.000Z', isSymlink: false, linkTarget: null, isDirectory: true },
  ],
  bootBytes: 170_000_000, bootReadable: true, bootError: '',
  modules: { source: 'lsmod', note: '', count: 3, totalBytes: 1_500_000, inUse: 2,
    largest: [{ name: 'cfg80211', size: 1_376_256 }],
    rows: [
      { name: 'cfg80211', size: 1_376_256, usedCount: 3, usedBy: ['iwlmvm', 'iwlwifi', 'mac80211'] },
      { name: 'snd_hda_intel', size: 61_440, usedCount: 2, usedBy: ['snd_hda_codec'] },
      { name: 'video', size: 81_920, usedCount: 0, usedBy: [] },
    ] },
  sysctl: [
    { key: 'vm.swappiness', label: 'Swap tendency', value: '10', available: true,
      explain: 'How eagerly the kernel moves idle memory pages to swap instead of dropping file cache.',
      interpretation: 'Very reluctant to swap; applications stay in RAM.',
      persistentValue: '60', persistentSource: '/etc/sysctl.d/99-test.conf', drift: 'differs' },
    { key: 'kernel.dmesg_restrict', label: 'Kernel log restriction', value: '1', available: true,
      explain: 'When 1, only privileged users may read the kernel ring buffer (dmesg).',
      interpretation: 'Restricted: unprivileged users cannot read dmesg.',
      persistentValue: '1', persistentSource: '/etc/sysctl.conf', drift: 'matches' },
    { key: 'fs.file-max', label: 'System-wide open file limit', value: null, available: false,
      explain: 'Maximum number of file handles the whole system may have open at once.',
      interpretation: 'Not reported by this kernel.',
      persistentValue: null, persistentSource: null, drift: 'not-persisted' },
  ],
  dmesg: { accessible: false, restricted: true, lineCount: 0, recent: [],
    note: 'The kernel log is restricted on this device (kernel.dmesg_restrict). KernelForge never runs sudo and never asks for your password. If you want to read it, run the command below yourself in a terminal.',
    manualCommand: 'sudo dmesg --ctime --level=emerg,alert,crit,err,warn | tail -n 50',
    toolAvailable: true },
  uptimeSec: 90061,
  health: { score: 83, pass: 4, warn: 1, fail: 0, info: 2, checks: [
    { id: 'fallback', label: 'Bootable fallback kernel', status: 'pass', detail: '6.8.0-41-generic can serve as a fallback.' },
    { id: 'taint', label: 'Kernel taint flags', status: 'warn', detail: 'Tainted (4096): externally built (out-of-tree) module loaded.' },
    { id: 'secure-boot', label: 'Secure Boot', status: 'info', detail: 'Not reported (no EFI Secure Boot variable readable).' },
  ] },
  kernelConfig: { available: true, source: '/boot/config-6.8.0-45-generic', total: 4,
    builtIn: 2, modules: 1, notSet: 1, truncated: false, entries: [
      { name: 'CONFIG_BPF', value: 'y' }, { name: 'CONFIG_BPF_SYSCALL', value: 'y' },
      { name: 'CONFIG_WIREGUARD', value: 'm' }, { name: 'CONFIG_DEBUG_INFO', value: 'not set' } ] },
  sysctlSnippet: '# Preview only. KernelForge never writes sysctl values and never runs commands.\nvm.swappiness = 10',
  cleanup: { runningVersion: '6.8.0-45-generic',
    keepVersions: ['6.8.0-45-generic'],
    candidateVersions: [],
    candidates: [], reclaimableBytes: 0,
    summary: 'Nothing to clean up: keeping the running kernel plus one fallback leaves no older kernels.',
    previewText: '# Preview only. KernelForge never runs these commands and never deletes kernels.\n' +
      '# Step 1: ask the package manager what it would remove (dry run, changes nothing):\n' +
      'sudo apt autoremove --purge --dry-run\n' +
      '# Step 2: only if the dry-run list looks right, run it for real yourself:\n' +
      'sudo apt autoremove --purge' },
};
let settings = { reducedMotion: false, showOtherBootFiles: true };
const copied = [];
contextBridge.exposeInMainWorld('kernelForge', {
  snapshot: async () => JSON.parse(JSON.stringify({ ...snap, at: Date.now() })),
  settingsGet: async () => ({ ...settings }),
  settingsSet: async s => { settings = { ...settings, ...s }; return { ...settings }; },
  exportReport: async kind => ({ ok: true, filePath: `/tmp/kernelforge-report.${kind === 'json' ? 'json' : 'txt'}` }),
  copyGuidance: async kind => { copied.push(kind); return { ok: true, kind }; },
  openGithub: async () => ({ ok: true }),
  baselineSave: async () => ({ ok: true, at: Date.now(), release: '6.8.0-45-generic' }),
  baselineCompare: async () => ({ ok: true, diff: {
    baselineAt: Date.now() - 86400000, releaseBefore: '6.8.0-44-generic',
    releaseAfter: '6.8.0-45-generic', releaseChanged: true,
    kernels: { added: ['6.8.0-45-generic'], removed: [] },
    modules: { added: ['wireguard'], removed: ['oldmod'] }, modulesNote: '',
    sysctlChanges: [{ key: 'vm.swappiness', before: '60', after: '10' }] } }),
});
// Exposed as a function: contextBridge copies arrays, so pushes in the
// preload world would not be visible to the page through a plain array.
contextBridge.exposeInMainWorld('__kfCopied', () => copied.slice());
