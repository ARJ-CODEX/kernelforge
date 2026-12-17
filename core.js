'use strict';
/* KernelForge core by A.R.J. Pure parsers, validators, and calculations.
   No I/O, no shell, no network access in this module. Read-only by design:
   nothing here can delete a kernel or change a setting. */

function clamp(v, lo, hi) { v = Number(v); if (!Number.isFinite(v)) return lo; return Math.min(hi, Math.max(lo, v)); }
function cleanText(v, cap = 300) {
  return String(v == null ? '' : v).replace(/[\x00-\x1f\x7f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, cap);
}
function escapeHtml(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function formatBytes(n) {
  if (!Number.isFinite(n) || n < 0) return '0 B';
  const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']; let v = n, i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(1)} ${u[i]}`;
}

/* ---------- Running kernel ---------- */
/* Parses `uname -a`: Linux <host> <release> <version...> <arch> GNU/Linux.
   The version field contains spaces, so anchor on known fields. */
function parseUname(text) {
  const s = cleanText(text, 600);
  if (!s) return null;
  const p = s.split(' ');
  if (p.length < 3) return { raw: s, sysname: p[0] || '', hostname: p[1] || '', release: p[2] || '', version: '', machine: '' };
  let machine = '', versionParts = p.slice(3);
  // Trailing fields are typically "<machine> GNU/Linux" or "<machine> Linux".
  if (/^(GNU\/Linux|Linux)$/.test(p[p.length - 1]) && p.length >= 5) {
    machine = p[p.length - 2]; versionParts = p.slice(3, -2);
  } else if (p.length >= 4) {
    machine = p[p.length - 1]; versionParts = p.slice(3, -1);
  }
  return { raw: s, sysname: p[0], hostname: p[1], release: p[2],
    version: versionParts.join(' '), machine: /^[A-Za-z0-9_.-]{1,32}$/.test(machine) ? machine : '' };
}
/* /proc/version: "Linux version 6.8.0-45-generic (builder@host) (gcc ...) #45-Ubuntu SMP ..." */
function parseProcVersion(text) {
  const s = cleanText(text, 800);
  const m = s.match(/^Linux version (\S+)\s*(.*)$/);
  if (!m) return s ? { release: '', detail: s } : null;
  return { release: cleanText(m[1], 120), detail: cleanText(m[2], 600) };
}
const SENSITIVE_CMDLINE = /^(password|passwd|token|secret|key|api[-_]?key|auth|credential|psk|pin)=/i;
/* Sanitizes /proc/cmdline: strips control characters, caps length, and
   redacts values of sensitive-looking parameters. Boot parameters are
   shown for diagnosis, never executed or passed to a shell. */
function sanitizeCmdline(text) {
  const raw = String(text == null ? '' : text).replace(/\0/g, ' ')
    .replace(/[\x01-\x1f\x7f]/g, ' ').trim().slice(0, 4096);
  if (!raw) return { text: '', tokens: [], redacted: 0, truncated: false };
  let redacted = 0;
  const allTokens = raw.split(/\s+/).filter(Boolean);
  const tokens = allTokens.slice(0, 128).map(tok => {
    const t = tok.slice(0, 256);
    if (SENSITIVE_CMDLINE.test(t)) { redacted++; return t.split('=')[0] + '=[redacted]'; }
    return t;
  });
  return { text: tokens.join(' '), tokens, redacted,
    truncated: allTokens.length > 128 || String(text || '').length > 4096,
    totalTokens: allTokens.length };
}
function isKernelRelease(s) {
  return typeof s === 'string' && /^[A-Za-z0-9][A-Za-z0-9.+_-]{0,119}$/.test(s) && !s.includes('..');
}

/* ---------- Installed kernels in /boot ---------- */
const BOOT_PREFIXES = [
  ['vmlinuz-', 'kernel image'], ['initrd.img-', 'initial RAM disk'],
  ['config-', 'build configuration'], ['System.map-', 'symbol map'],
  ['abi-', 'ABI symbols'], ['vmlinux-', 'uncompressed image'],
];
/* Classifies one /boot entry name. Hostile names (path separators, control
   characters, traversal) are rejected outright; other unusual names are
   returned cleaned so the renderer can display them escaped. */
function classifyBootFile(name) {
  if (typeof name !== 'string' || !name || name.length > 255) return null;
  if (/[/\\\x00-\x1f\x7f]/.test(name) || name === '.' || name === '..' || name.includes('..')) return null;
  for (const [prefix, kind] of BOOT_PREFIXES) {
    if (name.startsWith(prefix) && name.length > prefix.length) {
      const version = name.slice(prefix.length);
      if (!isKernelRelease(version)) return { name: cleanText(name, 200), kind: 'other', version: null };
      return { name, kind, version };
    }
  }
  if (/^memtest86/.test(name)) return { name, kind: 'memory test', version: null };
  if (/^(grub|efi|loader|lost\+found)$/.test(name)) return { name, kind: 'directory', version: null };
  return { name: cleanText(name, 200), kind: 'other', version: null };
}
/* Numeric-aware kernel version comparison: 6.8.0-45 > 6.8.0-9 > 5.15.0-100. */
function compareKernelVersion(a, b) {
  const pa = String(a).split(/[^0-9A-Za-z]+/).filter(Boolean);
  const pb = String(b).split(/[^0-9A-Za-z]+/).filter(Boolean);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] || '', y = pb[i] || '';
    const nx = /^\d+$/.test(x), ny = /^\d+$/.test(y);
    if (nx && ny) { if (Number(x) !== Number(y)) return Number(x) - Number(y); }
    else if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}
/* Groups classified /boot entries (with size/mtime/isSymlink) by version. */
function groupInstalledKernels(entries, runningRelease) {
  const byVersion = new Map(); const other = [];
  const entriesTruncated = (entries || []).length > 1024;
  for (const e of (entries || []).slice(0, 1024)) {
    if (!e || !e.name) continue;
    if (!e.version) { other.push(e); continue; }
    if (!byVersion.has(e.version)) {
      byVersion.set(e.version, { version: e.version, files: [], totalBytes: 0,
        newestMtime: 0, hasKernelImage: false, hasInitrd: false,
        running: !!runningRelease && e.version === runningRelease });
    }
    const g = byVersion.get(e.version);
    g.files.push(e);
    g.totalBytes += Number.isFinite(e.size) && e.size > 0 ? e.size : 0;
    if (e.mtimeMs > g.newestMtime) g.newestMtime = e.mtimeMs;
    if (e.kind === 'kernel image') g.hasKernelImage = true;
    if (e.kind === 'initial RAM disk') g.hasInitrd = true;
  }
  const kernels = [...byVersion.values()]
    .sort((a, b) => compareKernelVersion(b.version, a.version));
  for (const k of kernels) k.files.sort((a, b) => a.name.localeCompare(b.name));
  return { kernels, entriesTruncated, other: other.slice(0, 128), otherTruncated: other.length > 128,
    otherTotal: other.length,
    bootBytes: kernels.reduce((a, k) => a + k.totalBytes, 0) +
      other.reduce((a, e) => a + (Number.isFinite(e.size) && e.size > 0 ? e.size : 0), 0) };
}

/* ---------- Loaded modules (lsmod / /proc/modules) ---------- */
const MODULE_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;
function parseLsmod(text) {
  const rows = []; let total = 0;
  for (const line of String(text || '').split('\n')) {
    const p = line.trim().split(/\s+/);
    if (p.length < 3 || p[0] === 'Module' || !MODULE_RE.test(p[0])) continue;
    const size = Number(p[1]), usedCount = Number(p[2]);
    if (!Number.isInteger(size) || size < 0 || !Number.isInteger(usedCount) || usedCount < 0) continue;
    let usedBy = [];
    if (p[3] && p[3] !== '-') {
      usedBy = p[3].split(',').map(s => s.trim()).filter(s => MODULE_RE.test(s)).slice(0, 64);
    }
    total++;
    if (rows.length < 8192) rows.push({ name: p[0], size, usedCount, usedBy });
  }
  rows.truncated = total > rows.length; rows.total = total;
  return rows;
}
/* /proc/modules: name size refcount deps state address (deps comma list or '-'). */
function parseProcModules(text) {
  const rows = []; let total = 0;
  for (const line of String(text || '').split('\n')) {
    const p = line.trim().split(/\s+/);
    if (p.length < 5 || !MODULE_RE.test(p[0])) continue;
    const size = Number(p[1]), usedCount = Number(p[2]);
    if (!Number.isInteger(size) || size < 0 || !Number.isInteger(usedCount) || usedCount < 0) continue;
    const usedBy = p[3] === '-' ? [] :
      p[3].split(',').map(s => s.trim()).filter(s => MODULE_RE.test(s)).slice(0, 64);
    total++;
    if (rows.length < 8192) rows.push({ name: p[0], size, usedCount, usedBy,
      state: cleanText(p[4], 24).toLowerCase() });
  }
  rows.truncated = total > rows.length; rows.total = total;
  return rows;
}
function summarizeModules(rows) {
  const list = rows || [];
  return { count: list.length,
    totalBytes: list.reduce((a, r) => a + (r.size || 0), 0),
    inUse: list.filter(r => r.usedCount > 0).length,
    largest: list.slice().sort((a, b) => b.size - a.size).slice(0, 5)
      .map(r => ({ name: r.name, size: r.size })) };
}
function validateSearchQuery(input) {
  if (input == null) return { ok: true, query: '' };
  if (typeof input !== 'string') return { ok: false, error: 'Search text must be text.' };
  const query = input.trim().slice(0, 100);
  if (/[\x00-\x1f\x7f]/.test(query)) return { ok: false, error: 'Search text contains characters that are not allowed.' };
  return { ok: true, query: query.toLowerCase() };
}
function filterModules(rows, query) {
  const v = validateSearchQuery(query);
  const q = v.ok ? v.query : '';
  const list = (rows || []).slice().sort((a, b) => a.name.localeCompare(b.name));
  if (!q) return list;
  return list.filter(r => r.name.toLowerCase().includes(q) ||
    (r.usedBy || []).some(u => u.toLowerCase().includes(q)));
}

/* ---------- Curated sysctl values (read-only) ---------- */
const SYSCTL_CURATED = Object.freeze([
  { key: 'vm.swappiness', label: 'Swap tendency',
    explain: 'How eagerly the kernel moves idle memory pages to swap instead of dropping file cache. Lower values keep applications in RAM longer; 60 is a common desktop default, lower values suit machines with plenty of RAM.' },
  { key: 'vm.dirty_ratio', label: 'Dirty page limit (%)',
    explain: 'Maximum percentage of memory that may hold data waiting to be written to disk before writers are slowed down to flush it.' },
  { key: 'vm.dirty_background_ratio', label: 'Background flush threshold (%)',
    explain: 'Percentage of memory holding unwritten data at which background flushing to disk begins, before writers are slowed.' },
  { key: 'vm.overcommit_memory', label: 'Memory overcommit mode',
    explain: 'How strictly the kernel checks memory allocations: 0 is heuristic, 1 always allows, 2 refuses allocations beyond a strict limit.' },
  { key: 'vm.max_map_count', label: 'Memory map limit per process',
    explain: 'Maximum number of separate memory regions one process may create. Some large applications need this raised; it is a limit, not usage.' },
  { key: 'vm.mmap_min_addr', label: 'Lowest mappable address',
    explain: 'Lowest memory address a normal process may map. A non-zero value blocks a class of kernel-exploit techniques that rely on mapping the null page.' },
  { key: 'fs.file-max', label: 'System-wide open file limit',
    explain: 'Maximum number of file handles the whole system may have open at once. A ceiling, not current usage.' },
  { key: 'fs.inotify.max_user_watches', label: 'File-change watch limit',
    explain: 'How many files and folders one user may watch for changes. Editors and sync tools can exhaust a low value on large projects.' },
  { key: 'kernel.pid_max', label: 'Maximum process ID',
    explain: 'Largest process ID number the kernel will assign before wrapping around. Higher values suit systems running very many processes.' },
  { key: 'kernel.threads-max', label: 'Maximum threads system-wide',
    explain: 'Ceiling on the total number of threads across all processes, derived from available memory at boot.' },
  { key: 'kernel.dmesg_restrict', label: 'Kernel log restriction',
    explain: 'When 1, only privileged users may read the kernel ring buffer (dmesg). KernelForge reports this honestly and never asks for your password.' },
  { key: 'kernel.kptr_restrict', label: 'Kernel pointer hiding',
    explain: 'How much kernel memory addresses are hidden from unprivileged users: 0 shows them, 1 hides them from most, 2 hides them from everyone.' },
  { key: 'kernel.randomize_va_space', label: 'Address layout randomization',
    explain: 'Address space layout randomization (ASLR): 0 off, 1 partial, 2 full. Full randomization makes memory exploits harder.' },
  { key: 'net.core.somaxconn', label: 'Connection backlog limit',
    explain: 'Maximum queue of pending incoming connections a listening program may request. Busy servers sometimes need this raised.' },
  { key: 'net.ipv4.ip_forward', label: 'IPv4 packet forwarding',
    explain: 'When 1, this machine forwards IPv4 packets between interfaces like a router. Normally 0 on a desktop that is not sharing its connection.' },
  { key: 'net.ipv4.tcp_syncookies', label: 'TCP SYN cookies',
    explain: 'When 1, the kernel uses SYN cookies to keep accepting connections during SYN-flood attacks instead of dropping them.' },
]);
const SYSCTL_KEYS = new Set(SYSCTL_CURATED.map(s => s.key));
function isCuratedSysctlKey(key) { return typeof key === 'string' && SYSCTL_KEYS.has(key); }
/* Plain-English reading of one curated value. Values are display-only. */
function interpretSysctl(key, rawValue) {
  const value = cleanText(rawValue, 120);
  const n = Number(value);
  const num = Number.isFinite(n) ? n : null;
  switch (key) {
    case 'vm.swappiness':
      if (num == null) return '';
      if (num === 0) return 'Swap is avoided until memory is nearly exhausted.';
      if (num <= 10) return 'Very reluctant to swap; applications stay in RAM.';
      if (num <= 60) return 'Balanced desktop behaviour.';
      return 'Eager to swap idle pages out.';
    case 'vm.overcommit_memory':
      return ['Heuristic overcommit (default).', 'Always allow allocations.', 'Strict accounting; allocations beyond the limit are refused.'][num] || '';
    case 'kernel.dmesg_restrict':
      return num === 1 ? 'Restricted: unprivileged users cannot read dmesg.'
        : num === 0 ? 'Open: any user may read dmesg.' : '';
    case 'kernel.kptr_restrict':
      return ['Kernel pointers are visible.', 'Hidden from unprivileged users.', 'Hidden from everyone.'][num] || '';
    case 'kernel.randomize_va_space':
      return ['ASLR is off.', 'Partial ASLR.', 'Full ASLR (recommended).'][num] || '';
    case 'net.ipv4.ip_forward':
      return num === 1 ? 'Forwarding is on (router-like behaviour).'
        : num === 0 ? 'Forwarding is off (normal for a desktop).' : '';
    case 'net.ipv4.tcp_syncookies':
      return num === 1 ? 'SYN cookies are enabled.' : num === 0 ? 'SYN cookies are disabled.' : '';
    default:
      return num != null && num >= 1000 ? `Limit value: ${num.toLocaleString('en-US')}.` : '';
  }
}
function shapeSysctl(valuesByKey) {
  return SYSCTL_CURATED.map(item => {
    const raw = valuesByKey ? valuesByKey[item.key] : null;
    const available = raw != null && cleanText(raw, 120) !== '';
    return { key: item.key, label: item.label, explain: item.explain,
      value: available ? cleanText(raw, 120) : null, available,
      interpretation: available ? interpretSysctl(item.key, raw) : 'Not reported by this kernel.' };
  });
}

/* ---------- Kernel log (dmesg) access ---------- */
/* Classifies a dmesg attempt without ever escalating privileges. */
function classifyDmesg({ code, out, err, restrictValue }) {
  const restrict = restrictValue == null ? null : Number(cleanText(restrictValue, 8));
  const lines = String(out || '').split('\n').map(l => cleanText(l, 400)).filter(Boolean);
  if (code === 0 && lines.length) {
    return { accessible: true, restricted: restrict === 1, lineCount: lines.length,
      recent: lines.slice(-20),
      note: 'Kernel log is readable without administrator rights on this device. Showing the most recent error-level lines.' };
  }
  const denied = /permission|not permitted|operation not permitted/i.test(String(err || '')) || restrict === 1;
  return { accessible: false, restricted: denied, lineCount: 0, recent: [],
    note: denied
      ? 'The kernel log is restricted on this device (kernel.dmesg_restrict). KernelForge never runs sudo and never asks for your password. If you want to read it, run the command below yourself in a terminal.'
      : 'The kernel log could not be read on this device. KernelForge never runs sudo and never asks for your password.' };
}
const DMESG_MANUAL_COMMAND = 'sudo dmesg --ctime --level=emerg,alert,crit,err,warn | tail -n 50';

/* ---------- Old-kernel cleanup guidance (read-only analysis) ---------- */
/* Keeps the running kernel and the newest other kernel as a fallback.
   Everything older is listed as a candidate for the package manager's own
   autoremove preview. KernelForge never deletes anything. */
function analyzeCleanup(kernels, runningRelease) {
  const list = (kernels || []).filter(k => k && k.version);
  const running = list.find(k => k.running) || null;
  const others = list.filter(k => !k.running);
  const fallback = others.length ? others[0] : null; // list is newest-first
  const candidates = others.slice(1);
  const reclaimableBytes = candidates.reduce((a, k) => a + (k.totalBytes || 0), 0);
  const keep = [running, fallback].filter(Boolean);
  let summary;
  if (!list.length) summary = 'No installed kernel images were found in /boot, so there is nothing to clean up.';
  else if (!candidates.length) summary = 'Nothing to clean up: keeping the running kernel plus one fallback leaves no older kernels.';
  else summary = `${candidates.length} older kernel(s) could be removed by the package manager, freeing about ${formatBytes(reclaimableBytes)} in /boot (module files under /lib/modules are additional and are not counted here).`;
  return { runningVersion: running ? running.version : (runningRelease || null),
    keepVersions: keep.map(k => k.version),
    candidateVersions: candidates.map(k => k.version),
    candidates: candidates.map(k => ({ version: k.version, totalBytes: k.totalBytes || 0 })),
    reclaimableBytes, summary,
    previewText: buildAptPreviewText(candidates.map(k => k.version)) };
}
function buildAptPreviewText(candidateVersions) {
  const lines = [
    '# Preview only. KernelForge never runs these commands and never deletes kernels.',
    '# Step 1: ask the package manager what it would remove (dry run, changes nothing):',
    'sudo apt autoremove --purge --dry-run',
  ];
  if (candidateVersions && candidateVersions.length) {
    lines.push('# Older kernels KernelForge found in /boot (the package manager decides the final list):');
    for (const v of candidateVersions.slice(0, 32)) {
      if (isKernelRelease(v)) lines.push(`#   ${v}`);
    }
  }
  lines.push(
    '# Step 2: only if the dry-run list looks right, run it for real yourself:',
    'sudo apt autoremove --purge',
    '# Keep the running kernel and at least one known-good fallback. Never remove',
    '# the kernel you are currently running.');
  return lines.join('\n');
}

/* ---------- Settings and report ---------- */
const DEFAULT_SETTINGS = Object.freeze({ reducedMotion: false, showOtherBootFiles: true });
function validateSettings(input) {
  const s = (input && typeof input === 'object' && !Array.isArray(input)) ? input : {};
  return { reducedMotion: s.reducedMotion === true,
    showOtherBootFiles: s.showOtherBootFiles !== false };
}
function buildReportText(report) {
  const r = report || {}; const lines = [];
  const run = r.running || {};
  lines.push('KernelForge report', 'Owner: A.R.J', `Generated: ${r.generatedAt || ''}`,
    `Hostname: ${r.hostname || ''}`, '');
  lines.push(`Running kernel: ${run.release || 'not reported'}${run.machine ? ` (${run.machine})` : ''}`);
  if (run.version) lines.push(`Build: ${run.version}`);
  if (r.procVersion && r.procVersion.detail) lines.push(`/proc/version: Linux version ${r.procVersion.release} ${r.procVersion.detail}`);
  if (r.cmdline && r.cmdline.text) lines.push(`Boot parameters (sanitized): ${r.cmdline.text}`);
  lines.push('', `Installed kernels in /boot: ${(r.kernels || []).length} (total ${formatBytes(r.bootBytes || 0)})`);
  for (const k of r.kernels || []) {
    lines.push(`- ${k.version}${k.running ? ' [running]' : ''}: ${formatBytes(k.totalBytes)}` +
      `${k.hasKernelImage ? '' : ' (no kernel image found)'}${k.hasInitrd ? '' : ' (no initial RAM disk found)'}`);
    for (const f of k.files || []) lines.push(`    ${f.name} — ${f.kind}, ${formatBytes(f.size)}`);
  }
  const mods = r.modules || {};
  lines.push('', `Loaded modules: ${mods.count || 0} (${formatBytes(mods.totalBytes || 0)} total, source: ${mods.source || 'unknown'})`);
  for (const m of (mods.rows || []).slice(0, 200)) {
    lines.push(`- ${m.name}: ${formatBytes(m.size)}, used by ${m.usedCount}` +
      `${m.usedBy && m.usedBy.length ? ` (${m.usedBy.join(', ')})` : ''}`);
  }
  if ((mods.rows || []).length > 200) lines.push(`  …and ${mods.rows.length - 200} more module(s) in the JSON report.`);
  lines.push('', 'Curated sysctl values (read-only):');
  for (const s of r.sysctl || []) {
    lines.push(`- ${s.key} = ${s.available ? s.value : 'not reported'} — ${s.label}`);
  }
  const d = r.dmesg || {};
  lines.push('', `Kernel log access: ${d.accessible ? `readable (${d.lineCount} error-level lines)` : 'restricted or unavailable'}`);
  lines.push(d.note || '');
  const c = r.cleanup || {};
  lines.push('', 'Old-kernel cleanup analysis (read-only; KernelForge never deletes kernels):');
  lines.push(c.summary || '');
  if (c.keepVersions && c.keepVersions.length) lines.push(`Keep: ${c.keepVersions.join(', ')}`);
  if (c.candidateVersions && c.candidateVersions.length) lines.push(`Candidates for package-manager autoremove: ${c.candidateVersions.join(', ')}`);
  lines.push('', c.previewText || '');
  lines.push('', 'Generated locally by KernelForge. No data was sent over the network, no settings were changed, and no kernels were deleted to create this report.');
  return lines.join('\n') + '\n';
}

/* Resolve ".." lexically before deciding: a path that merely passes
   through a normal folder on its way into /proc, /sys, or /dev is still
   a system path. Callers additionally realpath the parent folder so a
   symlinked folder cannot smuggle the write into a system tree. */
function isForbiddenSystemPath(p) {
  if (typeof p !== 'string' || !p.startsWith('/')) return true;
  const parts = [];
  for (const seg of p.split('/')) {
    if (!seg || seg === '.') continue;
    if (seg === '..') parts.pop(); else parts.push(seg);
  }
  return ['proc', 'sys', 'dev'].includes(parts[0]);
}

module.exports = { isForbiddenSystemPath, clamp, cleanText, escapeHtml, formatBytes,
  parseUname, parseProcVersion, sanitizeCmdline, isKernelRelease,
  classifyBootFile, compareKernelVersion, groupInstalledKernels,
  parseLsmod, parseProcModules, summarizeModules, validateSearchQuery, filterModules,
  SYSCTL_CURATED, isCuratedSysctlKey, interpretSysctl, shapeSysctl,
  classifyDmesg, DMESG_MANUAL_COMMAND,
  analyzeCleanup, buildAptPreviewText,
  DEFAULT_SETTINGS, validateSettings, buildReportText };
