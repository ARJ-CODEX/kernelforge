'use strict';
/* KernelForge core. Owner: A.R.J. Pure parsers, validators, and calculations.
   No I/O, no shell, no network access in this module. Read-only by design:
   nothing here can delete a kernel or change a setting. */

function clamp(v, lo, hi) { v = Number(v); if (!Number.isFinite(v)) return lo; return Math.min(hi, Math.max(lo, v)); }
function cleanText(v, cap = 300) {
  // Strip C0/C1 controls and bidi/zero-width spoofing characters too:
  // system-supplied names (hostname, dmesg lines, boot files) must not be
  // able to visually reorder or hide text in the UI or exported report.
  return String(v == null ? '' : v)
    .replace(/[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, ' ')
    .replace(/\s+/g, ' ').trim().slice(0, cap);
}
function escapeHtml(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function formatBytes(n) {
  if (!Number.isFinite(n) || n < 0) return 'not reported'; // never a fake zero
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
const SENSITIVE_CMDLINE_SEGMENTS = new Set(['password', 'passwd', 'passphrase',
  'token', 'secret', 'key', 'apikey', 'auth', 'credential', 'credentials',
  'psk', 'pin', 'cryptkey', 'privatekey']);
/* A boot parameter is sensitive when any dot/underscore/dash segment of its
   name is a credential word: access_token, secret_key, rd.luks.key,
   wireguard.private_key and luks.password all redact, while innocent names
   such as keyboard= or monkey= (segment is the whole word) do not. */
function isSensitiveCmdlineToken(tok) {
  const eq = tok.indexOf('=');
  if (eq <= 0) return false;
  return tok.slice(0, eq).toLowerCase().split(/[._-]+/)
    .some(seg => SENSITIVE_CMDLINE_SEGMENTS.has(seg));
}
/* Sanitizes /proc/cmdline: strips control characters, caps length, and
   redacts values of sensitive-looking parameters. Boot parameters are
   shown for diagnosis, never executed or passed to a shell. */
function sanitizeCmdline(text) {
  const raw = String(text == null ? '' : text).replace(/\0/g, ' ')
    .replace(/[\x01-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, ' ')
    .trim().slice(0, 4096);
  if (!raw) return { text: '', tokens: [], redacted: 0, truncated: false };
  let redacted = 0;
  const allTokens = raw.split(/\s+/).filter(Boolean);
  const tokens = [];
  // A quoted sensitive value (password="a b") spans several whitespace
  // tokens; every continuation token up to the closing quote is redacted
  // too, otherwise the tail of the secret would be displayed.
  let inQuotedSecret = null;
  for (const tok of allTokens) {
    if (tokens.length >= 128 && !inQuotedSecret) break;
    const t = tok.slice(0, 256);
    if (inQuotedSecret) {
      redacted++;
      // An escaped quote (\") inside the value does not close it; only an
      // unescaped quote does, otherwise the secret tail would leak.
      if (new RegExp('(?<!\\\\)' + (inQuotedSecret === '"' ? '"' : "'")).test(t)) inQuotedSecret = null;
      continue;
    }
    if (isSensitiveCmdlineToken(t)) {
      redacted++;
      const value = t.slice(t.indexOf('=') + 1);
      const quote = value.startsWith('"') ? '"' : value.startsWith("'") ? "'" : null;
      // Closed only by an unescaped quote after the opening one:
      // password="a\" still has an open quoted value spanning tokens.
      const closed = quote && value.length > 1 &&
        new RegExp('(?<!\\\\)' + (quote === '"' ? '"' : "'")).test(value.slice(1));
      if (quote && !closed) inQuotedSecret = quote;
      if (tokens.length < 128) tokens.push(t.split('=')[0] + '=[redacted]');
    } else if (tokens.length < 128) tokens.push(t);
  }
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
  // Backup/editor leftovers (initrd.img-<ver>.bak, vmlinuz-<ver>.old,
  // .dpkg-old, ~) are not installed kernels; grouping them invents
  // phantom kernel versions in the list and cleanup guidance.
  if (/\.(bak|old|orig|save|dpkg-old|dpkg-new|rpmnew|rpmsave)$/i.test(name) || name.endsWith('~'))
    return { name: cleanText(name, 200), kind: 'other', version: null };
  for (const [prefix, kind] of BOOT_PREFIXES) {
    if (name.startsWith(prefix) && name.length > prefix.length) {
      const version = name.slice(prefix.length);
      if (!isKernelRelease(version)) return { name: cleanText(name, 200), kind: 'other', version: null };
      return { name, kind, version };
    }
  }
  if (/^memtest86/.test(name)) return { name: cleanText(name, 200), kind: 'memory test', version: null };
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
    if (nx && ny) {
      // BigInt: Number() loses the difference between huge build numbers.
      const bx = BigInt(x), by = BigInt(y);
      if (bx !== by) return bx < by ? -1 : 1;
    }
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
    // A folder/device/fifo merely NAMED vmlinuz-<version> is not a bootable
    // kernel image; it belongs with the other /boot entries, never in the
    // installed-kernel groups or cleanup fallback logic.
    if (!e.version || e.isDirectory || e.isOtherType) { other.push(e); continue; }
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
/* Strict decimal integers only: Number() would also accept 1e9, 0x1000,
   +5 and 5.0, and a size beyond the safe-integer range would poison totals
   into Infinity (then displayed as a false "0 B"). */
function parseModuleInt(v) {
  if (!/^\d{1,15}$/.test(String(v || ''))) return null;
  const n = Number(v);
  return Number.isSafeInteger(n) ? n : null;
}
function parseUsedBy(field) {
  if (!field || field === '-') return { usedBy: [], usedByTruncated: false };
  const all = field.split(',').map(s => s.trim()).filter(s => MODULE_RE.test(s));
  return { usedBy: all.slice(0, 64), usedByTruncated: all.length > 64 };
}
function parseLsmod(text) {
  const rows = []; let total = 0; const seen = new Set();
  for (const line of String(text || '').split('\n')) {
    const p = line.trim().split(/\s+/);
    if (p.length < 3 || p[0] === 'Module' || !MODULE_RE.test(p[0])) continue;
    const size = parseModuleInt(p[1]), usedCount = parseModuleInt(p[2]);
    if (size == null || usedCount == null) continue;
    const norm = p[0].replace(/-/g, '_');
    if (seen.has(norm)) continue; // duplicates (incl. -/_ spellings) must not inflate counts
    seen.add(norm);
    total++;
    if (rows.length < 8192) rows.push({ name: p[0], size, usedCount, ...parseUsedBy(p[3]) });
  }
  rows.truncated = total > rows.length; rows.total = total;
  return rows;
}
/* /proc/modules: name size refcount deps state address (deps comma list or '-'). */
function parseProcModules(text) {
  const rows = []; let total = 0; const seen = new Set();
  for (const line of String(text || '').split('\n')) {
    const p = line.trim().split(/\s+/);
    if (p.length < 5 || !MODULE_RE.test(p[0])) continue;
    const size = parseModuleInt(p[1]), usedCount = parseModuleInt(p[2]);
    if (size == null || usedCount == null) continue;
    const norm = p[0].replace(/-/g, '_');
    if (seen.has(norm)) continue;
    seen.add(norm);
    total++;
    if (rows.length < 8192) rows.push({ name: p[0], size, usedCount, ...parseUsedBy(p[3]),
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
  // Strict integer only: "60junk" must not be interpreted as 60.
  const num = /^-?\d{1,15}$/.test(value) ? Number(value) : null;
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
function shapeSysctl(valuesByKey, persistentByKey) {
  return SYSCTL_CURATED.map(item => {
    const raw = valuesByKey ? valuesByKey[item.key] : null;
    const available = raw != null && cleanText(raw, 120) !== '';
    const pers = persistentByKey ? persistentByKey[item.key] : null;
    const persistentValue = pers && pers.value != null && cleanText(pers.value, 120) !== ''
      ? cleanText(pers.value, 120) : null;
    const drift = persistentValue == null ? 'not-persisted'
      : !available ? 'runtime-not-reported'
      : persistentValue === cleanText(raw, 120) ? 'matches' : 'differs';
    return { key: item.key, label: item.label, explain: item.explain,
      value: available ? cleanText(raw, 120) : null, available,
      persistentValue, persistentSource: pers ? cleanText(pers.source, 200) : null, drift,
      interpretation: available ? interpretSysctl(item.key, raw) : 'Not reported by this kernel.' };
  });
}

/* ---------- Kernel log (dmesg) access ---------- */
/* Classifies a dmesg attempt without ever escalating privileges. */
function classifyDmesg({ code, out, err, restrictValue, truncated }) {
  const restrictText = cleanText(restrictValue, 8);
  const restrict = /^\d+$/.test(restrictText) ? Number(restrictText) : null;
  let rawLines = String(out || '').split('\n');
  // Tail-capped capture starts mid-line; that partial first line is not a
  // real log line and must not be shown or counted.
  if (truncated && rawLines.length > 1) rawLines = rawLines.slice(1);
  const lines = rawLines.map(l => cleanText(l, 400)).filter(Boolean);
  if (code === 0) {
    // Success with zero matching lines is readable-and-quiet, NOT
    // restricted/unavailable (the previous false-negative).
    return { accessible: true, restricted: restrict === 1, lineCount: lines.length,
      lineCountIsMinimum: truncated === true, truncated: truncated === true,
      recent: lines.slice(-20),
      note: lines.length
        ? 'Kernel log is readable without administrator rights on this device. Showing the most recent warning-and-above lines.' +
          (truncated ? ' The capture was size-capped, so the line count is a minimum; the lines shown are still the most recent.' : '')
        : 'Kernel log is readable without administrator rights on this device, and it currently contains no warning-and-above lines.' };
  }
  const denied = /permission|not permitted|operation not permitted/i.test(String(err || '')) || restrict === 1;
  return { accessible: false, restricted: denied, lineCount: 0,
    lineCountIsMinimum: false, truncated: truncated === true, recent: [],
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
  // Fallback must be bootable: a version group with no kernel image (only a
  // leftover config/map) cannot rescue a bad boot, so prefer the newest
  // other version that actually has an image. Groups without the flag
  // (older callers/tests) are treated as bootable.
  const fallback = others.find(k => k.hasKernelImage !== false) || null;
  const candidates = others.filter(k => k !== fallback);
  const reclaimableBootBytes = candidates.reduce((a, k) => a + (k.totalBytes || 0), 0);
  const reclaimableModuleBytes = candidates.reduce((a, k) =>
    a + (Number.isFinite(k.modulesBytes) && k.modulesBytes > 0 ? k.modulesBytes : 0), 0);
  const modulesMeasured = candidates.some(k => Number.isFinite(k.modulesBytes));
  const reclaimableBytes = reclaimableBootBytes + reclaimableModuleBytes;
  const keep = [running, fallback].filter(Boolean);
  let summary;
  if (!list.length) summary = 'No installed kernel images were found in /boot, so there is nothing to clean up.';
  else if (!candidates.length) summary = 'Nothing to clean up: keeping the running kernel plus one fallback leaves no older kernels.';
  else summary = `${candidates.length} kernel version(s) beyond the running kernel and one fallback could be removed by the package manager, freeing about ${formatBytes(reclaimableBytes)}` +
    (modulesMeasured
      ? ` in total (${formatBytes(reclaimableBootBytes)} in /boot plus ${formatBytes(reclaimableModuleBytes)} of module files under /lib/modules).`
      : ` in /boot (module files under /lib/modules could not be measured and are additional).`);
  return { runningVersion: running ? running.version : (runningRelease || null),
    keepVersions: keep.map(k => k.version),
    candidateVersions: candidates.map(k => k.version),
    candidates: candidates.map(k => ({ version: k.version, totalBytes: k.totalBytes || 0,
      modulesBytes: Number.isFinite(k.modulesBytes) ? k.modulesBytes : null,
      modulesTruncated: k.modulesTruncated === true,
      relation: runningRelease
        ? (compareKernelVersion(k.version, runningRelease) > 0 ? 'newer than running'
          : compareKernelVersion(k.version, runningRelease) < 0 ? 'older than running' : 'same as running')
        : 'not the running kernel' })),
    reclaimableBytes, reclaimableBootBytes, reclaimableModuleBytes, summary,
    previewText: buildAptPreviewText(candidates.map(k => k.version)) };
}
function buildAptPreviewText(candidateVersions) {
  const lines = [
    '# Preview only. KernelForge never runs these commands and never deletes kernels.',
    '# Step 1: ask the package manager what it would remove (dry run, changes nothing):',
    'sudo apt autoremove --purge --dry-run',
  ];
  if (candidateVersions && candidateVersions.length) {
    lines.push('# Kernel versions beyond the running kernel and one fallback (the package manager decides the final list):');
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
  if (r.bootReadable === false) lines.push(`The /boot folder could not be read${r.bootError ? `: ${cleanText(r.bootError, 200)}` : ''}.`);
  if (r.bootTruncated) lines.push('Note: the /boot listing hit its size cap, so this report may not list every kernel file.');
  if (r.skippedBootNames) lines.push(`Note: ${r.skippedBootNames} /boot entr${r.skippedBootNames === 1 ? 'y' : 'ies'} with unusable names were hidden.`);
  if ((r.otherBootFiles || []).length || r.otherTotal) {
    lines.push(`Other files in /boot: ${r.otherTotal != null ? r.otherTotal : r.otherBootFiles.length}` +
      `${r.otherTruncated ? ` (showing first ${(r.otherBootFiles || []).length})` : ''}`);
    for (const f of (r.otherBootFiles || []).slice(0, 128)) {
      lines.push(`    ${f.name} — ${f.kind}${f.isDirectory ? ', folder' : ''}, ${formatBytes(f.size)}`);
    }
  }
  for (const k of r.kernels || []) {
    lines.push(`- ${k.version}${k.running ? ' [running]' : ''}: ${formatBytes(k.totalBytes)} in /boot` +
      `${Number.isFinite(k.modulesBytes) ? ` + ${formatBytes(k.modulesBytes)} module files${k.modulesTruncated ? ' (scan capped, minimum)' : ''}` : ''}` +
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
  if (mods.truncated) lines.push(`  Note: the module list was truncated (at least ${mods.total || mods.count || 0} loaded); counts cover the listed modules only.`);
  if ((mods.rows || []).some(m => m.usedByTruncated)) lines.push('  Note: some "used by" lists were truncated at 64 entries.');
  lines.push('', 'Curated sysctl values (read-only):');
  for (const s of r.sysctl || []) {
    lines.push(`- ${s.key} = ${s.available ? s.value : 'not reported'} — ${s.label}` +
      `${s.persistentValue != null ? ` (persistent config: ${s.persistentValue} in ${s.persistentSource || 'config file'}; ${s.drift})` : ' (not set in persistent config)'}`);
  }
  if (r.health && Array.isArray(r.health.checks)) {
    lines.push('', `Health and security checks: score ${r.health.score == null ? 'not scored (no applicable checks)' : r.health.score + ' / 100'} (${r.health.pass} pass, ${r.health.warn} warning, ${r.health.fail} fail, ${r.health.info} informational)`);
    for (const c of r.health.checks) lines.push(`- [${c.status}] ${c.label}: ${c.detail}`);
  }
  if (r.kernelConfig) {
    const kc = r.kernelConfig;
    lines.push('', kc.available
      ? `Kernel build options (${kc.source}): ${kc.total} options, ${kc.builtIn} built-in, ${kc.modules} as modules, ${kc.notSet} not set${kc.truncated ? ' (list truncated at cap)' : ''}.`
      : 'Kernel build options: no readable config file was found for the running kernel.');
  }
  if (r.bootSpace && r.bootSpace.available) {
    lines.push(`Boot filesystem: ${formatBytes(r.bootSpace.freeBytes)} free of ${formatBytes(r.bootSpace.totalBytes)}.`);
  }
  const d = r.dmesg || {};
  lines.push('', `Kernel log access: ${d.accessible ? `readable (${d.lineCountIsMinimum ? 'at least ' : ''}${d.lineCount} warning-and-above lines)` : 'restricted or unavailable'}`);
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

/* ---------- Health, security posture, taint (read-only) ---------- */
const TAINT_FLAGS = [
  [0, 'proprietary module loaded'], [1, 'module force-loaded'],
  [2, 'SMP kernel on non-SMP-capable hardware'], [3, 'module force-unloaded'],
  [4, 'machine check exception occurred'], [5, 'bad page or unexpected page flags'],
  [6, 'user-requested taint'], [7, 'kernel died recently (oops or BUG)'],
  [8, 'ACPI table overridden'], [9, 'kernel warning issued'],
  [10, 'staging driver loaded'], [11, 'workaround for platform firmware bug applied'],
  [12, 'externally built (out-of-tree) module loaded'], [13, 'unsigned module loaded'],
  [14, 'soft lockup occurred'], [15, 'kernel live-patched'],
  [16, 'auxiliary taint'], [17, 'kernel built with structure randomization'],
  [18, 'in-kernel test ran'],
];
function decodeTaint(raw) {
  const text = cleanText(raw, 32);
  if (!/^\d{1,15}$/.test(text)) return { available: false, value: null, flags: [] };
  const value = Number(text);
  const flags = TAINT_FLAGS.filter(([bit]) => Math.floor(value / 2 ** bit) % 2 === 1)
    .map(([, label]) => label);
  return { available: true, value, flags, clean: value === 0 };
}
function sysctlNum(sysctl, key) {
  const row = (sysctl || []).find(r => r.key === key);
  if (!row || !row.available || !/^-?\d{1,15}$/.test(String(row.value))) return null;
  return Number(row.value);
}
/* Every check is pass/warn/fail/info. Info checks (not applicable or not
   reported) are excluded from the score; with no scored checks the score
   is null, never a fake 0 or 100. */
function buildHealthChecks(input) {
  const i = input || {};
  const kernels = i.kernels || [], running = i.running || {};
  const checks = [];
  const add = (id, label, status, detail) => checks.push({ id, label, status, detail });
  const runningGroup = kernels.find(k => k.running) || null;
  if (!i.bootReadable) add('boot-readable', '/boot readable', 'info',
    'The /boot folder could not be read, so installed-kernel checks are not applicable.');
  else if (!kernels.length) add('boot-readable', 'Installed kernels', 'info',
    'No kernel images in /boot (normal in containers and some virtual machines).');
  else {
    add('running-installed', 'Running kernel present in /boot',
      runningGroup ? 'pass' : 'warn',
      runningGroup ? `${running.release} has files in /boot.`
        : `Running ${running.release || 'kernel'} has no matching files in /boot; it may have been removed or boot from elsewhere.`);
    const fallback = kernels.find(k => !k.running && k.hasKernelImage !== false);
    add('fallback', 'Bootable fallback kernel', fallback ? 'pass' : 'warn',
      fallback ? `${fallback.version} can serve as a fallback.`
        : 'No second bootable kernel; if the running kernel fails to boot there is no fallback in /boot.');
    const newest = kernels[0];
    add('newest-running', 'Newest installed kernel is running',
      newest && newest.running ? 'pass' : 'info',
      newest && newest.running ? 'You are running the newest installed kernel.'
        : `Newest installed is ${newest ? newest.version : 'unknown'}; a reboot may be needed to use it (or it is intentionally not in use).`);
    const broken = kernels.filter(k => !k.hasKernelImage || !k.hasInitrd);
    add('complete-kernels', 'Every installed kernel is complete',
      broken.length ? 'warn' : 'pass',
      broken.length ? `${broken.map(k => k.version).join(', ')} missing a kernel image or initial RAM disk and may not boot.`
        : 'Every version in /boot has a kernel image and an initial RAM disk.');
  }
  if (i.bootSpace && i.bootSpace.available && i.bootSpace.totalBytes > 0) {
    const freePct = i.bootSpace.freeBytes / i.bootSpace.totalBytes * 100;
    add('boot-space', 'Free space on the boot filesystem',
      freePct < 5 ? 'fail' : freePct < 15 ? 'warn' : 'pass',
      `${formatBytes(i.bootSpace.freeBytes)} free of ${formatBytes(i.bootSpace.totalBytes)} (${freePct.toFixed(1)}%). A full /boot blocks kernel updates.`);
  } else add('boot-space', 'Free space on the boot filesystem', 'info', 'Not reported on this device.');
  const taint = i.taint || { available: false };
  add('taint', 'Kernel taint flags',
    !taint.available ? 'info' : taint.clean ? 'pass' : 'warn',
    !taint.available ? 'Taint state was not reported.'
      : taint.clean ? 'Untainted: no proprietary, unsigned, or out-of-tree modules and no kernel faults recorded.'
      : `Tainted (${taint.value}): ${taint.flags.join('; ') || 'unrecognised flag bits'}.`);
  const aslr = sysctlNum(i.sysctl, 'kernel.randomize_va_space');
  add('aslr', 'Address layout randomization (ASLR)',
    aslr == null ? 'info' : aslr === 2 ? 'pass' : aslr === 1 ? 'warn' : 'fail',
    aslr == null ? 'Not reported.' : ['ASLR is off.', 'Partial ASLR.', 'Full ASLR.'][aslr] || `Value ${aslr}.`);
  const kptr = sysctlNum(i.sysctl, 'kernel.kptr_restrict');
  add('kptr', 'Kernel pointer hiding',
    kptr == null ? 'info' : kptr >= 1 ? 'pass' : 'warn',
    kptr == null ? 'Not reported.' : kptr >= 1 ? 'Kernel pointers are hidden from unprivileged users.' : 'Kernel pointers are visible to unprivileged users.');
  const dmesgR = sysctlNum(i.sysctl, 'kernel.dmesg_restrict');
  add('dmesg-restrict', 'Kernel log restriction',
    dmesgR == null ? 'info' : dmesgR === 1 ? 'pass' : 'warn',
    dmesgR == null ? 'Not reported.' : dmesgR === 1 ? 'Only privileged users may read the kernel log.' : 'Any user may read the kernel log.');
  const fwd = sysctlNum(i.sysctl, 'net.ipv4.ip_forward');
  add('ip-forward', 'IPv4 forwarding',
    fwd == null ? 'info' : fwd === 0 ? 'pass' : 'info',
    fwd == null ? 'Not reported.' : fwd === 0 ? 'Off, as expected on a desktop.' : 'On: this machine routes packets (expected only when sharing a connection or acting as a router).');
  if (i.lockdown && i.lockdown.available) {
    add('lockdown', 'Kernel lockdown mode',
      i.lockdown.mode === 'none' ? 'info' : 'pass',
      i.lockdown.mode === 'none' ? 'Lockdown is off (common when Secure Boot is off).'
        : `Lockdown is in ${i.lockdown.mode} mode.`);
  } else add('lockdown', 'Kernel lockdown mode', 'info', 'Not reported on this device.');
  if (i.secureBoot && i.secureBoot.available) {
    add('secure-boot', 'Secure Boot', i.secureBoot.enabled ? 'pass' : 'info',
      i.secureBoot.enabled ? 'Secure Boot is enabled.' : 'Secure Boot is disabled or in setup mode (a deliberate choice on many machines).');
  } else add('secure-boot', 'Secure Boot', 'info', 'Not reported (no EFI Secure Boot variable readable).');
  const drift = (i.sysctl || []).filter(r => r.drift === 'differs');
  add('sysctl-drift', 'Runtime tuning matches persistent config',
    drift.length ? 'warn' : 'pass',
    drift.length ? `${drift.map(r => r.key).join(', ')} differ(s) from the value in persistent config, so a reboot would change behaviour.`
      : 'No curated runtime value differs from its persistent config value.');
  const scored = checks.filter(c => c.status !== 'info');
  const points = scored.reduce((a, c) => a + (c.status === 'pass' ? 1 : c.status === 'warn' ? 0.5 : 0), 0);
  return { checks,
    pass: checks.filter(c => c.status === 'pass').length,
    warn: checks.filter(c => c.status === 'warn').length,
    fail: checks.filter(c => c.status === 'fail').length,
    info: checks.filter(c => c.status === 'info').length,
    score: scored.length ? Math.round(points / scored.length * 100) : null };
}

/* ---------- Persistent sysctl config parsing ---------- */
/* Parses sysctl.conf / sysctl.d style text: comments (# or ;), blank
   lines, optional leading "-" (ignore-errors marker), key = value or
   key value. Only curated keys are kept; hostile lines are ignored.
   Later assignments win, matching how the files are applied. */
function parseSysctlConfig(text, source, into) {
  const out = into || {};
  let count = 0;
  for (const rawLine of String(text || '').split('\n')) {
    if (count >= 4096) break;
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const m = line.match(/^-?\s*([A-Za-z0-9_.-]+)\s*(?:=|\s)\s*(\S.*?)\s*$/);
    if (!m) continue;
    const key = m[1].replace(/\//g, '.');
    if (!isCuratedSysctlKey(key)) continue;
    const value = cleanText(m[2], 120);
    if (!value) continue;
    out[key] = { value, source: cleanText(source, 200) };
    count++;
  }
  return out;
}
function buildSysctlSnippet(sysctl) {
  const drift = (sysctl || []).filter(r => r.drift === 'differs' && r.available);
  const lines = ['# Preview only. KernelForge never writes sysctl values and never runs commands.',
    '# Review every line before saving anything yourself.'];
  if (!drift.length) {
    lines.push('# No curated runtime value differs from persistent config, so there is nothing to persist.');
    return lines.join('\n');
  }
  lines.push('# To make the current runtime values survive a reboot, an administrator',
    '# could save these lines in a file under /etc/sysctl.d/ :');
  for (const r of drift.slice(0, 32)) {
    if (isCuratedSysctlKey(r.key)) lines.push(`${r.key} = ${cleanText(r.value, 120)}`);
  }
  return lines.join('\n');
}

/* ---------- Kernel build config (/boot/config-* or /proc/config.gz) ---------- */
function parseKernelConfig(text) {
  const entries = []; let builtIn = 0, modules = 0, notSet = 0, total = 0;
  for (const rawLine of String(text || '').split('\n')) {
    const line = rawLine.trim();
    let m = line.match(/^(CONFIG_[A-Z0-9_]+)=(.*)$/);
    if (m) {
      total++;
      const value = cleanText(m[2].replace(/^"|"$/g, ''), 120);
      if (value === 'y') builtIn++; else if (value === 'm') modules++;
      if (entries.length < 15000) entries.push({ name: m[1], value });
      continue;
    }
    m = line.match(/^# (CONFIG_[A-Z0-9_]+) is not set$/);
    if (m) {
      total++; notSet++;
      if (entries.length < 15000) entries.push({ name: m[1], value: 'not set' });
    }
  }
  return { entries, total, builtIn, modules, notSet, truncated: total > entries.length };
}
function filterKernelConfig(entries, query) {
  const v = validateSearchQuery(query);
  const q = (v.ok ? v.query : '').toUpperCase();
  const list = entries || [];
  if (!q) return list.slice(0, 200);
  return list.filter(e => e.name.includes(q) || String(e.value).toUpperCase() === q).slice(0, 200);
}

/* ---------- Boot parameter explanations ---------- */
const CMDLINE_EXPLAIN = {
  ro: 'Mount the root filesystem read-only at first (checked, then remounted).',
  rw: 'Mount the root filesystem read-write.',
  quiet: 'Suppress most boot messages.',
  splash: 'Show the graphical boot splash.',
  root: 'The root filesystem device or UUID.',
  boot_image: 'The kernel image the bootloader loaded.',
  resume: 'Device holding the hibernation image to resume from.',
  mitigations: 'CPU vulnerability mitigations setting.',
  intel_iommu: 'Intel IOMMU (DMA remapping) setting.',
  amd_iommu: 'AMD IOMMU (DMA remapping) setting.',
  iommu: 'IOMMU mode setting.',
  console: 'Console device for kernel messages.',
  loglevel: 'Kernel log verbosity level.',
  crashkernel: 'Memory reserved for the crash-dump kernel.',
  transparent_hugepage: 'Transparent huge pages policy.',
  default_hugepagesz: 'Default huge page size.',
  hugepages: 'Number of huge pages reserved at boot.',
  mem: 'Limit on usable memory.',
  maxcpus: 'Limit on CPUs brought online.',
  isolcpus: 'CPUs isolated from the general scheduler.',
  nohz_full: 'CPUs running without the periodic scheduler tick.',
  rcu_nocbs: 'CPUs whose RCU callbacks are offloaded.',
  pcie_aspm: 'PCIe Active State Power Management policy.',
  acpi: 'ACPI handling option.',
  noapic: 'Disable the APIC interrupt controller.',
  nolapic: 'Disable the local APIC.',
  nomodeset: 'Disable kernel mode-setting for graphics (basic display driver).',
  nouveau_modeset: 'Open-source NVIDIA driver mode-setting option.',
  nvidia_drm_modeset: 'Proprietary NVIDIA DRM mode-setting option.',
  systemd_unit: 'Initial systemd unit to start.',
  init: 'The first userspace program (init) to run.',
  selinux: 'SELinux enable/disable option.',
  apparmor: 'AppArmor enable/disable option.',
  security: 'Primary Linux Security Module selection.',
  lockdown: 'Kernel lockdown mode requested at boot.',
  module_sig_enforce: 'Require valid signatures on kernel modules.',
  vsyscall: 'Legacy vsyscall page handling.',
  pti: 'Page Table Isolation (Meltdown mitigation) option.',
  spectre_v2: 'Spectre v2 mitigation option.',
  randomize_kstack_offset: 'Kernel stack offset randomization.',
  slab_nomerge: 'Disable slab cache merging (hardening).',
  init_on_alloc: 'Zero memory on allocation (hardening).',
  init_on_free: 'Zero memory on free (hardening).',
  page_alloc_shuffle: 'Shuffle page allocator free lists (hardening).',
};
function explainCmdlineToken(token) {
  const name = String(token || '').split('=')[0].toLowerCase().replace(/[.-]/g, '_');
  return CMDLINE_EXPLAIN[name] || '';
}

/* ---------- Baseline snapshot diff ---------- */
function distillBaseline(snap) {
  const s = snap || {};
  return { app: 'KernelForge', kind: 'baseline', version: 1,
    at: Number.isFinite(s.at) ? s.at : Date.now(),
    hostname: cleanText(s.hostname, 120),
    release: cleanText(s.running && s.running.release, 120),
    kernels: (s.kernels || []).slice(0, 128).map(k => cleanText(k.version, 120)).filter(Boolean),
    modules: ((s.modules && s.modules.rows) || []).slice(0, 8192)
      .map(m => cleanText(m.name, 128)).filter(Boolean),
    modulesAvailable: !!(s.modules && s.modules.source && s.modules.source !== 'none'),
    sysctl: Object.fromEntries((s.sysctl || []).filter(r => r.available && isCuratedSysctlKey(r.key))
      .map(r => [r.key, cleanText(r.value, 120)])) };
}
function validateBaseline(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null;
  if (input.kind !== 'baseline' || input.version !== 1) return null;
  if (!Number.isFinite(input.at)) return null;
  const strings = (v, cap, len) => Array.isArray(v)
    ? v.slice(0, cap).filter(x => typeof x === 'string').map(x => cleanText(x, len)).filter(Boolean) : null;
  const kernels = strings(input.kernels, 128, 120);
  const modules = strings(input.modules, 8192, 128);
  if (!kernels || !modules) return null;
  const sysctl = {};
  if (input.sysctl && typeof input.sysctl === 'object' && !Array.isArray(input.sysctl)) {
    for (const [k, v] of Object.entries(input.sysctl).slice(0, 64)) {
      if (isCuratedSysctlKey(k) && typeof v === 'string') sysctl[k] = cleanText(v, 120);
    }
  }
  return { app: 'KernelForge', kind: 'baseline', version: 1, at: input.at,
    hostname: cleanText(input.hostname, 120), release: cleanText(input.release, 120),
    kernels, modules, modulesAvailable: input.modulesAvailable === true, sysctl };
}
function diffBaseline(baseline, snap) {
  const base = validateBaseline(baseline);
  if (!base) return null;
  const now = distillBaseline(snap);
  const setDiff = (a, b) => ({ added: b.filter(x => !a.includes(x)).slice(0, 256),
    removed: a.filter(x => !b.includes(x)).slice(0, 256) });
  const sysctlChanges = [];
  for (const key of new Set([...Object.keys(base.sysctl), ...Object.keys(now.sysctl)])) {
    if (base.sysctl[key] !== now.sysctl[key]) {
      sysctlChanges.push({ key, before: base.sysctl[key] ?? null, after: now.sysctl[key] ?? null });
    }
  }
  const modulesDiff = (base.modulesAvailable && now.modulesAvailable)
    ? setDiff(base.modules, now.modules) : null;
  return { baselineAt: base.at, releaseBefore: base.release, releaseAfter: now.release,
    releaseChanged: base.release !== now.release,
    kernels: setDiff(base.kernels, now.kernels),
    modules: modulesDiff,
    modulesNote: modulesDiff ? '' : 'Module comparison unavailable: the module list could not be read in one of the snapshots, so no module change is claimed.',
    sysctlChanges: sysctlChanges.slice(0, 64) };
}


module.exports = { isForbiddenSystemPath, clamp, cleanText, escapeHtml, formatBytes,
  parseUname, parseProcVersion, sanitizeCmdline, isKernelRelease,
  classifyBootFile, compareKernelVersion, groupInstalledKernels, isSensitiveCmdlineToken,
  parseLsmod, parseProcModules, summarizeModules, validateSearchQuery, filterModules,
  SYSCTL_CURATED, isCuratedSysctlKey, interpretSysctl, shapeSysctl,
  classifyDmesg, DMESG_MANUAL_COMMAND,
  analyzeCleanup, buildAptPreviewText,
  DEFAULT_SETTINGS, validateSettings, buildReportText,
  decodeTaint, buildHealthChecks, parseSysctlConfig, buildSysctlSnippet,
  parseKernelConfig, filterKernelConfig, explainCmdlineToken,
  distillBaseline, validateBaseline, diffBaseline };
