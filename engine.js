'use strict';
/* KernelForge engine. Owner: A.R.J. All system access for the main process.
   Read-only: commands run through execFile-style spawn with fixed argument
   arrays (never a shell, never sudo), every child is tracked, time-bounded,
   output-capped, and killed on quit. Nothing here deletes kernels, loads
   modules, or writes sysctl values. */
const fs = require('fs');
const fsp = require('fs/promises');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { StringDecoder } = require('string_decoder');
const zlib = require('zlib');
const core = require('./core');

const OUTPUT_CAP = 2_000_000;
const children = new Set();
let shuttingDown = false;

/* Children get a fixed PATH and no loader/runtime injection variables:
   an inherited LD_PRELOAD/LD_LIBRARY_PATH/DYLD_* (or NODE_OPTIONS) must
   never execute inside uname/lsmod/dmesg and falsify kernel data. */
function childEnv() {
  const env = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (/^(LD_|DYLD_)/.test(k) || k === 'NODE_OPTIONS' ||
        k === 'ELECTRON_RUN_AS_NODE') continue;
    env[k] = v;
  }
  env.PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';
  return env;
}

function killGroup(child, signal) {
  if (!child || child.pid == null) return;
  try { process.kill(-child.pid, signal); return; } catch {}
  try { child.kill(signal); } catch {}
}
/* Bounded runner: own process group, settles on exit (short grace for
   pipe flush) OR close, so a grandchild holding stdout/stderr open can
   neither hang the promise nor survive as an orphan. Timeout escalates
   SIGTERM -> SIGKILL to the whole group and hard-settles. */
function run(cmd, args, { timeoutMs = 10000, outputCap = OUTPUT_CAP, keepTail = false } = {}) {
  return new Promise(resolve => {
    let out = '', err = '', done = false, child = null, timedOut = false;
    let outBytes = 0, errBytes = 0, outTruncated = false, errTruncated = false;
    let exitCode = null, graceTimer = null, killTimer = null, hardTimer = null;
    if (shuttingDown) {
      return resolve({ code: -1, out, err: 'KernelForge is shutting down.', timedOut,
        truncated: false, errTruncated: false });
    }
    try {
      child = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'], shell: false,
        detached: true, env: childEnv(), cwd: '/' });
    } catch (e) { return resolve({ code: -1, out, err: String(e && e.message || e), timedOut,
      truncated: false, errTruncated: false }); }
    children.add(child);
    const timer = setTimeout(() => {
      timedOut = true;
      killGroup(child, 'SIGTERM');
      killTimer = setTimeout(() => killGroup(child, 'SIGKILL'), 800);
      hardTimer = setTimeout(() => finish(exitCode == null ? -1 : exitCode), 2000);
    }, timeoutMs);
    // StringDecoder: a multi-byte UTF-8 character split across pipe chunks
    // must not corrupt into U+FFFD (per-chunk Buffer.toString did exactly
    // that). Caps are byte-exact; keepTail retains the newest output (the
    // dmesg "most recent lines" must really be the most recent, not the
    // lines near an arbitrary prefix-cap boundary).
    const outDec = new StringDecoder('utf8');
    const errDec = new StringDecoder('utf8');
    child.stdout.on('data', d => {
      outBytes += d.length;
      if (keepTail) {
        out += outDec.write(d);
        if (out.length > outputCap) { out = out.slice(out.length - outputCap); outTruncated = true; }
        else if (outBytes > outputCap) outTruncated = true;
      } else if (outBytes <= outputCap) out += outDec.write(d);
      else {
        outTruncated = true;
        const room = outputCap - (outBytes - d.length);
        if (room > 0) out += outDec.write(d.subarray(0, room));
      }
    });
    child.stderr.on('data', d => {
      errBytes += d.length;
      if (errBytes <= 100_000) err += errDec.write(d);
      else {
        errTruncated = true;
        const room = 100_000 - (errBytes - d.length);
        if (room > 0) err += errDec.write(d.subarray(0, room));
      }
    });
    child.on('error', e => finish(-1, String(e && e.message || e)));
    child.on('exit', code => {
      exitCode = code == null ? -1 : code;
      graceTimer = setTimeout(() => finish(exitCode), 200);
    });
    child.on('close', code => finish(code == null ? (exitCode == null ? -1 : exitCode) : code));
    function finish(code, e) {
      if (done) return; done = true;
      clearTimeout(timer); clearTimeout(graceTimer);
      clearTimeout(killTimer); clearTimeout(hardTimer);
      children.delete(child);
      killGroup(child, 'SIGKILL');
      try { child.stdout.destroy(); } catch {}
      try { child.stderr.destroy(); } catch {}
      if (!outTruncated || keepTail) out += outDec.end();
      if (!errTruncated) err += errDec.end();
      resolve({ code, out, err: e || err, timedOut,
        truncated: outTruncated, errTruncated });
    }
  });
}
function killAllChildren() {
  for (const c of children) killGroup(c, 'SIGKILL');
  children.clear();
}
/* Quit path: kill current children AND refuse new spawns, so a snapshot
   still in flight cannot start lsmod/dmesg after cleanup and leave a
   detached orphan behind when the process exits. */
function shutdown() {
  shuttingDown = true;
  killAllChildren();
}
function activeChildCount() { return children.size; }

/* Bounded read: /proc files are small on a real kernel, but an unbounded
   readFile would let a hostile/huge file (mock trees, FUSE, a replaced
   path) exhaust memory before any parser cap applies. */
async function readTextCapped(p, cap = 1_000_000) {
  let fh = null;
  try {
    fh = await fsp.open(p, 'r');
    const buf = Buffer.alloc(cap + 1);
    let filled = 0;
    while (filled <= cap) {
      const { bytesRead } = await fh.read(buf, filled, cap + 1 - filled, filled);
      if (!bytesRead) break;
      filled += bytesRead;
    }
    return { text: buf.subarray(0, Math.min(filled, cap)).toString('utf8'),
      truncated: filled > cap };
  } catch { return { text: '', truncated: false }; }
  finally { if (fh) await fh.close().catch(() => {}); }
}
async function readText(p, cap) { return (await readTextCapped(p, cap)).text; }

/* A helper is trusted only when the real file and its folder are
   root-owned and not writable by group (non-root group) or others.
   Candidates are fixed absolute paths (ambient PATH is never consulted),
   and a symlinked candidate is judged by its real target, so a
   user-writable ~/bin-style copy can never be executed as uname/lsmod/
   dmesg. Explicit test-fixture paths bypass this (main-process only; the
   IPC layer never passes options). */
function isTrustedHelper(candidate) {
  try {
    const real = fs.realpathSync(candidate);
    for (const p of [real, path.dirname(real)]) {
      const st = fs.statSync(p);
      if (st.uid !== 0) return false;
      if (st.mode & 0o002) return false;
      if ((st.mode & 0o020) && st.gid !== 0) return false;
    }
    const st = fs.statSync(real);
    return st.isFile() && (st.mode & 0o111) !== 0;
  } catch { return false; }
}
function which(candidates) {
  for (const c of candidates) { if (isTrustedHelper(c)) return c; }
  return null;
}

/* Options exist for tests (mock /boot, /proc, sysctl trees, fixture
   binaries). The IPC layer always calls snapshot() with no arguments, so
   the renderer can never redirect these paths. */
function resolveOpts(opts) {
  const o = (opts && typeof opts === 'object') ? opts : {};
  return {
    bootDir: typeof o.bootDir === 'string' ? o.bootDir : '/boot',
    procDir: typeof o.procDir === 'string' ? o.procDir : '/proc',
    sysctlRoot: typeof o.sysctlRoot === 'string' ? o.sysctlRoot : '/proc/sys',
    sysDir: typeof o.sysDir === 'string' ? o.sysDir : '/sys',
    etcDir: typeof o.etcDir === 'string' ? o.etcDir : '/etc',
    modulesRoot: typeof o.modulesRoot === 'string' ? o.modulesRoot : '/lib/modules',
    unamePath: typeof o.unamePath === 'string' ? o.unamePath : which(['/usr/bin/uname', '/bin/uname']),
    lsmodPath: typeof o.lsmodPath === 'string' ? o.lsmodPath : which(['/usr/sbin/lsmod', '/usr/bin/lsmod', '/sbin/lsmod']),
    dmesgPath: typeof o.dmesgPath === 'string' ? o.dmesgPath : which(['/usr/bin/dmesg', '/bin/dmesg']),
  };
}

async function runningKernel(o) {
  let uname = null;
  if (o.unamePath) {
    const r = await run(o.unamePath, ['-a'], { timeoutMs: 5000 });
    if (r.code === 0) uname = core.parseUname(r.out);
  }
  const [procVersionText, cmdlineText, osrelease, ostype] = await Promise.all([
    readText(path.join(o.procDir, 'version'), 65_536),
    readText(path.join(o.procDir, 'cmdline'), 65_536),
    readText(path.join(o.procDir, 'sys/kernel/osrelease'), 4096),
    readText(path.join(o.procDir, 'sys/kernel/ostype'), 4096),
  ]);
  const procVersion = core.parseProcVersion(procVersionText);
  const release = core.cleanText(osrelease, 120) ||
    (uname && uname.release) || (procVersion && procVersion.release) || os.release();
  return {
    running: {
      sysname: (uname && uname.sysname) || core.cleanText(ostype, 40) || 'Linux',
      hostname: (uname && uname.hostname) || core.cleanText(os.hostname(), 120),
      release: core.isKernelRelease(release) ? release : core.cleanText(release, 120),
      version: (uname && uname.version) || '',
      machine: (uname && uname.machine) || os.arch(),
      unameRaw: uname ? uname.raw : '',
      unameAvailable: !!uname,
    },
    procVersion,
    cmdline: core.sanitizeCmdline(cmdlineText),
  };
}

async function installedKernels(o, runningRelease) {
  let names = [];
  let bootError = '';
  try { names = await fsp.readdir(o.bootDir); }
  catch (e) { bootError = core.cleanText(e && e.message, 200); }
  const entries = [];
  // Classify once, up front, so truncation accounting uses true totals:
  // previously other-files starved behind the kernel-first cap reported
  // otherTotal 0 / otherTruncated false, and hostile names vanished
  // silently. Both are now counted and disclosed.
  const classifiedAll = names.map(name => ({ name, classified: core.classifyBootFile(name) }));
  const usable = classifiedAll.filter(x => x.classified);
  const skippedBootNames = names.length - usable.length;
  const otherClassifiedTotal = usable.filter(x => !x.classified.version).length;
  // Kernel files first, cap second: slicing raw names first could sample
  // away every kernel file behind unrelated /boot entries.
  const rank = n => /^(vmlinuz|initrd\.img|config|System\.map|abi|vmlinux)-/.test(n) ? 0 : 1;
  for (const { name, classified } of usable.slice().sort((a, b) => rank(a.name) - rank(b.name))) {
    if (entries.length >= 1024) break;
    let size = 0, mtimeMs = 0, isSymlink = false, linkTarget = null;
    let isDirectory = false, isOtherType = false;
    try {
      const st = await fsp.lstat(path.join(o.bootDir, name));
      isSymlink = st.isSymbolicLink();
      isDirectory = st.isDirectory();
      isOtherType = !st.isFile() && !isSymlink && !isDirectory;
      mtimeMs = st.mtimeMs;
      if (isSymlink) {
        try { linkTarget = core.cleanText(await fsp.readlink(path.join(o.bootDir, name)), 200); } catch {}
        // The link itself occupies /boot; its target may live elsewhere and
        // must not inflate /boot usage or cleanup-reclaimable bytes.
        size = st.size;
      } else {
        size = (isDirectory || isOtherType) ? 0 : st.size;
      }
    } catch { continue; }
    const date = mtimeMs && Number.isFinite(mtimeMs) &&
      Math.abs(mtimeMs) <= 8.64e15 ? new Date(mtimeMs).toISOString() : null;
    entries.push({ ...classified, size, mtimeMs, isSymlink, linkTarget,
      isDirectory, isOtherType, date });
  }
  const grouped = core.groupInstalledKernels(entries, runningRelease);
  return { ...grouped,
    bootTruncated: grouped.entriesTruncated === true || usable.length > entries.length,
    otherTotal: Math.max(grouped.otherTotal, otherClassifiedTotal),
    otherTruncated: grouped.otherTruncated === true ||
      otherClassifiedTotal > grouped.other.length,
    skippedBootNames,
    bootDir: o.bootDir, bootError,
    bootReadable: !bootError };
}

async function loadedModules(o) {
  let rows = [], source = 'none', note = '', captureTruncated = false;
  if (o.lsmodPath) {
    const r = await run(o.lsmodPath, [], { timeoutMs: 8000 });
    if (r.code === 0) {
      rows = core.parseLsmod(r.out); source = 'lsmod';
      captureTruncated = r.truncated === true;
    } else note = core.cleanText(r.err, 300);
  }
  if (source === 'none') {
    const { text, truncated: readTruncated } =
      await readTextCapped(path.join(o.procDir, 'modules'), 4_000_000);
    if (text) {
      rows = core.parseProcModules(text); source = '/proc/modules'; note = '';
      captureTruncated = readTruncated;
    }
  }
  if (source === 'none') {
    note = note
      ? `Module list unavailable: ${note} This is common in containers without /proc/modules.`
      : 'Module list unavailable: neither lsmod nor /proc/modules could be read. This is common in containers.';
  }
  // A capture cap means the parsed total is only a minimum; say so instead
  // of presenting an undercount as the true total.
  const truncated = rows.truncated === true || captureTruncated;
  const total = rows.total || rows.length;
  if (captureTruncated && source !== 'none') {
    note = 'The module list capture hit its size cap, so the total is a minimum and some modules may be missing.';
  }
  rows.sort((a, b) => a.name.localeCompare(b.name));
  return { rows: [...rows], source, note, truncated,
    totalIsMinimum: captureTruncated, total, ...core.summarizeModules(rows) };
}

async function sysctlValues(o) {
  const values = {};
  await Promise.all(core.SYSCTL_CURATED.map(async item => {
    // Key comes from the fixed allowlist; dots map to /proc/sys subfolders.
    const p = path.join(o.sysctlRoot, ...item.key.split('.'));
    const text = await readText(p, 65_536);
    values[item.key] = text === '' ? null : text;
  }));
  // Persistent config (read-only): sysctl.d dirs in precedence order,
  // then /etc/sysctl.conf last, so the last value found wins. Only
  // curated keys are kept; symlinked config files are not followed.
  const persistent = {};
  // systemd-sysctl precedence: /usr/lib, /lib, /run, /etc (later wins;
  // same filename in a later dir masks the earlier file entirely).
  const root = path.dirname(o.etcDir);
  const dirs = [path.join(root, 'usr/lib/sysctl.d'), path.join(root, 'lib/sysctl.d'),
    path.join(root, 'run/sysctl.d'), path.join(o.etcDir, 'sysctl.d')];
  const chosen = new Map();
  for (const dir of dirs) {
    let names = [];
    try { names = (await fsp.readdir(dir)).filter(n => n.endsWith('.conf')).sort().slice(0, 64); } catch {}
    for (const name of names) chosen.set(name, path.join(dir, name));
  }
  for (const name of [...chosen.keys()].sort().slice(0, 64)) {
    const full = chosen.get(name);
    const st = await fsp.lstat(full).catch(() => null);
    if (!st || !st.isFile()) continue;
    core.parseSysctlConfig(await readText(full, 262_144), full, persistent);
  }
  const mainConf = path.join(o.etcDir, 'sysctl.conf');
  const mainSt = await fsp.lstat(mainConf).catch(() => null);
  if (mainSt && mainSt.isFile()) {
    core.parseSysctlConfig(await readText(mainConf, 262_144), mainConf, persistent);
  }
  return core.shapeSysctl(values, persistent);
}

/* Bounded recursive size of /lib/modules/<version>: symlinks are never
   followed (a link out of the tree must not inflate the total), entries
   are capped and truncation is disclosed, unreadable folders yield null
   (not a fake zero). */
async function moduleTreeBytes(root, version) {
  if (!core.isKernelRelease(version)) return { bytes: null, truncated: false };
  const base = path.join(root, version);
  const st = await fsp.lstat(base).catch(() => null);
  if (!st || !st.isDirectory() || st.isSymbolicLink()) return { bytes: null, truncated: false };
  let bytes = 0, seen = 0, truncated = false;
  const stack = [base];
  while (stack.length) {
    const dir = stack.pop();
    let names;
    try { names = await fsp.readdir(dir); } catch { continue; }
    for (const name of names) {
      if (++seen > 30_000) { truncated = true; stack.length = 0; break; }
      const full = path.join(dir, name);
      const lst = await fsp.lstat(full).catch(() => null);
      if (!lst) continue;
      if (lst.isDirectory()) stack.push(full);
      else if (lst.isFile()) bytes += lst.size;
      // Symlinks and special files contribute nothing and are not followed.
    }
  }
  return { bytes, truncated };
}

/* Kernel build config: /boot/config-<running> first, else the gzipped
   /proc/config.gz. Both capped; a missing/unreadable config is reported
   as unavailable, never as zero options. */
async function kernelConfig(o, release) {
  const candidates = [];
  if (core.isKernelRelease(release)) {
    candidates.push({ p: path.join(o.bootDir, 'config-' + release), gz: false });
  }
  candidates.push({ p: path.join(o.procDir, 'config.gz'), gz: true });
  for (const c of candidates) {
    try {
      const st = await fsp.lstat(c.p);
      if (!st.isFile() || st.size > 8_000_000) continue;
      const raw = await fsp.readFile(c.p);
      const text = c.gz
        ? zlib.gunzipSync(raw, { maxOutputLength: 8_000_000 }).toString('utf8')
        : raw.toString('utf8').slice(0, 8_000_000);
      const parsed = core.parseKernelConfig(text);
      if (parsed.total > 0) return { available: true, source: c.p, ...parsed };
    } catch {}
  }
  return { available: false, source: null, entries: [], total: 0,
    builtIn: 0, modules: 0, notSet: 0, truncated: false };
}

async function systemPosture(o) {
  const [taintText, lockdownText] = await Promise.all([
    readText(path.join(o.sysctlRoot, 'kernel/tainted'), 4096),
    readText(path.join(o.sysDir, 'kernel/security/lockdown'), 4096),
  ]);
  // lockdown file looks like: "none [integrity] confidentiality"
  const lockMatch = lockdownText.match(/\[([a-z]+)\]/);
  const lockdown = lockMatch
    ? { available: true, mode: core.cleanText(lockMatch[1], 32) }
    : { available: false, mode: null };
  let secureBoot = { available: false, enabled: null };
  try {
    const varPath = path.join(o.sysDir,
      'firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c');
    const buf = await fsp.readFile(varPath);
    // 4 attribute bytes, then a 1-byte value.
    if (buf.length >= 5) secureBoot = { available: true, enabled: buf[4] === 1 };
  } catch {}
  let bootSpace = { available: false, freeBytes: null, totalBytes: null };
  try {
    const sf = await fsp.statfs(o.bootDir);
    const total = sf.blocks * sf.bsize, free = sf.bavail * sf.bsize;
    if (Number.isFinite(total) && total > 0 && Number.isFinite(free) && free >= 0) {
      bootSpace = { available: true, freeBytes: free, totalBytes: total };
    }
  } catch {}
  const uptimeText = await readText(path.join(o.procDir, 'uptime'), 256);
  const uptimeSec = /^\d+(\.\d+)?/.test(uptimeText.trim())
    ? Number(uptimeText.trim().split(/\s+/)[0]) : null;
  return { taint: core.decodeTaint(taintText), lockdown, secureBoot, bootSpace,
    uptimeSec: Number.isFinite(uptimeSec) ? uptimeSec : null };
}

async function dmesgAccess(o) {
  const restrictValue = await readText(path.join(o.sysctlRoot, 'kernel/dmesg_restrict'), 4096);
  if (!o.dmesgPath) {
    return { ...core.classifyDmesg({ code: -1, out: '', err: 'dmesg not installed', restrictValue }),
      manualCommand: core.DMESG_MANUAL_COMMAND, toolAvailable: false };
  }
  // Fixed arguments, tail-capped output, never sudo. Warning-and-above
  // lines only; keepTail keeps the newest lines so "most recent" is true
  // even when the ring buffer output exceeds the cap.
  const r = await run(o.dmesgPath,
    ['--ctime', '--level=emerg,alert,crit,err,warn'],
    { timeoutMs: 8000, outputCap: 512_000, keepTail: true });
  return { ...core.classifyDmesg({ code: r.code, out: r.out, err: r.err,
      restrictValue, truncated: r.truncated === true }),
    manualCommand: core.DMESG_MANUAL_COMMAND, toolAvailable: true };
}

let snapshotInFlight = null;
function snapshot(opts) {
  // Main-process job claim for reads: concurrent snapshot requests share
  // one in-flight scan instead of spawning duplicate uname/lsmod/dmesg.
  if (!opts && snapshotInFlight) return snapshotInFlight;
  const p = snapshotInner(opts);
  if (!opts) {
    snapshotInFlight = p;
    p.then(() => { if (snapshotInFlight === p) snapshotInFlight = null; },
           () => { if (snapshotInFlight === p) snapshotInFlight = null; });
  }
  return p;
}
async function snapshotInner(opts) {
  const o = resolveOpts(opts);
  const base = await runningKernel(o);
  const [boot, modules, sysctl, dmesg, config, posture] = await Promise.all([
    installedKernels(o, base.running.release),
    loadedModules(o),
    sysctlValues(o),
    dmesgAccess(o),
    kernelConfig(o, base.running.release),
    systemPosture(o),
  ]);
  // True footprint: module files under /lib/modules/<version> per kernel.
  await Promise.all(boot.kernels.map(async k => {
    const r = await moduleTreeBytes(o.modulesRoot, k.version);
    k.modulesBytes = r.bytes;
    k.modulesTruncated = r.truncated;
  }));
  const cleanup = core.analyzeCleanup(boot.kernels, base.running.release);
  const health = core.buildHealthChecks({
    kernels: boot.kernels, running: base.running, bootReadable: boot.bootReadable,
    bootSpace: posture.bootSpace, taint: posture.taint, sysctl,
    lockdown: posture.lockdown, secureBoot: posture.secureBoot });
  return { at: Date.now(),
    hostname: base.running.hostname || core.cleanText(os.hostname(), 120),
    running: base.running, procVersion: base.procVersion, cmdline: base.cmdline,
    kernels: boot.kernels, otherBootFiles: boot.other, bootBytes: boot.bootBytes,
    bootTruncated: boot.bootTruncated === true, otherTruncated: boot.otherTruncated === true,
    otherTotal: boot.otherTotal || boot.other.length,
    skippedBootNames: boot.skippedBootNames || 0,
    bootReadable: boot.bootReadable, bootError: boot.bootError,
    modules, sysctl, dmesg, cleanup, health,
    kernelConfig: config, taint: posture.taint, lockdown: posture.lockdown,
    secureBoot: posture.secureBoot, bootSpace: posture.bootSpace,
    uptimeSec: posture.uptimeSec,
    sysctlSnippet: core.buildSysctlSnippet(sysctl) };
}

function buildReport(snap) {
  return { app: 'KernelForge', owner: 'A.R.J', brand: 'FORGE', version: '1.0.4',
    generatedAt: new Date(snap.at).toISOString(), hostname: snap.hostname,
    running: snap.running, procVersion: snap.procVersion, cmdline: snap.cmdline,
    kernels: snap.kernels, otherBootFiles: snap.otherBootFiles, bootBytes: snap.bootBytes,
    bootTruncated: snap.bootTruncated === true,
    otherTruncated: snap.otherTruncated === true,
    otherTotal: snap.otherTotal != null ? snap.otherTotal : (snap.otherBootFiles || []).length,
    skippedBootNames: snap.skippedBootNames || 0,
    bootReadable: snap.bootReadable !== false, bootError: snap.bootError || '',
    modules: snap.modules, sysctl: snap.sysctl, dmesg: snap.dmesg, cleanup: snap.cleanup,
    health: snap.health || null,
    kernelConfig: snap.kernelConfig ? { available: snap.kernelConfig.available,
      source: snap.kernelConfig.source, total: snap.kernelConfig.total,
      builtIn: snap.kernelConfig.builtIn, modules: snap.kernelConfig.modules,
      notSet: snap.kernelConfig.notSet, truncated: snap.kernelConfig.truncated } : null,
    taint: snap.taint || null, lockdown: snap.lockdown || null,
    secureBoot: snap.secureBoot || null, bootSpace: snap.bootSpace || null,
    uptimeSec: snap.uptimeSec ?? null,
    note: 'Generated locally by KernelForge. Read-only: no settings were changed, no modules were loaded or removed, and no kernels were deleted. No data was sent over the network.' };
}

module.exports = { run, killAllChildren, shutdown, activeChildCount, which,
  isTrustedHelper, childEnv, readTextCapped,
  runningKernel, installedKernels, loadedModules, sysctlValues, dmesgAccess,
  moduleTreeBytes, kernelConfig, systemPosture,
  snapshot, buildReport };
