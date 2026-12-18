'use strict';
/* KernelForge engine by A.R.J. All system access for the main process.
   Read-only: commands run through execFile-style spawn with fixed argument
   arrays (never a shell, never sudo), every child is tracked, time-bounded,
   output-capped, and killed on quit. Nothing here deletes kernels, loads
   modules, or writes sysctl values. */
const fs = require('fs');
const fsp = require('fs/promises');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const core = require('./core');

const OUTPUT_CAP = 2_000_000;
const children = new Set();

function killGroup(child, signal) {
  if (!child || child.pid == null) return;
  try { process.kill(-child.pid, signal); return; } catch {}
  try { child.kill(signal); } catch {}
}
/* Bounded runner: own process group, settles on exit (short grace for
   pipe flush) OR close, so a grandchild holding stdout/stderr open can
   neither hang the promise nor survive as an orphan. Timeout escalates
   SIGTERM -> SIGKILL to the whole group and hard-settles. */
function run(cmd, args, { timeoutMs = 10000, outputCap = OUTPUT_CAP } = {}) {
  return new Promise(resolve => {
    let out = '', err = '', done = false, child = null, timedOut = false;
    let exitCode = null, graceTimer = null, killTimer = null, hardTimer = null;
    try {
      child = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'], shell: false, detached: true });
    } catch (e) { return resolve({ code: -1, out, err: String(e && e.message || e), timedOut }); }
    children.add(child);
    const timer = setTimeout(() => {
      timedOut = true;
      killGroup(child, 'SIGTERM');
      killTimer = setTimeout(() => killGroup(child, 'SIGKILL'), 800);
      hardTimer = setTimeout(() => finish(exitCode == null ? -1 : exitCode), 2000);
    }, timeoutMs);
    child.stdout.on('data', d => { if (out.length < outputCap) out += d; });
    child.stderr.on('data', d => { if (err.length < 100_000) err += d; });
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
      resolve({ code, out, err: e || err, timedOut });
    }
  });
}
function killAllChildren() {
  for (const c of children) killGroup(c, 'SIGKILL');
  children.clear();
}
function activeChildCount() { return children.size; }

async function readText(p) { try { return await fsp.readFile(p, 'utf8'); } catch { return ''; } }
function which(candidates) {
  for (const c of candidates) { try { fs.accessSync(c, fs.constants.X_OK); return c; } catch {} }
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
    readText(path.join(o.procDir, 'version')),
    readText(path.join(o.procDir, 'cmdline')),
    readText(path.join(o.procDir, 'sys/kernel/osrelease')),
    readText(path.join(o.procDir, 'sys/kernel/ostype')),
  ]);
  const procVersion = core.parseProcVersion(procVersionText);
  const release = core.cleanText(osrelease, 120) ||
    (uname && uname.release) || (procVersion && procVersion.release) || os.release();
  return {
    running: {
      sysname: (uname && uname.sysname) || core.cleanText(ostype, 40) || 'Linux',
      hostname: (uname && uname.hostname) || os.hostname(),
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
  // Kernel files first, cap second: slicing raw names first could sample
  // away every kernel file behind unrelated /boot entries.
  const rank = n => /^(vmlinuz|initrd\.img|config|System\.map|abi|vmlinux)-/.test(n) ? 0 : 1;
  for (const name of names.slice().sort((a, b) => rank(a) - rank(b))) {
    if (entries.length >= 1024) break;
    const classified = core.classifyBootFile(name);
    if (!classified) continue; // hostile or unusable name: never displayed raw
    let size = 0, mtimeMs = 0, isSymlink = false, linkTarget = null, isDirectory = false;
    try {
      const st = await fsp.lstat(path.join(o.bootDir, name));
      isSymlink = st.isSymbolicLink();
      isDirectory = st.isDirectory();
      mtimeMs = st.mtimeMs;
      if (isSymlink) {
        try { linkTarget = core.cleanText(await fsp.readlink(path.join(o.bootDir, name)), 200); } catch {}
        try { size = (await fsp.stat(path.join(o.bootDir, name))).size; } catch { size = st.size; }
      } else {
        size = isDirectory ? 0 : st.size;
      }
    } catch { continue; }
    entries.push({ ...classified, size, mtimeMs, isSymlink, linkTarget, isDirectory,
      date: mtimeMs ? new Date(mtimeMs).toISOString() : null });
  }
  const grouped = core.groupInstalledKernels(entries, runningRelease);
  return { ...grouped, bootTruncated: grouped.entriesTruncated === true ||
      names.filter(n => core.classifyBootFile(n)).length > entries.length,
    bootDir: o.bootDir, bootError,
    bootReadable: !bootError };
}

async function loadedModules(o) {
  let rows = [], source = 'none', note = '';
  if (o.lsmodPath) {
    const r = await run(o.lsmodPath, [], { timeoutMs: 8000 });
    if (r.code === 0) { rows = core.parseLsmod(r.out); source = 'lsmod'; }
    else note = core.cleanText(r.err, 300);
  }
  if (source === 'none') {
    const text = await readText(path.join(o.procDir, 'modules'));
    if (text) { rows = core.parseProcModules(text); source = '/proc/modules'; note = ''; }
  }
  if (source === 'none') {
    note = note
      ? `Module list unavailable: ${note} This is common in containers without /proc/modules.`
      : 'Module list unavailable: neither lsmod nor /proc/modules could be read. This is common in containers.';
  }
  const truncated = rows.truncated === true, total = rows.total || rows.length;
  rows.sort((a, b) => a.name.localeCompare(b.name));
  return { rows: [...rows], source, note, truncated, total, ...core.summarizeModules(rows) };
}

async function sysctlValues(o) {
  const values = {};
  await Promise.all(core.SYSCTL_CURATED.map(async item => {
    // Key comes from the fixed allowlist; dots map to /proc/sys subfolders.
    const p = path.join(o.sysctlRoot, ...item.key.split('.'));
    const text = await readText(p);
    values[item.key] = text === '' ? null : text;
  }));
  return core.shapeSysctl(values);
}

async function dmesgAccess(o) {
  const restrictValue = await readText(path.join(o.sysctlRoot, 'kernel/dmesg_restrict'));
  if (!o.dmesgPath) {
    return { ...core.classifyDmesg({ code: -1, out: '', err: 'dmesg not installed', restrictValue }),
      manualCommand: core.DMESG_MANUAL_COMMAND, toolAvailable: false };
  }
  // Fixed arguments, capped output, never sudo. Error-level lines only.
  const r = await run(o.dmesgPath,
    ['--ctime', '--level=emerg,alert,crit,err,warn'],
    { timeoutMs: 8000, outputCap: 512_000 });
  return { ...core.classifyDmesg({ code: r.code, out: r.out, err: r.err, restrictValue }),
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
  const [boot, modules, sysctl, dmesg] = await Promise.all([
    installedKernels(o, base.running.release),
    loadedModules(o),
    sysctlValues(o),
    dmesgAccess(o),
  ]);
  const cleanup = core.analyzeCleanup(boot.kernels, base.running.release);
  return { at: Date.now(), hostname: base.running.hostname || os.hostname(),
    running: base.running, procVersion: base.procVersion, cmdline: base.cmdline,
    kernels: boot.kernels, otherBootFiles: boot.other, bootBytes: boot.bootBytes,
    bootTruncated: boot.bootTruncated === true, otherTruncated: boot.otherTruncated === true,
    otherTotal: boot.otherTotal || boot.other.length,
    bootReadable: boot.bootReadable, bootError: boot.bootError,
    modules, sysctl, dmesg, cleanup };
}

function buildReport(snap) {
  return { app: 'KernelForge', owner: 'A.R.J', brand: 'FORGE', version: '1.0.2',
    generatedAt: new Date(snap.at).toISOString(), hostname: snap.hostname,
    running: snap.running, procVersion: snap.procVersion, cmdline: snap.cmdline,
    kernels: snap.kernels, otherBootFiles: snap.otherBootFiles, bootBytes: snap.bootBytes,
    modules: snap.modules, sysctl: snap.sysctl, dmesg: snap.dmesg, cleanup: snap.cleanup,
    note: 'Generated locally by KernelForge. Read-only: no settings were changed, no modules were loaded or removed, and no kernels were deleted. No data was sent over the network.' };
}

module.exports = { run, killAllChildren, activeChildCount, which,
  runningKernel, installedKernels, loadedModules, sysctlValues, dmesgAccess,
  snapshot, buildReport };
