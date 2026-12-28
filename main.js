'use strict';
/* KernelForge main process. Owner: A.R.J. Least-privilege IPC, no shell,
   sandboxed renderer, tracked child processes killed on quit. Read-only:
   no IPC channel can delete kernels, write sysctl values, or run sudo. */
const { app, BrowserWindow, ipcMain, shell, dialog, clipboard } = require('electron');
const fs = require('fs');
const fsp = require('fs/promises');
const path = require('path');
const core = require('./core');
const engine = require('./engine');

let win = null;
let settings = core.validateSettings(null);

function settingsPath() { return path.join(app.getPath('userData'), 'settings.json'); }
async function loadSettings() {
  try {
    const st = await fsp.stat(settingsPath());
    if (st.size > 65_536) throw new Error('settings file over size cap');
    settings = core.validateSettings(JSON.parse(await fsp.readFile(settingsPath(), 'utf8')));
  } catch (e) {
    settings = core.validateSettings(null);
    // Preserve a corrupt/over-limit file for diagnosis instead of silently
    // overwriting it on the next save (silent data loss).
    if (e && e.code !== 'ENOENT') {
      await fsp.rename(settingsPath(),
        settingsPath() + '.corrupt-' + Date.now()).catch(() => {});
    }
  }
  return settings;
}
/* Serialized saves, committed to memory only after write + fsync + rename
   + read-back verification. Previously in-memory settings were updated
   BEFORE the write, so a failed save (full disk) left settings-get lying
   about what was stored, and concurrent saves could rename out of order. */
let settingsQueue = Promise.resolve();
function saveSettings(next) {
  const job = settingsQueue.then(async () => {
    const validated = core.validateSettings(next);
    await fsp.mkdir(path.dirname(settingsPath()), { recursive: true });
    const tmp = settingsPath() + '.tmp-' + process.pid + '-' + Date.now() + '-' + Math.random().toString(16).slice(2);
    try {
      const body = JSON.stringify(validated, null, 2);
      await fsp.writeFile(tmp, body, { mode: 0o600, flag: 'wx' });
      const fh = await fsp.open(tmp, 'r+');
      try { await fh.sync(); } finally { await fh.close(); }
      await fsp.rename(tmp, settingsPath());
      const back = await fsp.readFile(settingsPath(), 'utf8');
      if (back !== body) throw new Error('Settings read-back verification failed.');
    } catch (e) { await fsp.unlink(tmp).catch(() => {}); throw e; }
    settings = validated;
    return settings;
  });
  settingsQueue = job.catch(() => {});
  return job;
}


/* Export guard: resolve the dialog path and realpath its parent folder,
   so ".." segments or a symlinked folder cannot redirect a report into
   /proc, /sys, or /dev. Legitimate symlinks elsewhere still work. */
async function forbiddenExportPath(filePath) {
  const resolved = path.resolve(String(filePath || ''));
  if (core.isForbiddenSystemPath(resolved)) return true;
  try {
    const realDir = await fsp.realpath(path.dirname(resolved));
    if (core.isForbiddenSystemPath(path.join(realDir, path.basename(resolved)))) return true;
    // The final component may itself be a symlink: realpath it too, so a
    // link into /proc, /sys, or /dev cannot bypass the parent check.
    // A dangling symlink fails realpath and is refused (fail-closed).
    try {
      const lst = await fsp.lstat(resolved);
      if (lst.isSymbolicLink()) {
        return core.isForbiddenSystemPath(await fsp.realpath(resolved));
      }
    } catch (e) { if (!e || e.code !== 'ENOENT') return true; }
    return false;
  } catch { return true; }
}
/* Atomic export: write a unique temp file in the target folder, fsync,
   rename over the destination, then read back and compare. A crash or
   full disk mid-write can no longer destroy an existing report, and a
   symlinked destination is replaced itself, never followed. */
async function writeExportVerified(filePath, body, mode) {
  if (await forbiddenExportPath(filePath)) {
    return { ok: false, error: 'Refusing to export into a system folder (/proc, /sys, or /dev). Choose a normal folder.' };
  }
  const tmp = filePath + '.tmp-' + process.pid + '-' + Date.now() + '-' +
    Math.random().toString(16).slice(2);
  try {
    await fsp.writeFile(tmp, body, { encoding: 'utf8', mode: mode || 0o600, flag: 'wx' });
    const fh = await fsp.open(tmp, 'r+');
    try { await fh.sync(); } finally { await fh.close(); }
    await fsp.rename(tmp, filePath);
  } catch (e) {
    await fsp.unlink(tmp).catch(() => {});
    return { ok: false, error: 'Export failed: ' + core.cleanText(e && e.message, 200) };
  }
  const back = await fsp.readFile(filePath, 'utf8').catch(() => null);
  if (back !== body) return { ok: false, error: 'Export read-back verification failed: the file on disk does not match the report. Nothing was trusted.' };
  return { ok: true, filePath };
}

/* ---------- Back/close law (2026-12-17) ----------
   Closing the window from the root screen always asks Stay/Exit first
   (Stay is the default). Unsaved data or a running operation gets
   stronger wording naming exactly what would be lost or stopped.
   Cleanup (child processes, timers, auto-revert/restore) runs only
   after Exit is confirmed, so a confirmed exit leaves no zombie or
   orphaned processes behind. Internal navigation stays immediate
   unless unsaved data or a running operation is involved. */
let exportInFlight = false;
let baselineBusy = false;
let arjAllowClose = false;
let arjClosePromptOpen = false;
const arjMainCloseState = () => {
  const details = [];
  if (engine.activeChildCount() > 0) details.push('A kernel information refresh is still running and will be stopped.');
  if (exportInFlight) details.push('A report export is still in progress and will be stopped.');
  if (baselineBusy) details.push('A baseline save or comparison is still in progress and will be stopped.');
  return details.length ? { running: true, detail: details.join(' ') } : null;
};
const arjCleanupBeforeExit = () => { engine.shutdown(); };
async function arjRendererCloseState(target) {
  try {
    if (!target || target.isDestroyed() || target.webContents.isDestroyed()) return null;
    return await Promise.race([
      target.webContents.executeJavaScript(
        'window.__arjCloseState ? window.__arjCloseState() : null'),
      new Promise(resolve => setTimeout(() => resolve(null), 1500)),
    ]);
  } catch { return null; }
}
function installCloseGuard(target) {
  target.on('close', event => {
    if (arjAllowClose) return;
    event.preventDefault();
    if (arjClosePromptOpen) return;
    arjClosePromptOpen = true;
    void (async () => {
      try {
        const states = [await arjRendererCloseState(target)];
        try { states.push(arjMainCloseState ? arjMainCloseState() : null); } catch {}
        const details = [];
        let dirty = false;
        let running = false;
        for (const state of states) {
          if (!state || typeof state !== 'object') continue;
          if (state.dirty) dirty = true;
          if (state.running) running = true;
          if (typeof state.detail === 'string' && state.detail.trim() &&
              !details.includes(state.detail.trim())) details.push(state.detail.trim());
        }
        const atRisk = dirty || running || details.length > 0;
        const { response } = await dialog.showMessageBox(target, {
          type: atRisk ? 'warning' : 'question',
          title: 'Exit KernelForge?',
          message: atRisk
            ? 'Exit KernelForge and discard or stop what is in progress?'
            : 'Exit KernelForge?',
          detail: details.length ? details.join('\n\n')
            : 'Choose Stay to keep using KernelForge, or Exit to close it.',
          buttons: ['Stay', 'Exit'],
          defaultId: 0,
          cancelId: 0,
          noLink: true,
        });
        if (response !== 1) return;
        try { await arjCleanupBeforeExit(); } catch {}
        arjAllowClose = true;
        if (!target.isDestroyed()) target.close();
      } finally {
        arjClosePromptOpen = false;
      }
    })();
  });
}

function createWindow() {
  arjAllowClose = false; // a recreated window gets the close prompt again
  win = new BrowserWindow({
    width: 1220, height: 840, minWidth: 380, minHeight: 560,
    backgroundColor: '#0a0a0c', title: 'KernelForge',
    icon: path.join(__dirname, 'icon-512.png'),
    webPreferences: { preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true, nodeIntegration: false, sandbox: true },
  });
  win.removeMenu();
  win.loadFile(path.join(__dirname, 'index.html'));
  // Only the three fixed A.R.J links may open externally; every other
  // window-open request is denied and nothing navigates in-app.
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (['https://github.com/ARJ-CODEX', 'https://github.com/ARJ-CODEX/',
      'https://arj-apps.pages.dev', 'https://arj-apps.pages.dev/',
      'https://arj-donate.pages.dev', 'https://arj-donate.pages.dev/'].includes(url)) {
      shell.openExternal(url).catch(() => {});
    }
    return { action: 'deny' };
  });
  win.webContents.on('will-navigate', e => e.preventDefault());
  win.webContents.on('will-redirect', e => e.preventDefault());
  win.webContents.on('will-attach-webview', e => e.preventDefault());
  win.webContents.session.setPermissionRequestHandler((_wc, _perm, cb) => cb(false));
  win.on('closed', () => { win = null; });
  installCloseGuard(win);
}

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) app.quit();
else {
  app.on('second-instance', () => {
    if (win) { if (win.isMinimized()) win.restore(); win.focus(); }
  });
  app.whenReady().then(async () => {
    await loadSettings();
    // IPC sender guard: only the main window's main frame may use any
    // channel. Renderer input is never trusted either: snapshot takes no
    // arguments, export and copy generate their content in the main
    // process from fresh data.
    const guard = handler => (event, input) => {
      if (!win || win.isDestroyed() || event.sender !== win.webContents ||
          !event.senderFrame || event.senderFrame !== win.webContents.mainFrame) {
        throw new Error('Rejected IPC from an untrusted sender.');
      }
      return handler(input);
    };
    ipcMain.handle('kf:snapshot', guard(() => engine.snapshot()));
    ipcMain.handle('kf:settings-get', guard(() => settings));
    ipcMain.handle('kf:settings-set', guard(input => saveSettings(input)));
    ipcMain.handle('kf:export', guard(async input => {
      const kind = input && input.kind;
      if (!['json', 'text'].includes(kind)) return { ok: false, error: 'Invalid export type.' };
      if (exportInFlight) return { ok: false, error: 'An export is already in progress.' };
      exportInFlight = true;
      try {
        const report = engine.buildReport(await engine.snapshot());
        const { canceled, filePath } = await dialog.showSaveDialog(win, {
          title: 'Export KernelForge report',
          defaultPath: kind === 'json' ? 'kernelforge-report.json' : 'kernelforge-report.txt',
          filters: [{ name: kind === 'json' ? 'JSON' : 'Text', extensions: [kind === 'json' ? 'json' : 'txt'] }],
        });
        if (canceled || !filePath) return { ok: false, canceled: true };
        const body = kind === 'json' ? JSON.stringify(report, null, 2) + '\n' : core.buildReportText(report);
        return await writeExportVerified(filePath, body);
      } finally { exportInFlight = false; }
    }));
    ipcMain.handle('kf:copy', guard(async input => {
      const kind = input && input.kind;
      if (!['apt-preview', 'dmesg-command', 'sysctl-snippet'].includes(kind)) {
        return { ok: false, error: 'Invalid copy request.' };
      }
      // Copy-only guidance text, generated here. KernelForge never runs it.
      let text;
      if (kind === 'dmesg-command') text = core.DMESG_MANUAL_COMMAND;
      else {
        const snap = await engine.snapshot();
        text = kind === 'sysctl-snippet' ? snap.sysctlSnippet : snap.cleanup.previewText;
      }
      clipboard.writeText(text);
      return { ok: true, kind };
    }));
    // Baseline: main generates a fresh snapshot, previews it in a native
    // confirm dialog (Cancel is the default), then writes atomically
    // with read-back verification. Renderer supplies no data or paths.
    const baselinePath = () => path.join(app.getPath('userData'), 'baseline.json');
    ipcMain.handle('kf:baseline-save', guard(async () => {
      if (baselineBusy) return { ok: false, error: 'A baseline operation is already in progress.' };
      baselineBusy = true;
      try {
        const snap = await engine.snapshot();
        const baseline = core.distillBaseline(snap);
        const exists = await fsp.stat(baselinePath()).then(() => true, () => false);
        const { response } = await dialog.showMessageBox(win, {
          type: 'question', title: 'Save KernelForge baseline?',
          message: exists ? 'Replace the saved baseline?' : 'Save a baseline snapshot?',
          detail: `Running kernel ${baseline.release || 'not reported'}, ` +
            `${baseline.kernels.length} installed kernel version(s), ` +
            `${baseline.modulesAvailable ? baseline.modules.length + ' loaded module(s)' : 'module list unavailable'}. ` +
            'Stored only on this device. Nothing on the system is changed.',
          buttons: ['Cancel', 'Save baseline'], defaultId: 0, cancelId: 0, noLink: true,
        });
        if (response !== 1) return { ok: false, canceled: true };
        await fsp.mkdir(path.dirname(baselinePath()), { recursive: true });
        const body = JSON.stringify(baseline, null, 2) + '\n';
        const r = await writeExportVerified(baselinePath(), body);
        if (!r.ok) return r;
        return { ok: true, at: baseline.at, release: baseline.release };
      } finally { baselineBusy = false; }
    }));
    ipcMain.handle('kf:baseline-compare', guard(async () => {
      if (baselineBusy) return { ok: false, error: 'A baseline operation is already in progress.' };
      baselineBusy = true;
      try {
        let raw;
        try {
          const st = await fsp.stat(baselinePath());
          if (st.size > 2_000_000) throw new Error('baseline file over size cap');
          raw = await fsp.readFile(baselinePath(), 'utf8');
        } catch (e) {
          if (e && e.code === 'ENOENT') {
            return { ok: false, error: 'No baseline has been saved yet. Save one first, then compare later.' };
          }
          return { ok: false, error: 'Baseline could not be read: ' + core.cleanText(e && e.message, 200) };
        }
        let parsed = null;
        try { parsed = JSON.parse(raw); } catch {}
        const baseline = core.validateBaseline(parsed);
        if (!baseline) {
          // Preserve the corrupt file for diagnosis; never claim a diff.
          await fsp.rename(baselinePath(),
            baselinePath() + '.corrupt-' + Date.now()).catch(() => {});
          return { ok: false, error: 'The saved baseline was corrupt and has been preserved aside. Save a new baseline.' };
        }
        const diff = core.diffBaseline(baseline, await engine.snapshot());
        if (!diff) return { ok: false, error: 'Baseline comparison failed validation.' };
        return { ok: true, diff };
      } finally { baselineBusy = false; }
    }));
    ipcMain.handle('kf:open-github', guard(async () => {
      try { await shell.openExternal('https://github.com/ARJ-CODEX'); return { ok: true }; }
      catch (e) { return { ok: false, error: core.cleanText(e && e.message, 200) }; }
    }));
    createWindow();
    app.on('activate', () => { if (BrowserWindow.getAllWindows().length === 0) createWindow(); });
  });
}
app.on('before-quit', () => engine.shutdown());
app.on('window-all-closed', () => {
  engine.shutdown();
  if (process.platform !== 'darwin') app.quit();
});
