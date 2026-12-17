'use strict';
/* KernelForge main process by A.R.J. Least-privilege IPC, no shell,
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
  try { settings = core.validateSettings(JSON.parse(await fsp.readFile(settingsPath(), 'utf8'))); }
  catch { settings = core.validateSettings(null); }
  return settings;
}
async function saveSettings(next) {
  settings = core.validateSettings(next);
  await fsp.mkdir(path.dirname(settingsPath()), { recursive: true });
  const tmp = settingsPath() + '.tmp-' + process.pid + '-' + Date.now() + '-' + Math.random().toString(16).slice(2);
  try {
    await fsp.writeFile(tmp, JSON.stringify(settings, null, 2), { mode: 0o600, flag: 'wx' });
    await fsp.rename(tmp, settingsPath());
  } catch (e) { await fsp.unlink(tmp).catch(() => {}); throw e; }
  return settings;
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
async function writeExportVerified(filePath, body, mode) {
  if (await forbiddenExportPath(filePath)) {
    return { ok: false, error: 'Refusing to export into a system folder (/proc, /sys, or /dev). Choose a normal folder.' };
  }
  await fsp.writeFile(filePath, body, mode ? { encoding: 'utf8', mode } : 'utf8');
  const back = await fsp.readFile(filePath, 'utf8');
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
let arjAllowClose = false;
let arjClosePromptOpen = false;
const arjMainCloseState = () => engine.activeChildCount() > 0
    ? { running: true, detail: 'A kernel information refresh is still running and will be stopped.' } : null;
const arjCleanupBeforeExit = () => { engine.killAllChildren(); };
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
  win = new BrowserWindow({
    width: 1220, height: 840, minWidth: 380, minHeight: 560,
    backgroundColor: '#0a0a0c', title: 'KernelForge',
    icon: path.join(__dirname, 'icon-512.png'),
    webPreferences: { preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true, nodeIntegration: false, sandbox: true },
  });
  win.removeMenu();
  win.loadFile(path.join(__dirname, 'index.html'));
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.webContents.on('will-navigate', e => e.preventDefault());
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
    // Renderer input is never trusted: snapshot takes no arguments, export
    // and copy generate their content in the main process from fresh data.
    ipcMain.handle('kf:snapshot', () => engine.snapshot());
    ipcMain.handle('kf:settings-get', () => settings);
    ipcMain.handle('kf:settings-set', (_e, input) => saveSettings(input));
    ipcMain.handle('kf:export', async (_e, input) => {
      const kind = input && input.kind;
      if (!['json', 'text'].includes(kind)) return { ok: false, error: 'Invalid export type.' };
      const report = engine.buildReport(await engine.snapshot());
      const { canceled, filePath } = await dialog.showSaveDialog(win, {
        title: 'Export KernelForge report',
        defaultPath: kind === 'json' ? 'kernelforge-report.json' : 'kernelforge-report.txt',
        filters: [{ name: kind === 'json' ? 'JSON' : 'Text', extensions: [kind === 'json' ? 'json' : 'txt'] }],
      });
      if (canceled || !filePath) return { ok: false, canceled: true };
      const body = kind === 'json' ? JSON.stringify(report, null, 2) + '\n' : core.buildReportText(report);
      return writeExportVerified(filePath, body);
    });
    ipcMain.handle('kf:copy', async (_e, input) => {
      const kind = input && input.kind;
      if (!['apt-preview', 'dmesg-command'].includes(kind)) {
        return { ok: false, error: 'Invalid copy request.' };
      }
      // Copy-only guidance text, generated here. KernelForge never runs it.
      let text;
      if (kind === 'dmesg-command') text = core.DMESG_MANUAL_COMMAND;
      else {
        const snap = await engine.snapshot();
        text = snap.cleanup.previewText;
      }
      clipboard.writeText(text);
      return { ok: true, kind };
    });
    ipcMain.handle('kf:open-github', () => shell.openExternal('https://github.com/ARJ-CODEX'));
    createWindow();
    app.on('activate', () => { if (BrowserWindow.getAllWindows().length === 0) createWindow(); });
  });
}
app.on('before-quit', () => engine.killAllChildren());
app.on('window-all-closed', () => {
  engine.killAllChildren();
  if (process.platform !== 'darwin') app.quit();
});
