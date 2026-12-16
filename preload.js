'use strict';
/* KernelForge preload by A.R.J. Narrow, explicit bridge only. */
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('kernelForge', {
  snapshot: () => ipcRenderer.invoke('kf:snapshot'),
  settingsGet: () => ipcRenderer.invoke('kf:settings-get'),
  settingsSet: s => ipcRenderer.invoke('kf:settings-set', s),
  exportReport: kind => ipcRenderer.invoke('kf:export', { kind }),
  copyGuidance: kind => ipcRenderer.invoke('kf:copy', { kind }),
  openGithub: () => ipcRenderer.invoke('kf:open-github'),
});
