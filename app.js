'use strict';
/* KernelForge renderer by A.R.J. No Node access; narrow preload bridge only.
   All system-supplied strings are escaped before insertion. Read-only UI:
   the only actions are refresh, search, export, and copy-guidance. */
const $ = id => document.getElementById(id);
const api = window.kernelForge;
let settings = { reducedMotion: false, showOtherBootFiles: true };
let busy = false, lastSnap = null;
let currentView = 'overview';
const viewStack = [];

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function fmtBytes(n) {
  if (!Number.isFinite(n) || n < 0) return '0 B';
  const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']; let v = n, i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(1)} ${u[i]}`;
}
function fmtDate(iso) {
  if (!iso) return 'date not reported';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? 'date not reported'
    : d.toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric' });
}
let toastTimer = null;
function toast(msg) {
  const t = $('toast'); t.textContent = msg; t.hidden = false;
  clearTimeout(toastTimer); toastTimer = setTimeout(() => { t.hidden = true; }, 4200);
}

/* ---------- Navigation: hamburger drawer, Back stack, Close ---------- */
function showView(name, push = true) {
  if (push && name !== currentView) viewStack.push(currentView);
  currentView = name;
  document.querySelectorAll('.view').forEach(v => { v.hidden = v.id !== 'view-' + name; });
  document.querySelectorAll('.nav-item').forEach(b =>
    b.classList.toggle('active', b.dataset.view === name));
  $('backBtn').disabled = viewStack.length === 0;
  closeDrawer();
}
function openDrawer() {
  $('drawer').hidden = false; $('scrim').hidden = false;
  $('hamburger').setAttribute('aria-expanded', 'true');
  const active = document.querySelector('.nav-item.active') || document.querySelector('.nav-item');
  if (active) active.focus();
}
function closeDrawer() {
  $('drawer').hidden = true; $('scrim').hidden = true;
  $('hamburger').setAttribute('aria-expanded', 'false');
}
$('hamburger').addEventListener('click', () => $('drawer').hidden ? openDrawer() : closeDrawer());
$('drawerClose').addEventListener('click', () => { closeDrawer(); $('hamburger').focus(); });
$('scrim').addEventListener('click', closeDrawer);
$('backBtn').addEventListener('click', () => {
  const prev = viewStack.pop();
  if (prev) showView(prev, false);
});
document.querySelectorAll('.nav-item').forEach(b =>
  b.addEventListener('click', () => showView(b.dataset.view)));
document.querySelectorAll('[data-goto]').forEach(b =>
  b.addEventListener('click', () => showView(b.dataset.goto)));
document.addEventListener('keydown', e => { if (e.key === 'Escape') closeDrawer(); });

/* ---------- Rendering ---------- */
function card(label, value, sub) {
  return `<div class="card"><div class="label">${esc(label)}</div><div class="value">${esc(value)}</div>` +
    `<div class="sub">${esc(sub)}</div></div>`;
}
function renderSnap(s) {
  lastSnap = s;
  const run = s.running || {};
  $('subtitle').textContent = `${s.hostname} · kernel inspector`;
  $('sourceNote').textContent = `Modules: ${s.modules ? s.modules.source : 'unknown'} · read-only`;
  $('statCards').innerHTML = [
    card('Running kernel', run.release || '—', run.machine || 'architecture not reported'),
    card('Installed kernels', String((s.kernels || []).length), 'versions found in /boot'),
    card('Loaded modules', String(s.modules ? s.modules.count : 0),
      s.modules ? `${fmtBytes(s.modules.totalBytes)} total` : 'not reported'),
    card('/boot kernel files', fmtBytes(s.bootBytes || 0), 'images, initrds, configs, maps'),
    card('Kernel log', s.dmesg && s.dmesg.accessible ? 'Readable' : 'Restricted',
      s.dmesg && s.dmesg.accessible ? `${s.dmesg.lineCount} error-level lines` : 'see Kernel Log view'),
    card('Cleanup candidates', String(s.cleanup ? s.cleanup.candidateVersions.length : 0),
      s.cleanup && s.cleanup.candidateVersions.length
        ? `about ${fmtBytes(s.cleanup.reclaimableBytes)} in /boot` : 'nothing older to remove'),
  ].join('');
  const tokens = (s.cmdline && s.cmdline.tokens) || [];
  $('runningBody').innerHTML = `<dl class="kv">
      <dt>Release</dt><dd class="addr">${esc(run.release || 'not reported')}</dd>
      <dt>Architecture</dt><dd>${esc(run.machine || 'not reported')}</dd>
      <dt>System</dt><dd>${esc(run.sysname || 'Linux')} · ${esc(s.hostname || '')}</dd>
      ${run.version ? `<dt>Build</dt><dd>${esc(run.version)}</dd>` : ''}
      ${s.procVersion && s.procVersion.detail
        ? `<dt>/proc/version</dt><dd class="addr">Linux version ${esc(s.procVersion.release)} ${esc(s.procVersion.detail)}</dd>` : ''}
      <dt>Boot parameters</dt><dd>${tokens.length
        ? tokens.map(t => `<span class="pill mono">${esc(t)}</span>`).join(' ')
        : '<span class="muted">none reported</span>'}
        ${s.cmdline && s.cmdline.redacted
          ? `<div class="muted small">${s.cmdline.redacted} sensitive-looking value(s) redacted.</div>` : ''}
        ${s.cmdline && s.cmdline.truncated
          ? '<div class="muted small">Boot parameters truncated for display.</div>' : ''}</dd>
    </dl>`;
  $('kernelSummary').innerHTML = (s.kernels || []).slice(0, 6).map(k =>
    `<div class="list-row"><div class="grow"><strong class="addr">${esc(k.version)}</strong>
       <div class="muted small">${fmtBytes(k.totalBytes)} · ${k.files.length} file(s) in /boot</div></div>
     ${k.running ? '<span class="pill up">running</span>' : ''}</div>`).join('')
    || '<p class="muted">No installed kernel images found in /boot. This is normal in containers and some virtual machines.</p>';
  $('cleanupSummary').innerHTML = `<p>${esc(s.cleanup ? s.cleanup.summary : '')}</p>` +
    (s.cleanup && s.cleanup.keepVersions.length
      ? `<p class="muted small">Keep: ${s.cleanup.keepVersions.map(esc).join(', ')}</p>` : '');
  $('sysLine').textContent =
    `Running ${run.release || 'unknown'} · ${(s.kernels || []).length} installed · ` +
    `${s.modules ? s.modules.count : 0} modules loaded · updated ${new Date(s.at).toLocaleTimeString('en-US')} · ` +
    'read-only: nothing was changed.';
  renderKernels(s); renderModules(s); renderSysctl(s); renderDmesg(s); renderCleanup(s);
}
function renderKernels(s) {
  const kernels = s.kernels || [];
  $('kernelCount').textContent = `${kernels.length} version(s) · ${fmtBytes(s.bootBytes || 0)} in /boot`;
  $('kernelList').innerHTML = kernels.map(k => {
    const warnings = [
      k.hasKernelImage ? '' : '<span class="pill down">no kernel image</span>',
      k.hasInitrd ? '' : '<span class="pill down">no initial RAM disk</span>',
    ].join(' ');
    const files = (k.files || []).map(f =>
      `<div class="list-row"><div class="grow"><span class="addr">${esc(f.name)}</span>
         <div class="muted small">${esc(f.kind)}${f.isSymlink ? ` · symlink${f.linkTarget ? ` → ${esc(f.linkTarget)}` : ''}` : ''} · ${fmtDate(f.date)}</div></div>
       <span>${fmtBytes(f.size)}</span></div>`).join('');
    return `<div class="kernel-card">
      <div class="head"><span class="name addr">${esc(k.version)}</span>
        <span>${k.running ? '<span class="pill up">running</span>' : ''} ${warnings}
        <strong>${fmtBytes(k.totalBytes)}</strong></span></div>
      ${files}</div>`;
  }).join('') || `<p>${s.bootReadable
      ? 'No installed kernel images were found in /boot. In containers and some virtual machines the kernel lives on the host, so this is expected.'
      : `The /boot folder could not be read${s.bootError ? `: ${esc(s.bootError)}` : ''}.`}</p>`;
  $('otherBootPanel').hidden = !settings.showOtherBootFiles;
  $('otherBootList').innerHTML = (s.otherBootFiles || []).map(f =>
    `<div class="list-row"><div class="grow"><span class="addr">${esc(f.name)}</span>
       <div class="muted small">${esc(f.kind)}${f.isDirectory ? ' · folder' : ''} · ${fmtDate(f.date)}</div></div>
     <span>${f.isDirectory ? '—' : fmtBytes(f.size)}</span></div>`).join('')
    || '<p class="muted">No other files reported in /boot.</p>';
}
function renderModules(s) {
  const mods = s.modules || { rows: [], count: 0, source: 'none', note: '' };
  const q = $('moduleSearch').value.trim().toLowerCase().slice(0, 100);
  const rows = (mods.rows || []).filter(r => !q ||
    r.name.toLowerCase().includes(q) ||
    (r.usedBy || []).some(u => u.toLowerCase().includes(q)));
  $('moduleCount').textContent = `${rows.length} of ${mods.count} loaded · source: ${mods.source}` +
    (mods.truncated ? ` · list truncated from ${mods.total}` : '') +
    (rows.length > 1000 ? ' · showing first 1000 rows (refine search)' : '');
  $('moduleNote').innerHTML = mods.note ? `<p class="muted">${esc(mods.note)}</p>` : '';
  $('moduleBody').innerHTML = rows.slice(0, 1000).map(r => `<tr>
      <td class="addr"><strong>${esc(r.name)}</strong></td>
      <td>${fmtBytes(r.size)}</td><td>${r.usedCount}</td>
      <td class="name">${r.usedBy && r.usedBy.length ? esc(r.usedBy.join(', ')) : '<span class="muted">—</span>'}</td>
    </tr>`).join('')
    || `<tr><td colspan="4" class="muted">${mods.count
        ? 'No loaded modules match your search.'
        : 'No loaded modules were reported on this device.'}</td></tr>`;
}
function renderSysctl(s) {
  const q = $('sysctlSearch').value.trim().toLowerCase().slice(0, 100);
  const rows = (s.sysctl || []).filter(r => !q ||
    r.key.toLowerCase().includes(q) || r.label.toLowerCase().includes(q));
  $('sysctlCount').textContent = `${rows.length} of ${(s.sysctl || []).length} curated values`;
  $('sysctlList').innerHTML = rows.map(r => `<div class="sysctl-card">
      <div class="head"><span><strong>${esc(r.label)}</strong>
        <span class="addr muted small">${esc(r.key)}</span></span>
        <span class="sysctl-value addr">${r.available ? esc(r.value) : 'not reported'}</span></div>
      <p>${esc(r.explain)}</p>
      ${r.interpretation ? `<p class="muted small">${esc(r.interpretation)}</p>` : ''}
    </div>`).join('')
    || '<p class="muted">No tuning values match your search.</p>';
}
function renderDmesg(s) {
  const d = s.dmesg || {};
  let html = `<p>${esc(d.note || '')}</p>`;
  if (d.accessible && d.recent && d.recent.length) {
    html += `<pre class="code-block">${esc(d.recent.join('\n'))}</pre>`;
  }
  html += `<p class="muted small">Manual command (copy only): <span class="addr">${esc(d.manualCommand || '')}</span></p>`;
  $('dmesgBody').innerHTML = html;
}
function renderCleanup(s) {
  const c = s.cleanup || {};
  let html = `<p>${esc(c.summary || '')}</p>`;
  if (c.keepVersions && c.keepVersions.length) {
    html += `<div class="list-row"><div class="grow"><strong>Keep</strong>
      <div class="muted small">Running kernel plus one fallback</div></div>
      <span class="addr">${c.keepVersions.map(esc).join(', ')}</span></div>`;
  }
  for (const cand of c.candidates || []) {
    html += `<div class="list-row"><div class="grow"><strong class="addr">${esc(cand.version)}</strong>
      <div class="muted small">Older kernel; candidate for package-manager autoremove</div></div>
      <span>${fmtBytes(cand.totalBytes)}</span></div>`;
  }
  $('cleanupBody').innerHTML = html;
  $('aptPreview').textContent = c.previewText || '';
}

/* ---------- Actions: refresh, search, export, copy (all read-only) ---------- */
async function refresh() {
  if (busy) return;
  busy = true;
  $('refreshBtn').disabled = true;
  try { renderSnap(await api.snapshot()); }
  catch (e) { toast('Could not read kernel state: ' + (e && e.message || e)); }
  finally { busy = false; $('refreshBtn').disabled = false; }
}
$('refreshBtn').addEventListener('click', refresh);
$('refreshModules').addEventListener('click', refresh);
$('moduleSearch').addEventListener('input', () => { if (lastSnap) renderModules(lastSnap); });
$('sysctlSearch').addEventListener('input', () => { if (lastSnap) renderSysctl(lastSnap); });
async function doExport(kind) {
  try {
    const r = await api.exportReport(kind);
    if (r.ok) toast('Report saved to ' + r.filePath);
    else if (!r.canceled) toast(r.error || 'Export failed.');
  } catch (e) { toast('Export failed: ' + (e && e.message || e)); }
}
$('exportText').addEventListener('click', () => doExport('text'));
$('exportJson').addEventListener('click', () => doExport('json'));
async function doCopy(kind, label) {
  try {
    const r = await api.copyGuidance(kind);
    toast(r.ok ? `${label} copied. KernelForge will not run it.` : (r.error || 'Copy failed.'));
  } catch (e) { toast('Copy failed: ' + (e && e.message || e)); }
}
$('copyApt').addEventListener('click', () => doCopy('apt-preview', 'Preview text'));
$('copyDmesg').addEventListener('click', () => doCopy('dmesg-command', 'Manual dmesg command'));
$('githubBtn').addEventListener('click', () => api.openGithub());

/* ---------- Guide, settings, init ---------- */
$('guideBody').innerHTML = (window.KERNELFORGE_GUIDE || []).map(([title, body]) =>
  `<div class="guide-item"><h3>${esc(title)}</h3><p>${esc(body)}</p></div>`).join('');
function applySettings() {
  $('optMotion').checked = settings.reducedMotion;
  $('optOtherBoot').checked = settings.showOtherBootFiles;
  document.body.classList.toggle('reduced-motion', settings.reducedMotion);
  if (lastSnap) renderKernels(lastSnap);
}
$('saveSettings').addEventListener('click', async () => {
  settings = await api.settingsSet({ reducedMotion: $('optMotion').checked,
    showOtherBootFiles: $('optOtherBoot').checked });
  applySettings();
  $('settingsMsg').textContent = 'Settings saved.';
});
(async () => {
  try { settings = await api.settingsGet(); } catch {}
  applySettings();
  document.querySelector('[data-view="overview"]').classList.add('active');
  await refresh();
})();

/* Back/close law (2026-12-17): report unsaved/running state to the
   main process, which asks Stay/Exit before the window closes. */
window.__arjCloseState = () => {
  const details = [];
  if (busy) details.push('A kernel information refresh is still running and will be stopped.');
  if ($('optMotion').checked !== !!settings.reducedMotion ||
      $('optOtherBoot').checked !== !!settings.showOtherBootFiles)
    details.push('Settings changes have not been saved.');
  return { dirty: details.length > 0 && !busy, running: busy, detail: details.join(' ') };
};
