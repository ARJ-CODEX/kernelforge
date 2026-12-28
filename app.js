'use strict';
/* KernelForge renderer. Owner: A.R.J. No Node access; narrow preload bridge only.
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
  if (!Number.isFinite(n) || n < 0) return 'not reported';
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
function fmtUptime(sec) {
  if (!Number.isFinite(sec) || sec < 0) return 'not reported';
  const d = Math.floor(sec / 86400), h = Math.floor(sec % 86400 / 3600),
    m = Math.floor(sec % 3600 / 60);
  return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`;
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
$('scrim').addEventListener('click', () => { closeDrawer(); $('hamburger').focus(); });
$('backBtn').addEventListener('click', () => {
  const prev = viewStack.pop();
  if (prev) showView(prev, false);
});
document.querySelectorAll('.nav-item').forEach(b =>
  b.addEventListener('click', () => showView(b.dataset.view)));
document.querySelectorAll('[data-goto]').forEach(b =>
  b.addEventListener('click', () => showView(b.dataset.goto)));
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && !$('drawer').hidden) {
    closeDrawer(); $('hamburger').focus();
  }
});

/* ---------- Rendering ---------- */
function card(label, value, sub) {
  return `<div class="card"><div class="label">${esc(label)}</div><div class="value">${esc(value)}</div>` +
    `<div class="sub">${esc(sub)}</div></div>`;
}
const TOKEN_EXPLAIN = {
  ro: 'Mount the root filesystem read-only at first.', rw: 'Mount the root filesystem read-write.',
  quiet: 'Suppress most boot messages.', splash: 'Show the graphical boot splash.',
  root: 'The root filesystem device or UUID.', boot_image: 'The kernel image the bootloader loaded.',
  resume: 'Device holding the hibernation image.', mitigations: 'CPU vulnerability mitigations setting.',
  intel_iommu: 'Intel IOMMU setting.', amd_iommu: 'AMD IOMMU setting.', iommu: 'IOMMU mode setting.',
  console: 'Console device for kernel messages.', loglevel: 'Kernel log verbosity level.',
  crashkernel: 'Memory reserved for the crash-dump kernel.',
  transparent_hugepage: 'Transparent huge pages policy.', mem: 'Limit on usable memory.',
  maxcpus: 'Limit on CPUs brought online.', isolcpus: 'CPUs isolated from the general scheduler.',
  nomodeset: 'Disable kernel mode-setting for graphics.', init: 'First userspace program to run.',
  apparmor: 'AppArmor option.', selinux: 'SELinux option.', security: 'Primary security module.',
  lockdown: 'Kernel lockdown mode requested at boot.', pti: 'Page Table Isolation option.',
  spectre_v2: 'Spectre v2 mitigation option.', slab_nomerge: 'Disable slab merging (hardening).',
  init_on_alloc: 'Zero memory on allocation (hardening).', init_on_free: 'Zero memory on free (hardening).',
};
function explainToken(t) {
  const name = String(t || '').split('=')[0].toLowerCase().replace(/[.-]/g, '_');
  return TOKEN_EXPLAIN[name] || 'Boot parameter (no plain-English note for this one).';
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
      s.dmesg && s.dmesg.accessible
        ? `${s.dmesg.lineCountIsMinimum ? 'at least ' : ''}${s.dmesg.lineCount} warning-and-above lines`
        : 'see Kernel Log view'),
    card('Cleanup candidates', String(s.cleanup ? s.cleanup.candidateVersions.length : 0),
      s.cleanup && s.cleanup.candidateVersions.length
        ? `about ${fmtBytes(s.cleanup.reclaimableBytes)} reclaimable` : 'nothing extra to remove'),
    card('Health & security', s.health && s.health.score != null ? `${s.health.score} / 100` : '—',
      s.health ? `${s.health.pass} pass · ${s.health.warn} warning · ${s.health.fail} fail · ${s.health.info} informational`
        : 'not reported'),
    card('Uptime', fmtUptime(s.uptimeSec), 'since this boot'),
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
        ? tokens.map(t => `<span class="pill mono" title="${esc(explainToken(t))}">${esc(t)}</span>`).join(' ')
        : '<span class="muted">none reported</span>'}
        ${s.cmdline && s.cmdline.redacted
          ? `<div class="muted small">${s.cmdline.redacted} sensitive-looking value(s) redacted.</div>` : ''}
        ${s.cmdline && s.cmdline.truncated
          ? '<div class="muted small">Boot parameters truncated for display.</div>' : ''}</dd>
    </dl>`;
  $('kernelSummary').innerHTML = (s.kernels || []).slice(0, 6).map(k =>
    `<div class="list-row"><div class="grow"><strong class="addr">${esc(k.version)}</strong>
       <div class="muted small">${fmtBytes(k.totalBytes)} in /boot${Number.isFinite(k.modulesBytes) ? ` + ${fmtBytes(k.modulesBytes)} modules` : ''} · ${k.files.length} file(s)</div></div>
     ${k.running ? '<span class="pill up">running</span>' : ''}</div>`).join('')
    || '<p class="muted">No installed kernel images found in /boot. This is normal in containers and some virtual machines.</p>';
  $('cleanupSummary').innerHTML = `<p>${esc(s.cleanup ? s.cleanup.summary : '')}</p>` +
    (s.cleanup && s.cleanup.keepVersions.length
      ? `<p class="muted small">Keep: ${s.cleanup.keepVersions.map(esc).join(', ')}</p>` : '');
  $('sysLine').textContent =
    `Running ${run.release || 'unknown'} · ${(s.kernels || []).length} installed · ` +
    `${s.modules ? s.modules.count : 0} modules loaded · updated ${new Date(s.at).toLocaleTimeString('en-US')} · ` +
    'read-only: nothing was changed.';
  renderHealth(s); renderKernels(s); renderModules(s); renderSysctl(s); renderConfig(s); renderDmesg(s); renderCleanup(s);
}
function renderHealth(s) {
  const h = s.health;
  if (!h || !Array.isArray(h.checks)) {
    $('healthScore').textContent = '';
    $('healthList').innerHTML = '<p class="muted">Health checks were not reported.</p>';
    return;
  }
  $('healthScore').textContent = h.score == null
    ? 'not scored (no applicable checks)'
    : `score ${h.score} / 100 · ${h.pass} pass · ${h.warn} warning · ${h.fail} fail · ${h.info} informational`;
  const pill = st => st === 'pass' ? '<span class="pill up">pass</span>'
    : st === 'warn' ? '<span class="pill warn">warning</span>'
    : st === 'fail' ? '<span class="pill down">fail</span>'
    : '<span class="pill">informational</span>';
  $('healthList').innerHTML = h.checks.map(c =>
    `<div class="list-row"><div class="grow"><strong>${esc(c.label)}</strong>
       <div class="muted small">${esc(c.detail)}</div></div>${pill(c.status)}</div>`).join('');
}
function renderConfig(s) {
  const kc = s.kernelConfig;
  if (!kc || !kc.available) {
    $('configCount').textContent = 'not available';
    $('configList').innerHTML = '<p class="muted">No readable kernel config file was found for the running kernel, so build options cannot be shown. This is honest absence, not zero options.</p>';
    return;
  }
  const q = $('configSearch').value.trim().toUpperCase().slice(0, 100);
  const rows = (kc.entries || []).filter(e => !q || e.name.includes(q));
  $('configCount').textContent =
    `${kc.total} options · ${kc.builtIn} built-in · ${kc.modules} modules · ${kc.notSet} not set` +
    (kc.truncated ? ' · list truncated at cap' : '') +
    (q ? ` · ${rows.length} match${rows.length === 1 ? '' : 'es'}` : '') +
    (rows.length > 200 ? ' · showing first 200' : '');
  $('configList').innerHTML = rows.slice(0, 200).map(e =>
    `<div class="list-row"><div class="grow"><span class="addr">${esc(e.name)}</span></div>
     <span class="pill ${e.value === 'y' ? 'up' : e.value === 'm' ? 'warn' : ''}">${esc(e.value === 'y' ? 'built-in (y)' : e.value === 'm' ? 'module (m)' : e.value)}</span></div>`).join('')
    || '<p class="muted">No build options match your search.</p>';
}
function renderKernels(s) {
  const kernels = s.kernels || [];
  $('kernelCount').textContent = `${kernels.length} version(s) · ${fmtBytes(s.bootBytes || 0)} in /boot` +
    (s.bootTruncated ? ' · listing truncated at size cap' : '') +
    (s.skippedBootNames ? ` · ${s.skippedBootNames} entr${s.skippedBootNames === 1 ? 'y' : 'ies'} with unusable names hidden` : '');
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
        <strong>${fmtBytes(k.totalBytes)} in /boot${Number.isFinite(k.modulesBytes)
          ? ` + ${fmtBytes(k.modulesBytes)} modules${k.modulesTruncated ? ' (minimum, scan capped)' : ''}`
          : ' · modules not measured'}</strong></span></div>
      ${files}</div>`;
  }).join('') || `<p>${s.bootReadable
      ? 'No installed kernel images were found in /boot. In containers and some virtual machines the kernel lives on the host, so this is expected.'
      : `The /boot folder could not be read${s.bootError ? `: ${esc(s.bootError)}` : ''}.`}</p>`;
  $('otherBootPanel').hidden = !settings.showOtherBootFiles;
  $('otherBootList').innerHTML =
    (s.otherTruncated
      ? `<p class="muted small">Showing ${(s.otherBootFiles || []).length} of ${s.otherTotal} other entries (size cap).</p>`
      : '') +
    ((s.otherBootFiles || []).map(f =>
    `<div class="list-row"><div class="grow"><span class="addr">${esc(f.name)}</span>
       <div class="muted small">${esc(f.kind)}${f.isDirectory ? ' · folder' : ''} · ${fmtDate(f.date)}</div></div>
     <span>${f.isDirectory ? '—' : fmtBytes(f.size)}</span></div>`).join('')
    || '<p class="muted">No other files reported in /boot.</p>');
}
function renderModules(s) {
  const mods = s.modules || { rows: [], count: 0, source: 'none', note: '' };
  const q = $('moduleSearch').value.trim().toLowerCase().slice(0, 100);
  const filter = $('moduleFilter') ? $('moduleFilter').value : 'all';
  const sort = $('moduleSort') ? $('moduleSort').value : 'name';
  let rows = (mods.rows || []).filter(r => (!q ||
    r.name.toLowerCase().includes(q) ||
    (r.usedBy || []).some(u => u.toLowerCase().includes(q))) &&
    (filter === 'all' || (filter === 'inuse' ? r.usedCount > 0 : r.usedCount === 0)));
  rows = rows.slice().sort((a, b) => sort === 'size' ? b.size - a.size || a.name.localeCompare(b.name)
    : sort === 'used' ? b.usedCount - a.usedCount || a.name.localeCompare(b.name)
    : a.name.localeCompare(b.name));
  $('moduleCount').textContent = `${rows.length} of ${mods.count} loaded · source: ${mods.source}` +
    (mods.truncated ? ` · list truncated, at least ${mods.total} loaded` : '') +
    ((mods.rows || []).some(r => r.usedByTruncated) ? ' · some "used by" lists truncated at 64' : '') +
    (rows.length > 1000 ? ' · showing first 1000 rows (refine search)' : '');
  $('moduleNote').innerHTML = mods.note ? `<p class="muted">${esc(mods.note)}</p>` : '';
  const largest = (mods.largest || [])[0];
  $('moduleSummary').textContent = mods.count
    ? `${mods.inUse} of ${mods.count} in use · ${fmtBytes(mods.totalBytes)} total` +
      (largest ? ` · largest: ${largest.name} (${fmtBytes(largest.size)})` : '')
    : '';
  $('moduleBody').innerHTML = rows.slice(0, 1000).map(r => `<tr tabindex="0" data-module="${esc(r.name)}"
      title="${esc(r.name)}: ${fmtBytes(r.size)}${mods.totalBytes ? ` (${(r.size / mods.totalBytes * 100).toFixed(1)}% of loaded module size)` : ''}, used by ${r.usedCount}${r.state ? `, state ${r.state}` : ''}">
      <td class="addr"><strong>${esc(r.name)}</strong></td>
      <td>${fmtBytes(r.size)}</td><td>${r.usedCount}</td>
      <td class="name">${r.usedBy && r.usedBy.length ? esc(r.usedBy.join(', ')) : '<span class="muted">—</span>'}</td>
    </tr>`).join('')
    || `<tr><td colspan="4" class="muted">${mods.count
        ? 'No loaded modules match your search.'
        : 'No loaded modules were reported on this device.'}</td></tr>`;
  document.querySelectorAll('#moduleBody tr[data-module]').forEach(tr => {
    const show = () => {
      const r = (mods.rows || []).find(x => x.name === tr.dataset.module);
      if (!r) return;
      document.querySelectorAll('#moduleBody tr.selected').forEach(x => x.classList.remove('selected'));
      tr.classList.add('selected');
      toast(`${r.name}: ${fmtBytes(r.size)}, used by ${r.usedCount}` +
        `${r.usedBy && r.usedBy.length ? ` (${r.usedBy.join(', ')})` : ''}` +
        `${r.state ? `, state ${r.state}` : ''}. Read-only detail.`);
    };
    tr.addEventListener('click', show);
    tr.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); show(); } });
  });
}
function renderSysctl(s) {
  const q = $('sysctlSearch').value.trim().toLowerCase().slice(0, 100);
  const rows = (s.sysctl || []).filter(r => !q ||
    r.key.toLowerCase().includes(q) || r.label.toLowerCase().includes(q) ||
    (r.explain || '').toLowerCase().includes(q));
  $('sysctlCount').textContent = `${rows.length} of ${(s.sysctl || []).length} curated values`;
  $('sysctlList').innerHTML = rows.map(r => `<div class="sysctl-card">
      <div class="head"><span><strong>${esc(r.label)}</strong>
        <span class="addr muted small">${esc(r.key)}</span></span>
        <span class="sysctl-value addr">${r.available ? esc(r.value) : 'not reported'}</span></div>
      <p>${esc(r.explain)}</p>
      ${r.interpretation ? `<p class="muted small">${esc(r.interpretation)}</p>` : ''}
      <p class="muted small">${r.drift === 'differs'
        ? `Persistent config says ${esc(r.persistentValue)} (${esc(r.persistentSource || 'config file')}) — a reboot would change this value.`
        : r.drift === 'matches'
          ? `Matches persistent config (${esc(r.persistentSource || 'config file')}).`
          : r.drift === 'runtime-not-reported'
            ? `Persistent config sets ${esc(r.persistentValue)}, but this kernel does not report the value.`
            : 'Not set in persistent config; the runtime value is the kernel or distribution default.'}</p>
    </div>`).join('')
    || '<p class="muted">No tuning values match your search.</p>';
  $('sysctlSnippet').textContent = s.sysctlSnippet || '';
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
      <div class="muted small">${esc(cand.relation || 'not the running kernel')}; candidate for package-manager autoremove</div></div>
      <span>${fmtBytes(cand.totalBytes)} in /boot${Number.isFinite(cand.modulesBytes) ? ` + ${fmtBytes(cand.modulesBytes)} modules` : ''}</span></div>`;
  }
  $('cleanupBody').innerHTML = html;
  $('aptPreview').textContent = c.previewText || '';
}

/* ---------- Actions: refresh, search, export, copy (all read-only) ---------- */
let refreshQueued = false;
function setLive(ok, label) {
  const dot = $('liveDot');
  dot.classList.toggle('paused', !ok);
  dot.setAttribute('aria-label', label);
}
async function refresh() {
  // Queue one follow-up instead of silently dropping a refresh requested
  // mid-scan (which left pre-click data on screen as if it were fresh).
  if (busy) { refreshQueued = true; return; }
  busy = true;
  $('refreshBtn').disabled = true;
  setLive(false, 'Reading kernel data');
  try {
    renderSnap(await api.snapshot());
    setLive(true, 'Kernel data loaded');
  } catch (e) {
    setLive(false, 'Kernel data could not be read');
    toast('Could not read kernel state: ' + (e && e.message || e));
  } finally {
    busy = false; $('refreshBtn').disabled = false;
    if (refreshQueued) { refreshQueued = false; void refresh(); }
  }
}
$('refreshBtn').addEventListener('click', refresh);
$('refreshModules').addEventListener('click', refresh);
$('moduleSearch').addEventListener('input', () => { if (lastSnap) renderModules(lastSnap); });
$('sysctlSearch').addEventListener('input', () => { if (lastSnap) renderSysctl(lastSnap); });
$('configSearch').addEventListener('input', () => { if (lastSnap) renderConfig(lastSnap); });
$('moduleSort').addEventListener('change', () => { if (lastSnap) renderModules(lastSnap); });
$('moduleFilter').addEventListener('change', () => { if (lastSnap) renderModules(lastSnap); });
$('copySysctl').addEventListener('click', () => doCopy('sysctl-snippet', 'Persistence snippet'));
let exportBusy = false;
async function doExport(kind) {
  if (exportBusy) { toast('An export is already in progress.'); return; }
  exportBusy = true;
  $('exportText').disabled = true; $('exportJson').disabled = true;
  try {
    const r = await api.exportReport(kind);
    if (r.ok) toast('Report saved to ' + r.filePath);
    else if (!r.canceled) toast(r.error || 'Export failed.');
  } catch (e) { toast('Export failed: ' + (e && e.message || e)); }
  finally {
    exportBusy = false;
    $('exportText').disabled = false; $('exportJson').disabled = false;
  }
}
$('exportText').addEventListener('click', () => doExport('text'));
$('exportJson').addEventListener('click', () => doExport('json'));
let copyBusy = false;
async function doCopy(kind, label) {
  if (copyBusy) return;
  copyBusy = true;
  try {
    const r = await api.copyGuidance(kind);
    toast(r.ok ? `${label} copied. KernelForge will not run it.` : (r.error || 'Copy failed.'));
  } catch (e) { toast('Copy failed: ' + (e && e.message || e)); }
  finally { copyBusy = false; }
}
$('copyApt').addEventListener('click', () => doCopy('apt-preview', 'Preview text'));
$('copyDmesg').addEventListener('click', () => doCopy('dmesg-command', 'Manual dmesg command'));
$('githubBtn').addEventListener('click', async () => {
  try {
    const r = await api.openGithub();
    if (r && !r.ok) toast('Could not open GitHub: ' + (r.error || 'unknown error'));
  } catch (e) { toast('Could not open GitHub: ' + (e && e.message || e)); }
});

/* ---------- Baseline save / compare ---------- */
let baselineBusy = false;
function renderBaselineDiff(d) {
  const list = (label, arr) => arr && arr.length
    ? `<div class="list-row"><div class="grow"><strong>${esc(label)}</strong>
       <div class="muted small addr">${arr.map(esc).join(', ')}</div></div>
       <span>${arr.length}</span></div>` : '';
  let html = `<p>Compared with the baseline saved ${esc(new Date(d.baselineAt).toLocaleString('en-US'))}.</p>`;
  html += d.releaseChanged
    ? `<p>Running kernel changed: <span class="addr">${esc(d.releaseBefore || 'not reported')}</span> → <span class="addr">${esc(d.releaseAfter || 'not reported')}</span>.</p>`
    : `<p>Running kernel unchanged (<span class="addr">${esc(d.releaseAfter || 'not reported')}</span>).</p>`;
  html += list('Installed kernels added', d.kernels.added);
  html += list('Installed kernels removed', d.kernels.removed);
  if (d.modules) {
    html += list('Modules now loaded that were not before', d.modules.added);
    html += list('Modules no longer loaded', d.modules.removed);
  } else if (d.modulesNote) html += `<p class="muted small">${esc(d.modulesNote)}</p>`;
  for (const c of d.sysctlChanges || []) {
    html += `<div class="list-row"><div class="grow"><strong class="addr">${esc(c.key)}</strong>
      <div class="muted small">was ${esc(c.before ?? 'not reported')}, now ${esc(c.after ?? 'not reported')}</div></div></div>`;
  }
  const nothing = !d.releaseChanged && !d.kernels.added.length && !d.kernels.removed.length &&
    (!d.modules || (!d.modules.added.length && !d.modules.removed.length)) &&
    !(d.sysctlChanges || []).length;
  if (nothing) html += '<p>No differences from the baseline in the compared items.</p>';
  $('baselineResult').innerHTML = html;
}
async function baselineAction(kind) {
  if (baselineBusy) return;
  baselineBusy = true;
  $('baselineSave').disabled = true; $('baselineCompare').disabled = true;
  try {
    if (kind === 'save') {
      const r = await api.baselineSave();
      if (r.ok) {
        $('baselineResult').innerHTML =
          `<p>Baseline saved ${esc(new Date(r.at).toLocaleString('en-US'))} for kernel <span class="addr">${esc(r.release || 'not reported')}</span>. Compare later to see what changed.</p>`;
        toast('Baseline saved.');
      } else if (!r.canceled) {
        $('baselineResult').innerHTML = `<p>${esc(r.error || 'Baseline could not be saved.')}</p>`;
      }
    } else {
      const r = await api.baselineCompare();
      if (r.ok) renderBaselineDiff(r.diff);
      else $('baselineResult').innerHTML = `<p>${esc(r.error || 'Comparison failed.')}</p>`;
    }
  } catch (e) {
    $('baselineResult').innerHTML = `<p>Baseline action failed: ${esc(e && e.message || e)}</p>`;
  } finally {
    baselineBusy = false;
    $('baselineSave').disabled = false; $('baselineCompare').disabled = false;
  }
}
$('baselineSave').addEventListener('click', () => baselineAction('save'));
$('baselineCompare').addEventListener('click', () => baselineAction('compare'));

/* ---------- Guide, settings, init ---------- */
$('guideBody').innerHTML = (window.KERNELFORGE_GUIDE || []).map(([title, body]) =>
  `<div class="guide-item"><h3>${esc(title)}</h3><p>${esc(body)}</p></div>`).join('');
function applySettings() {
  $('optMotion').checked = settings.reducedMotion;
  $('optOtherBoot').checked = settings.showOtherBootFiles;
  document.body.classList.toggle('reduced-motion', settings.reducedMotion);
  if (lastSnap) renderKernels(lastSnap);
}
let settingsBusy = false;
$('saveSettings').addEventListener('click', async () => {
  if (settingsBusy) return;
  settingsBusy = true;
  $('saveSettings').disabled = true;
  try {
    settings = await api.settingsSet({ reducedMotion: $('optMotion').checked,
      showOtherBootFiles: $('optOtherBoot').checked });
    applySettings();
    $('settingsMsg').textContent = 'Settings saved.';
  } catch (e) {
    // Honest failure: checkboxes stay as the user set them and the close
    // guard still reports them unsaved; nothing claims success.
    $('settingsMsg').textContent =
      'Settings could not be saved: ' + (e && e.message || e);
    toast('Settings could not be saved.');
  } finally {
    settingsBusy = false;
    $('saveSettings').disabled = false;
  }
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
  if (busy || refreshQueued) details.push('A kernel information refresh is still running and will be stopped.');
  if (exportBusy) details.push('A report export is still in progress and will be stopped.');
  if (copyBusy) details.push('A copy action is still in progress and will be stopped.');
  if (baselineBusy) details.push('A baseline save or comparison is still in progress and will be stopped.');
  if (settingsBusy) details.push('Settings are still being saved.');
  if ($('optMotion').checked !== !!settings.reducedMotion ||
      $('optOtherBoot').checked !== !!settings.showOtherBootFiles)
    details.push('Settings changes have not been saved.');
  const running = busy || refreshQueued || exportBusy || copyBusy || baselineBusy || settingsBusy;
  return { dirty: details.length > 0 && !running, running, detail: details.join(' ') };
};
