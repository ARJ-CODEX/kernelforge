'use strict';
/* KernelForge UI smoke — A.R.J: renders every view at desktop/tablet/
   phone sizes with hostile seeded data, checks horizontal overflow
   (including at large font size), navigation with Back/Close, module and
   sysctl search, copy-only guidance, XSS escaping, reduced motion, and
   animation frame budget.
   Run: xvfb-run -a npx electron tools/ui-smoke.js */
const { app, BrowserWindow } = require('electron');
const path = require('path');
const fs = require('fs');

const sleep = ms => new Promise(r => setTimeout(r, ms));
let failures = 0, checks = 0;
function check(name, cond, detail = '') {
  checks++;
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${detail ? ' — ' + detail : ''}`);
  if (!cond) failures++;
}

app.whenReady().then(async () => {
  const win = new BrowserWindow({
    width: 1180, height: 840, show: true,
    webPreferences: {
      preload: path.join(__dirname, 'ui-stub-preload.js'),
      contextIsolation: true, nodeIntegration: false, sandbox: true,
    },
  });
  await win.loadFile(path.join(__dirname, '..', 'index.html'));
  await sleep(900);
  const js = code => win.webContents.executeJavaScript(code);

  check('overview renders running kernel and cards',
    await js(`document.body.innerText.includes('6.8.0-45-generic') && document.body.innerText.toLowerCase().includes('loaded modules')`));
  check('no script injection from hostile hostname/filename',
    await js(`!document.querySelector('main script') && document.body.innerText.includes('<script>alert(1)</script>')`));
  check('cmdline redaction shown, secret absent',
    await js(`document.body.innerText.includes('password=[redacted]') && !document.body.innerText.includes('hunter2')`));

  const sizes = [[1180, 840], [860, 900], [700, 900], [420, 850], [360, 740]];
  const views = ['overview', 'health', 'kernels', 'modules', 'tuning', 'log', 'cleanup', 'guide', 'settings', 'pro'];
  for (const [w, h] of sizes) {
    win.setSize(w, h);
    await sleep(220);
    for (const v of views) {
      await js(`document.querySelector('[data-view="${v}"]')?.click()`);
      await sleep(130);
      const overflow = await js(
        `Math.max(document.documentElement.scrollWidth, document.body.scrollWidth) - document.documentElement.clientWidth`);
      check(`no horizontal overflow ${v} @${w}px`, overflow <= 1, `overflow ${overflow}px`);
    }
  }
  // Large-font pass at phone width.
  win.setSize(420, 850); await sleep(220);
  await js(`document.documentElement.style.fontSize = '22px'`);
  for (const v of views) {
    await js(`document.querySelector('[data-view="${v}"]')?.click()`);
    await sleep(130);
    const overflow = await js(
      `Math.max(document.documentElement.scrollWidth, document.body.scrollWidth) - document.documentElement.clientWidth`);
    check(`no horizontal overflow ${v} @420px large font`, overflow <= 1, `overflow ${overflow}px`);
  }
  await js(`document.documentElement.style.fontSize = ''`);

  // Kernels view: running mark, missing-initrd flag, hostile filename escaped.
  win.setSize(1180, 840); await sleep(250);
  await js(`document.querySelector('[data-view="kernels"]').click()`);
  await sleep(250);
  check('kernels render running mark and files',
    await js(`document.body.innerText.includes('running') && document.body.innerText.includes('initrd.img-6.8.0-45-generic')`));
  check('missing initrd flagged',
    await js(`document.body.innerText.includes('no initial RAM disk')`));
  check('hostile boot filename shown escaped, not executed',
    await js(`document.body.innerText.includes('<img src=x onerror=alert(1)>') && !document.querySelector('#otherBootList img')`));

  // Modules: search by name and by user.
  await js(`document.querySelector('[data-view="modules"]').click()`);
  await sleep(250);
  check('modules render with users',
    await js(`document.body.innerText.includes('cfg80211') && document.body.innerText.includes('iwlwifi')`));
  await js(`const s=document.querySelector('#moduleSearch'); s.value='snd'; s.dispatchEvent(new Event('input',{bubbles:true}))`);
  await sleep(200);
  check('module search filters by name',
    await js(`document.querySelectorAll('#moduleBody tr').length === 1 && document.body.innerText.includes('snd_hda_intel')`));
  await js(`const s2=document.querySelector('#moduleSearch'); s2.value='mac80211'; s2.dispatchEvent(new Event('input',{bubbles:true}))`);
  await sleep(200);
  check('module search filters by user',
    await js(`document.querySelectorAll('#moduleBody tr').length === 1 && document.body.innerText.includes('cfg80211')`));
  await js(`const s3=document.querySelector('#moduleSearch'); s3.value=''; s3.dispatchEvent(new Event('input',{bubbles:true}))`);

  // Tuning: values, explanations, search, not-reported label.
  await js(`document.querySelector('[data-view="tuning"]').click()`);
  await sleep(250);
  check('sysctl renders value, explanation, not-reported',
    await js(`document.body.innerText.includes('vm.swappiness') && document.body.innerText.includes('reluctant to swap') && document.body.innerText.includes('not reported')`));
  await js(`const q=document.querySelector('#sysctlSearch'); q.value='dmesg'; q.dispatchEvent(new Event('input',{bubbles:true}))`);
  await sleep(200);
  check('sysctl search filters',
    await js(`document.querySelectorAll('.sysctl-card').length === 1 && document.body.innerText.includes('kernel.dmesg_restrict')`));
  await js(`const q2=document.querySelector('#sysctlSearch'); q2.value=''; q2.dispatchEvent(new Event('input',{bubbles:true}))`);

  // Kernel log: honest restriction + copy-only command.
  await js(`document.querySelector('[data-view="log"]').click()`);
  await sleep(250);
  check('dmesg restriction explained honestly',
    await js(`document.body.innerText.includes('never runs sudo') && document.body.innerText.includes('sudo dmesg')`));
  await js(`document.querySelector('#copyDmesg').click()`);
  await sleep(250);
  check('copy dmesg command is copy-only with toast',
    await js(`window.__kfCopied().includes('dmesg-command') && document.querySelector('#toast').textContent.includes('will not run it')`));

  // Cleanup: summary, preview text, copy.
  await js(`document.querySelector('[data-view="cleanup"]').click()`);
  await sleep(250);
  check('cleanup summary and dry-run preview render',
    await js(`document.body.innerText.includes('Nothing to clean up') && document.querySelector('#aptPreview').textContent.includes('apt autoremove --purge --dry-run')`));
  await js(`document.querySelector('#copyApt').click()`);
  await sleep(250);
  check('copy apt preview is copy-only',
    await js(`window.__kfCopied().includes('apt-preview')`));

  // Health view, baseline, config search, module sort, footer links.
  await js(`document.querySelector('[data-view="health"]').click()`);
  await sleep(250);
  check('health checks render with score and statuses',
    await js(`document.body.innerText.includes('Bootable fallback kernel') && document.body.innerText.includes('score 83 / 100') && document.body.innerText.includes('informational')`));
  await js(`document.querySelector('[data-view="overview"]').click()`);
  await sleep(200);
  await js(`document.querySelector('#baselineCompare').click()`);
  await sleep(300);
  check('baseline comparison renders changes',
    await js(`document.querySelector('#baselineResult').innerText.includes('Running kernel changed') && document.querySelector('#baselineResult').innerText.includes('wireguard') && document.querySelector('#baselineResult').innerText.includes('vm.swappiness')`));
  await js(`document.querySelector('[data-view="tuning"]').click()`);
  await sleep(250);
  check('sysctl drift and snippet render',
    await js(`document.body.innerText.includes('a reboot would change this value') && document.querySelector('#sysctlSnippet').textContent.includes('vm.swappiness = 10')`));
  await js(`const c=document.querySelector('#configSearch'); c.value='wireguard'; c.dispatchEvent(new Event('input',{bubbles:true}))`);
  await sleep(200);
  check('kernel config search filters',
    await js(`document.querySelector('#configList').innerText.includes('CONFIG_WIREGUARD') && !document.querySelector('#configList').innerText.includes('CONFIG_BPF_SYSCALL')`));
  await js(`document.querySelector('[data-view="modules"]').click()`);
  await sleep(250);
  await js(`const ms=document.querySelector('#moduleSort'); ms.value='size'; ms.dispatchEvent(new Event('change',{bubbles:true}));
    const mf=document.querySelector('#moduleFilter'); mf.value='unused'; mf.dispatchEvent(new Event('change',{bubbles:true}))`);
  await sleep(200);
  check('module sort/filter controls work',
    await js(`document.querySelectorAll('#moduleBody tr').length === 1 && document.body.innerText.includes('video')`));
  await js(`const mf2=document.querySelector('#moduleFilter'); mf2.value='all'; mf2.dispatchEvent(new Event('change',{bubbles:true}))`);
  check('A.R.J links: drawer + fixed footer, three each, copy present',
    await js(`document.querySelectorAll('.arj-links').length === 2 &&
      [...document.querySelectorAll('.arj-links')].every(n => n.querySelectorAll('a').length === 3) &&
      document.querySelector('.arj-footer .arj-copy').textContent === '© A.R.J'`));
  check('footer overlaps nothing: main clears it, toast above it',
    await js(`(() => { const f = document.querySelector('.arj-footer').getBoundingClientRect();
      const pad = parseFloat(getComputedStyle(document.querySelector('main')).paddingBottom);
      const toastBottom = parseFloat(getComputedStyle(document.querySelector('#toast')).bottom);
      return f.bottom <= innerHeight + 1 && pad >= f.height && toastBottom >= f.height; })()`));

  // Export buttons.
  await js(`document.querySelector('[data-view="overview"]').click()`);
  await sleep(200);
  await js(`document.querySelector('#exportText').click()`);
  await sleep(300);
  check('export text reports saved path',
    await js(`document.querySelector('#toast').textContent.includes('kernelforge-report.txt')`));

  // Hamburger, drawer Close, Back navigation at phone size.
  win.setSize(380, 800); await sleep(280);
  await js(`document.querySelector('#hamburger').click()`);
  await sleep(300);
  check('drawer opens', await js(`!document.querySelector('#drawer').hidden`));
  await js(`document.querySelector('#drawerClose').click()`);
  await sleep(200);
  check('drawer Close button closes', await js(`document.querySelector('#drawer').hidden`));
  await js(`document.querySelector('#hamburger').click()`);
  await sleep(250);
  await js(`document.querySelector('[data-view="guide"]').click()`);
  await sleep(250);
  check('drawer closes after navigation, guide renders', await js(
    `document.querySelector('#drawer').hidden && document.body.innerText.includes('Data safety')`));
  await js(`document.querySelector('#backBtn').click()`);
  await sleep(250);
  check('Back returns to previous view', await js(
    `!document.querySelector('#view-overview').hidden`));

  // Rapid view switching + frame budget.
  win.setSize(1180, 840); await sleep(250);
  const frames = await js(`new Promise(resolve => {
    const times = []; let last = performance.now();
    function tick(now) { times.push(now - last); last = now;
      if (times.length < 60) requestAnimationFrame(tick); else resolve(times); }
    requestAnimationFrame(tick);
    const views = ['kernels','modules','tuning','log','cleanup','guide','overview','modules','overview'];
    views.forEach((v, i) => setTimeout(() =>
      document.querySelector('[data-view="' + v + '"]')?.click(), i * 90));
  })`);
  const idle = await js(`new Promise(resolve => {
    const times = []; let last = performance.now();
    function tick(now) { times.push(now - last); last = now;
      if (times.length < 60) requestAnimationFrame(tick); else resolve(times); }
    requestAnimationFrame(tick);
  })`);
  const p95 = a => [...a].sort((x, y) => x - y)[Math.floor(a.length * 0.95)];
  console.log(`      idle frame p95 ${p95(idle).toFixed(1)}ms (headless baseline)`);
  check('rapid view-switch frames within 2.5x idle baseline',
    p95(frames) < Math.max(50, p95(idle) * 2.5),
    `p95 ${p95(frames).toFixed(1)}ms vs idle ${p95(idle).toFixed(1)}ms, max ${Math.max(...frames).toFixed(1)}ms`);

  // Reduced motion via Settings.
  await js(`document.querySelector('[data-view="settings"]').click()`);
  await sleep(200);
  await js(`document.querySelector('#optMotion').click(); document.querySelector('#saveSettings').click()`);
  await sleep(300);
  check('reduced-motion class applied and saved', await js(
    `document.body.classList.contains('reduced-motion') && document.querySelector('#settingsMsg').textContent.includes('saved')`));

  // Screenshot for visual inspection.
  win.setSize(1180, 840);
  await js(`document.querySelector('[data-view="overview"]').click()`);
  await sleep(900);
  const img = await win.capturePage();
  const shot = path.join(__dirname, '..', 'ui-smoke-overview.png');
  fs.writeFileSync(shot, img.toPNG());
  console.log(`screenshot: ${shot}`);

  // Overflow audit (2026-12-17): hostile long labels/numbers/paths/env
  // values in every view at 800x600/1024x768/1280x800, default + 22px
  // root font. Asserts document overflow <=1px, no element bbox beyond
  // the viewport, leaf text fits its container (ellipsis/scroll
  // wrappers allowed), and big numbers/timers stay inside their card.
  {
    const views = await js(`[...new Set([...document.querySelectorAll('[data-view]')].map(e => e.dataset.view))]`);
    const inject = `(() => { const LONG = 'UNBREAKABLE_' + 'X'.repeat(90);
      const PATH = '/home/user/' + 'verylongdirectoryname/'.repeat(6) + 'file-with-an-extremely-long-name.conf';
      document.querySelectorAll('body *').forEach(el => {
        if (el.children.length || ['SCRIPT','STYLE','OPTION','INPUT','TEXTAREA','SELECT','SVG','PATH','CANVAS','IMG','BR'].includes(el.tagName)) return;
        const t = (el.textContent || '').trim(); if (!t || el.dataset.hostile) return; el.dataset.hostile = 1;
        if (/^[\\d.,:%+\\-\\s\\/]+$/.test(t) && /\\d/.test(t)) el.textContent = '123,456,789,012,345';
        else if (el.closest('code,pre') || /[\\/=]/.test(t)) el.textContent = t + ' ' + PATH + '=' + LONG;
        else el.textContent = t + ' ' + LONG; });
      document.querySelectorAll('input,textarea').forEach(i => {
        if (i.type !== 'checkbox' && i.type !== 'radio' && !i.dataset.hostile) {
          i.dataset.hostile = 1; i.value = '/home/user/' + 'verylongdirectoryname/'.repeat(5) + 'x.conf'; } });
      return true; })()`;
    const audit = `(() => { const vw = document.documentElement.clientWidth; const out = [];
      const docOv = Math.max(document.documentElement.scrollWidth, document.body.scrollWidth) - vw;
      if (docOv > 1) out.push('doc-overflow ' + docOv + 'px');
      const scrollAnc = el => { let p = el.parentElement;
        while (p && p !== document.body) { if (['auto','scroll'].includes(getComputedStyle(p).overflowX)) return true; p = p.parentElement; } return false; };
      const clipAnc = el => { let p = el.parentElement;
        while (p && p !== document.body) { if (['hidden','clip'].includes(getComputedStyle(p).overflowX)) return true; p = p.parentElement; } return false; };
      const vis = el => { const r = el.getBoundingClientRect(), s = getComputedStyle(el);
        return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none' && !el.closest('[hidden]'); };
      document.querySelectorAll('body *').forEach(el => {
        if (!vis(el) || el.classList.contains('sr') || el.id === 'sparkCanvas') return;
        const r = el.getBoundingClientRect(), s = getComputedStyle(el);
        const name = el.tagName.toLowerCase() + (el.id ? '#' + el.id : '') +
          (typeof el.className === 'string' && el.className ? '.' + el.className.trim().split(/\\s+/).join('.') : '');
        if ((r.right > vw + 1 || r.left < -1) && !scrollAnc(el) && s.position !== 'fixed' &&
            ((el.textContent || '').trim() || !clipAnc(el)))
          out.push('bbox ' + name + ' ' + Math.round(r.left) + '-' + Math.round(r.right) + ' vw ' + vw);
        if (!el.children.length && (el.textContent || '').trim() && !['SCRIPT','STYLE'].includes(el.tagName)) {
          const ell = s.textOverflow === 'ellipsis' && ['hidden','clip'].includes(s.overflowX);
          if (!ell && !scrollAnc(el) && s.display !== 'inline' && el.scrollWidth > el.clientWidth + 1)
            out.push('text-fit ' + name + ' ' + el.scrollWidth + '>' + el.clientWidth);
          if (s.overflowY === 'hidden' && !ell && el.scrollHeight > el.clientHeight + 2 && el.clientHeight > 4)
            out.push('vclip ' + name + ' ' + el.scrollHeight + '>' + el.clientHeight);
          const box = el.closest('.card,.panel,.list-row,.shortcut-row,.step-row,.audit-row,.alert-row,.proc-card,.stat,.sysctl-card,.env-row,.var-row,li');
          if (box && box !== el && !scrollAnc(el)) { const c = box.getBoundingClientRect();
            if (r.right > c.right + 1 || r.left < c.left - 1) out.push('leaf-in-box ' + name); }
        } });
      document.querySelectorAll('.card .value,.stat-num,.score-num,.session-timer,#sessionTimer').forEach(el => {
        if (!vis(el)) return;
        const card = el.closest('.card,.panel,.stat,.score-ring,section,article') || el.parentElement;
        if (!card) return; const r = el.getBoundingClientRect(), c = card.getBoundingClientRect();
        if (r.left < c.left - 1 || r.right > c.right + 1) out.push('bignum-in-card ' + (el.className || el.id));
        if (el.scrollWidth > el.clientWidth + 1 && getComputedStyle(el).overflowX !== 'hidden')
          out.push('bignum-scroll ' + (el.className || el.id)); });
      return out; })()`;
    for (const font of [0, 22]) for (const [w, h] of [[800, 600], [1024, 768], [1280, 800]]) {
      win.setSize(w, h); await sleep(120);
      await js(font ? `document.documentElement.style.fontSize = '22px'`
                    : `document.documentElement.style.fontSize = ''`);
      const bad = [];
      for (const v of views) {
        await js(`document.querySelector('[data-view="${v}"]')?.click()`); await sleep(70);
        await js(inject); await sleep(30);
        await js(`(() => { const sp = document.querySelector('#sessionPanel');
          if (sp && '${v}' === 'boost') { sp.hidden = false;
            const t = document.querySelector('#sessionTimer'); if (t) t.textContent = '127:59:59'; } })()`);
        const fails = await js(audit);
        if (fails.length) bad.push(v + ': ' + fails.slice(0, 3).join('; '));
      }
      check(`overflow audit hostile @${w}x${h} font${font || 'def'}`, bad.length === 0, bad.join(' | '));
    }
    // Hostile modal pass at 800x600 / 22px.
    win.setSize(800, 600); await sleep(120);
    await js(`document.documentElement.style.fontSize = '22px'`);
    await js(`document.querySelectorAll('.modal-wrap,.modal,[id*="modal" i]').forEach(m => {
      let p = m; while (p && p !== document.body) { if (p.hidden) p.hidden = false; p = p.parentElement; } })`);
    await js(inject); await sleep(80);
    const modalFails = await js(audit);
    check('overflow audit hostile modal @800x600 font22', modalFails.length === 0,
      modalFails.slice(0, 4).join('; '));
    await js(`document.documentElement.style.fontSize = ''`);
  }

  console.log(failures ? `\nUI smoke: ${failures}/${checks} FAILURES` : `\nUI smoke: all ${checks} checks passed`);
  app.exit(failures ? 1 : 0);
});
