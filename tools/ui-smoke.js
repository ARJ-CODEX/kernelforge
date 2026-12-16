'use strict';
/* KernelForge UI smoke by A.R.J: renders every view at desktop/tablet/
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
  const views = ['overview', 'kernels', 'modules', 'tuning', 'log', 'cleanup', 'guide', 'settings', 'pro'];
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

  console.log(failures ? `\nUI smoke: ${failures}/${checks} FAILURES` : `\nUI smoke: all ${checks} checks passed`);
  app.exit(failures ? 1 : 0);
});
