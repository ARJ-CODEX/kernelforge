# Lessons — KernelForge

Owner: A.R.J. Mistakes found while building and testing, with their fixes, recorded so they are not repeated.

## 1. contextBridge copies arrays; stub state must be exposed as a function

The UI-smoke stub preload exposed its recorded copy actions as a plain array (`__kfCopied`). The copy buttons worked and the toast showed, but the smoke checks failed: `contextBridge` copies values across the isolation boundary, so pushes in the preload world are invisible to the page. Fix: expose a function returning a slice of the preload-side array. Lesson: any test-observable state in a stub preload must cross the bridge as a function call, not a shared object. The same applies to real preload design — never assume shared mutable state.

## 2. Card labels are uppercased by CSS, and innerText reflects that

The overview smoke check searched `innerText` for "Loaded modules" and failed while the card was visibly correct: `.card .label` uses `text-transform: uppercase`, and `innerText` returns the transformed text ("LOADED MODULES"). Fix: case-insensitive check. Lesson: text assertions against rendered pages must account for CSS text transforms; prefer checking values and headings, or normalize case.

## 3. Mock /boot fixtures should be sparse, not real bytes

The simulation wrote about 279 MB of real fixture data per run (four kernels with realistic initrd sizes), making each of the three heavy-test runs take 41–68 seconds under shared load and inflating snapshot timings. The sizes only need to be correct in directory metadata. Fix for future apps: create fixture files with `fs.truncateSync` (sparse) so `stat` sizes are realistic with near-zero I/O. Lesson: fixture realism belongs in metadata, not in bytes on disk.

## 4. Snapshot timing in simulation measures fixture binaries, not the app

Repeated mock snapshots averaged 1.0–1.9 s because each snapshot spawns three Node.js fixture binaries (uname/lsmod/dmesg stand-ins) whose interpreter startup dwarfs the real coreutils/kmod tools, on a machine at load average ~10 from parallel builds. The real-system snapshot in the same runs was fast and correct. Lesson: report simulation timings with their cause; do not tune the app against fixture-binary startup cost. If timing matters, make fixtures tiny shell-free binaries or measure the real snapshot separately.

## 5. Environment limits are product behaviour, not test failures

In the build container, `/boot` contains no kernel images, `/proc/modules` does not exist (so `lsmod` errors), and `kernel.dmesg_restrict` is 1. All three are exactly the honest-unavailable states KernelForge is designed to show, and the simulation asserts those messages against the real system instead of expecting desktop data. Lesson: for system-inspection apps, the container is a first-class test environment for the unavailable paths; mock fixtures cover the populated paths.

## 6. Icon sheen must be alpha-composited, not pasted (carried from NetworkForge)

Pasting a gloss layer with a mask interpolates alpha and erases the frame fill. The KernelForge icon clips the sheen alpha with `ImageChops.multiply` and alpha-composites, and `tools/check-icon.py` verifies opaque fraction, transparent corners, no white pixels, ~75% frame inset, and centre visibility under circle/squircle/rounded masks at 96/64/48/32 px. All checks passed on the first run because the lesson was applied up front.

## 7. Debian packaging needs a disk-backed TMPDIR and patience under load

As recorded for NetworkForge, fpm staging does not fit reliably in this environment's small tmpfs `/tmp`, so the build ran with `TMPDIR` on disk. The AppImage finished first; the `.deb` step was then killed by a self-imposed 1,500-second timeout at load average ~11–17 from parallel sibling builds. Rebuilding the `.deb` alone with a 2,400-second budget succeeded (about 15 minutes, mostly single-threaded xz). Lesson: build with disk-backed `TMPDIR` from the start, give fpm/xz a generous timeout under shared load, and judge packaging slowness against machine load before suspecting configuration.

## Back/close law (2026-12-17, 1.0.1)

- Root window close previously exited silently. The main process now intercepts `close` (`preventDefault`), asks the renderer for unsaved/running state via `window.__arjCloseState()`, merges main-process state, and shows a native Stay/Exit dialog with Stay as default/cancel. At-risk state for KernelForge: a refresh that is still running.
- Cleanup (child processes, timers, auto-revert/restore where applicable) runs only after Exit is confirmed; a second close attempt while the dialog is open is ignored, and a renderer that does not answer within 1.5 s still gets the plain Stay/Exit prompt.
- Lesson: never let `before-quit` cleanup double as the exit prompt — by then the window is already gone and the user had no choice. Prompt first, clean up second.

## Similar-bugs audit (2026-12-17, group 6)

- Spawn wrapper settled only on `close` and killed only the direct child: a grandchild holding the pipes could hang a refresh forever and survive as an orphan, even after the timeout. Fix: detached process group, settle on `exit` (200 ms pipe-flush grace) or `close`, timeout escalates SIGTERM to SIGKILL to the whole group with a hard settle, and quit kills the group. Real-spawn grandchild tests prove both paths.
- Export paths are now resolved and their parent realpathed before writing, refusing `/proc`, `/sys`, and `/dev`; the written report is read back and compared in full. Settings use a unique tmp file so concurrent saves cannot overwrite each other.
- CSP `style-src 'self'` was audited: no inline `style=` attributes and no CSSOM width/transform exist, so no bar/chart could render at a wrong size; a static test locks this in without weakening the CSP.
- Re-audit (group 6, resumed): the export guard realpathed only the parent folder, so a symlinked final component into `/proc`, `/sys`, or `/dev` bypassed it; the final component is now realpathed too (dangling links refused), settings tmp files are opened with `wx`, and the /boot scan ranks kernel files before its cap so unrelated entries cannot sample them away.

## Visual overflow audit (2026-12-17, group 5)

- Hostile-content audit (every view + drawer + modal, 800x600/1024x768/1280x800, default and 22px root font, unbreakable 90-char tokens, long paths/env values, 15-digit numbers injected into every leaf text node) found the shared template had no global wrap/shrink layer: topbar actions, headings, card labels/values and buttons pushed the document 900-1400px wide, and `.card .value{word-break:keep-all}` let big numbers overflow their cards. Fix is an "Overflow law" CSS layer at the end of style.css: `overflow-wrap:anywhere` on body/controls, `min-width:0` on all elements so flex/grid children can shrink, flex-wrap on bars/rows, search/list min-widths capped at 100%, big numbers/timers wrap anywhere inside their card, icon buttons nowrap+ellipsis. Tables keep their horizontal scroll wrapper (allowed).
- `tools/ui-smoke.js` now permanently runs this audit (document overflow <=1px, element bboxes inside the viewport, leaf text fits its container with ellipsis/scroll wrappers allowed, big numbers/timers inside their card) so the law cannot regress silently. Failure screenshots from the audit live in `~/workspace/desktop-overflow-audit-2026-12-17-shots/<app>/`.
- Audit honesty: this is stub-data Electron rendering under xvfb, not a real desktop session; frame-budget smoke checks are load-sensitive under parallel workers (idle p95 83-100ms) and must be re-run on a quiet machine before being called a regression.

- **Permanent-test audit group D 2026-12-17:** read-only app, but caps
  were silent (modules 8192, other /boot files 128, cmdline 128 tokens,
  boot entries 1024) and concurrent snapshots spawned duplicate
  uname/lsmod/dmesg. Fix: truncated/total flags + UI notes (incl. module
  table 1000-row render note), snapshot coalescing (one in-flight scan).
  Regression: `tests/permanent-audit.test.mjs`. Real Ubuntu /boot, lsmod
  and dmesg permission behaviour untested beyond this container.

## Self bug-hunt (2026-12-25, pre-reviewer)

- `package.json` had lost its scripts, devDependencies and electron-builder
  config while `package-lock.json` kept them: `npm test`/`npm start`/
  `npm run dist:linux` all failed and `npm ci` was out of sync on a fresh
  checkout, even though the README documented those commands. Restored all
  three (lockfile root devDependencies are the source of truth), added the
  CI test workflow, and widened `.gitignore` (release/, .tmp-build/,
  *.AppImage, *.deb). Lesson: a stripped manifest passes every in-tree test
  because node_modules already exists; always verify fresh-checkout
  commands (`npm ci --dry-run`, `npm test`) explicitly.
- Child stdout/stderr used per-chunk `Buffer.toString`, corrupting any
  multi-byte UTF-8 character split across pipe chunks into U+FFFD, and the
  output cap was a character-length check a single 64 KB chunk could
  overshoot with no truncation flag. Now StringDecoder on both streams,
  byte-exact caps, `truncated` flags; dmesg keeps the tail so "most recent
  lines" stays true past the cap, with the count labelled a minimum.
- Helpers were resolved from fixed paths but not trust-checked, and
  children inherited `LD_PRELOAD`/`NODE_OPTIONS` and the ambient PATH.
  Now only root-owned, non-writable real targets resolve, loader/runtime
  injection variables are stripped, PATH is pinned, cwd is `/`.
- Empty-but-successful dmesg was reported "restricted or unavailable";
  a folder named `vmlinuz-<version>` counted as a bootable kernel (and
  could become the cleanup fallback); a symlink's target size inflated
  /boot and reclaimable bytes; other-/boot-files starved behind the scan
  cap reported total 0; hostile names vanished uncounted; cleanup called
  a newer-than-running kernel "older". All fixed with true totals and
  disclosed truncation in UI, JSON and text reports.
- Settings were committed to memory before the write (a failed save left
  settings-get lying), export wrote directly over the destination
  (following symlinks, destroying the old report on failure), IPC had no
  sender guard, refresh clicks mid-scan were dropped leaving stale data
  presented as fresh, and the live dot claimed "loaded" before any load.
  Now serialized fsync+read-back settings with corrupt-file preservation,
  atomic export, main-frame sender guard, permission/webview denial,
  queued refresh, honest live status, and a shutdown flag so quit cannot
  spawn a late helper into orphanhood.
