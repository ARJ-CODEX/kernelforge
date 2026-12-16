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
