# KernelForge

FORGE brand. Owner and author: A.R.J. Official GitHub: https://github.com/ARJ-CODEX — repository: https://github.com/ARJ-CODEX/kernelforge

Owner: A.R.J. Brand: FORGE. Version 1.0.5.

KernelForge is a read-only Ubuntu/Linux kernel inspector. It shows the running kernel, the kernels installed in `/boot`, loaded modules, curated tuning values explained in plain English, whether the kernel log is readable, and read-only old-kernel cleanup guidance. It never deletes kernels, never loads or removes modules, never writes tuning values, and never runs sudo.

## Features

- Running kernel: release, architecture, build line (`uname`, `/proc/version`), and sanitized boot parameters from `/proc/cmdline` (sensitive-looking values redacted).
- Installed kernels in `/boot`, grouped by version (kernel image, initial RAM disk, configuration, symbol map, ABI files) with sizes and dates; the running kernel is marked and a version missing its image or initial RAM disk is flagged.
- Loaded modules from `lsmod` (or `/proc/modules` fallback) with size, use count, and users; search by module name or by a module that uses it.
- Curated sysctl tuning values (for example `vm.swappiness`) read from `/proc/sys`, each with a plain-English explanation and a reading of the current value. Read-only; values a kernel does not report are labelled.
- Kernel-log (dmesg) access check: recent warning-and-above lines when readable, an honest explanation plus a copy-only manual command when `kernel.dmesg_restrict` blocks it. KernelForge never asks for your password.
- Old-kernel cleanup guidance: read-only analysis that keeps the running kernel plus one fallback, lists candidates beyond those and the `/boot` space they use, and shows the exact `apt autoremove` preview text for copying only (dry run first). KernelForge never runs it.
- Health & Security view: scored read-only checks (fallback kernel, complete kernels, /boot free space, kernel taint flags decoded in plain English, ASLR, kernel-pointer hiding, kernel-log restriction, IPv4 forwarding, lockdown and Secure Boot when reported, and tuning drift). Checks that do not apply are informational and excluded from the score; no applicable checks means no score, never a fake zero.
- True kernel footprint: each installed version shows /boot files plus the measured module files under `/lib/modules/<version>` (symlinks never followed, capped scans labelled a minimum), so cleanup reclaimable space is the real total.
- Tuning drift detection: every curated sysctl value is compared with persistent config in `/etc/sysctl.d/` and `/etc/sysctl.conf`; a value a reboot would undo is flagged, with a copy-only persistence snippet preview. KernelForge never writes it.
- Kernel build options: searchable `CONFIG_` list from the running kernel's config file (`y` built-in, `m` module, not set), honestly unavailable when no config is readable.
- Baseline comparison: save a confirmed, read-back-verified baseline (running/installed kernels, loaded modules, tuning values) on this device and compare later to see exactly what changed after an update.
- Module sorting (name/largest/most used), in-use filtering, per-module detail, largest-module summary, plain-English boot-parameter explanations, and uptime.
- Text and JSON report export, generated locally from fresh system data, including health checks, build-option summary, taint, and drift.
- Hamburger navigation with Back and Close, smooth animations with reduced-motion support (system preference and in-app setting), readable type, and no horizontal overflow at phone, tablet, or desktop sizes, including large fonts.
- Fully offline. No account, no telemetry, no network traffic.

## Install

Verify the download first (packages are unsigned; checksums are the integrity check):

```sh
sha256sum -c SHA256SUMS.txt
```

AppImage:

```sh
chmod +x KernelForge-1.0.5-linux-x86_64.AppImage
./KernelForge-1.0.5-linux-x86_64.AppImage
```

Debian package:

```sh
sudo apt install ./KernelForge-1.0.5-linux-amd64.deb
```

Then launch KernelForge from the applications menu.

## Safety model

- Sandboxed renderer (`contextIsolation`, no Node integration), narrow preload bridge, renderer CSP `connect-src 'none'`.
- Validated IPC: the snapshot channel takes no arguments; export and copy content is generated in the main process from fresh system data, never from renderer-supplied text.
- System commands (`uname`, `lsmod`, `dmesg`) run with fixed argument arrays through spawn, never a shell, never sudo; every child is tracked, time-bounded, output-capped, and killed on quit. No zombie or orphaned processes.
- Sysctl reads are limited to a fixed allowlist of curated keys; boot filenames are classified strictly and hostile names are escaped before display.
- Single-instance lock; settings and the optional baseline stored only on this device. The only external links are the three fixed A.R.J links (GitHub, apps home, support), opened through an exact allowlist.

- Packages are unsigned. Verify `SHA256SUMS.txt` before installing.

## Development

```sh
npm test            # unit tests
npm run simulate    # mock /boot + lsmod + sysctl simulation and real snapshot
npm run bench       # Rust vs JavaScript lsmod-parsing benchmark (build rust/ first)
npm start           # run in development
npm run dist:linux  # build AppImage + deb into dist/
```

See `GUIDE.md` for the full user guide, `docs/LESSONS.md` for recorded mistakes and fixes, and `docs/RUST_ASSESSMENT.md` for the measured Rust decision.

## Pro and sponsorship

Planned architecture only in this release: no checkout, no wallet address, and no paid feature is required. Official A.R.J details will be published when available.

## Contributors

Verified bug reporters may opt in to be credited by name and GitHub profile as development contributors. A.R.J remains the owner. No credit is added without verification and explicit consent.

## License

Proprietary A.R.J License. See `LICENSE`.

## Download

KernelForge 1.0.4 for Linux x86-64 (AppImage and `.deb`, unsigned) is published by
A.R.J at https://github.com/ARJ-CODEX/kernelforge/releases — download the
`KernelForge-1.0.5-linux-x86_64.AppImage` or `KernelForge-1.0.5-linux-amd64.deb` asset
and verify it against the release `SHA256SUMS` file before running.

## Closing the app

Closing the KernelForge window always asks first: choose **Stay** to keep using
the app, or **Exit** to close it. Stay is the safe default. If unsaved data
or a running operation could be affected, the dialog says exactly what will
happen before you decide, and cleanup runs only after you confirm Exit, so
no helper processes or timers are left behind.
