# KernelForge

FORGE brand. Owner and author: A.R.J. Official GitHub: https://github.com/ARJ-CODEX — repository: https://github.com/ARJ-CODEX/kernelforge

Owner: A.R.J. Brand: FORGE. Version 1.0.1.

KernelForge is a read-only Ubuntu/Linux kernel inspector. It shows the running kernel, the kernels installed in `/boot`, loaded modules, curated tuning values explained in plain English, whether the kernel log is readable, and read-only old-kernel cleanup guidance. It never deletes kernels, never loads or removes modules, never writes tuning values, and never runs sudo.

## Features

- Running kernel: release, architecture, build line (`uname`, `/proc/version`), and sanitized boot parameters from `/proc/cmdline` (sensitive-looking values redacted).
- Installed kernels in `/boot`, grouped by version (kernel image, initial RAM disk, configuration, symbol map, ABI files) with sizes and dates; the running kernel is marked and a version missing its image or initial RAM disk is flagged.
- Loaded modules from `lsmod` (or `/proc/modules` fallback) with size, use count, and users; search by module name or by a module that uses it.
- Curated sysctl tuning values (for example `vm.swappiness`) read from `/proc/sys`, each with a plain-English explanation and a reading of the current value. Read-only; values a kernel does not report are labelled.
- Kernel-log (dmesg) access check: recent error-level lines when readable, an honest explanation plus a copy-only manual command when `kernel.dmesg_restrict` blocks it. KernelForge never asks for your password.
- Old-kernel cleanup guidance: read-only analysis that keeps the running kernel plus one fallback, lists older candidates and the `/boot` space they use, and shows the exact `apt autoremove` preview text for copying only (dry run first). KernelForge never runs it.
- Text and JSON report export, generated locally from fresh system data.
- Hamburger navigation with Back and Close, smooth animations with reduced-motion support (system preference and in-app setting), readable type, and no horizontal overflow at phone, tablet, or desktop sizes, including large fonts.
- Fully offline. No account, no telemetry, no network traffic.

## Install

Verify the download first (packages are unsigned; checksums are the integrity check):

```sh
sha256sum -c SHA256SUMS.txt
```

AppImage:

```sh
chmod +x KernelForge-1.0.1-linux-x86_64.AppImage
./KernelForge-1.0.1-linux-x86_64.AppImage
```

Debian package:

```sh
sudo apt install ./KernelForge-1.0.1-linux-amd64.deb
```

Then launch KernelForge from the applications menu.

## Safety model

- Sandboxed renderer (`contextIsolation`, no Node integration), narrow preload bridge, renderer CSP `connect-src 'none'`.
- Validated IPC: the snapshot channel takes no arguments; export and copy content is generated in the main process from fresh system data, never from renderer-supplied text.
- System commands (`uname`, `lsmod`, `dmesg`) run with fixed argument arrays through spawn, never a shell, never sudo; every child is tracked, time-bounded, output-capped, and killed on quit. No zombie or orphaned processes.
- Sysctl reads are limited to a fixed allowlist of curated keys; boot filenames are classified strictly and hostile names are escaped before display.
- Single-instance lock; settings stored only on this device.

## Limits, honestly

- In containers and some virtual machines the kernel lives on the host: `/boot` may hold no kernel images and the module list may be unavailable. KernelForge says so plainly instead of inventing data.
- `/boot` sizes count boot files only, not module files under `/lib/modules`, so cleanup space estimates are a floor, not a total.
- Cleanup candidates are guidance only; the package manager decides the final removal list, which is why the preview starts with a dry run.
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

Planned architecture only in this release: no checkout, no wallet address, and no paid feature is required. Official details will be published by A.R.J when available.

## Contributors

Verified bug reporters may opt in to be credited by name and GitHub profile as development contributors. A.R.J remains the owner. No credit is added without verification and explicit consent.

## License

Proprietary A.R.J License. See `LICENSE`.

## Download

KernelForge 1.0.1 for Linux x86-64 (AppImage and `.deb`, unsigned) is published by
A.R.J at https://github.com/ARJ-CODEX/kernelforge/releases — download the
`KernelForge-1.0.1-linux-x86_64.AppImage` or `KernelForge-1.0.1-linux-amd64.deb` asset
and verify it against the release `SHA256SUMS` file before running.

## Closing the app

Closing the KernelForge window always asks first: choose **Stay** to keep using
the app, or **Exit** to close it. Stay is the safe default. If unsaved data
or a running operation could be affected, the dialog says exactly what will
happen before you decide, and cleanup runs only after you confirm Exit, so
no helper processes or timers are left behind.
