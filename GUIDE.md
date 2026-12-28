# KernelForge Guide

Owner: A.R.J. Version 1.0.4. This guide is also available inside the app (Guide view).

## Install and start

AppImage: make the file executable (`chmod +x KernelForge-1.0.4-linux-x86_64.AppImage`), then run it. Debian package: `sudo apt install ./KernelForge-1.0.4-linux-amd64.deb`, then launch KernelForge from the applications menu. Verify downloads with `sha256sum -c SHA256SUMS.txt` before installing. Packages are unsigned; the checksums are the integrity check.

## Overview

The running kernel release and architecture, how many kernels are installed in `/boot`, how many modules are loaded, total `/boot` kernel-file size, and whether the kernel log is readable. The running-kernel panel shows the uname summary, the `/proc/version` build line, and the sanitized boot parameters (sensitive-looking values are redacted). Export a full report as text or JSON, and use Refresh after installing or removing a kernel.

## Health & Security

Scored read-only checks: running kernel present in /boot, a bootable fallback, every installed kernel complete, free space on the boot filesystem, kernel taint flags decoded in plain English, ASLR, kernel-pointer hiding, kernel-log restriction, IPv4 forwarding, lockdown and Secure Boot when the device reports them, and whether runtime tuning matches persistent config. A check that does not apply is labelled informational and excluded from the score. KernelForge never changes any of these settings.

## Baseline comparison

On Overview, **Save baseline…** previews what will be stored (running kernel, installed kernels, loaded modules, tuning values) and asks for confirmation; the file is written atomically on this device and verified by read-back. **Compare with baseline** later shows exactly what changed: running-kernel change, kernels added or removed, modules added or no longer loaded, and tuning values changed. If the module list could not be read in either snapshot, no module change is claimed. A corrupt baseline is preserved aside and reported, never silently trusted.

## Installed kernels

Every kernel version found in `/boot`, newest first, grouping its kernel image (`vmlinuz`), initial RAM disk (`initrd.img`), configuration, symbol map, and ABI files with sizes and dates. The running kernel is marked. A version missing its kernel image or initial RAM disk is flagged, because it may not boot. Each version also shows the measured size of its module files under `/lib/modules` (symlinks are not followed; a capped scan is labelled a minimum). Other `/boot` files are listed separately and can be hidden in Settings.

## Loaded modules

Kernel modules currently loaded, from `lsmod` when available and otherwise from `/proc/modules`, with size and what uses each module. Search by module name or by a module that uses it, sort by name, largest, or most used, filter to in-use or unused modules, and select a row for detail (size share, users, state). The count line always shows how many of the total are displayed. In restricted containers the module list may be unavailable; the view says so plainly. KernelForge never loads or removes modules.

## Tuning values

A curated, read-only list of sysctl values (for example `vm.swappiness`) read from `/proc/sys`, each with a plain-English explanation and a reading of the current value. Search by key or label. Values a kernel does not report are labelled as such. Each value is compared with persistent config in /etc/sysctl.d/ and /etc/sysctl.conf: if a reboot would change it, the card says so, and a copy-only persistence snippet is previewed below the list. KernelForge never writes sysctl values; changing them is a deliberate administrator action outside this app.

## Kernel build options

In Tuning Values, the running kernel's build options are searchable when a config file is readable (/boot/config-<release> or /proc/config.gz): **y** means built into the kernel, **m** means built as a loadable module, and **not set** means the feature was not compiled in. When no config is readable the panel says so plainly instead of showing zero options.

## Kernel log

Whether the kernel ring buffer (`dmesg`) is readable without administrator rights. When it is readable, the most recent warning-and-above lines are shown; a readable log with no such lines is reported as readable and quiet, not as restricted. Very large outputs are size-capped keeping the newest lines, and the line count is then labelled a minimum. When `kernel.dmesg_restrict` blocks it, the view explains that honestly and offers a copy-only command for you to run yourself. KernelForge never runs sudo and never asks for your password.

## Cleanup guidance

Read-only analysis: keep the running kernel and the newest other bootable kernel (one with a kernel image) as a fallback; versions beyond those are listed as candidates for the package manager, with the total space it would free (/boot files plus measured module files). The exact `apt autoremove` preview text is shown for copying only, starting with a dry run that changes nothing. KernelForge never deletes kernels and never runs these commands. Never remove the kernel you are currently running.

## Export report

Text and JSON reports are generated in the main process from fresh system data: running kernel, installed kernels, other /boot files, modules, curated tuning values, kernel-log access, and cleanup analysis. Boot parameters are sanitized in both formats, any size-cap truncation is disclosed in both formats, and the file is written atomically (temporary file, rename, read-back check) so an existing report is never half-overwritten.

## Settings and accessibility

Reduced motion and other-`/boot`-files visibility are saved on this device only. Navigation is via the hamburger menu, with a Back button for the previous view and a Close button in the menu. All controls are keyboard reachable with visible focus, type is sized for readability, and the system reduced-motion preference is respected.

## Data safety

KernelForge is read-only and offline. It reads standard Linux system files (`/proc/version`, `/proc/cmdline`, `/proc/sys`, `/proc/modules`, `/boot`) and runs only fixed system commands (`uname`, `lsmod`, `dmesg`) resolved from fixed system folders (root-owned, non-writable copies only; your PATH is never consulted) with fixed argument arrays, no shell, and loader-injection environment variables stripped. It never runs sudo, never deletes kernels, never loads or removes modules, never writes sysctl values, and sends no network traffic. On close, every child process is terminated; no zombie or orphaned processes remain.

## Pro and sponsorship

Planned architecture only in this release: no checkout, no wallet address, and no paid feature is required. Official A.R.J details will be published when available.

## Troubleshooting

- No installed kernels found: `/boot` may be a separate encrypted or unmounted partition, or this is a container or virtual machine whose kernel lives on the host.
- Module list unavailable: common in containers without `/proc/modules`.
- Kernel log restricted: `kernel.dmesg_restrict` is 1; use the copy-only command yourself if you need the log.
- A tuning value shows "not reported": this kernel was built without that option.
- Cleanup says nothing to do: you have only the running kernel plus one fallback, which is the recommended minimum.

## Contributors

Verified bug reporters may opt in to be credited by name and GitHub profile as development contributors. A.R.J remains the owner. No credit is added without verification and explicit consent.

## License

Proprietary A.R.J License. See the `LICENSE` file in the repository.

## Closing the app

Closing KernelForge always asks first: choose Stay to keep using the app, or Exit to close it. If something could be lost or interrupted — for example a refresh that is still running — the dialog says exactly what will happen before you decide. Stay is the safe default. Cleanup runs only after you confirm Exit, so no helper processes, timers, or half-finished operations are left behind. Moving between views inside the app stays immediate unless unsaved data or a running operation would be affected.
