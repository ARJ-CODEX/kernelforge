# KernelForge 1.0.2 — Release Notes

Release date: December 18, 2026
Owner and author: A.R.J

Scrollability fix: the navigation drawer now scrolls vertically
(`overflow-y: auto`), so all drawer items and the drawer footer stay
reachable in short windows and at larger font sizes. Found in the
December 18, 2026 scrollability audit. No other behaviour changes.

Testing: the automated test suite passed 28/28 (npm test, including real-spawn process-group tests). Real Ubuntu desktop and real hardware
verification of this build remain untested; do not treat the automated
results as real-device proof.

Assets: `KernelForge-1.0.2-linux-x86_64.AppImage`, `KernelForge-1.0.2-linux-amd64.deb`, and `SHA256SUMS`. Builds are
**unsigned**; verify the checksums before running. Existing settings
and user data are preserved.

---

# KernelForge 1.0.1 — Release Notes

Release date: December 17, 2026

Permanent-test audit: module/boot/cmdline caps now report truncation, and concurrent refreshes share one scan instead of spawning duplicate helpers.
Owner and author: A.R.J

Back/close law update: closing the window now asks Stay/Exit first (Stay is the default), with stronger wording naming anything unsaved or still running (a refresh that is still running). Cleanup runs only after Exit is confirmed, so no zombie or orphaned processes are left behind. Internal navigation stays immediate unless unsaved data or a running operation would be affected.

Assets: `KernelForge-1.0.1-linux-x86_64.AppImage`, `KernelForge-1.0.1-linux-amd64.deb`, and `SHA256SUMS`. Builds are **unsigned**; verify the checksums before running. Existing settings and user data are preserved.

Hardening from the similar-bugs audit: command runs use a detached process group that settles on exit and group-kills on timeout/quit, so no grandchild can hang a refresh or survive as an orphan; report export refuses system folders and is verified by full read-back.
Export now also refuses a symlinked report file pointing into a system folder, and the /boot scan cannot miss kernel files behind many unrelated entries.
---

# KernelForge 1.0.0 Release Notes

Owner: A.R.J. Brand: FORGE.

First release of KernelForge, a read-only Ubuntu/Linux kernel inspector.

## Highlights

- Running kernel release, architecture, build line, and sanitized boot parameters.
- Installed kernels in `/boot` grouped by version with sizes and dates; running kernel marked; missing kernel image or initial RAM disk flagged.
- Loaded modules with search by name or user (`lsmod` with `/proc/modules` fallback).
- Curated read-only sysctl tuning values with plain-English explanations.
- Honest kernel-log (dmesg) access check with copy-only manual command when restricted. Never sudo, never a password prompt.
- Read-only old-kernel cleanup guidance with exact copy-only `apt autoremove` preview text (dry run first). KernelForge never deletes kernels.
- Text and JSON report export.
- Hamburger navigation with Back/Close, animations with reduced-motion support, no horizontal overflow from phone to desktop widths including large fonts.
- Sandboxed renderer, validated IPC, fixed-argument system commands with no shell, single-instance, fully offline, no zombie processes.

## Packages

- `KernelForge-1.0.0-linux-x86_64.AppImage`
- `KernelForge-1.0.0-linux-amd64.deb`

Packages are unsigned. Verify integrity with `sha256sum -c SHA256SUMS.txt` before installing.

## Known limits

- Containers and some virtual machines keep the kernel on the host: `/boot` may be empty and modules unavailable. The app reports this plainly.
- Cleanup space counts `/boot` files only, not `/lib/modules`; the package manager decides the final removal list.
- Real Ubuntu desktop verification is still pending; testing so far is unit tests, mock-fixture simulation, Xvfb GUI smoke (development and packaged), and a real snapshot in the build environment.
