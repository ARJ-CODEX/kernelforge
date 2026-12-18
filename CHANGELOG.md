# Changelog

## 1.0.2 — December 18, 2026

- Scrollability fix: the navigation drawer now scrolls vertically (`overflow-y: auto`), so all drawer items and the drawer footer stay reachable in short windows and at larger font sizes. Found in the December 18, 2026 scrollability audit.
- Native Linux AppImage and `.deb` rebuilt, unsigned, with SHA256SUMS. Existing settings and user data are preserved.

## 1.0.1 — December 17, 2026

- Back/close law: closing the window now asks Stay/Exit first (Stay is the default), with stronger wording naming anything unsaved or still running (a refresh that is still running). Cleanup runs only after Exit is confirmed, leaving no zombie or orphaned processes.
- Permanent-test audit: module/boot/cmdline caps now report truncation, and concurrent refreshes share one scan instead of spawning duplicate helpers.
- Internal navigation stays immediate unless unsaved data or a running operation would be affected.
- Guide updated in the app and in GUIDE.md. Native Linux AppImage and `.deb` rebuilt, unsigned, with SHA256SUMS.


- Hardening from the similar-bugs audit: command runs use a detached process group that settles on exit and group-kills on timeout/quit, so no grandchild can hang a refresh or survive as an orphan; report export refuses system folders and is verified by full read-back.
- Export now also refuses a symlinked report file pointing into a system folder, and the /boot scan cannot miss kernel files behind many unrelated entries.

## 1.0.0

- First release: running kernel with sanitized boot parameters; installed kernels in `/boot` grouped by version with sizes, dates, running mark, and missing-image/initrd flags; loaded modules with search; curated read-only sysctl values explained in plain English; honest dmesg access check with copy-only manual command; read-only old-kernel cleanup guidance with copy-only apt autoremove preview; text and JSON report export.
- Native Ubuntu/Linux packages only: AppImage and Debian package (unsigned, with SHA-256 checksums).
