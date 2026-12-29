# Changelog

## 1.0.5 — 2026-12-29

- Fixed Linux `.deb` install permissions: installed directories are now 755, files 644 and executables 755, so normal (non-root) users can launch KernelForge without "Permission denied".

## 1.0.4 — December 28, 2026

- Backup boot files (.bak/.old/.dpkg-old/~) no longer appear as phantom installed kernels.
- Persistent sysctl config now reads /usr/lib, /lib, /run and /etc sysctl.d in precedence order with same-name masking.
- Electron updated from 35 (end of life) to 45.

## 1.0.3 — December 27, 2026

- Health & Security view with scored read-only checks (fallback, completeness, /boot free space, decoded taint flags, ASLR, pointer hiding, log restriction, forwarding, lockdown, Secure Boot, tuning drift); non-applicable checks are informational and excluded from the score.
- True kernel footprint: measured `/lib/modules/<version>` sizes per installed kernel and real cleanup reclaimable totals.
- Tuning drift detection against persistent config in `/etc`, with a copy-only persistence snippet preview.
- Searchable kernel build options (`CONFIG_` list) from the running kernel's config file.
- Baseline save (preview, confirm, atomic write, read-back) and comparison showing exactly what changed.
- Module sorting/filtering/detail, boot-parameter explanations, uptime.
- A.R.J links (GitHub, apps home, support) in the menu footer and an attached fixed bottom bar above © A.R.J, opening through an exact allowlist with zero overlap.
- Self bug-hunt fixes: escaped-quote boot-parameter secret leak, bidi characters in memory-test filenames, fake-zero byte formatting, module duplicate spellings, cleanup candidates mislabelled as older, and close-guard coverage for export/copy/baseline/settings operations.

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
