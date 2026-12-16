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
