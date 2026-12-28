# KernelForge 1.0.4 — Release Notes

Owner: A.R.J. Brand: FORGE.

KernelForge is a read-only Ubuntu/Linux kernel inspector. It never deletes kernels, never loads or removes modules, never writes tuning values, and never runs sudo.

## What is new in 1.0.4

- Health & Security view: scored read-only checks with plain-English detail (bootable fallback, complete kernels, /boot free space, decoded kernel taint flags, ASLR, kernel-pointer hiding, kernel-log restriction, IPv4 forwarding, lockdown, Secure Boot, tuning drift). Non-applicable checks are informational and excluded from the score.
- True kernel footprint: measured module files under `/lib/modules/<version>` for every installed kernel, and cleanup guidance with real reclaimable totals.
- Tuning drift detection against persistent config in `/etc`, with a copy-only persistence snippet preview. KernelForge never writes it.
- Searchable kernel build options (`CONFIG_` list) from the running kernel's config file.
- Baseline comparison: confirmed, read-back-verified baseline on this device; compare later to see exactly what changed.
- Module sorting, in-use filtering and detail, boot-parameter explanations, uptime.
- A.R.J links in the menu and an attached fixed bottom bar above © A.R.J.

## Install

Verify the download first (packages are unsigned; checksums are the integrity check):

```sh
sha256sum -c SHA256SUMS.txt
```

AppImage: `chmod +x KernelForge-1.0.4-linux-x86_64.AppImage`, then run it.
Debian package: `sudo apt install ./KernelForge-1.0.4-linux-amd64.deb`, then launch KernelForge from the applications menu.

Assets: `KernelForge-1.0.4-linux-x86_64.AppImage`, `KernelForge-1.0.4-linux-amd64.deb`, and `SHA256SUMS`. Builds are unsigned; verify the checksums before installing.
