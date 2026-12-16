# Research Notes — KernelForge

Owner: A.R.J. Summary of the standards and system interfaces KernelForge is built on. No external text or code was copied; interfaces were implemented from their documented formats and verified against real system files and mock fixtures.

## System interfaces used

- `uname -a` and `/proc/sys/kernel/{ostype,osrelease}` for the running kernel identity; `/proc/version` for the build line. `/proc/cmdline` for boot parameters, sanitized before display or export.
- `/boot` directory listing: `vmlinuz-<version>`, `initrd.img-<version>`, `config-<version>`, `System.map-<version>`, and `abi-<version>` files grouped by version. Version ordering is numeric-aware so `6.8.0-45` sorts after `6.8.0-9`.
- `lsmod` output (`Module Size Used by`) with `/proc/modules` (`name size refcount deps state address`) as fallback. Module names are validated strictly; dependency lists are capped.
- `/proc/sys/...` files for a fixed allowlist of curated sysctl keys. Reading `/proc/sys` avoids spawning `sysctl` per key and cannot write anything. Explanations are written for desktop users and state plainly that values are read-only in this app.
- `dmesg --ctime --level=emerg,alert,crit,err,warn` with capped output, plus `kernel.dmesg_restrict` to explain restriction. The app never escalates: no sudo, no password prompt, only a copy-only manual command.
- Package-manager cleanup convention: `apt autoremove --purge --dry-run` previews removals without changing anything. KernelForge shows that exact preview text for copying and keeps the running kernel plus one fallback out of the candidate list, matching the safe minimum of two kernels.

## Safety decisions

- Read-only by construction: no IPC channel can delete files, write sysctl values, load modules, or run a shell. Export and copy content is generated in the main process.
- Hostile-input handling: boot filenames with path separators, traversal, or control characters are rejected; other unusual names are escaped before display. Boot-parameter values that look sensitive are redacted in the UI and in reports.
- Honest unavailable states: containers without `/proc/modules`, empty `/boot`, restricted dmesg, and unreported sysctl keys are labelled plainly rather than shown as zeros or empty success.
- Bounds everywhere: capped directory entries, module rows, output bytes, command timeouts, and search length; child processes tracked and killed on quit.
