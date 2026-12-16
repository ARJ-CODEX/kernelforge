# Rust Assessment — KernelForge

Owner: A.R.J. Rule: Rust only where a measured benefit exists, with a safe fallback.

## Hot path assessed

Module-table parsing: turning `lsmod`-format text (the largest table KernelForge reads) into row count, total bytes, in-use count, and a size checksum. The other candidate paths are not hot: `/boot` holds tens of entries, curated sysctl reads are 16 small files, `uname`/`dmesg` output is capped, and cleanup analysis is a sort over a handful of kernel versions. Snapshot cost is dominated by spawning the three fixed system commands, which a Rust helper would add to, not remove.

## Measurement

`cargo build --release --manifest-path rust/Cargo.toml`, then `node tools/bench.mjs`. Identical input for both implementations, identical output required (the benchmark fails on any mismatch, including the shared 8,192-row safety cap and the module-name validation rule). Rust timing includes process spawn and stdin transfer, because that is how a helper would actually be used. The build machine was under shared load from parallel builds, so absolute times are pessimistic; the comparison is what matters.

| Workload | JavaScript | Rust helper (incl. spawn) | Speedup |
|---|---|---|---|
| Synthetic busy desktop, 250 modules | 1.334 ms | 19.062 ms | 0.07x |
| Synthetic large table, 50,000 modules (capped at 8,192 rows) | 73.365 ms | 56.921 ms | 1.29x |

## Decision

Defer Rust; do not ship a helper. At realistic desktop module counts (tens to a few hundred), process spawn alone costs far more than the entire JavaScript parse, so a Rust helper would make every refresh slower. Rust only edges ahead on a synthetic 50,000-module table that the safety cap truncates anyway and that no desktop produces. The JavaScript parser in `core.js` is therefore the shipped path, with the row cap, output caps, and timeouts as its safety bounds.

The benchmark source is kept in `rust/` so the decision can be re-measured if module counts or the refresh model change.
