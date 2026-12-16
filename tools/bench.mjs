// KernelForge Rust vs JavaScript lsmod-parsing benchmark by A.R.J.
// Workload: parsing lsmod-format text (the largest table KernelForge
// reads) into row count, total bytes, in-use count, and a size checksum.
// Identical input, identical output required.
// Build first:  cargo build --release --manifest-path rust/Cargo.toml
// Run:          node tools/bench.mjs
import fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
const core = createRequire(import.meta.url)('../core.js');
const BIN = new URL('../rust/target/release/kernelforge-lsmod', import.meta.url).pathname;
if (!fs.existsSync(BIN)) {
  console.error('Rust helper not built. Run: cargo build --release --manifest-path rust/Cargo.toml');
  process.exit(2);
}
function jsParse(text) {
  const rows = core.parseLsmod(text);
  return { rows: rows.length,
    totalBytes: rows.reduce((a, r) => a + r.size, 0),
    inUse: rows.filter(r => r.usedCount > 0).length,
    sizeChecksum: rows.reduce((a, r, i) => a + r.size * (i + 1), 0) };
}
function rustParse(text) {
  const r = spawnSync(BIN, [], { input: text, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  return JSON.parse(r.stdout.trim());
}
function synthetic(n) {
  const lines = ['Module                  Size  Used by'];
  for (let i = 0; i < n; i++) {
    const size = 8192 + ((i * 2654435761) >>> 0) % 2_000_000;
    lines.push(`mod_${i} ${size} ${i % 7} ${i % 3 === 0 ? 'cfg80211,snd,video' : '-'}`);
  }
  return lines.join('\n') + '\n';
}
function bench(label, text, runs) {
  const jsOut = jsParse(text), rustOut = rustParse(text);
  const identical = JSON.stringify(jsOut) === JSON.stringify(rustOut);
  let t = performance.now();
  for (let i = 0; i < runs; i++) jsParse(text);
  const jsMs = (performance.now() - t) / runs;
  t = performance.now();
  for (let i = 0; i < runs; i++) rustParse(text);
  const rustMs = (performance.now() - t) / runs;
  const result = { label, lines: text.split('\n').length - 1, runs, identical,
    jsMsPerParse: +jsMs.toFixed(3), rustMsPerParseInclSpawn: +rustMs.toFixed(3),
    speedupInclSpawn: +(jsMs / rustMs).toFixed(2), output: jsOut };
  console.log(JSON.stringify(result, null, 2));
  return result;
}
// Realistic busy-desktop module count, plus a large synthetic table that
// exercises the shared 8,192-row safety cap.
const results = [];
results.push(bench('synthetic busy desktop (250 modules)', synthetic(250), 200));
results.push(bench('synthetic large (50000 modules)', synthetic(50000), 20));
if (results.some(r => !r.identical)) { console.error('OUTPUT MISMATCH'); process.exit(1); }
console.log('All outputs identical between JavaScript and Rust.');
