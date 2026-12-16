// KernelForge Rust assessment helper by A.R.J.
// Reads lsmod-format text on stdin and prints one JSON line:
// {"rows":N,"totalBytes":N,"inUse":N,"sizeChecksum":N}.
// Used only to measure Rust against the JavaScript parser in core.js on
// identical input with identical output. See docs/RUST_ASSESSMENT.md.
use std::io::{self, Read};

fn valid_module_name(s: &str) -> bool {
    // Same rule as core.js MODULE_RE: ^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'.' || *b == b'-')
}

fn main() {
    let mut text = String::new();
    if io::stdin().read_to_string(&mut text).is_err() {
        println!("{{\"rows\":0,\"totalBytes\":0,\"inUse\":0,\"sizeChecksum\":0}}");
        return;
    }
    let mut rows: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut in_use: u64 = 0;
    let mut size_checksum: u64 = 0;
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 || fields[0] == "Module" || !valid_module_name(fields[0]) {
            continue;
        }
        let size: u64 = match fields[1].parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        let used: u64 = match fields[2].parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        if rows >= 8192 {
            break; // same safety cap as core.js parseLsmod
        }
        rows += 1;
        total_bytes = total_bytes.wrapping_add(size);
        size_checksum = size_checksum.wrapping_add(size.wrapping_mul(rows));
        if used > 0 {
            in_use += 1;
        }
    }
    println!(
        "{{\"rows\":{},\"totalBytes\":{},\"inUse\":{},\"sizeChecksum\":{}}}",
        rows, total_bytes, in_use, size_checksum
    );
}
