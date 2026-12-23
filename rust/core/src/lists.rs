//! The package lists in /data/adb/rkp_scope: one entry per line, `#` comments,
//! optional mode after the package in user_green.list.

use alloc::vec::Vec;

use crate::text::{is_blank, lines, trim, without_cr};

/// Entries without comments, blank lines and duplicates.
pub fn entries(text: &[u8]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    for line in lines(text) {
        let line = without_cr(line);
        let entry = trim(&line);
        if !entry.is_empty() && entry[0] != b'#' && !out.iter().any(|e| e == entry) {
            out.push(entry.to_vec());
        }
    }
    out
}

/// Drops the entries for `packages` and appends `added`. Everything else,
/// comments included, stays in place.
pub fn rewrite(text: &[u8], packages: &[&[u8]], added: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for line in lines(text) {
        let line = without_cr(line);
        let package = trim(&line).split(|&b| is_blank(b)).next().unwrap_or_default();
        if !packages.contains(&package) {
            out.extend_from_slice(&line);
            out.push(b'\n');
        }
    }
    while out.ends_with(b"\n\n") || out == b"\n" {
        out.pop();
    }
    for entry in added {
        out.extend_from_slice(entry);
        out.push(b'\n');
    }
    out
}

pub fn is_package_name(name: &[u8]) -> bool {
    name.len() <= 192
        && name.contains(&b'.')
        && !name.starts_with(b"-")
        && !name.starts_with(b".")
        && !name.ends_with(b".")
        && !name.windows(2).any(|w| w == b"..")
        && name.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}
