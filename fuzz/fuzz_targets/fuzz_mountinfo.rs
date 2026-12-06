//! Fuzz target: `/proc/self/mountinfo` parser and snapshot/unescape helpers.
//!
//! Ensures arbitrary mountinfo text never panics during parsing, path lookup,
//! or octal unescaping.

#![no_main]

use std::path::Path;

use libfuzzer_sys::fuzz_target;
use sweep_core::fs_facts::{unescape, MountTable};

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let table = MountTable::parse(&text);
    let _ = table.find(Path::new("/home/user/.cache"));
    let _ = table.is_snapshot_path(Path::new("/.snapshots/1/snapshot"));
    let _ = unescape(&text);
});
