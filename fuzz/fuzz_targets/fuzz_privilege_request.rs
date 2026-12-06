//! Fuzz target: privilege boundary request decoding.
//!
//! Ensures arbitrary JSON payloads and hex-encoded paths never panic when
//! deserialized into `privilege::Request` or decoded via `decode_path`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use sweep_core::privilege::{decode_path, hex, Request};

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    if let Some(path) = decode_path(&text) {
        let encoded = hex(path.as_os_str().as_encoded_bytes());
        assert_eq!(decode_path(&encoded).as_deref(), Some(path.as_path()));
    }

    if let Ok(req) = serde_json::from_slice::<Request>(data) {
        for item in &req.items {
            let _ = decode_path(&item.path_hex);
        }
    }
});
