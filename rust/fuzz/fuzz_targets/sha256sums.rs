#![no_main]
// SHA256SUMS.txt: gefundene Pruefsummen sind immer 64 Hex-Zeichen.
use libfuzzer_sys::fuzz_target;
use wgas_core::WChar;
use wgas_core::update::parse_sha256sums;

fuzz_target!(|data: &[u8]| {
    for name in ["wg-autoswitch-1.10.0-windows-x64.msi", "SHA256SUMS.txt", "a"] {
        let n: Vec<WChar> = name.chars().map(|c| c as WChar).collect();
        if let Some(h) = parse_sha256sums(data, &n) {
            assert!(h.iter().all(u8::is_ascii_hexdigit));
        }
    }
});
