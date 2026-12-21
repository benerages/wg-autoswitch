#![no_main]
// Entschluesselter Sicherungscontainer: jeder gefundene Eintrag liegt ganz in der Eingabe.
use libfuzzer_sys::fuzz_target;
use wgas_core::backup::{BackupEntryC, K_BACKUP_MAX_ENTRIES, backup_parse};

fuzz_target!(|data: &[u8]| {
    let mut out = vec![BackupEntryC::ZERO; K_BACKUP_MAX_ENTRIES];
    if let Some(n) = backup_parse(data, &mut out) {
        for e in &out[..n] {
            let end = e.offset as usize + e.len as usize;
            assert!(e.len > 0 && end <= data.len());
        }
    }
});
