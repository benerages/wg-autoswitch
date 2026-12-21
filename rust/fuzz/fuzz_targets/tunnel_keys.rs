#![no_main]
// Tunnel-Editor: Schluessel verbergen und wieder einsetzen; der verborgene Text enthaelt den PrivateKey nicht mehr.
use libfuzzer_sys::fuzz_target;
use wgas_core::WChar;
use wgas_core::tunnelkeys::{HiddenKeys, hide_tunnel_keys, restore_tunnel_keys};

#[path = "common.rs"]
mod common;

fuzz_target!(|data: &[u8]| {
    let text = common::wtext(data);
    let mut k = Box::new(HiddenKeys::zeroed());
    let need = hide_tunnel_keys(&text, &mut k, &mut []);
    let mut shown = vec![0 as WChar; need];
    assert_eq!(hide_tunnel_keys(&text, &mut k, &mut shown), need);
    let mut unknown = false;
    let need2 = restore_tunnel_keys(&shown, &k, &mut [], &mut unknown);
    let mut back = vec![0 as WChar; need2];
    assert_eq!(restore_tunnel_keys(&shown, &k, &mut back, &mut unknown), need2);
    // zu kleine Puffer: nie ueber das Ende schreiben
    let mut small = vec![0 as WChar; data.len() % 16];
    let _ = hide_tunnel_keys(&text, &mut k, &mut small);
});
