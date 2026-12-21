#![no_main]
// Tunnel-Editor: Schluessel verbergen und wieder einsetzen. Der verborgene Text enthaelt keinen PrivateKey mehr, den
// ein zweites Verbergen noch finden koennte; Laengen und Nullzeichen stimmen.
use libfuzzer_sys::fuzz_target;
use wgas_core::WChar;
use wgas_core::tunnelkeys::{HiddenKeys, K_HIDDEN_MAX_PEERS, hide_tunnel_keys, restore_tunnel_keys};

#[path = "common.rs"]
mod common;

fuzz_target!(|data: &[u8]| {
    let text = common::wtext(data);
    let mut k = Box::new(HiddenKeys::zeroed());
    let need = hide_tunnel_keys(&text, &mut k, &mut []);
    let mut shown = vec![0 as WChar; need];
    assert_eq!(hide_tunnel_keys(&text, &mut k, &mut shown), need);
    assert_eq!(shown.last(), Some(&0));
    assert!((0..=K_HIDDEN_MAX_PEERS as i32).contains(&k.n_peers));
    let mut k2 = Box::new(HiddenKeys::zeroed());
    let _ = hide_tunnel_keys(&shown, &mut k2, &mut []);
    assert_eq!(k2.priv_key[0], 0, "PrivateKey im verborgenen Text");
    let mut unknown = false;
    let need2 = restore_tunnel_keys(&shown, &k, &mut [], &mut unknown);
    let mut back = vec![0 as WChar; need2];
    assert_eq!(restore_tunnel_keys(&shown, &k, &mut back, &mut unknown), need2);
    assert_eq!(back.last(), Some(&0));
    // zu kleine Puffer: nie ueber das Ende schreiben
    let mut small = vec![0 as WChar; data.len() % 16];
    let _ = hide_tunnel_keys(&text, &mut k, &mut small);
});
