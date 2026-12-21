#![no_main]
// Status-Antwort der Pipe, zweimal in dasselbe Modell (wird in der Oberflaeche wiederverwendet): Anzahlen innerhalb
// der Felder, Texte nullterminiert.
use libfuzzer_sys::fuzz_target;
use wgas_core::WChar;
use wgas_core::status::{K_MAX_KNOWN, StatusModel, parse_status};
use wgas_core::types::{K_MAX_IFS, K_MAX_RULES, K_MAX_TUNNELS};

#[path = "common.rs"]
mod common;

fn terminated(b: &[WChar]) -> bool {
    b.contains(&0)
}

fuzz_target!(|data: &[u8]| {
    let text = common::wtext(data);
    let mut m = Box::new(StatusModel::zeroed());
    for _ in 0..2 {
        parse_status(&text, &mut m);
        assert!((0..=K_MAX_IFS as i32).contains(&m.n_if));
        assert!((0..=K_MAX_KNOWN as i32).contains(&m.n_tun));
        assert!((0..=K_MAX_RULES as i32).contains(&m.cfg.rule_count));
        assert!((0..=K_MAX_TUNNELS as i32).contains(&m.cfg.tunnel_count));
        for b in [&m.mode[..], &m.manual_tunnel, &m.cfg_err, &m.target, &m.why, &m.svc_version, &m.health_tunnel] {
            assert!(terminated(b));
        }
        for i in &m.ifs[..m.n_if as usize] {
            assert!(terminated(&i.ssid) && terminated(&i.alias) && terminated(&i.dns_suffix));
        }
    }
});
