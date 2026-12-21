#![no_main]
// config.ini: Text in Sektionen zerlegt wie von der Profile-API ("[name]" beginnt eine Sektion, Zeilen nullgetrennt,
// Text vor der ersten Sektion zaehlt nicht). [general] liefert den Text fuer `general` und bleibt in der Namensliste
// (doppeltes [general] wird so mitgeprueft). Danach den gelesenen Stand wieder schreiben.
use libfuzzer_sys::fuzz_target;
use wgas_core::WChar;
use wgas_core::config::{SectionText, parse_config, write_config};
use wgas_core::text::wstr;
use wgas_core::types::{Config, K_MAX_RULES, K_MAX_TUNNELS};
use wgas_core::validate::str_ieq;

#[path = "common.rs"]
mod common;

fuzz_target!(|data: &[u8]| {
    let text = common::wtext(data);
    let mut names: Vec<Vec<WChar>> = Vec::new();
    let mut bodies: Vec<Vec<WChar>> = Vec::new();
    for line in text.split(|&c| c == '\n' as WChar) {
        let t: Vec<WChar> = line.iter().copied().filter(|&c| c != '\r' as WChar).collect();
        if t.len() >= 2 && t.first() == Some(&('[' as WChar)) && t.last() == Some(&(']' as WChar)) {
            names.push(t[1..t.len() - 1].to_vec());
            bodies.push(Vec::new());
        } else if let Some(b) = bodies.last_mut()
            && !t.is_empty()
        {
            b.extend(&t);
            b.push(0);
        }
    }
    for b in &mut bodies {
        b.extend([0, 0]);
    }
    let general_name: Vec<WChar> = "general".chars().map(|c| c as WChar).collect();
    let empty: Vec<WChar> = vec![0, 0];
    let general_body = names.iter().position(|n| str_ieq(n, &general_name)).map_or(&empty, |i| &bodies[i]);
    let general = SectionText { name: &general_name, body: Some(general_body), too_large: false };
    let secs: Vec<SectionText> =
        names.iter().zip(&bodies).map(|(n, b)| SectionText { name: n, body: Some(b), too_large: false }).collect();
    let mut c = Box::new(Config::zeroed());
    if parse_config(&general, &secs, false, &mut c).is_ok() {
        assert!((1..=K_MAX_TUNNELS as i32).contains(&c.tunnel_count));
        assert!((0..=K_MAX_RULES as i32).contains(&c.rule_count));
        assert!((0..c.tunnel_count).contains(&c.default_tunnel));
        for r in &c.rules[..c.rule_count as usize] {
            assert!(r.tunnel == -1 || (0..c.tunnel_count).contains(&r.tunnel));
        }
        let mut out = vec![0 as WChar; 70000];
        if write_config(&c, &mut out) {
            assert!(wstr(&out).len() + 2 < out.len());
        }
    }
    let mut small = vec![0 as WChar; data.len() % 64];
    let _ = write_config(&c, &mut small);
});
