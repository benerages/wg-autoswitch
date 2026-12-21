#![no_main]
// config.ini: Text in Sektionen zerlegt wie von der Profile-API ("[name]" beginnt eine Sektion, Zeilen nullgetrennt);
// danach den gelesenen Stand wieder schreiben.
use libfuzzer_sys::fuzz_target;
use wgas_core::WChar;
use wgas_core::config::{SectionText, parse_config, write_config};
use wgas_core::types::Config;

#[path = "common.rs"]
mod common;

fuzz_target!(|data: &[u8]| {
    let text = common::wtext(data);
    let mut names: Vec<Vec<WChar>> = Vec::new();
    let mut bodies: Vec<Vec<WChar>> = vec![Vec::new()];
    for line in text.split(|&c| c == '\n' as WChar) {
        let t: Vec<WChar> = line.iter().copied().filter(|&c| c != '\r' as WChar).collect();
        if t.first() == Some(&('[' as WChar)) && t.last() == Some(&(']' as WChar)) && t.len() >= 2 {
            names.push(t[1..t.len() - 1].to_vec());
            bodies.push(Vec::new());
        } else if !t.is_empty() {
            let b = bodies.last_mut().unwrap();
            b.extend(&t);
            b.push(0);
        }
    }
    for b in &mut bodies {
        b.extend([0, 0]);
    }
    let general_name: Vec<WChar> = "general".chars().map(|c| c as WChar).collect();
    let general = SectionText { name: &general_name, body: Some(&bodies[0]), too_large: data.first() == Some(&1) };
    let secs: Vec<SectionText> =
        names.iter().zip(&bodies[1..]).map(|(n, b)| SectionText { name: n, body: Some(b), too_large: false }).collect();
    let mut c = Box::new(Config::zeroed());
    let _ = parse_config(&general, &secs, data.first() == Some(&2), &mut c);
    let mut out = vec![0 as WChar; 70000];
    let _ = write_config(&c, &mut out);
    let _ = write_config(&c, &mut out[..data.len() % 64]);
});
