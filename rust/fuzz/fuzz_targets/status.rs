#![no_main]
// Status-Antwort der Pipe, zweimal in dasselbe Modell (wird in der Oberflaeche wiederverwendet).
use libfuzzer_sys::fuzz_target;
use wgas_core::status::{StatusModel, parse_status};

#[path = "common.rs"]
mod common;

fuzz_target!(|data: &[u8]| {
    let text = common::wtext(data);
    let mut m = Box::new(StatusModel::zeroed());
    parse_status(&text, &mut m);
    parse_status(&text, &mut m);
});
