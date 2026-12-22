#![no_main]
// Anfrage an die Pipe des Dienstes (rohe Bytes wie empfangen): parse_request ist total (nie ein Panic), zu lange
// Nachrichten werden abgelehnt, und das Ergebnis haengt nur vom Text bis zum ersten Nullzeichen ab.
use libfuzzer_sys::fuzz_target;
use wgas::pipe::request::{MAX_REQUEST_BYTES, parse_request};

fuzz_target!(|data: &[u8]| {
    let r = parse_request(data);
    assert_eq!(r.is_none(), data.len() > MAX_REQUEST_BYTES);
    if let Some(k) = r {
        let mut longer = data.to_vec();
        if longer.len() % 2 == 1 {
            longer.pop();
        }
        if longer.len() + 2 <= MAX_REQUEST_BYTES {
            longer.extend([0, 0]);
            assert_eq!(parse_request(&longer), Some(k));
        }
    }
});
