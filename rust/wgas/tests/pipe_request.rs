// Anfragen ueber die Pipe (wie PipeStartRead/PipeOnEvent/HandleRequest mit NextField in src/wgas.cpp).
use wgas::pipe::request::{MAX_REQUEST_BYTES, ReqKind, parse_request};

fn bytes(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

#[test]
fn request_limits() {
    // 511 Zeichen passen (Puffer 512 mit Nullzeichen), 512 nicht: die Verbindung wird ohne Antwort getrennt
    assert_eq!(MAX_REQUEST_BYTES, 1022);
    let long = format!("connect\t{}", "a".repeat(511 - 8));
    assert_eq!(parse_request(&bytes(&long)), Some(ReqKind::Connect("a".repeat(503))));
    assert_eq!(parse_request(&bytes(&format!("{long}a"))), None);
    // eingebettetes Nullzeichen beendet die Anfrage
    assert_eq!(parse_request(&bytes("status\0connect\twg")), Some(ReqKind::Status));
    // ungerade Bytezahl: das letzte Byte zaehlt nicht
    let mut b = bytes("auto");
    b.push(b'x');
    assert_eq!(parse_request(&b), Some(ReqKind::Auto));
    // Werte roh an die Ablaufsteuerung (die prueft 0..1440 und unbekannte Tunnel)
    assert_eq!(parse_request(&bytes("pause\t1441")), Some(ReqKind::Pause("1441".into())));
    assert_eq!(parse_request(&bytes("connect\t")), Some(ReqKind::Connect(String::new())));
    assert_eq!(parse_request(&bytes("connect")), Some(ReqKind::Connect(String::new())));
    assert_eq!(parse_request(&[]), Some(ReqKind::Unknown));
}

#[test]
fn request_fields_like_next_field() {
    assert_eq!(parse_request(&bytes("status")), Some(ReqKind::Status));
    assert_eq!(parse_request(&bytes("STATUS")), Some(ReqKind::Unknown), "Befehle ohne Gross/klein-Toleranz");
    assert_eq!(parse_request(&bytes("disconnect\textra\tmore")), Some(ReqKind::Disconnect));
    assert_eq!(parse_request(&bytes("resume")), Some(ReqKind::Resume));
    assert_eq!(parse_request(&bytes("portal\tstart")), Some(ReqKind::PortalStart(String::new())));
    assert_eq!(
        parse_request(&bytes("portal\tstart\tC:\\B\\chrome.exe\tx")),
        Some(ReqKind::PortalStart("C:\\B\\chrome.exe".into()))
    );
    assert_eq!(parse_request(&bytes("portal\tstop")), Some(ReqKind::PortalStop));
    assert_eq!(parse_request(&bytes("portal\tfoo")), Some(ReqKind::Unknown));
    assert_eq!(parse_request(&bytes("portal")), Some(ReqKind::Unknown));
    assert_eq!(parse_request(&bytes("connect\twg-home\tx")), Some(ReqKind::Connect("wg-home".into())));
    // ungepaarte Surrogates bleiben erhalten (verlustbehaftet nur fuer die Anzeige)
    let mut b = bytes("connect\t");
    b.extend([0x00, 0xD8]);
    assert!(matches!(parse_request(&b), Some(ReqKind::Connect(_))));
}
