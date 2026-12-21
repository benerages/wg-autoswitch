// Pruefung einer WireGuard-Tunneldatei vor dem Import (wie CheckTunnelConf in src/wgas.cpp).
use wgas::tunnelconf::{Issue, check};

const OK: &[u8] = b"[Interface]\r\nPrivateKey = a\r\nAddress = 10.0.0.2/32\r\n\r\n[Peer]\r\nPublicKey = b\r\n";

#[test]
fn accepts_complete_config() {
    assert_eq!(check(OK), Ok(()));
    // UTF-8-BOM, Kommentare, Gross/klein, Leerraum, LF
    assert_eq!(check(b"\xEF\xBB\xBF# x\n[INTERFACE] \nprivatekey=a # k\n[peer]\n\tPUBLICKEY = b\n"), Ok(()));
    // unbekannte Sektion zaehlt nicht, Endpoint optional, mehrere Peers mit Schluessel
    assert_eq!(check(b"[Interface]\nPrivateKey=a\n[Foo]\nx=1\n[Peer]\nPublicKey=b\n[Peer]\nPublicKey=c\n"), Ok(()));
}

#[test]
fn reports_first_missing_part_like_1_10() {
    assert_eq!(check(b"[Peer]\nPublicKey = b\n"), Err(Issue::Missing("[Interface]")));
    assert_eq!(check(b"[Interface]\nAddress = x\n[Peer]\nPublicKey = b\n"), Err(Issue::Missing("PrivateKey")));
    assert_eq!(check(b"[Interface]\nPrivateKey = a\n"), Err(Issue::Missing("[Peer]")));
    assert_eq!(
        check(b"[Interface]\nPrivateKey = a\n[Peer]\nPublicKey = b\n[Peer]\nEndpoint = x\n"),
        Err(Issue::Missing("PublicKey"))
    );
    // leerer Wert und auskommentierter Schluessel zaehlen nicht
    assert_eq!(check(b"[Interface]\nPrivateKey =   \n[Peer]\nPublicKey = b\n"), Err(Issue::Missing("PrivateKey")));
    assert_eq!(check(b"[Interface]\n# PrivateKey = a\n[Peer]\nPublicKey = b\n"), Err(Issue::Missing("PrivateKey")));
    // PrivateKey im Peer zaehlt nicht fuer das Interface
    assert_eq!(check(b"[Interface]\n[Peer]\nPrivateKey = a\nPublicKey = b\n"), Err(Issue::Missing("PrivateKey")));
    assert_eq!(check(b""), Err(Issue::Missing("[Interface]")));
}

#[test]
fn rejects_utf16_and_two_interfaces() {
    assert_eq!(check(b"\xFF\xFE[\0I\0"), Err(Issue::Utf16));
    assert_eq!(
        check(b"[Interface]\nPrivateKey = a\n[Interface]\nPrivateKey = b\n[Peer]\nPublicKey = c\n"),
        Err(Issue::TwoInterfaces)
    );
    // mehrere Interfaces haben Vorrang vor fehlenden Teilen
    assert_eq!(check(b"[Interface]\n[Interface]\n"), Err(Issue::TwoInterfaces));
}
