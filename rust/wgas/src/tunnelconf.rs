//! Pruefung einer Tunneldatei (wg-quick/OPNsense) vor dem Import (`CheckTunnelConf` in src/wgas.cpp).
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

/// Grund, warum eine Datei keine vollstaendige WireGuard-Konfiguration ist.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Issue {
    /// UTF-16 (BOM FF FE): bitte als UTF-8 oder ANSI speichern
    Utf16,
    /// mehr als eine [Interface]-Sektion
    TwoInterfaces,
    /// erster fehlender Teil: "[Interface]", "PrivateKey", "[Peer]" oder "PublicKey"
    Missing(&'static str),
}

fn trim(mut s: &[u8]) -> &[u8] {
    while let [b' ' | b'\t' | b'\r', rest @ ..] = s {
        s = rest;
    }
    while let [rest @ .., b' ' | b'\t' | b'\r'] = s {
        s = rest;
    }
    s
}

/// Zeilenweise: Kommentare (#) zaehlen nicht, genau eine [Interface] mit PrivateKey, mindestens ein [Peer], jeder
/// mit PublicKey; leere Werte zaehlen nicht. Endpoint ist optional.
pub fn check(buf: &[u8]) -> Result<(), Issue> {
    if buf.starts_with(&[0xFF, 0xFE]) {
        return Err(Issue::Utf16);
    }
    let body = buf.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(buf);
    #[derive(PartialEq)]
    enum Sec {
        None,
        Interface,
        Peer,
        Other,
    }
    let mut section = Sec::None;
    let (mut interfaces, mut peers, mut peers_with_key) = (0u32, 0u32, 0u32);
    let (mut private_key, mut peer_key) = (false, false);
    for raw in body.split(|&c| c == b'\n') {
        let line = trim(raw.split(|&c| c == b'#').next().unwrap_or(&[]));
        if line.is_empty() {
            continue;
        }
        if line.first() == Some(&b'[') {
            if section == Sec::Peer && peer_key {
                peers_with_key = peers_with_key.saturating_add(1);
            }
            peer_key = false;
            if line.eq_ignore_ascii_case(b"[interface]") {
                section = Sec::Interface;
                interfaces = interfaces.saturating_add(1);
            } else if line.eq_ignore_ascii_case(b"[peer]") {
                section = Sec::Peer;
                peers = peers.saturating_add(1);
            } else {
                section = Sec::Other;
            }
            continue;
        }
        let Some(eq) = line.iter().position(|&c| c == b'=') else { continue };
        let key = trim(line.get(..eq).unwrap_or(&[]));
        let value = trim(line.get(eq.saturating_add(1)..).unwrap_or(&[]));
        if value.is_empty() {
            continue; // leerer Wert zaehlt nicht
        }
        if section == Sec::Interface && key.eq_ignore_ascii_case(b"privatekey") {
            private_key = true;
        }
        if section == Sec::Peer && key.eq_ignore_ascii_case(b"publickey") {
            peer_key = true;
        }
    }
    if section == Sec::Peer && peer_key {
        peers_with_key = peers_with_key.saturating_add(1);
    }
    if interfaces > 1 {
        return Err(Issue::TwoInterfaces);
    }
    if interfaces == 0 {
        Err(Issue::Missing("[Interface]"))
    } else if !private_key {
        Err(Issue::Missing("PrivateKey"))
    } else if peers == 0 {
        Err(Issue::Missing("[Peer]"))
    } else if peers_with_key < peers {
        Err(Issue::Missing("PublicKey"))
    } else {
        Ok(())
    }
}
