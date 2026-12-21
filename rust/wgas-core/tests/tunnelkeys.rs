// Schluessel im Tunnel-Editor verbergen (bis 1.9 HideTunnelKeys/RestoreTunnelKeys; Faelle aus test_parsers.cpp).
use wgas_core::WChar;
use wgas_core::ffi::*;
use wgas_core::text::{w, wstr};
use wgas_core::tunnelkeys::*;

#[cfg(windows)]
fn s(buf: &[WChar]) -> String {
    char::decode_utf16(wstr(buf).iter().copied()).map(|r| r.unwrap_or('\u{fffd}')).collect()
}

#[cfg(not(windows))]
fn s(buf: &[WChar]) -> String {
    wstr(buf).iter().map(|&c| char::from_u32(c).unwrap_or('\u{fffd}')).collect()
}

fn hide(text: &str, k: &mut HiddenKeys) -> String {
    let t = w(text);
    let need = hide_tunnel_keys(&t, k, &mut []);
    let mut out = vec![0 as WChar; need];
    assert_eq!(hide_tunnel_keys(&t, k, &mut out), need);
    assert_eq!(wstr(&out).len() + 1, need);
    s(&out)
}

fn restore(text: &str, k: &HiddenKeys) -> (String, bool) {
    let t = w(text);
    let mut unknown = false;
    let need = restore_tunnel_keys(&t, k, &mut [], &mut unknown);
    let mut out = vec![0 as WChar; need];
    assert_eq!(restore_tunnel_keys(&t, k, &mut out, &mut unknown), need);
    (s(&out), unknown)
}

const CONF: &str = "[Interface]\r\n\
privatekey=PRIVPRIVPRIVPRIVPRIVPRIVPRIVPRIVPRIVPRIVPRI=  # Kommentar\r\n\
Address = 10.0.0.2/32\r\n\
\r\n\
[Peer]\r\n\
PresharedKey = PSKAPSKAPSKAPSKAPSKAPSKAPSKAPSKAPSKAPSKAPSK=\r\n\
PublicKey = PUBAPUBAPUBAPUBAPUBAPUBAPUBAPUBAPUBAPUBAPUB=\r\n\
[Peer]\r\n\
PublicKey = PUBBPUBBPUBBPUBBPUBBPUBBPUBBPUBBPUBBPUBBPUB=\r\n\
PresharedKey = PSKBPSKBPSKBPSKBPSKBPSKBPSKBPSKBPSKBPSKBPSK=\r\n\
[Peer]\r\n\
PresharedKey = PSKCPSKCPSKCPSKCPSKCPSKCPSKCPSKCPSKCPSKCPSK=\r\n";

#[test]
fn hide_and_restore_roundtrip() {
    let mut k = HiddenKeys::zeroed();
    let shown = hide(CONF, &mut k);
    assert!(!shown.contains("PRIVPRIV") && !shown.contains("PSKAPSKA") && !shown.contains("PSKBPSKB"));
    assert!(shown.contains("PSKCPSKC")); // Peer ohne PublicKey: nicht verborgen
    assert!(shown.contains("privatekey=(hidden)  # Kommentar\r\n"));
    assert!(shown.contains("PublicKey = PUBAPUBA"));
    assert_eq!(k.n_peers, 3);
    let (back, unknown) = restore(&shown, &k);
    assert!(!unknown);
    assert_eq!(back, CONF);
}

#[test]
fn psks_follow_their_public_key() {
    let mut k = HiddenKeys::zeroed();
    hide(CONF, &mut k);
    let swapped = "[Interface]\nPrivateKey = (hidden)\n\
[Peer]\nPublicKey = PUBBPUBBPUBBPUBBPUBBPUBBPUBBPUBBPUBBPUBBPUB=\nPresharedKey = (hidden)\n\
[Peer]\nPresharedKey = (hidden)\nPublicKey = PUBAPUBAPUBAPUBAPUBAPUBAPUBAPUBAPUBAPUBAPUB=\n";
    let (back, unknown) = restore(swapped, &k);
    assert!(!unknown);
    let (b, a) = (back.find("PSKBPSKB").unwrap(), back.find("PSKAPSKA").unwrap());
    assert!(b < a && back.contains("PrivateKey = PRIVPRIV"));
}

#[test]
fn many_short_keys_are_not_truncated() {
    let text = format!("[Interface]\n{}", "PrivateKey = a\n".repeat(100));
    let mut k = HiddenKeys::zeroed();
    let shown = hide(&text, &mut k);
    assert_eq!(shown.len(), "[Interface]\n".len() + 100 * "PrivateKey = (hidden)\n".len());
}

#[test]
fn hidden_psk_without_peer_sets_unknown() {
    let mut k = HiddenKeys::zeroed();
    hide(CONF, &mut k);
    // PSK ohne PublicKey im selben Peer, PSK ausserhalb eines Peers, geaenderter PublicKey, (hidden) bei anderem Schluessel
    for t in [
        "[Peer]\nPresharedKey = (hidden)\n",
        "PresharedKey = (hidden)\n",
        "[Interface]\nPresharedKey = (hidden)\n",
        "[Peer]\nPublicKey = OTHER=\nPresharedKey = (hidden)\n",
        "[Peer]\nPublicKey = (hidden)\n",
    ] {
        let (back, unknown) = restore(t, &k);
        assert!(unknown, "{t}");
        assert_eq!(back, t, "{t}"); // Text bleibt, wie er ist
    }
    // ohne gemerkten Schluessel
    let (_, unknown) = restore("[Interface]\nPrivateKey = (hidden)\n", &HiddenKeys::zeroed());
    assert!(unknown);
    // neuer Schluessel eingetragen: bleibt
    let (back, unknown) = restore("[Interface]\nPrivateKey = NEWKEY=\n", &k);
    assert!(!unknown && back == "[Interface]\nPrivateKey = NEWKEY=\n");
}

#[test]
fn line_edge_cases() {
    let mut k = HiddenKeys::zeroed();
    // ohne Zeilenende, Tabs, Grossschreibung des Abschnitts, zu langer Wert (64 Zeichen: bleibt sichtbar)
    let long = "L".repeat(64);
    let text =
        format!("[INTERFACE]\n\tPrivateKey\t=\tabc\t\n[Peer]\nPublicKey = P\nPresharedKey = {long}\nPrivateKey = x");
    let shown = hide(&text, &mut k);
    assert!(shown.contains("\tPrivateKey\t=\t(hidden)\t\n"));
    assert!(shown.contains(&long));
    assert!(shown.ends_with("PrivateKey = x")); // PrivateKey im [Peer]: nicht verborgen
    assert_eq!(restore(&shown, &k).0, text);
    // leerer Text, nur Zeilenenden, Zeilen ohne '='
    assert_eq!(hide("", &mut k), "");
    assert_eq!(hide("\n\n", &mut k), "\n\n");
    assert_eq!(hide("[Interface]\nPrivateKey\n", &mut k), "[Interface]\nPrivateKey\n");
    // mehr als 32 Peers: Peers ab 33 werden nicht gemerkt, ohne Panic
    let many = "[Peer]\nPublicKey = P\nPresharedKey = S\n".repeat(40);
    let shown = hide(&many, &mut k);
    assert_eq!(k.n_peers, 32);
    assert_eq!(shown.matches("(hidden)").count(), 32);
    let (back, unknown) = restore(&shown, &k);
    assert!(!unknown && back == many);
}

#[test]
fn ffi_length_query_and_fill() {
    let mut text = w("[Interface]\nPrivateKey = abc\n");
    text.push(0);
    let mut k = HiddenKeys::zeroed();
    let mut unknown = true;
    unsafe {
        let need = wgas_hide_tunnel_keys(text.as_ptr(), text.len() - 1, &mut k, core::ptr::null_mut(), 0);
        assert_eq!(need, "[Interface]\nPrivateKey = (hidden)\n".len() + 1);
        let mut out = vec![0 as WChar; need];
        assert_eq!(wgas_hide_tunnel_keys(text.as_ptr(), text.len() - 1, &mut k, out.as_mut_ptr(), need), need);
        // zu kleiner Puffer: abgeschnitten und nullterminiert, Rueckgabe bleibt die volle Laenge
        let mut small = vec![1 as WChar; 5];
        assert_eq!(wgas_hide_tunnel_keys(text.as_ptr(), text.len() - 1, &mut k, small.as_mut_ptr(), 5), need);
        assert_eq!(small[4], 0);
        let back_need = wgas_restore_tunnel_keys(out.as_ptr(), need - 1, &k, core::ptr::null_mut(), 0, &mut unknown);
        let mut back = vec![0 as WChar; back_need];
        wgas_restore_tunnel_keys(out.as_ptr(), need - 1, &k, back.as_mut_ptr(), back_need, &mut unknown);
        assert!(!unknown);
        assert_eq!(wstr(&back), &text[..text.len() - 1]);
        assert_eq!(wgas_hide_tunnel_keys(text.as_ptr(), 3, core::ptr::null_mut(), core::ptr::null_mut(), 0), 0);
    }
}
