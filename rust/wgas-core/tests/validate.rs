// Uebernommen aus tests/test_decide.cpp ("ParseMac", "Namen und Zahlen", "Versionen") plus Sonderfaelle.
use wgas_core::WChar;
use wgas_core::text::w;
use wgas_core::validate::*;

const HOME_MAC: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
const OFFICE_MAC: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];

#[test]
fn parse_mac_accepts_colon_and_dash() {
    assert_eq!(parse_mac(&w("00:11:22:33:44:55")), Some(HOME_MAC));
    assert_eq!(parse_mac(&w("AA-BB-CC-DD-EE-FF")), Some(OFFICE_MAC));
}

#[test]
fn parse_mac_rejects_bad_input() {
    assert_eq!(parse_mac(&w("00:11:22:33:44")), None);
    assert_eq!(parse_mac(&w("00:11:22:33:44:55:66")), None);
    assert_eq!(parse_mac(&w("00:11:22:33:44:5g")), None);
    assert_eq!(parse_mac(&w("")), None);
    assert_eq!(parse_mac(&w("0")), None);
}

#[test]
fn mac_helpers() {
    assert!(mac_eq(&HOME_MAC, &HOME_MAC) && !mac_eq(&HOME_MAC, &OFFICE_MAC));
    assert!(mac_is_zero(&[0; 6]) && !mac_is_zero(&HOME_MAC));
}

#[test]
fn tunnel_names() {
    for ok in ["wg-home", "a_b=c+d.e-f", "com10", "console", "12345678901234567890123456789012"] {
        assert!(is_valid_tunnel_name(&w(ok)), "{ok}");
    }
    for bad in [
        "",
        "none",
        "NONE",
        "mit leerzeichen",
        "..\\x",
        ".",
        "..",
        "wg-home.",
        "CON",
        "nul",
        "Aux.1",
        "COM1",
        "lpt9.conf",
        "123456789012345678901234567890123",
    ] {
        assert!(!is_valid_tunnel_name(&w(bad)), "{bad}");
    }
}

#[test]
fn tunnel_name_with_lone_surrogate_is_invalid() {
    let mut name = w("wg");
    name.push(0xD800 as WChar);
    assert!(!is_valid_tunnel_name(&name));
}

#[test]
fn text_stops_at_terminator() {
    let mut name = w("wg-home");
    name.push(0);
    name.extend(w(" x"));
    assert!(is_valid_tunnel_name(&name));
}

#[test]
fn contains_and_compare_ascii_case_insensitive() {
    assert!(contains_i(&w("WireGuard Tunnel"), &w("wireguard")));
    assert!(!contains_i(&w("Intel Ethernet"), &w("wireguard")));
    assert!(contains_i(&w("abc"), &w("")));
    assert!(str_ieq(&w("Home.LAN"), &w("home.lan")));
    assert!(!str_ieq(&w("home"), &w("home.lan")));
    assert!(starts_with_i(&w("network.Office"), &w("NETWORK.")));
    // nur A-Z werden angeglichen, nicht z. B. Umlaute
    assert!(!str_ieq(&w("Ä"), &w("ä")));
}

#[test]
fn ssid_compare_keeps_non_bmp() {
    // Emoji (Surrogatpaar) und einzelnes Surrogat bleiben Einheit fuer Einheit erhalten.
    let a = w("Cafe☕🍰");
    let mut b = a.clone();
    assert!(str_eq(&a, &b));
    let n = b.len();
    b[n - 1] = 0xDC00 as WChar;
    assert!(!str_eq(&a, &b));
}

#[test]
fn rule_names_and_dns_suffix() {
    assert!(is_valid_rule_name(&w("home-lan_1.x")));
    assert!(!is_valid_rule_name(&w("")) && !is_valid_rule_name(&w("a b")) && !is_valid_rule_name(&w("a=b")));
    let max_rule: String = "r".repeat(47);
    assert!(is_valid_rule_name(&w(&max_rule)));
    assert!(!is_valid_rule_name(&w(&(max_rule + "r"))));
    assert!(is_valid_dns_suffix(&w("home.lan")) && !is_valid_dns_suffix(&w("home lan")));
    let max_dns: String = "d".repeat(255);
    assert!(is_valid_dns_suffix(&w(&max_dns)));
    assert!(!is_valid_dns_suffix(&w(&(max_dns + "d"))));
}

#[test]
fn numbers() {
    assert_eq!(parse_uint(&w("2500")), Some(2500));
    assert_eq!(parse_uint(&w("25x")), None);
    assert_eq!(parse_uint(&w("")), None);
    assert_eq!(parse_uint(&w("1234567890")), None);
    assert_eq!(parse_uint(&w("123456789")), Some(123_456_789));
}

#[test]
fn seconds() {
    assert_eq!(parse_seconds(&w("2,5")), Some(2500));
    assert_eq!(parse_seconds(&w("2.5")), Some(2500));
    assert_eq!(parse_seconds(&w(" 0,5 ")), Some(500));
    assert_eq!(parse_seconds(&w("10")), Some(10000));
    assert_eq!(parse_seconds(&w("1.025")), Some(1025));
    assert_eq!(parse_seconds(&w("1.0005")), None);
    assert_eq!(parse_seconds(&w("")), None);
    assert_eq!(parse_seconds(&w(".")), None);
    assert_eq!(parse_seconds(&w("101")), None);
    assert_eq!(parse_seconds(&w("100")), Some(100_000));
    assert_eq!(parse_seconds(&w(",5")), Some(500));
}

#[test]
fn versions() {
    let a = parse_version(&w("v1.3.0")).unwrap();
    assert_eq!(a, [1, 3, 0]);
    let b = parse_version(&w("1.10.2")).unwrap();
    assert_eq!(b[1], 10);
    assert!(compare_version(&b, &a) > 0);
    assert_eq!(compare_version(&a, &a), 0);
    assert!(compare_version(&a, &b) < 0);
    for bad in ["1.3", "1.3.0-beta", "v1..0", "123456.0.0", ""] {
        assert_eq!(parse_version(&w(bad)), None, "{bad}");
    }
    assert_eq!(parse_version(&w("V99999.0.1")), Some([99999, 0, 1]));
}

#[test]
fn reserved_dos_names() {
    for r in ["con", "PRN", "Aux", "nul.txt", "COM1", "lpt9"] {
        assert!(is_reserved_dos_name(&w(r)), "{r}");
    }
    for n in ["com10", "console", "lpt0", "co", "", ".con", "cOm5x", "lpt1.."] {
        let want = n == "lpt1..";
        assert_eq!(is_reserved_dos_name(&w(n)), want, "{n}");
    }
    // Sehr lange Eingabe ohne Punkt: kein Geraetename, ohne Kopie oder Allokation
    assert!(!is_reserved_dos_name(&vec![w("a")[0]; 1 << 20]));
    assert!(is_reserved_dos_name(&w("CoM5.conf.dpapi")));
}
