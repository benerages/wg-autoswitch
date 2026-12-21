// Uebersetzungen aus src/i18n_table.h (einzige Quelle) und printf-artige Formatierung wie in der C++-Version.
use wgas::cfmt::{Arg, cfmt};
use wgas::i18n::{Lang, set_lang, t, table_len};

const TABLE: &str = include_str!("../../../src/i18n_table.h");

#[test]
fn i18n_table_parsed_completely() {
    let entries = TABLE.matches("{ L\"").count();
    assert_eq!(table_len(), entries);
    assert!(entries > 600);
}

#[test]
fn known_keys() {
    set_lang(Lang::En);
    assert_eq!(t("LAN"), "Ethernet");
    assert_eq!(t("WLAN"), "Wi-Fi");
    // Escapes \n und \" aus der C++-Quelle
    let exported = t(
        "Tunnel exportiert: %ls\nInhalt: %d Tunnel als .conf-Dateien, verschlüsselt mit AES-256 (ZIP). Öffnen mit 7-Zip, WinRAR oder Keka – der Windows-Explorer kann solche ZIP-Archive nicht entpacken.\n",
    );
    assert!(exported.starts_with("Tunnels exported: %ls\n"), "{exported}");
    // unbekannter Schluessel: der Schluessel selbst
    assert_eq!(t("gibt es nicht"), "gibt es nicht");
    set_lang(Lang::De);
    assert_eq!(t("LAN"), "LAN");
    set_lang(Lang::En);
}

#[test]
fn cfmt_matches_c() {
    assert_eq!(cfmt("Tunnel «%ls» (%d)", &[Arg::S("wg-a"), Arg::I(-3)]), "Tunnel «wg-a» (-3)");
    assert_eq!(
        cfmt("%lu|%u|%llu", &[Arg::U(u64::from(u32::MAX)), Arg::U(7), Arg::U(u64::MAX)]),
        "4294967295|7|18446744073709551615"
    );
    assert_eq!(cfmt("%02d:%02u %04u %03u", &[Arg::I(5), Arg::U(7), Arg::U(42), Arg::U(1234)]), "05:07 0042 1234");
    assert_eq!(cfmt("0x%08lX", &[Arg::U(0xC000_0022)]), "0xC0000022");
    assert_eq!(cfmt("[%-9ls]", &[Arg::S("ab")]), "[ab       ]");
    assert_eq!(cfmt("%hs und %s", &[Arg::S("x"), Arg::S("y")]), "x und y");
    assert_eq!(cfmt("100%% fertig", &[]), "100% fertig");
    // fehlendes Argument: Platzhalter bleibt stehen (nie Absturz)
    assert_eq!(cfmt("a %ls b %d", &[Arg::S("x")]), "a x b %d");
    // unbekannte Umwandlung bleibt woertlich
    assert_eq!(cfmt("%PROGRAMDATA%", &[]), "%PROGRAMDATA%");
}

#[test]
fn cfmt_length_modifiers_like_msvc() {
    // Windows (LLP64): ohne Modifikator und mit l 32 Bit, ll 64 Bit, h 16 Bit - wie printf mit DWORD/int-Argumenten
    assert_eq!(cfmt("%lu", &[Arg::I(-1)]), "4294967295");
    assert_eq!(cfmt("%u", &[Arg::U(u64::from(u32::MAX) + 2)]), "1");
    assert_eq!(cfmt("%d", &[Arg::U(0xFFFF_FFFF)]), "-1");
    assert_eq!(cfmt("%ld", &[Arg::I(i64::from(i32::MAX) + 1)]), "-2147483648");
    assert_eq!(cfmt("%08lX", &[Arg::I(-2)]), "FFFFFFFE");
    assert_eq!(cfmt("%x", &[Arg::I(-1)]), "ffffffff");
    assert_eq!(
        cfmt("%llu|%lld|%llx", &[Arg::I(-1), Arg::U(u64::MAX), Arg::I(-1)]),
        "18446744073709551615|-1|ffffffffffffffff"
    );
    assert_eq!(cfmt("%hu|%hd", &[Arg::U(0x1_0005), Arg::I(0xFFFF)]), "5|-1");
}
