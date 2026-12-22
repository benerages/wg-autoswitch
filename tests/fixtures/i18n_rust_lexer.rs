// Fixture fuer den Rust-Modus von tests/test_i18n.cpp (wird nicht uebersetzt):
//   test_i18n --expect-missing 9 tests/fixtures/i18n_rust_lexer.rs
// Genau die Schluessel fx.found.1 bis fx.found.9 muessen als fehlend gemeldet werden, fx.hidden.* nie,
// und "\x4CAN" ist der vorhandene Schluessel "LAN" (\x nimmt genau zwei Hexziffern).
fn lifetime<'a>(x: &'a str) -> &'static str { t("fx.found.1") }
const C1: char = '\''; fn c1() { t("fx.found.2") }
const C2: char = '"'; fn c2() { t("fx.found.3") }
const R1: &str = r"a\"; fn r1() { t("fx.found.4") }
const R2: &str = r#"x "t("fx.hidden.raw")" y"#; fn r2() { t("fx.found.5") }
const B1: &[u8] = br"\"; const B2: &[u8] = b"\"t(\"fx.hidden.bytes\")"; fn b1() { t("fx.found.6") }
const M: &str = "erste Zeile
zweite Zeile"; fn m() { t("fx.found.7") }
/* aussen /* innen */ t("fx.hidden.nested") */ fn n() { t("fx.found.8") }
const B3: u8 = b'"'; const E: char = '\u{1F680}'; fn b3() { t("fx.found.9") }
fn h() { t("\x4CAN") }
