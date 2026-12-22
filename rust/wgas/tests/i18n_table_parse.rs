// Strenger Parser von src/i18n_table.h (build.rs erzeugt daraus die Rust-Tabelle).
#[path = "../build_rs/i18n_parse.rs"]
mod i18n_parse;
use i18n_parse::{parse_table, unescape};

const HEAD: &str = "namespace wgas {\ninline constexpr TrEntry kTrTable[] = {\n";

fn table(body: &str) -> String {
    format!("{HEAD}{body}}};\n}} // namespace wgas\n")
}

#[test]
fn accepts_well_formed_entries() {
    let t = table(
        "    { L\"B\\n\",\n      nullptr,\n      L\"b \\\"x\\\"\" },\n    // Kommentar\n\n    { L\"A\",\n      nullptr,\n      L\"a\" },\n",
    );
    let e = parse_table(&t).unwrap();
    assert_eq!(e, vec![("A".into(), "a".into()), ("B\n".into(), "b \"x\"".into())]);
}

#[test]
fn rejects_unexpected_line_inside_table() {
    // anders formatierter Eintrag wuerde sonst still uebersprungen (fehlte dann in der Rust-Tabelle)
    let t = table(
        "    { L\"A\",\n      nullptr,\n      L\"a\" },\n    {L\"ohne Leerzeichen\",\n      nullptr,\n      L\"x\" },\n",
    );
    let e = parse_table(&t).unwrap_err();
    assert!(e.contains("Zeile 6"), "{e}");
}

#[test]
fn rejects_unescaped_quote_and_missing_end() {
    let t = table("    { L\"A\",\n      nullptr,\n      L\"a\" L\"b\" },\n");
    assert!(parse_table(&t).unwrap_err().contains("unmaskiertes"));
    assert!(parse_table(&format!("{HEAD}    {{ L\"A\",\n      nullptr,\n      L\"a\" }},\n")).is_err());
    assert!(parse_table("kein Inhalt").is_err());
    assert!(unescape("a\\x41").is_err());
}

#[test]
fn rejects_duplicate_keys() {
    let t = table("    { L\"A\",\n      nullptr,\n      L\"a\" },\n    { L\"A\",\n      nullptr,\n      L\"b\" },\n");
    assert!(parse_table(&t).unwrap_err().contains("doppelt"));
}

#[test]
fn real_table_parses() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../src/i18n_table.h")).unwrap();
    assert!(parse_table(&text).unwrap().len() > 300);
}
