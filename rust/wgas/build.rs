// build.rs - Version aus src/version.h (einzige Quelle) und Windows-Ressourcen (src/wgas.rc, von build.cmd mit
// rc.exe uebersetzt und ueber WGAS_RES uebergeben) in wgas.exe.
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

/// Liest src/i18n_table.h (einzige Quelle der Texte, auch fuer die C++-Oberflaeche) und schreibt die Rust-Tabelle
/// `OUT_DIR/i18n_gen.rs`: nach Schluessel sortiert (binaere Suche). Erwartetes Format je Eintrag:
/// `{ L"<schluessel>",` / `nullptr,` / `L"<englisch>" },` - alles andere bricht den Build ab.
fn generate_translations() {
    let path = Path::new("../../src/i18n_table.h");
    println!("cargo:rerun-if-changed={}", path.display());
    let text = fs::read_to_string(path).expect("src/i18n_table.h lesen");
    let body = &text[text.find("kTrTable").expect("kTrTable in src/i18n_table.h")..];
    let mut lines = body.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("//"));
    let mut entries: Vec<(String, String)> = Vec::new();
    while let Some(line) = lines.next() {
        let Some(rest) = line.strip_prefix("{ L\"") else { continue };
        let key = unescape(rest.strip_suffix("\",").unwrap_or_else(|| panic!("Schluesselzeile: {line}")));
        let de = lines.next().expect("nullptr-Zeile");
        assert_eq!(de, "nullptr,", "erwartet nullptr bei {key:?}");
        let en_line = lines.next().expect("Zeile mit der englischen Fassung");
        let en = en_line
            .strip_prefix("L\"")
            .and_then(|r| r.strip_suffix("\" },"))
            .unwrap_or_else(|| panic!("englische Zeile bei {key:?}: {en_line}"));
        entries.push((key, unescape(en)));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for w in entries.windows(2) {
        assert_ne!(w[0].0, w[1].0, "doppelter Schluessel");
    }
    let mut out = String::from("// erzeugt von build.rs aus src/i18n_table.h - nicht von Hand aendern\n");
    out.push_str(&format!("pub(crate) static TABLE: [(&str, &str); {}] = [\n", entries.len()));
    for (k, e) in &entries {
        out.push_str(&format!("    ({k:?}, {e:?}),\n"));
    }
    out.push_str("];\n");
    let dest = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR")).join("i18n_gen.rs");
    fs::write(dest, out).expect("i18n_gen.rs schreiben");
}

/// C-Escapes der Tabelle: \" \\ \n \t \r (andere kommen nicht vor und brechen den Build ab).
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            other => panic!("unbekanntes Escape {other:?} in {s:?}"),
        }
    }
    out
}

fn main() {
    let version_h = Path::new("../../src/version.h");
    println!("cargo:rerun-if-changed={}", version_h.display());
    let text = fs::read_to_string(version_h).expect("src/version.h lesen");
    let version = text
        .lines()
        .find_map(|l| l.strip_prefix("#define WGAS_VERSION_STR"))
        .map(|v| v.trim().trim_matches('"').to_string())
        .expect("WGAS_VERSION_STR in src/version.h");
    println!("cargo:rustc-env=WGAS_VERSION={version}");

    generate_translations();

    // Ressourcen: build.cmd setzt WGAS_RES (Pfad der .res) und WGAS_REQUIRE_RES=1; cargo test/clippy laufen ohne.
    println!("cargo:rerun-if-env-changed=WGAS_RES");
    println!("cargo:rerun-if-env-changed=WGAS_REQUIRE_RES");
    let windows = env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows");
    match env::var("WGAS_RES") {
        Ok(res) if windows => {
            println!("cargo:rerun-if-changed={res}");
            println!("cargo:rustc-link-arg-bins={res}");
        }
        _ if env::var("WGAS_REQUIRE_RES").as_deref() == Ok("1") => {
            panic!(r"WGAS_RES fehlt: build.cmd uebersetzt src/wgas.rc und setzt den Pfad der .res");
        }
        _ => {}
    }
    if windows {
        // Wie die C++-Programme: Manifest eingebettet (asInvoker), ASLR/NX; CET nur x64 (build.cmd via RUSTFLAGS).
        for arg in ["/MANIFEST:EMBED", "/MANIFESTUAC:level='asInvoker' uiAccess='false'", "/DYNAMICBASE", "/NXCOMPAT"] {
            println!("cargo:rustc-link-arg-bins={arg}");
        }
    }
}
