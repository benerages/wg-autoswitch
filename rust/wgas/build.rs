// build.rs - Version aus src/version.h (einzige Quelle) und Windows-Ressourcen (src/wgas.rc, von build.cmd mit
// rc.exe uebersetzt und ueber WGAS_RES uebergeben) in wgas.exe.
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[path = "build_rs/i18n_parse.rs"]
mod i18n_parse;
#[path = "build_rs/keys.rs"]
mod keys;
#[path = "build_rs/res.rs"]
mod res;

/// Liest src/i18n_table.h (einzige Quelle der Texte, auch fuer die C++-Oberflaeche) und schreibt die Rust-Tabelle
/// `OUT_DIR/i18n_gen.rs`: nach Schluessel sortiert (binaere Suche). Format und Pruefungen: build_rs/i18n_parse.rs.
fn generate_translations() {
    let path = Path::new("../../src/i18n_table.h");
    println!("cargo:rerun-if-changed={}", path.display());
    println!("cargo:rerun-if-changed=build_rs/i18n_parse.rs");
    let text = fs::read_to_string(path).expect("src/i18n_table.h lesen");
    let entries = i18n_parse::parse_table(&text).unwrap_or_else(|e| panic!("src/i18n_table.h: {e}"));
    let mut out = String::from("// erzeugt von build.rs aus src/i18n_table.h - nicht von Hand aendern\n");
    out.push_str(&format!("pub(crate) static TABLE: [(&str, &str); {}] = [\n", entries.len()));
    for (k, e) in &entries {
        out.push_str(&format!("    ({k:?}, {e:?}),\n"));
    }
    out.push_str("];\n");
    let dest = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR")).join("i18n_gen.rs");
    fs::write(dest, out).expect("i18n_gen.rs schreiben");
}

/// Release-Schluessel aus src/release_key.h (einzige Quelle). Nur fuer den CI-Test des In-App-Updates: mit
/// WGAS_TEST_KEY_DIR ersetzt release_key_test.h (Wegwerfschluessel) sie, wie bei der C++-Version (build.cmd). Solche
/// Programme werden nie ausgeliefert.
fn generate_keys() {
    println!("cargo:rerun-if-env-changed=WGAS_TEST_KEY_DIR");
    println!("cargo:rerun-if-changed=build_rs/keys.rs");
    let path = match env::var_os("WGAS_TEST_KEY_DIR").filter(|d| !d.is_empty()) {
        Some(dir) => {
            assert!(Path::new(&dir).is_absolute(), "WGAS_TEST_KEY_DIR: voller Pfad noetig");
            println!("cargo:warning=Testbuild mit Wegwerf-Release-Schluessel aus {}", dir.display());
            Path::new(&dir).join("release_key_test.h")
        }
        None => PathBuf::from("../../src/release_key.h"),
    };
    println!("cargo:rerun-if-changed={}", path.display());
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let keys = keys::parse_keys(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let out = format!(
        "/// Oeffentliche Release-Schluessel (X||Y), erzeugt von build.rs.\npub static RELEASE_KEYS: [[u8; 64]; {}] = {keys:?};\n",
        keys.len()
    );
    let dest = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR")).join("keys_gen.rs");
    fs::write(dest, out).expect("keys_gen.rs schreiben");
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
    generate_keys();

    // Ressourcen: build.cmd setzt WGAS_RES (Pfad der .res) und WGAS_REQUIRE_RES=1; cargo test/clippy laufen ohne.
    println!("cargo:rerun-if-env-changed=WGAS_RES");
    println!("cargo:rerun-if-env-changed=WGAS_REQUIRE_RES");
    println!("cargo:rerun-if-changed=build_rs/res.rs");
    let windows = env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows");
    let res_env = env::var("WGAS_RES").ok();
    let require = env::var("WGAS_REQUIRE_RES").as_deref() == Ok("1");
    let res =
        res::res_to_link(res_env.as_deref(), require, |p| Path::new(p).is_file()).unwrap_or_else(|e| panic!("{e}"));
    if let (Some(res), true) = (res, windows) {
        println!("cargo:rerun-if-changed={res}");
        println!("cargo:rustc-link-arg-bins={res}");
    }
    if windows {
        // Wie die C++-Programme: Manifest eingebettet (asInvoker), ASLR/NX; CET nur x64 (build.cmd via RUSTFLAGS).
        for arg in ["/MANIFEST:EMBED", "/MANIFESTUAC:level='asInvoker' uiAccess='false'", "/DYNAMICBASE", "/NXCOMPAT"] {
            println!("cargo:rustc-link-arg-bins={arg}");
        }
    }
}
