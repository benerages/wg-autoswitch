// build.rs - Version aus src/version.h (einzige Quelle) und Windows-Ressourcen (src/wgas.rc, von build.cmd mit
// rc.exe uebersetzt und ueber WGAS_RES uebergeben) in wgas.exe.
use std::env;
use std::fs;
use std::path::Path;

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
