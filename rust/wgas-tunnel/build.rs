// build.rs - Ressourcen (src/tunnel.rc, von build.cmd uebersetzt, WGAS_TUNNEL_RES) und Linkeroptionen wie bei wgas.exe.
use std::env;
use std::path::Path;

#[path = "../wgas/build_rs/res.rs"]
mod res;

fn main() {
    println!("cargo:rerun-if-env-changed=WGAS_TUNNEL_RES");
    println!("cargo:rerun-if-env-changed=WGAS_REQUIRE_RES");
    println!("cargo:rerun-if-changed=../wgas/build_rs/res.rs");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let file = env::var("WGAS_TUNNEL_RES").ok();
    let require = env::var("WGAS_REQUIRE_RES").as_deref() == Ok("1");
    let res = res::res_to_link(file.as_deref(), require, |p| Path::new(p).is_file()).unwrap_or_else(|e| panic!("{e}"));
    if let Some(res) = res {
        println!("cargo:rerun-if-changed={res}");
        println!("cargo:rustc-link-arg-bins={res}");
    }
    for arg in ["/MANIFEST:EMBED", "/MANIFESTUAC:level='asInvoker' uiAccess='false'", "/DYNAMICBASE", "/NXCOMPAT"] {
        println!("cargo:rustc-link-arg-bins={arg}");
    }
}
