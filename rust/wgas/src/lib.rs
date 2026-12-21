//! wgas: Dienst und Kommandozeile von WG-AutoSwitch (wgas.exe), ab 2.0.0 in Rust.
//!
//! Die Module entstehen schrittweise (Plan docs/superpowers/plans/2026-12-21-rust-stage2-service.md). Verhalten
//! wie die C++-Version 1.10.0 (src/wgas.cpp, src/portal_fw.cpp, src/common.cpp).

/// Version aus src/version.h (einzige Quelle, siehe build.rs).
pub const VERSION: &str = env!("WGAS_VERSION");

pub mod cfmt;
pub mod cli;
pub mod i18n;
pub mod store;
#[cfg(windows)]
pub mod win;
