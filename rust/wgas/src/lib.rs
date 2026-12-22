//! wgas: Dienst und Kommandozeile von WG-AutoSwitch (wgas.exe), ab 2.0.0 in Rust.
//!
//! Die Module entstehen schrittweise (Plan docs/superpowers/plans/2026-12-21-rust-stage2-service.md). Verhalten
//! wie die C++-Version 1.10.0 (src/wgas.cpp, src/portal_fw.cpp, src/common.cpp).

/// Version aus src/version.h (einzige Quelle, siehe build.rs).
pub const VERSION: &str = env!("WGAS_VERSION");

#[cfg(windows)]
pub mod browser;
pub mod cfmt;
pub mod cli;
#[cfg(windows)]
pub mod config;
#[cfg(windows)]
pub mod crypto;
#[cfg(windows)]
pub mod engine;
pub mod i18n;
#[cfg(windows)]
pub mod net;
pub mod pipe;
#[cfg(windows)]
pub mod process;
#[cfg(windows)]
pub mod runtime;
#[cfg(windows)]
pub mod scm;
#[cfg(windows)]
pub mod service;
pub mod store;
pub mod tunnelconf;
#[cfg(windows)]
pub mod tunnels;
#[cfg(windows)]
pub mod update;
#[cfg(windows)]
pub mod wfp;
#[cfg(windows)]
pub mod win;
