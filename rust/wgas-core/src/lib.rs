//! wgas-core: Windows-unabhaengige Entscheidungslogik und Parser von WG-AutoSwitch.
//!
//! Wird als statische Bibliothek in wgas.exe und wgas-gui.exe gelinkt (C-Schnittstelle: src/wgas_core.h).
//! Keine Abhaengigkeiten ausser der Standardbibliothek. Feindliche Eingaben duerfen nie zu einem Panic
//! fuehren: Release-Builds brechen dann ab (panic = "abort"), und das waere der Dienst.

// WChar ist unter Windows u16 und in den Linux-Tests u32: Umwandlungen nach u32, die unter Windows noetig sind,
// sind unter Linux dieselbe Breite. Beide Lints wuerden sonst nur auf einer der Plattformen anschlagen.
#![allow(clippy::unnecessary_cast, clippy::useless_conversion)]

/// Zeichen wie `wchar_t` der C++-Seite: 16 Bit unter Windows, 32 Bit in den Linux-Tests.
#[cfg(windows)]
pub type WChar = u16;
/// Zeichen wie `wchar_t` der C++-Seite: 16 Bit unter Windows, 32 Bit in den Linux-Tests.
#[cfg(not(windows))]
pub type WChar = u32;

pub mod backup;
pub mod config;
pub mod decide;
pub mod ffi;
pub mod guard;
pub mod health;
pub mod notify;
pub mod status;
pub mod text;
pub mod tunnelkeys;
pub mod types;
pub mod update;
pub mod validate;

/// Version der C-Schnittstelle (src/wgas_core.h); erhoeht sich bei jeder inkompatiblen Aenderung.
pub const ABI_VERSION: u32 = 1;

#[unsafe(no_mangle)]
pub extern "C" fn wgas_core_abi_version() -> u32 {
    ABI_VERSION
}
