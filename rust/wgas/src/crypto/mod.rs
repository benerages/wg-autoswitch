//! Verschluesselung der Sicherung und des Tunnel-Exports, Signatur und Pruefsumme der Updates ueber Windows CNG.
#![cfg(windows)]

pub mod backup;
pub mod cng;
pub mod zipaes;
