//! Verschluesselung der Sicherung und des Tunnel-Exports ueber Windows CNG.
#![cfg(windows)]

pub mod backup;
mod cng;
pub mod zipaes;
