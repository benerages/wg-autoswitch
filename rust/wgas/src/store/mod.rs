//! Speicher und Pruefungen: Pfade, Ordner/ACLs, Dateien, DPAPI, Registry, Ereignisprotokoll.

pub mod paths;

#[cfg(windows)]
pub mod acl;
#[cfg(windows)]
pub mod dpapi;
#[cfg(windows)]
pub mod eventlog;
#[cfg(windows)]
pub mod files;
#[cfg(windows)]
pub mod registry;
