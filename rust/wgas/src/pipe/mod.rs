//! Named Pipe `\\.\pipe\WgAutoSwitch` (Protokoll V2): Anfragen, Statusblock, Server und Client.

#[cfg(windows)]
pub mod client;
pub mod request;
#[cfg(windows)]
pub mod server;
#[cfg(windows)]
pub mod status;
