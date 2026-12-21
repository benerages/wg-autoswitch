//! Named Pipe `\\.\pipe\WgAutoSwitch` (Protokoll V2). Der Client entsteht vor dem Server (Task 10), weil die
//! Befehle status/connect/pause/portal ihn brauchen.
#![cfg(windows)]

pub mod client;
