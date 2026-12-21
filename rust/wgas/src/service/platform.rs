//! `engine::Platform` fuer den Dienst: Tunneldienste ueber den SCM, Zeitgeber der Pause. Die Firewall (WFP) entsteht
//! in Task 12; bis dahin melden Sperre und Portal-Anmeldung "nicht verfuegbar" (Sperre: ohne sie weiter schalten).
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::host::Waits;
use super::timers;
use crate::engine::{Platform, Timer};
use crate::scm::{Scm, TState, query_tunnel};
use std::rc::Rc;
use windows_sys::Win32::Foundation::ERROR_NOT_SUPPORTED;
use windows_sys::Win32::System::Services::SC_MANAGER_CONNECT;

pub struct WinPlatform {
    /// Zeitgeber der Hauptschleife
    pub waits: Rc<Waits>,
}

impl Platform for WinPlatform {
    fn arm_pause(&mut self, until_ft: u64) -> u32 {
        timers::arm_abs(self.waits.timer(Timer::Pause).raw(), until_ft).err().unwrap_or(0)
    }
    fn arm(&mut self, timer: Timer, ms: u64) -> u32 {
        self.waits.timer(timer).arm(ms).err().unwrap_or(0)
    }
    fn cancel(&mut self, timer: Timer) {
        self.waits.timer(timer).cancel();
    }
    fn tunnel_running(&mut self, name: &str) -> bool {
        !name.is_empty() && Scm::open(SC_MANAGER_CONNECT).is_some_and(|scm| query_tunnel(&scm, name) == TState::Running)
    }
    fn tunnel_luid(&mut self, alias: &str) -> Option<u64> {
        crate::net::tunnel_luid(alias)
    }
    fn guard_apply(&mut self, _luid: u64) -> u32 {
        ERROR_NOT_SUPPORTED
    }
    fn guard_stop(&mut self) {}
    fn guard_active(&self) -> bool {
        false
    }
    fn resolve_browser(&mut self, _requested: &str) -> Option<String> {
        None
    }
    fn portal_fw_start(&mut self, _browser: &str) -> u32 {
        ERROR_NOT_SUPPORTED
    }
    fn portal_fw_stop(&mut self) {}
    fn portal_fw_active(&self) -> bool {
        false
    }
    fn probe_internet(&mut self) -> bool {
        false
    }
}
