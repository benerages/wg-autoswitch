//! `engine::Platform` fuer den Dienst: Tunneldienste ueber den SCM, Zeitgeber der Hauptschleife, Firewall (WFP).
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
use crate::store::paths::Paths;
use crate::wfp::{Firewall, tunnel_hosts};
use std::rc::Rc;
use windows_sys::Win32::System::Services::SC_MANAGER_CONNECT;

pub struct WinPlatform {
    /// Zeitgeber der Hauptschleife
    pub waits: Rc<Waits>,
    /// Filter der Portal-Anmeldung und des Leckschutzes
    pub firewall: Firewall,
    pub paths: Paths,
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
    fn guard_apply(&mut self, luid: u64) -> u32 {
        self.firewall.guard_apply(&tunnel_hosts(&self.paths), luid)
    }
    fn guard_stop(&mut self) {
        self.firewall.guard_stop();
    }
    fn guard_active(&self) -> bool {
        self.firewall.guard_active()
    }
    fn resolve_browser(&mut self, requested: &str) -> Option<String> {
        crate::browser::resolve(requested)
    }
    fn portal_fw_start(&mut self, browser: &str) -> u32 {
        self.firewall.portal_start(browser, &tunnel_hosts(&self.paths))
    }
    fn portal_fw_stop(&mut self) {
        self.firewall.portal_stop();
    }
    fn portal_fw_active(&self) -> bool {
        self.firewall.portal_active()
    }
    fn probe_internet(&mut self) -> bool {
        crate::wfp::probe::internet_probe()
    }
}
