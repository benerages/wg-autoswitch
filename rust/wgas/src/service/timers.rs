//! Zeitgeber der Hauptschleife (`ArmTimer` in src/wgas.cpp): einmalig, mit Toleranz, damit Windows Weckungen
//! buendeln kann.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use crate::win::{Handle, last_error};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Threading::{CancelWaitableTimer, CreateWaitableTimerW, SetWaitableTimerEx};

/// Zeitgeber, der sich nach einem Warten selbst zuruecksetzt.
pub struct WTimer(Handle);

impl WTimer {
    pub fn new() -> Result<WTimer, u32> {
        // SAFETY: unbenannt, Standardrechte.
        Handle::new(unsafe { CreateWaitableTimerW(std::ptr::null(), 0, std::ptr::null()) })
            .map(WTimer)
            .ok_or_else(last_error)
    }

    pub fn raw(&self) -> HANDLE {
        self.0.raw()
    }

    /// Relativ in Millisekunden, 500 ms Toleranz.
    pub fn arm(&self, ms: u64) -> Result<(), u32> {
        let ticks = i64::try_from(ms.saturating_mul(10_000)).unwrap_or(i64::MAX);
        set(self.raw(), ticks.saturating_neg(), 500)
    }

    pub fn cancel(&self) {
        // SAFETY: gueltiges Handle.
        unsafe { CancelWaitableTimer(self.raw()) };
    }
}

/// Absolute Zeit (FILETIME, UTC), 1 s Toleranz.
pub fn arm_abs(timer: HANDLE, ft: u64) -> Result<(), u32> {
    set(timer, i64::try_from(ft).unwrap_or(i64::MAX), 1000)
}

fn set(timer: HANDLE, due: i64, tolerance_ms: u32) -> Result<(), u32> {
    // SAFETY: due lesbar, keine Rueckruffunktion.
    let ok = unsafe { SetWaitableTimerEx(timer, &due, 0, None, std::ptr::null(), std::ptr::null(), tolerance_ms) };
    if ok != 0 { Ok(()) } else { Err(last_error()) }
}
