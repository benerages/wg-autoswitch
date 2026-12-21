//! Ereignisprotokoll (wie `Log` in src/wgas.cpp): Quelle `WgAutoSwitch`, Meldungen 1/2/3 aus src/wgas_msg.mc mit
//! Schweregrad in der ID; der (bereits uebersetzte) Text steht in `%1`, hoechstens 1023 Zeichen.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use crate::win::wide;
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE, RegisterEventSourceW,
    ReportEventW,
};

/// Name der Ereignisquelle (`kSvcName`).
pub const SOURCE: &str = "WgAutoSwitch";
const MSG_INFO: u32 = 0x4000_0001;
const MSG_WARNING: u32 = 0x8000_0002;
const MSG_ERROR: u32 = 0xC000_0003;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level {
    Info,
    Warning,
    Error,
}

/// Eintrag schreiben; Fehler werden ignoriert (wie in 1.10).
pub fn log(level: Level, text: &str) {
    let (ty, id) = match level {
        Level::Info => (EVENTLOG_INFORMATION_TYPE, MSG_INFO),
        Level::Warning => (EVENTLOG_WARNING_TYPE, MSG_WARNING),
        Level::Error => (EVENTLOG_ERROR_TYPE, MSG_ERROR),
    };
    // wie _vsnwprintf_s in wchar_t msg[1024] mit _TRUNCATE
    let msg: Vec<u16> = text.encode_utf16().take(1023).chain(Some(0)).collect();
    let src = wide(SOURCE);
    // SAFETY: src nullterminiert.
    let h = unsafe { RegisterEventSourceW(std::ptr::null(), src.as_ptr()) };
    if h.is_null() {
        return;
    }
    let strs = [msg.as_ptr()];
    // SAFETY: ein nullterminierter Text; h gueltig.
    unsafe {
        ReportEventW(h, ty, 0, id, std::ptr::null_mut(), 1, 0, strs.as_ptr(), std::ptr::null());
        DeregisterEventSource(h);
    }
}
