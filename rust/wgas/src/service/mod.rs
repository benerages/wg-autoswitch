//! `wgas.exe service`: Windows-Dienst WgAutoSwitch (src/wgas.cpp: `RunService`, `ServiceMain`, `CtrlHandler`,
//! `SetSvcStatus`, `ShutdownService`). Ein Thread wartet auf alle Ereignisse und Zeitgeber; die Ablaufsteuerung
//! (`engine`) entscheidet, `host` fuehrt ihre Aktionen aus.
#![cfg(windows)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod host;
pub mod notify;
mod platform;
pub mod timers;

use crate::cli::common::SVC_NAME;
use crate::win::{last_error, wide};
use std::sync::Mutex;
use std::sync::atomic::{AtomicPtr, Ordering};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_POWEREVENT, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_POWEREVENT, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
    SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
};
use windows_sys::Win32::System::Threading::{CancelWaitableTimer, SetEvent};
use windows_sys::Win32::UI::WindowsAndMessaging::{PBT_APMRESUMEAUTOMATIC, PBT_APMSUSPEND};

/// Wartehinweis beim Stoppen (`kSvcWaitMs` = Schaltbudget + 20 s): der Hauptthread kann noch einen Schaltvorgang
/// beenden.
pub const SVC_WAIT_MS: u32 = 60_000;
const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;

/// Ereignisse, die der Steuerhandler (Thread des SCM) setzt; null, solange nicht angelegt.
pub(crate) static EV_STOP: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(std::ptr::null_mut());
pub(crate) static EV_NET: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(std::ptr::null_mut());
pub(crate) static EV_RELOAD: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(std::ptr::null_mut());
pub(crate) static TM_DEBOUNCE: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(std::ptr::null_mut());

/// Statusmeldung an den SCM samt Pruefpunktzaehler (auch aus dem Steuerhandler aufgerufen).
struct SvcStatus {
    handle: SERVICE_STATUS_HANDLE,
    checkpoint: u32,
}
// SAFETY: ein SERVICE_STATUS_HANDLE darf jeder Thread verwenden (SetServiceStatus aus Handler und Hauptthread).
unsafe impl Send for SvcStatus {}
static STATUS: Mutex<SvcStatus> = Mutex::new(SvcStatus { handle: std::ptr::null_mut(), checkpoint: 1 });

/// `SetSvcStatus`.
pub(crate) fn set_status(state: u32, exit_code: u32, wait_hint: u32) {
    let mut g = STATUS.lock().unwrap_or_else(|p| p.into_inner());
    let checkpoint = if state == SERVICE_RUNNING || state == SERVICE_STOPPED {
        0
    } else {
        let c = g.checkpoint;
        g.checkpoint = g.checkpoint.wrapping_add(1);
        c
    };
    let ss = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_POWEREVENT
        } else {
            0
        },
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: checkpoint,
        dwWaitHint: wait_hint,
    };
    if !g.handle.is_null() {
        // SAFETY: Handle vom SCM, ss gueltig.
        unsafe { SetServiceStatus(g.handle, &ss) };
    }
}

fn load(p: &AtomicPtr<core::ffi::c_void>) -> HANDLE {
    p.load(Ordering::Acquire)
}

/// `CtrlHandler`: laeuft auf einem Thread des SCM; setzt nur Ereignisse, solange der Dienst nicht endet.
unsafe extern "system" fn ctrl_handler(
    ctrl: u32,
    event_type: u32,
    _data: *mut core::ffi::c_void,
    _ctx: *mut core::ffi::c_void,
) -> u32 {
    let guard = notify::STOPPING.read().unwrap_or_else(|p| p.into_inner());
    if *guard {
        return 0;
    }
    match ctrl {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            // Sofort STOP_PENDING melden: sonst sieht ein Aufrufer noch RUNNING, solange der Hauptthread schaltet.
            let ev = load(&EV_STOP);
            if !ev.is_null() {
                set_status(SERVICE_STOP_PENDING, 0, SVC_WAIT_MS);
                // SAFETY: Ereignis des Dienstes, lebt bis nach dem Abmelden des Handlers (STOPPING).
                unsafe { SetEvent(ev) };
            }
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        SERVICE_CONTROL_POWEREVENT => {
            if event_type == PBT_APMRESUMEAUTOMATIC {
                let ev = load(&EV_NET);
                if !ev.is_null() {
                    // SAFETY: wie oben. Einmal neu bewerten.
                    unsafe { SetEvent(ev) };
                }
            } else if event_type == PBT_APMSUSPEND {
                let tm = load(&TM_DEBOUNCE);
                if !tm.is_null() {
                    // SAFETY: wie oben. Im Standby nichts tun.
                    unsafe { CancelWaitableTimer(tm) };
                }
            }
            0
        }
        crate::cli::common::CTRL_RELOAD => {
            let ev = load(&EV_RELOAD);
            if !ev.is_null() {
                // SAFETY: wie oben.
                unsafe { SetEvent(ev) };
            }
            0
        }
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let name = wide(SVC_NAME);
    // SAFETY: Name nullterminiert, Handler lebt so lange wie der Prozess.
    let h = unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(ctrl_handler), std::ptr::null()) };
    if h.is_null() {
        return;
    }
    STATUS.lock().unwrap_or_else(|p| p.into_inner()).handle = h;
    host::service_main();
}

/// `RunService`: Dispatcher des SCM; ausserhalb des SCM gestartet eine Fehlermeldung und Exitcode 1.
pub fn run() -> i32 {
    let mut name = wide(SVC_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW { lpServiceName: std::ptr::null_mut(), lpServiceProc: None },
    ];
    // SAFETY: Tabelle mit Endeintrag; name lebt bis zum Ende des Dispatchers.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        let e = last_error();
        crate::cli::out::set_mode(crate::cli::out::Mode::Console);
        crate::cli::common::print_error(
            crate::i18n::t("«wgas service» wird nur vom Dienststeuerungs-Manager gestartet"),
            e,
        );
        return 1;
    }
    0
}
