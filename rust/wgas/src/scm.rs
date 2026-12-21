//! WireGuard-Tunneldienste ueber den Dienststeuerungs-Manager (wie `QueryTunnel`, `StartTunnel`, `StopTunnel`,
//! `WaitWhile`, `EnumTunnels` in src/common.cpp). Dienstname: `WireGuardTunnel$<tunnel>`.
#![cfg(windows)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use crate::win::{from_wide_ptr, last_error, wide};
use wgas_core::types::Config;
use wgas_core::validate::{is_valid_tunnel_name, str_ieq};
use windows_sys::Win32::Foundation::{
    ERROR_MORE_DATA, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_CANNOT_ACCEPT_CTRL, ERROR_SERVICE_DOES_NOT_EXIST,
    ERROR_SERVICE_NOT_ACTIVE, ERROR_SERVICE_REQUEST_TIMEOUT, ERROR_TIMEOUT,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW,
    OpenServiceW, QueryServiceStatus, SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_ENUMERATE_SERVICE, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START,
    SERVICE_START_PENDING, SERVICE_STATE_ALL, SERVICE_STATUS, SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    SERVICE_WIN32, StartServiceW,
};
use windows_sys::Win32::System::Threading::Sleep;

/// Praefix der Tunneldienste von WireGuard fuer Windows (`kTunnelPrefix`).
pub const TUNNEL_PREFIX: &str = "WireGuardTunnel$";
/// Warten auf STOPPED bzw. RUNNING je Phase (`kTunnelWaitMs`).
pub const TUNNEL_WAIT_MS: u32 = 10_000;
/// Hoechstens so viele Tunnel-Dienste (`kMaxKnown`).
pub const MAX_KNOWN: usize = 32;

/// Zustand eines Tunneldienstes (`TState`, gleiche Werte wie in der Statuszeile TUN).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TState {
    Missing = 0,
    Stopped = 1,
    StartPending = 2,
    Running = 3,
    StopPending = 4,
    Error = 5,
}

/// Handle des Dienststeuerungs-Managers oder eines Dienstes, wird beim Verlassen geschlossen.
pub struct Scm(SC_HANDLE);

impl Drop for Scm {
    fn drop(&mut self) {
        // SAFETY: eigenes, gueltiges Handle.
        unsafe { CloseServiceHandle(self.0) };
    }
}

impl Scm {
    /// SCM zum Verbinden und Aufzaehlen oeffnen (ohne Adminrechte moeglich).
    pub fn open_connect() -> Option<Scm> {
        Self::open(SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE)
    }
    pub fn open(access: u32) -> Option<Scm> {
        // SAFETY: lokaler Rechner, Standarddatenbank.
        let h = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), access) };
        (!h.is_null()).then_some(Scm(h))
    }
    pub fn raw(&self) -> SC_HANDLE {
        self.0
    }
    /// Dienst oeffnen; Fehler: Win32-Code.
    pub fn service(&self, name: &str, access: u32) -> Result<Scm, u32> {
        let w = wide(name);
        // SAFETY: w nullterminiert.
        let h = unsafe { OpenServiceW(self.0, w.as_ptr(), access) };
        if h.is_null() { Err(last_error()) } else { Ok(Scm(h)) }
    }
}

pub fn svc_name(tunnel: &str) -> String {
    format!("{TUNNEL_PREFIX}{tunnel}")
}

fn status(h: &Scm) -> Option<SERVICE_STATUS> {
    let mut ss: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    // SAFETY: ss beschreibbar.
    (unsafe { QueryServiceStatus(h.raw(), &mut ss) } != 0).then_some(ss)
}

fn state_of(s: u32) -> TState {
    match s {
        SERVICE_STOPPED => TState::Stopped,
        SERVICE_START_PENDING => TState::StartPending,
        SERVICE_STOP_PENDING => TState::StopPending,
        _ => TState::Running,
    }
}

pub fn query_tunnel(scm: &Scm, tunnel: &str) -> TState {
    match scm.service(&svc_name(tunnel), SERVICE_QUERY_STATUS) {
        Err(e) if e == ERROR_SERVICE_DOES_NOT_EXIST => TState::Missing,
        Err(_) => TState::Error,
        Ok(h) => status(&h).map_or(TState::Error, |ss| state_of(ss.dwCurrentState)),
    }
}

/// Kurzes, begrenztes Warten, solange der Dienst in `pending` ist (nur waehrend eines Umschaltens).
pub fn wait_while(h: &Scm, pending: u32, timeout_ms: u32) -> bool {
    let mut waited = 0u32;
    while waited < timeout_ms {
        let Some(ss) = status(h) else { return false };
        if ss.dwCurrentState != pending {
            return true;
        }
        // SAFETY: einfacher Systemaufruf.
        unsafe { Sleep(100) };
        waited = waited.saturating_add(100);
    }
    status(h).is_some_and(|ss| ss.dwCurrentState != pending)
}

/// Tunnel stoppen und bis `wait_ms` auf STOPPED warten. 0 = gestoppt (auch: lief nicht), sonst Win32-Code.
pub fn stop_tunnel(scm: &Scm, tunnel: &str, wait_ms: u32) -> u32 {
    let h = match scm.service(&svc_name(tunnel), SERVICE_STOP | SERVICE_QUERY_STATUS) {
        Ok(h) => h,
        Err(e) => return e,
    };
    let mut ss: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    let stopped = |h: &Scm| {
        wait_while(h, SERVICE_STOP_PENDING, wait_ms) && status(h).is_some_and(|s| s.dwCurrentState == SERVICE_STOPPED)
    };
    // SAFETY: ss beschreibbar.
    if unsafe { ControlService(h.raw(), SERVICE_CONTROL_STOP, &mut ss) } == 0 {
        let e = last_error();
        if e == ERROR_SERVICE_NOT_ACTIVE {
            return 0;
        }
        if e == ERROR_SERVICE_CANNOT_ACCEPT_CTRL && status(&h).is_some_and(|s| s.dwCurrentState == SERVICE_STOP_PENDING)
        {
            return if stopped(&h) { 0 } else { ERROR_TIMEOUT };
        }
        return e;
    }
    if stopped(&h) { 0 } else { ERROR_TIMEOUT }
}

/// Tunnel starten und bis `TUNNEL_WAIT_MS` auf RUNNING warten. 0 = laeuft, sonst Win32-Code (Exitcode des Dienstes).
pub fn start_tunnel(scm: &Scm, tunnel: &str) -> u32 {
    let h = match scm.service(&svc_name(tunnel), SERVICE_START | SERVICE_QUERY_STATUS) {
        Ok(h) => h,
        Err(e) => return e,
    };
    if !wait_while(&h, SERVICE_STOP_PENDING, TUNNEL_WAIT_MS) {
        return ERROR_TIMEOUT;
    }
    // SAFETY: keine Argumente.
    if unsafe { StartServiceW(h.raw(), 0, std::ptr::null()) } == 0 {
        let e = last_error();
        if e != ERROR_SERVICE_ALREADY_RUNNING {
            return e;
        }
    }
    if !wait_while(&h, SERVICE_START_PENDING, TUNNEL_WAIT_MS) {
        return ERROR_SERVICE_REQUEST_TIMEOUT;
    }
    match status(&h) {
        None => ERROR_SERVICE_REQUEST_TIMEOUT,
        Some(ss) if ss.dwCurrentState != SERVICE_RUNNING => {
            if ss.dwWin32ExitCode != 0 {
                ss.dwWin32ExitCode
            } else {
                ERROR_SERVICE_REQUEST_TIMEOUT
            }
        }
        Some(_) => 0,
    }
}

fn add_known(k: &mut Vec<String>, name: &[u16]) {
    if k.len() < MAX_KNOWN && is_valid_tunnel_name(name) {
        let n: Vec<u16> = name.iter().copied().take_while(|&c| c != 0).collect();
        if !k.iter().any(|e| str_ieq(&e.encode_utf16().collect::<Vec<u16>>(), &n)) {
            k.push(String::from_utf16_lossy(&n));
        }
    }
}

/// `EnumTunnels`: Tunnel aus der Konfiguration, dann alle installierten Tunneldienste (ohne Doppelte, hoechstens
/// 32). `false`, wenn die Dienste nicht aufgezaehlt werden konnten (die Konfigurations-Tunnel stehen trotzdem drin).
pub fn enum_tunnels(scm: Option<&Scm>, cfg: Option<&Config>) -> (Vec<String>, bool) {
    let mut k = Vec::new();
    if let Some(c) = cfg {
        let n = usize::try_from(c.tunnel_count).unwrap_or(0).min(c.tunnels.len());
        for t in c.tunnels.iter().take(n) {
            add_known(&mut k, t);
        }
    }
    let Some(scm) = scm else { return (k, false) };
    let (mut need, mut count, mut resume) = (0u32, 0u32, 0u32);
    let mut probe = [0u8; 8];
    // SAFETY: Groesse 0 fragt die noetige Groesse ab.
    let ok = unsafe {
        EnumServicesStatusExW(
            scm.raw(),
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            probe.as_mut_ptr(),
            0,
            &mut need,
            &mut count,
            &mut resume,
            std::ptr::null(),
        )
    };
    if ok != 0 {
        return (k, true);
    }
    if last_error() != ERROR_MORE_DATA || need == 0 {
        return (k, false);
    }
    let mut cap = need.saturating_add(4096);
    for _ in 0..3 {
        // 8-Byte-ausgerichteter Puffer (Strukturen mit Zeigern)
        let mut buf = vec![0u64; (cap as usize).div_ceil(8)];
        resume = 0;
        count = 0;
        need = 0;
        // SAFETY: buf fasst cap Bytes.
        let ok = unsafe {
            EnumServicesStatusExW(
                scm.raw(),
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                buf.as_mut_ptr().cast(),
                cap,
                &mut need,
                &mut count,
                &mut resume,
                std::ptr::null(),
            )
        };
        if ok != 0 {
            let entries = buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW;
            let prefix: Vec<u16> = TUNNEL_PREFIX.encode_utf16().collect();
            for i in 0..count as usize {
                // SAFETY: count Eintraege im Puffer; Namen zeigen in denselben Puffer.
                let name = unsafe { from_wide_ptr((*entries.add(i)).lpServiceName) };
                let w: Vec<u16> = name.encode_utf16().collect();
                if wgas_core::validate::starts_with_i(&w, &prefix) {
                    add_known(&mut k, w.get(prefix.len()..).unwrap_or(&[]));
                }
            }
            return (k, true);
        }
        if last_error() != ERROR_MORE_DATA {
            break;
        }
        cap = cap.saturating_add(need).saturating_add(4096);
    }
    (k, false)
}
