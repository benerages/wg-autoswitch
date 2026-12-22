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
use wgas_core::validate::is_valid_tunnel_name;
use windows_sys::Win32::Foundation::{
    ERROR_INVALID_SERVICE_CONTROL, ERROR_MORE_DATA, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_CANNOT_ACCEPT_CTRL,
    ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NOT_ACTIVE, ERROR_SERVICE_REQUEST_TIMEOUT, ERROR_TIMEOUT,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW,
    OpenServiceW, QueryServiceStatus, SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_ENUMERATE_SERVICE, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START,
    SERVICE_START_PENDING, SERVICE_STATE_ALL, SERVICE_STATUS, SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    SERVICE_WIN32, StartServiceW,
};
use windows_sys::Win32::System::Threading::Sleep;

/// Praefix der Tunneldienste der WireGuard-App (`kTunnelPrefix`) und der eigenen (wgas-tunnel.exe).
const APP_PREFIX: &str = "WireGuardTunnel$";
const OWN_PREFIX: &str = "WgAutoSwitchTunnel$";
/// Warten auf STOPPED bzw. RUNNING je Phase (`kTunnelWaitMs`).
pub const TUNNEL_WAIT_MS: u32 = 10_000;
/// Warten auf den eigenen Dienst (`kSvcWaitMs`): laengster Umschaltvorgang + 20 s.
pub const SVC_WAIT_MS: u32 = 60_000;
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

/// Wem ein Tunneldienst gehoert.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Owner {
    /// WG-AutoSwitch (wgas-tunnel.exe)
    Own,
    /// WireGuard-App (wireguard.exe)
    App,
}

/// Ein bekannter Tunnel. Regeln und Oberflaeche nennen nur den Namen; gibt es ihn doppelt, gilt der eigene.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Known {
    pub name: String,
    /// massgebender Dienst (ohne Dienst: `Own`, denn ein neuer waere ein eigener)
    pub owner: Owner,
    /// Die App hat einen gleichnamigen Tunnel; er wird nie gestartet, nur angehalten.
    pub shadowed: bool,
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

pub fn svc_name(owner: Owner, tunnel: &str) -> String {
    let prefix = if owner == Owner::Own { OWN_PREFIX } else { APP_PREFIX };
    format!("{prefix}{tunnel}")
}

/// Tunneldienst? Eigentuemer und Tunnelname (nur gueltige Namen).
pub fn parse_svc_name(service: &str) -> Option<(Owner, String)> {
    [(Owner::Own, OWN_PREFIX), (Owner::App, APP_PREFIX)].into_iter().find_map(|(owner, prefix)| {
        let (head, name) = service.split_at_checked(prefix.len())?;
        let units: Vec<u16> = name.encode_utf16().collect();
        (head.eq_ignore_ascii_case(prefix) && is_valid_tunnel_name(&units)).then(|| (owner, name.to_string()))
    })
}

/// Tunnel aus der Konfiguration, dann alle Tunneldienste (ohne Doppelte, hoechstens `MAX_KNOWN`).
pub fn merge_known(cfg: &[String], services: &[String]) -> Vec<Known> {
    let mut k: Vec<Known> = Vec::new();
    for name in cfg {
        let units: Vec<u16> = name.encode_utf16().collect();
        if k.len() < MAX_KNOWN && is_valid_tunnel_name(&units) && !k.iter().any(|e| e.name.eq_ignore_ascii_case(name)) {
            k.push(Known { name: name.clone(), owner: Owner::Own, shadowed: false });
        }
    }
    let found: Vec<(Owner, String)> = services.iter().filter_map(|s| parse_svc_name(s)).collect();
    for (owner, name) in &found {
        if k.len() < MAX_KNOWN && !k.iter().any(|e| e.name.eq_ignore_ascii_case(name)) {
            k.push(Known { name: name.clone(), owner: *owner, shadowed: false });
        }
    }
    for e in &mut k {
        let has = |owner: Owner| found.iter().any(|(o, n)| *o == owner && n.eq_ignore_ascii_case(&e.name));
        let (own, app) = (has(Owner::Own), has(Owner::App));
        e.owner = if app && !own { Owner::App } else { Owner::Own };
        e.shadowed = own && app;
    }
    k
}

/// Dienste, die beim Umschalten auf `want` (`None` = kein Tunnel) stehen muessen: alle ausser dem massgebenden von
/// `want`. Hoechstens ein Tunnel laeuft, ueber beide Arten.
pub fn services_to_stop(known: &[Known], want: Option<&str>) -> Vec<(Owner, String)> {
    let mut out = Vec::new();
    for k in known {
        if !want.is_some_and(|w| w.eq_ignore_ascii_case(&k.name)) {
            out.push((k.owner, k.name.clone()));
        }
        if k.shadowed {
            out.push((Owner::App, k.name.clone()));
        }
    }
    out
}

/// Massgebender Dienst zum Tunnelnamen: der eigene, wenn es ihn gibt, sonst der der App; ohne Dienst `Own`.
pub fn owner_of(scm: &Scm, tunnel: &str) -> Owner {
    let missing = |owner| query_service(scm, owner, tunnel) == TState::Missing;
    if missing(Owner::Own) && !missing(Owner::App) { Owner::App } else { Owner::Own }
}

pub fn service_status(h: &Scm) -> Option<SERVICE_STATUS> {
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

/// Zustand des massgebenden Dienstes.
pub fn query_tunnel(scm: &Scm, tunnel: &str) -> TState {
    match query_service(scm, Owner::Own, tunnel) {
        TState::Missing => query_service(scm, Owner::App, tunnel),
        state => state,
    }
}

/// Zustand genau dieses Dienstes.
pub fn query_service(scm: &Scm, owner: Owner, tunnel: &str) -> TState {
    match scm.service(&svc_name(owner, tunnel), SERVICE_QUERY_STATUS) {
        Err(e) if e == ERROR_SERVICE_DOES_NOT_EXIST => TState::Missing,
        Err(_) => TState::Error,
        Ok(h) => service_status(&h).map_or(TState::Error, |ss| state_of(ss.dwCurrentState)),
    }
}

/// Kurzes, begrenztes Warten, solange der Dienst in `pending` ist (nur waehrend eines Umschaltens).
pub fn wait_while(h: &Scm, pending: u32, timeout_ms: u32) -> bool {
    let mut waited = 0u32;
    while waited < timeout_ms {
        let Some(ss) = service_status(h) else { return false };
        if ss.dwCurrentState != pending {
            return true;
        }
        // SAFETY: einfacher Systemaufruf.
        unsafe { Sleep(100) };
        waited = waited.saturating_add(100);
    }
    service_status(h).is_some_and(|ss| ss.dwCurrentState != pending)
}

/// Tunnel stoppen und insgesamt bis `wait_ms` auf STOPPED warten. 0 = gestoppt (auch: lief nicht), sonst Win32-Code.
///
/// Anders als 1.10: Direkt nach dem Start lehnt ein Tunneldienst den Stopp noch ab (Fehler 1052/1061). 1.10 gab dann
/// auf; WireGuard merkte den laufenden Dienst beim Deinstallieren nur zum Loeschen vor, und ein abgebrochenes restore
/// konnte den bisherigen Tunnel nicht zuruecksetzen. Hier wird der Stopp innerhalb der Frist wiederholt.
pub fn stop_tunnel(scm: &Scm, tunnel: &str, wait_ms: u32) -> u32 {
    stop_service(scm, owner_of(scm, tunnel), tunnel, wait_ms)
}

/// Wie `stop_tunnel`, fuer genau diesen Dienst.
pub fn stop_service(scm: &Scm, owner: Owner, tunnel: &str, wait_ms: u32) -> u32 {
    let h = match scm.service(&svc_name(owner, tunnel), SERVICE_STOP | SERVICE_QUERY_STATUS) {
        Ok(h) => h,
        Err(e) => return e,
    };
    let mut left = wait_ms;
    loop {
        // SAFETY: mit Nullen gueltig.
        let mut ss: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        // SAFETY: ss beschreibbar.
        if unsafe { ControlService(h.raw(), SERVICE_CONTROL_STOP, &mut ss) } != 0 {
            break;
        }
        let e = last_error();
        if e == ERROR_SERVICE_NOT_ACTIVE {
            return 0;
        }
        if e != ERROR_SERVICE_CANNOT_ACCEPT_CTRL && e != ERROR_INVALID_SERVICE_CONTROL {
            return e;
        }
        match service_status(&h).map(|s| s.dwCurrentState) {
            Some(SERVICE_STOPPED) => return 0,
            Some(SERVICE_STOP_PENDING) => break,
            Some(SERVICE_START_PENDING | SERVICE_RUNNING) if left > 0 => {
                // SAFETY: einfacher Systemaufruf.
                unsafe { Sleep(100) };
                left = left.saturating_sub(100);
            }
            _ => return e,
        }
    }
    // Ein angenommener Stopp kann noch START_PENDING oder RUNNING melden: auf STOPPED selbst warten.
    let state = || service_status(&h).map(|s| s.dwCurrentState);
    // SAFETY: einfacher Systemaufruf.
    if becomes_stopped(state, left, |ms| unsafe { Sleep(ms) }) { 0 } else { ERROR_TIMEOUT }
}

/// Wartet bis `left` ms, bis `state` STOPPED meldet; `false` auch, wenn der Zustand nicht mehr abfragbar ist.
pub fn becomes_stopped(mut state: impl FnMut() -> Option<u32>, mut left: u32, mut sleep: impl FnMut(u32)) -> bool {
    loop {
        match state() {
            Some(SERVICE_STOPPED) => return true,
            Some(_) if left > 0 => {
                sleep(100);
                left = left.saturating_sub(100);
            }
            _ => return false,
        }
    }
}

/// Tunnel starten und bis `TUNNEL_WAIT_MS` auf RUNNING warten. 0 = laeuft, sonst Win32-Code (Exitcode des Dienstes).
pub fn start_tunnel(scm: &Scm, tunnel: &str) -> u32 {
    let h = match scm.service(&svc_name(owner_of(scm, tunnel), tunnel), SERVICE_START | SERVICE_QUERY_STATUS) {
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
    match service_status(&h) {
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

/// `EnumTunnels`: Tunnel aus der Konfiguration, dann alle installierten Tunneldienste (ohne Doppelte, hoechstens
/// 32). `false`, wenn die Dienste nicht aufgezaehlt werden konnten (die Konfigurations-Tunnel stehen trotzdem drin).
pub fn enum_tunnels(scm: Option<&Scm>, cfg: Option<&Config>) -> (Vec<Known>, bool) {
    let mut configured = Vec::new();
    if let Some(c) = cfg {
        let n = usize::try_from(c.tunnel_count).unwrap_or(0).min(c.tunnels.len());
        for t in c.tunnels.iter().take(n) {
            configured.push(String::from_utf16_lossy(wgas_core::text::wstr(t)));
        }
    }
    match scm.map(service_names) {
        Some((services, ok)) => (merge_known(&configured, &services), ok),
        None => (merge_known(&configured, &[]), false),
    }
}

/// Namen aller Tunneldienste; `false`, wenn die Dienste nicht aufgezaehlt werden konnten.
fn service_names(scm: &Scm) -> (Vec<String>, bool) {
    let mut k = Vec::new();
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
            for i in 0..count as usize {
                // SAFETY: count Eintraege im Puffer; Namen zeigen in denselben Puffer.
                let name = unsafe { from_wide_ptr((*entries.add(i)).lpServiceName) };
                if parse_svc_name(&name).is_some() {
                    k.push(name);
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

// =====================================================================================
// Eigener Dienst: anhalten, starten, einrichten, loeschen (src/wgas.cpp: StopAndWait, CmdInstall, CmdUninstall)
// =====================================================================================

use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CreateServiceW, DeleteService, SC_ACTION, SC_ACTION_RESTART,
    SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONFIG, SERVICE_CONFIG_DESCRIPTION, SERVICE_CONFIG_FAILURE_ACTIONS,
    SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, SERVICE_CONFIG_SERVICE_SID_INFO,
    SERVICE_DEMAND_START, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONS_FLAG,
    SERVICE_FAILURE_ACTIONSW, SERVICE_NO_CHANGE, SERVICE_REQUIRED_PRIVILEGES_INFOW, SERVICE_SID_INFO,
    SERVICE_SID_TYPE_UNRESTRICTED, SERVICE_WIN32_OWN_PROCESS,
};

/// BOOL-Ergebnis einer Windows-Funktion; direkt nach dem Aufruf auswerten.
fn check(ok: i32) -> Result<(), u32> {
    if ok != 0 { Ok(()) } else { Err(last_error()) }
}

/// Stopp anfordern. `Ok`: angenommen, schon im Gang oder der Dienst steht bereits.
pub fn request_stop(svc: &Scm) -> Result<(), u32> {
    // SAFETY: mit Nullen gueltig.
    let mut ss: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    // SAFETY: ss beschreibbar.
    match check(unsafe { ControlService(svc.raw(), SERVICE_CONTROL_STOP, &mut ss) }) {
        Err(ERROR_SERVICE_NOT_ACTIVE | ERROR_SERVICE_CANNOT_ACCEPT_CTRL) => Ok(()),
        r => r,
    }
}

/// `WaitStopped`: bis `timeout_ms` auf STOPPED warten.
pub fn wait_stopped(svc: &Scm, timeout_ms: u32) -> Result<(), u32> {
    let mut waited = 0u32;
    loop {
        let Some(ss) = service_status(svc) else { return Err(last_error()) };
        if ss.dwCurrentState == SERVICE_STOPPED {
            return Ok(());
        }
        if waited >= timeout_ms {
            return Err(ERROR_TIMEOUT);
        }
        // SAFETY: einfacher Systemaufruf.
        unsafe { Sleep(100) };
        waited = waited.saturating_add(100);
    }
}

/// `StopAndWait`: anhalten und auf STOPPED warten (auch wenn schon jemand anderes anhaelt).
pub fn stop_and_wait(svc: &Scm, timeout_ms: u32) -> Result<(), u32> {
    request_stop(svc)?;
    wait_stopped(svc, timeout_ms)
}

pub fn start_service(svc: &Scm) -> Result<(), u32> {
    // SAFETY: keine Argumente.
    match check(unsafe { StartServiceW(svc.raw(), 0, std::ptr::null()) }) {
        Err(ERROR_SERVICE_ALREADY_RUNNING) => Ok(()),
        r => r,
    }
}

/// Starten; Erfolg erst, wenn der Dienst wirklich laeuft, sonst sein Exitcode.
pub fn start_and_wait(svc: &Scm, timeout_ms: u32) -> Result<(), u32> {
    start_service(svc)?;
    if !wait_while(svc, SERVICE_START_PENDING, timeout_ms) {
        return Err(ERROR_SERVICE_REQUEST_TIMEOUT);
    }
    match service_status(svc) {
        Some(ss) if ss.dwCurrentState == SERVICE_RUNNING => Ok(()),
        Some(ss) if ss.dwWin32ExitCode != 0 => Err(ss.dwWin32ExitCode),
        _ => Err(ERROR_SERVICE_REQUEST_TIMEOUT),
    }
}

/// Neuer Dienst, der mit Windows startet, vorerst als LocalSystem und angehalten.
pub fn create_auto_service(scm: &Scm, name: &str, display: &str, cmd: &str) -> Result<Scm, u32> {
    let (name, display, cmd) = (wide(name), wide(display), wide(cmd));
    let null = std::ptr::null();
    // SAFETY: Texte nullterminiert, null = Standard.
    let h = unsafe {
        CreateServiceW(
            scm.raw(),
            name.as_ptr(),
            display.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            cmd.as_ptr(),
            null,
            std::ptr::null_mut(),
            null,
            null,
            null,
        )
    };
    if h.is_null() { Err(last_error()) } else { Ok(Scm(h)) }
}

/// Neuer Tunneldienst: Konto LocalSystem, Start von Hand, haengt von Nsi und TcpIp ab, SID-Typ unrestricted (von
/// WireGuard verlangt). Keine Liste noetiger Privilegien: tunnel.dll gibt ihre Rechte nach dem Aufbau selbst ab.
pub fn create_tunnel_service(scm: &Scm, tunnel: &str, cmd: &str) -> Result<Scm, u32> {
    let name = wide(&svc_name(Owner::Own, tunnel));
    let (display, cmd) = (wide(&format!("WG-AutoSwitch tunnel: {tunnel}")), wide(cmd));
    let depends: Vec<u16> = "Nsi\0TcpIp\0\0".encode_utf16().collect();
    let null = std::ptr::null();
    // SAFETY: Texte nullterminiert, depends doppelt; null = Standard (LocalSystem).
    let h = unsafe {
        CreateServiceW(
            scm.raw(),
            name.as_ptr(),
            display.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            cmd.as_ptr(),
            null,
            std::ptr::null_mut(),
            depends.as_ptr(),
            null,
            null,
        )
    };
    if h.is_null() {
        return Err(last_error());
    }
    let svc = Scm(h);
    if let Err(e) = set_unrestricted_sid(&svc) {
        let _ = delete_service(&svc);
        return Err(e);
    }
    Ok(svc)
}

/// Nur die Befehlszeile eines Dienstes aendern (gilt ab dem naechsten Start).
pub fn set_command(svc: &Scm, cmd: &str) -> Result<(), u32> {
    let cmd = wide(cmd);
    let null = std::ptr::null();
    let keep = SERVICE_NO_CHANGE;
    // SAFETY: cmd nullterminiert, null = unveraendert.
    check(unsafe {
        ChangeServiceConfigW(
            svc.raw(),
            keep,
            keep,
            keep,
            cmd.as_ptr(),
            null,
            std::ptr::null_mut(),
            null,
            null,
            null,
            null,
        )
    })
}

/// Bestehenden Dienst auf Programm, Startart und Anzeigenamen bringen.
pub fn update_auto_service(svc: &Scm, cmd: &str, display: &str) -> Result<(), u32> {
    let (cmd, display) = (wide(cmd), wide(display));
    let null = std::ptr::null();
    // SAFETY: Texte nullterminiert, null = unveraendert.
    check(unsafe {
        ChangeServiceConfigW(
            svc.raw(),
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            cmd.as_ptr(),
            null,
            std::ptr::null_mut(),
            null,
            null,
            null,
            display.as_ptr(),
        )
    })
}

/// Virtuelles Dienstkonto (ohne Kennwort).
pub fn set_account(svc: &Scm, account: &str) -> Result<(), u32> {
    let account = wide(account);
    let null = std::ptr::null();
    let keep = SERVICE_NO_CHANGE;
    // SAFETY: account nullterminiert, null = unveraendert.
    check(unsafe {
        ChangeServiceConfigW(
            svc.raw(),
            keep,
            keep,
            keep,
            null,
            null,
            std::ptr::null_mut(),
            null,
            account.as_ptr(),
            null,
            null,
        )
    })
}

/// `ChangeServiceConfig2W` mit der zur Klasse `level` gehoerenden Struktur.
///
/// # Safety
/// `T` ist die Struktur zu `level`; ihre Zeiger sind waehrend des Aufrufs gueltig.
unsafe fn change2<T>(svc: &Scm, level: SERVICE_CONFIG, info: &T) -> Result<(), u32> {
    // SAFETY: laut Vertrag; Windows liest info nur.
    check(unsafe { ChangeServiceConfig2W(svc.raw(), level, std::ptr::from_ref(info).cast()) })
}

pub fn set_unrestricted_sid(svc: &Scm) -> Result<(), u32> {
    let info = SERVICE_SID_INFO { dwServiceSidType: SERVICE_SID_TYPE_UNRESTRICTED };
    // SAFETY: passende Struktur.
    unsafe { change2(svc, SERVICE_CONFIG_SERVICE_SID_INFO, &info) }
}

pub fn set_description(svc: &Scm, text: &str) -> Result<(), u32> {
    let mut text = wide(text);
    let info = SERVICE_DESCRIPTIONW { lpDescription: text.as_mut_ptr() };
    // SAFETY: passende Struktur; text lebt bis nach dem Aufruf.
    unsafe { change2(svc, SERVICE_CONFIG_DESCRIPTION, &info) }
}

/// Nur diese Privilegien behaelt der Dienst.
pub fn set_privileges(svc: &Scm, names: &[&str]) -> Result<(), u32> {
    let mut list: Vec<u16> = names.iter().flat_map(|n| wide(n)).chain(Some(0)).collect();
    let info = SERVICE_REQUIRED_PRIVILEGES_INFOW { pmszRequiredPrivileges: list.as_mut_ptr() };
    // SAFETY: passende Struktur; list (doppelt nullterminiert) lebt bis nach dem Aufruf.
    unsafe { change2(svc, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, &info) }
}

/// Neustart nach 60 s, zweimal je Tag: nach Absturz und nach Beenden mit Fehlercode.
pub fn set_restart_on_failure(svc: &Scm) -> Result<(), u32> {
    let restart = SC_ACTION { Type: SC_ACTION_RESTART, Delay: 60_000 };
    let mut actions = [restart, restart];
    let info = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 86_400,
        lpRebootMsg: std::ptr::null_mut(),
        lpCommand: std::ptr::null_mut(),
        cActions: 2,
        lpsaActions: actions.as_mut_ptr(),
    };
    let flag = SERVICE_FAILURE_ACTIONS_FLAG { fFailureActionsOnNonCrashFailures: 1 };
    // SAFETY: passende Strukturen; actions lebt bis nach dem Aufruf.
    unsafe {
        change2(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &info)?;
        change2(svc, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &flag)
    }
}

pub fn delete_service(svc: &Scm) -> Result<(), u32> {
    // SAFETY: gueltiges Handle mit DELETE.
    check(unsafe { DeleteService(svc.raw()) })
}
