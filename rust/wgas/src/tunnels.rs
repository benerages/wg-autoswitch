//! Tunneldienste von WireGuard fuer WG-AutoSwitch vorbereiten (src/wgas.cpp: `GrantServiceControl`,
//! `PrepareTunnelService`, `PrepareAllTunnels`): Starttyp "Manuell" und Start/Stop/Status fuer
//! NT SERVICE\WgAutoSwitch.
#![cfg(windows)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use crate::cfmt::{Arg, cfmt};
use crate::cli::out::warn;
use crate::config::load_config;
use crate::i18n::t;
use crate::scm::{Owner, Scm, TState, enum_tunnels, owner_of, query_service, query_tunnel, stop_service, svc_name};
use crate::store::paths::Paths;
use crate::win::{Local, Secret, last_error, wide};
use windows_sys::Win32::Foundation::{ERROR_NOT_ENOUGH_MEMORY, ERROR_SUCCESS};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSidToSidW, EXPLICIT_ACCESS_W, GRANT_ACCESS, SetEntriesInAclW, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, InitializeSecurityDescriptor, NO_INHERITANCE, PSID,
    SECURITY_DESCRIPTOR, SetSecurityDescriptorDacl,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfigW, QueryServiceObjectSecurity, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE,
    SERVICE_CHANGE_CONFIG, SERVICE_DEMAND_START, SERVICE_NO_CHANGE, SERVICE_QUERY_STATUS, SERVICE_START, SERVICE_STOP,
    SetServiceObjectSecurity,
};
use windows_sys::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION;

const READ_CONTROL: u32 = 0x0002_0000;
const WRITE_DAC: u32 = 0x0004_0000;
/// Zugriffsrecht DELETE auf einen Dienst
const SERVICE_DELETE: u32 = 0x0001_0000;

/// `GrantServiceControl`: Dienst-ACL um Start/Stop/Status fuer `sid` ergaenzen.
fn grant_service_control(svc: &Scm, sid: &str) -> Result<(), u32> {
    let sid_w = wide(sid);
    let mut psid: PSID = std::ptr::null_mut();
    // SAFETY: sid_w nullterminiert; psid wird freigegeben.
    if unsafe { ConvertStringSidToSidW(sid_w.as_ptr(), &mut psid) } == 0 {
        return Err(last_error());
    }
    let _psid = Local(psid);
    let mut need = 0u32;
    let mut probe = [0u8; 8];
    // SAFETY: Groesse 0 fragt die noetige Groesse ab.
    unsafe {
        QueryServiceObjectSecurity(svc.raw(), DACL_SECURITY_INFORMATION, probe.as_mut_ptr().cast(), 0, &mut need)
    };
    if need == 0 {
        return Err(last_error());
    }
    // 8-Byte-ausgerichteter Puffer fuer den Sicherheitsbeschreiber
    let mut sd = vec![0u64; usize::try_from(need).unwrap_or(0).div_ceil(8)];
    // SAFETY: sd fasst need Bytes.
    if unsafe {
        QueryServiceObjectSecurity(svc.raw(), DACL_SECURITY_INFORMATION, sd.as_mut_ptr().cast(), need, &mut need)
    } == 0
    {
        return Err(last_error());
    }
    let (mut present, mut defaulted) = (0, 0);
    let mut old: *mut ACL = std::ptr::null_mut();
    // SAFETY: sd ist ein gueltiger Beschreiber.
    if unsafe { GetSecurityDescriptorDacl(sd.as_mut_ptr().cast(), &mut present, &mut old, &mut defaulted) } == 0 {
        return Err(last_error());
    }
    // SAFETY: Struktur ohne Pflichtzeiger ausser dem Treuhaender unten.
    let mut ea: EXPLICIT_ACCESS_W = unsafe { std::mem::zeroed() };
    ea.grfAccessPermissions = SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS;
    ea.grfAccessMode = GRANT_ACCESS;
    ea.grfInheritance = NO_INHERITANCE;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
    ea.Trustee.ptstrName = psid.cast();
    let mut new_acl: *mut ACL = std::ptr::null_mut();
    // SAFETY: ea gueltig; old zeigt in sd oder ist null.
    let e = unsafe { SetEntriesInAclW(1, &ea, if present != 0 { old } else { std::ptr::null() }, &mut new_acl) };
    if e != ERROR_SUCCESS {
        return Err(e);
    }
    let _acl = Local(new_acl.cast());
    // SAFETY: nsd wird initialisiert.
    let mut nsd: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
    let nsd_p: *mut SECURITY_DESCRIPTOR = &mut nsd;
    // SAFETY: nsd_p gueltig; new_acl lebt bis zum Ende der Funktion.
    let done = unsafe {
        InitializeSecurityDescriptor(nsd_p.cast(), SECURITY_DESCRIPTOR_REVISION) != 0
            && SetSecurityDescriptorDacl(nsd_p.cast(), 1, new_acl, 0) != 0
            && SetServiceObjectSecurity(svc.raw(), DACL_SECURITY_INFORMATION, nsd_p.cast()) != 0
    };
    if done { Ok(()) } else { Err(last_error()) }
}

/// `PrepareTunnelService`: Starttyp "Manuell" + Rechte fuer den Dienst (falls `svc_sid` bekannt). Neben einem eigenen
/// Tunnel auch fuer den gleichnamigen der WireGuard-App: WG-AutoSwitch muss ihn anhalten koennen.
pub fn prepare_tunnel_service(scm: &Scm, tunnel: &str, svc_sid: Option<&str>) -> bool {
    let owner = owner_of(scm, tunnel);
    let shadowed = owner == Owner::Own && query_service(scm, Owner::App, tunnel) != TState::Missing;
    let ok = prepare_service(scm, owner, tunnel, svc_sid);
    (!shadowed || prepare_service(scm, Owner::App, tunnel, svc_sid)) && ok
}

fn prepare_service(scm: &Scm, owner: Owner, tunnel: &str, svc_sid: Option<&str>) -> bool {
    let Ok(h) = scm.service(&svc_name(owner, tunnel), READ_CONTROL | WRITE_DAC | SERVICE_CHANGE_CONFIG) else {
        return false;
    };
    // SAFETY: gueltiges Handle; null = unveraendert.
    let mut ok = unsafe {
        ChangeServiceConfigW(
            h.raw(),
            SERVICE_NO_CHANGE,
            SERVICE_DEMAND_START,
            SERVICE_NO_CHANGE,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        )
    } != 0;
    if let Some(sid) = svc_sid.filter(|s| !s.is_empty()) {
        ok = grant_service_control(&h, sid).is_ok() && ok;
    }
    ok
}

fn warn_failed(what: &str, code: u32) {
    warn(&cfmt(t("WARNUNG: %ls fehlgeschlagen (Fehler %lu).\n"), &[Arg::S(what), Arg::U(code.into())]));
}

/// `PrepareAllTunnels`: alle bekannten, installierten Tunnel vorbereiten. Probleme als Warnung (false).
pub fn prepare_all_tunnels(paths: &Paths, svc_sid: Option<&str>) -> bool {
    let Some(scm) = Scm::open(SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE) else {
        warn_failed(t("Dienststeuerung öffnen"), last_error());
        return false;
    };
    let cfg = load_config(&paths.cfg).ok();
    let (known, mut ok) = enum_tunnels(Some(&scm), cfg.as_deref());
    if !ok {
        let e = last_error();
        warn_failed(t("Tunnel-Dienste auflisten"), if e != 0 { e } else { ERROR_NOT_ENOUGH_MEMORY });
    }
    for name in known.iter().map(|k| &k.name) {
        if query_tunnel(&scm, name) != TState::Missing && !prepare_tunnel_service(&scm, name, svc_sid) {
            warn(&cfmt(
                t("WARNUNG: Rechte für «%ls» nicht vollständig gesetzt (erst «wgas install»?).\n"),
                &[Arg::S(name)],
            ));
            ok = false;
        }
    }
    ok
}

// =====================================================================================
// Tunnel installieren, ersetzen und entfernen (src/wgas.cpp: RunWireGuard, WaitServiceExists,
// TunnelServiceConfPath, UninstallTunnelService, WipeTunnelFiles, RemoveTunnel, WriteTunnelDpapi,
// GetTunnelFiles, LeftoverTunnelBak, RollbackTunnel, FinishTunnelTx, InstallTunnelTx)
// =====================================================================================

use crate::cli::common::print_error;
use crate::cli::out::{err, out};
use crate::scm::{TUNNEL_WAIT_MS, start_tunnel};
use crate::store::files::{file_exists, read_small_file, wipe_file, write_new_secure_file};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_FILENAME_EXCED_RANGE, ERROR_INVALID_DATA, ERROR_INVALID_NAME,
    ERROR_PATH_NOT_FOUND, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_TIMEOUT,
    ERROR_WRITE_FAULT, MAX_PATH,
};
use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW};
use windows_sys::Win32::System::Services::{QUERY_SERVICE_CONFIGW, QueryServiceConfigW, SERVICE_QUERY_CONFIG};

/// Verschluesselte Tunneldatei (`kDpapiSuffix`) und Klartext-Altbestand (`kPlainSuffix`).
pub const DPAPI_SUFFIX: &str = ".conf.dpapi";
pub const PLAIN_SUFFIX: &str = ".conf";
/// Alle Dateien eines Tunnels im Tunnelordner (`kTunSuffixes`).
const TUN_SUFFIXES: [&str; 4] = [".conf.dpapi.bak", ".conf.dpapi.tmp", ".conf.dpapi", ".conf"];
/// Verschluesselte .conf.dpapi: Inhalt + DPAPI-Kopf und -Polsterung (`kMaxTunnelFileBytes`).
pub const MAX_TUNNEL_FILE_BYTES: usize = 256 * 1024;

fn fits(s: &str, cap: usize) -> bool {
    s.encode_utf16().count() < cap
}

fn move_file(from: &str, to: &str, flags: u32) -> Result<(), u32> {
    let (f, t) = (wide(from), wide(to));
    // SAFETY: Pfade nullterminiert.
    if unsafe { MoveFileExW(f.as_ptr(), t.as_ptr(), flags) } != 0 { Ok(()) } else { Err(last_error()) }
}

/// `RunWireGuard`: `"wireguard.exe" <verb> "<arg>"`, hoechstens 60 s.
pub fn run_wireguard(paths: &Paths, verb: &str, arg: &str) -> u32 {
    if !file_exists(&paths.wg_exe) {
        return ERROR_FILE_NOT_FOUND;
    }
    let cmd = format!("\"{}\" {verb} \"{arg}\"", paths.wg_exe);
    if !fits(&cmd, (MAX_PATH as usize).saturating_mul(2).saturating_add(64)) {
        return ERROR_FILENAME_EXCED_RANGE;
    }
    crate::process::run_wait(&paths.wg_exe, &cmd, 60_000, false)
}

/// `WaitServiceExists`: bis 10 s warten, bis der Tunneldienst da (bzw. weg) ist.
pub fn wait_service_exists(scm: &Scm, tunnel: &str, exists: bool) -> bool {
    for _ in 0..100 {
        if (query_tunnel(scm, tunnel) != TState::Missing) == exists {
            return true;
        }
        // SAFETY: einfacher Systemaufruf.
        unsafe { windows_sys::Win32::System::Threading::Sleep(100) };
    }
    false
}

/// Befehlszeile eines eigenen Tunneldienstes.
pub fn own_command(host: &str, conf: &str) -> String {
    format!("\"{host}\" /service \"{conf}\"")
}

/// Naechstes Wort einer Befehlszeile (Anfuehrungszeichen ohne Sonderfaelle, wie Dienste sie eintragen) und der Rest.
fn next_word(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start_matches(' ');
    match s.strip_prefix('"') {
        Some(quoted) => quoted.split_once('"'),
        None => Some(s.split_once(' ').unwrap_or((s, ""))),
    }
}

/// Programm einer Dienst-Befehlszeile.
pub fn host_from_command(cmd: &str) -> Option<String> {
    next_word(cmd).map(|(exe, _)| exe.to_string()).filter(|e| !e.is_empty())
}

/// Konfigurationspfad aus der Befehlszeile eines Tunneldienstes: "...wireguard.exe" /tunnelservice <pfad> (App) bzw.
/// "...wgas-tunnel.exe" /service <pfad>. Laenger als ein Pfad sein darf gilt als abgeschnitten.
pub fn conf_from_command(cmd: &str) -> Option<String> {
    let (_, rest) = next_word(cmd)?;
    let (verb, rest) = next_word(rest)?;
    if !["/tunnelservice", "/service"].iter().any(|v| verb.eq_ignore_ascii_case(v)) {
        return None;
    }
    let (path, _) = next_word(rest)?;
    (!path.is_empty() && fits(path, MAX_PATH as usize)).then(|| path.to_string())
}

/// Befehlszeile eines Dienstes.
fn service_command(scm: &Scm, service: &str) -> Option<String> {
    let h = scm.service(service, SERVICE_QUERY_CONFIG).ok()?;
    let mut need = 0u32;
    // SAFETY: Groesse 0 fragt die noetige Groesse ab.
    unsafe { QueryServiceConfigW(h.raw(), std::ptr::null_mut(), 0, &mut need) };
    if need == 0 {
        return None;
    }
    let mut buf = vec![0u64; usize::try_from(need).ok()?.div_ceil(8)];
    let qc: *mut QUERY_SERVICE_CONFIGW = buf.as_mut_ptr().cast();
    // SAFETY: buf fasst need Bytes, 8-Byte-ausgerichtet.
    if unsafe { QueryServiceConfigW(h.raw(), qc, need, &mut need) } == 0 {
        return None;
    }
    // SAFETY: Zeiger zeigt in buf (oder ist null).
    Some(unsafe { crate::win::from_wide_ptr((*qc).lpBinaryPathName) })
}

/// `TunnelServiceConfPath`: Konfigurationspfad des massgebenden Dienstes.
pub fn tunnel_service_conf_path(scm: &Scm, tunnel: &str) -> Option<String> {
    service_conf_path(scm, owner_of(scm, tunnel), tunnel)
}

/// Konfigurationspfad genau dieses Dienstes.
pub fn service_conf_path(scm: &Scm, owner: Owner, tunnel: &str) -> Option<String> {
    conf_from_command(&service_command(scm, &svc_name(owner, tunnel))?)
}

/// Welcher Dienst unter diesem Namen schon da ist.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Existing {
    None,
    /// eigener Dienst (wgas-tunnel.exe)
    Own,
    /// Dienst der WireGuard-App mit einer Datei aus unserem Tunnelordner (von WG-AutoSwitch bis 2.0 angelegt)
    Ours,
    /// Tunnel, den der Benutzer in der WireGuard-App angelegt hat: nie veraendern
    Foreign,
    /// Zustand nicht abfragbar
    Unknown,
}

pub fn existing(scm: &Scm, p: &Paths, tunnel: &str) -> Existing {
    match query_service(scm, Owner::Own, tunnel) {
        TState::Missing => {}
        TState::Error => return Existing::Unknown,
        _ => return Existing::Own,
    }
    match query_service(scm, Owner::App, tunnel) {
        TState::Missing => return Existing::None,
        TState::Error => return Existing::Unknown,
        _ => {}
    }
    let Some(conf) = service_conf_path(scm, Owner::App, tunnel) else { return Existing::Unknown };
    let ours =
        [true, false].iter().any(|&d| tunnel_file_path(p, tunnel, d).is_some_and(|f| f.eq_ignore_ascii_case(&conf)));
    if ours { Existing::Ours } else { Existing::Foreign }
}

/// Startprogramm eines eigenen Tunneldienstes.
pub fn own_host(scm: &Scm, tunnel: &str) -> Option<String> {
    host_from_command(&service_command(scm, &svc_name(Owner::Own, tunnel))?)
}

/// Eigenen Tunneldienst anlegen (angehalten), mit Start/Stop-Recht fuer WG-AutoSwitch, falls dessen SID bekannt ist.
/// Die verschluesselte Tunneldatei muss schon an ihrem Platz liegen.
pub fn create_own_service(scm: &Scm, p: &Paths, tunnel: &str, sid: Option<&str>) -> Result<(), u32> {
    let conf = tunnel_file_path(p, tunnel, true).ok_or(ERROR_FILENAME_EXCED_RANGE)?;
    let svc = crate::scm::create_tunnel_service(scm, tunnel, &own_command(&crate::runtime::deploy(p)?, &conf))?;
    if let Some(sid) = sid.filter(|s| !s.is_empty())
        && let Err(e) = grant_service_control(&svc, sid)
    {
        let _ = crate::scm::delete_service(&svc);
        return Err(if e != 0 { e } else { ERROR_ACCESS_DENIED });
    }
    Ok(())
}

/// Eigenen Dienst auf die aktuelle Laufzeitkopie zeigen lassen (gilt ab dem naechsten Start).
pub fn set_own_command(scm: &Scm, p: &Paths, tunnel: &str) -> Result<(), u32> {
    set_own_host(scm, p, tunnel, &crate::runtime::deploy(p)?)
}

/// Wie `set_own_command`, mit diesem Startprogramm.
pub fn set_own_host(scm: &Scm, p: &Paths, tunnel: &str, host: &str) -> Result<(), u32> {
    let conf = tunnel_file_path(p, tunnel, true).ok_or(ERROR_FILENAME_EXCED_RANGE)?;
    let svc = scm.service(&svc_name(Owner::Own, tunnel), SERVICE_CHANGE_CONFIG)?;
    // auch fuer einen Dienst, dessen Anlegen unterbrochen wurde: ohne diesen SID-Typ startet WireGuard nicht
    crate::scm::set_unrestricted_sid(&svc)?;
    crate::scm::set_command(&svc, &own_command(host, &conf))
}

/// Eigenen Tunneldienst anhalten und loeschen; wartet, bis er wirklich weg ist. Fehlt er, ist das kein Fehler.
pub fn delete_own_service(scm: &Scm, tunnel: &str) -> Result<(), u32> {
    delete_tunnel_service(scm, Owner::Own, tunnel)
}

/// Wie `delete_own_service`, fuer genau diesen Dienst (`App`: nur, wenn er `Existing::Ours` ist).
pub fn delete_tunnel_service(scm: &Scm, owner: Owner, tunnel: &str) -> Result<(), u32> {
    let missing = || query_service(scm, owner, tunnel) == TState::Missing;
    if missing() {
        return Ok(());
    }
    match stop_service(scm, owner, tunnel, TUNNEL_WAIT_MS) {
        0 => {}
        _ if missing() => return Ok(()),
        e => return Err(e), // laeuft noch: nie nur zum Loeschen vormerken
    }
    match scm.service(&svc_name(owner, tunnel), SERVICE_DELETE).and_then(|h| crate::scm::delete_service(&h)) {
        // schon vorgemerkt (z. B. eben beim Anlegen gescheitert): nur noch warten
        Ok(()) | Err(ERROR_SERVICE_MARKED_FOR_DELETE | ERROR_SERVICE_DOES_NOT_EXIST) => {}
        Err(e) => return Err(e),
    }
    for _ in 0..100 {
        if missing() {
            return Ok(());
        }
        // SAFETY: einfacher Systemaufruf.
        unsafe { windows_sys::Win32::System::Threading::Sleep(100) };
    }
    Err(ERROR_TIMEOUT)
}

/// `WipeTunnelFiles`: alle Dateien eines Tunnels ueberschreiben und loeschen; false, wenn eine bleibt.
pub fn wipe_tunnel_files(paths: &Paths, name: &str) -> bool {
    let mut ok = true;
    for sfx in TUN_SUFFIXES {
        let file = format!(r"{}\{name}{sfx}", paths.tun_dir);
        if !fits(&file, MAX_PATH as usize) {
            print_error(name, ERROR_FILENAME_EXCED_RANGE);
            ok = false;
        } else if !wipe_file(&file) {
            print_error(&file, last_error());
            ok = false;
        }
    }
    ok
}

/// `RemoveTunnel`: einziger Weg, einen Tunnel zu entfernen; Dateien erst, wenn der Dienst sicher weg ist. Ein
/// gleichnamiger Tunnel, den der Benutzer in der WireGuard-App angelegt hat, bleibt unberuehrt.
pub fn remove_tunnel(paths: &Paths, scm: &Scm, name: &str) -> bool {
    let removed = delete_own_service(scm, name).and_then(|()| match existing(scm, paths, name) {
        Existing::Ours => delete_tunnel_service(scm, Owner::App, name),
        Existing::Unknown => Err(ERROR_ACCESS_DENIED),
        _ => Ok(()),
    });
    if let Err(e) = removed {
        print_error(t("Tunnel-Dienst entfernen"), e);
        return false;
    }
    wipe_tunnel_files(paths, name)
}

/// `WriteTunnelDpapi`: verschluesselt in die neue Datei `path` schreiben und durch Zuruecklesen pruefen.
pub fn write_tunnel_dpapi(stem: &str, plain: &[u8], path: &str) -> Result<(), u32> {
    if !wipe_file(path) {
        return Err(last_error()); // Rest eines abgebrochenen Laufs
    }
    let enc = crate::store::dpapi::protect_tunnel(stem, plain)?;
    let wrote = write_new_secure_file(path, &enc, crate::store::acl::SDDL_ADMIN_FILE);
    let checked = wrote.and_then(|()| {
        let raw = read_small_file(path, MAX_TUNNEL_FILE_BYTES, true)?;
        let mut back = crate::store::dpapi::unprotect_tunnel(stem, &raw)?;
        let same = back == plain;
        crate::win::secure_zero(&mut back); // entschluesselter privater Schluessel
        if same { Ok(()) } else { Err(ERROR_INVALID_DATA) }
    });
    if let Err(e) = checked {
        wipe_file(path);
        return Err(if e != 0 { e } else { ERROR_WRITE_FAULT });
    }
    Ok(())
}

/// Dateien eines Tunnels: <name>.conf.dpapi, Zwischenstand .tmp, Sicherung .bak, Altbestand .conf.
pub struct TunnelFiles {
    pub final_path: String,
    pub staged: String,
    pub bak: String,
    pub legacy: String,
}

/// `TunnelFilePath`: Pfad der Tunneldatei (`dpapi`: verschluesselt), nur fuer gueltige Namen.
pub fn tunnel_file_path(paths: &Paths, name: &str, dpapi: bool) -> Option<String> {
    let w: Vec<u16> = name.encode_utf16().collect();
    if !wgas_core::validate::is_valid_tunnel_name(&w) {
        return None;
    }
    let p = format!(r"{}\{name}{}", paths.tun_dir, if dpapi { DPAPI_SUFFIX } else { PLAIN_SUFFIX });
    fits(&p, MAX_PATH as usize).then_some(p)
}

/// `TunnelStemFromFile`: Tunnelname zu einer Datei im Tunnelordner (jede Endung eines Tunnels), sonst `None`.
pub fn tunnel_stem_from_file(file: &str) -> Option<String> {
    let stem = TUN_SUFFIXES.iter().find_map(|sfx| {
        let (stem, end) = file.split_at_checked(file.len().checked_sub(sfx.len())?)?;
        (!stem.is_empty() && end.eq_ignore_ascii_case(sfx)).then_some(stem)
    })?;
    let w: Vec<u16> = stem.encode_utf16().collect();
    wgas_core::validate::is_valid_tunnel_name(&w).then(|| stem.to_string())
}

/// `TunnelConfigExists`: gespeicherte Datei des Tunnels vorhanden (verschluesselt oder Altbestand)?
pub fn tunnel_config_exists(paths: &Paths, name: &str) -> bool {
    [true, false].iter().any(|&dpapi| tunnel_file_path(paths, name, dpapi).is_some_and(|f| file_exists(&f)))
}

/// `ReadTunnelConfig`: gespeicherten Tunnel lesen und entschluesseln, sonst den Klartext-Altbestand (<= 1.5.2).
pub fn read_tunnel_config(paths: &Paths, name: &str) -> Result<Secret, u32> {
    let path = |dpapi| tunnel_file_path(paths, name, dpapi).ok_or(ERROR_INVALID_NAME);
    match read_small_file(&path(true)?, MAX_TUNNEL_FILE_BYTES, true) {
        Ok(enc) => return crate::store::dpapi::unprotect_tunnel(name, &enc).map(Secret),
        Err(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => {}
        Err(e) => return Err(e),
    }
    let max = usize::try_from(wgas_core::backup::K_MAX_TUNNEL_BYTES).unwrap_or(0);
    read_small_file(&path(false)?, max, true)
        .map(Secret)
        .map_err(|e| if e == ERROR_PATH_NOT_FOUND { ERROR_FILE_NOT_FOUND } else { e })
}

pub fn tunnel_files(paths: &Paths, stem: &str) -> Option<TunnelFiles> {
    let final_path = tunnel_file_path(paths, stem, true)?;
    let legacy = tunnel_file_path(paths, stem, false)?;
    let staged = format!("{final_path}.tmp");
    let bak = format!("{final_path}.bak");
    (fits(&staged, MAX_PATH as usize) && fits(&bak, MAX_PATH as usize)).then_some(TunnelFiles {
        final_path,
        staged,
        bak,
        legacy,
    })
}

/// Bisheriger Stand eines Tunnels, festgehalten von `install_tunnel_tx`.
#[derive(Clone, Debug, Default)]
pub struct TunnelUndo {
    pub stem: String,
    /// <name>.conf.dpapi gab es schon; sie liegt jetzt als .bak daneben
    pub had_final: bool,
    /// bisheriger Dienst (`Own`, oder `App` mit unserer Datei); `None`: keiner, der uns gehoert
    pub old: Option<Owner>,
    pub was_running: bool,
    /// Konfigurationspfad des bisherigen Dienstes ("" = unbekannt)
    pub old_conf: String,
}

/// `LeftoverTunnelBak`: eine liegengebliebene .bak nie ueberschreiben. true = vorhanden (Meldung ausgegeben).
pub fn leftover_tunnel_bak(stem: &str, bak: &str) -> bool {
    if !file_exists(bak) {
        return false;
    }
    err(&cfmt(
        t(
            "Fehler: %ls stammt von einem abgebrochenen Vorgang und enthält vielleicht die einzige Kopie des bisherigen Tunnels «%ls». Sie wird nicht überschrieben. Bitte prüfen: Wird sie noch gebraucht, kopiere sie in einen anderen Ordner, benenne sie in «%ls.conf.dpapi» um und importiere sie mit «wgas import»; sonst lösche sie. Danach erneut versuchen.\n",
        ),
        &[Arg::S(bak), Arg::S(stem), Arg::S(stem)],
    ));
    true
}

/// Dienst der WireGuard-App wieder anlegen (nur beim Zuruecksetzen): sie startet ihn sofort, danach wie zuvor.
pub fn reinstall_app_service(
    paths: &Paths,
    scm: &Scm,
    name: &str,
    conf: &str,
    running: bool,
    sid: Option<&str>,
) -> bool {
    if !file_exists(conf)
        || run_wireguard(paths, "/installtunnelservice", conf) != 0
        || !wait_service_exists(scm, name, true)
    {
        return false;
    }
    prepare_tunnel_service(scm, name, sid);
    running || stop_service(scm, Owner::App, name, TUNNEL_WAIT_MS) == 0
}

/// `RollbackTunnel`: Tunnel auf den Stand `u` zuruecksetzen. `moved`: die neue Datei liegt schon an ihrem Platz.
pub fn rollback_tunnel(paths: &Paths, scm: &Scm, u: &TunnelUndo, moved: bool, sid: Option<&str>) -> bool {
    let Some(f) = tunnel_files(paths, &u.stem) else {
        print_error(&u.stem, ERROR_FILENAME_EXCED_RANGE);
        return false;
    };
    let was_new = !u.had_final && u.old.is_none();
    let mut keep = if u.had_final {
        f.bak.clone()
    } else if u.old.is_some() {
        if u.old_conf.is_empty() { f.legacy.clone() } else { u.old_conf.clone() }
    } else {
        paths.tun_dir.clone()
    };
    let mut restored = true;
    if moved {
        // Der eigene Dienst bleibt derselbe (nur anhalten); ein neu angelegter verschwindet wieder.
        let released = match u.old {
            Some(Owner::Own) => stop_service(scm, Owner::Own, &u.stem, TUNNEL_WAIT_MS) == 0,
            _ => delete_own_service(scm, &u.stem).is_ok(),
        };
        if released {
            wipe_file(&f.final_path);
        } else {
            restored = false;
        }
    } else {
        wipe_file(&f.staged);
    }
    if restored && u.had_final {
        if move_file(&f.bak, &f.final_path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH).is_ok() {
            keep = f.final_path.clone();
        } else {
            restored = false;
        }
    }
    if restored && u.old == Some(Owner::App) && query_service(scm, Owner::App, &u.stem) == TState::Missing {
        let conf = if !u.old_conf.is_empty() {
            u.old_conf.as_str()
        } else if u.had_final {
            f.final_path.as_str()
        } else {
            f.legacy.as_str()
        };
        restored = reinstall_app_service(paths, scm, &u.stem, conf, u.was_running, sid);
    }
    // auch, wenn der Dienst der WireGuard-App nur angehalten, aber nicht geloescht wurde
    if restored && u.old.is_some() && u.was_running && start_tunnel(scm, &u.stem) != 0 {
        restored = false;
    }
    if restored {
        out(&cfmt(t("Der bisherige Stand von «%ls» wurde wiederhergestellt.\n"), &[Arg::S(&u.stem)]));
    } else if was_new {
        err(&cfmt(
            t(
                "Fehler: Der neue Tunnel «%ls» liess sich nicht wieder entfernen. Bitte mit «wgas remove %ls» entfernen.\n",
            ),
            &[Arg::S(&u.stem), Arg::S(&u.stem)],
        ));
    } else {
        err(&cfmt(
            t(
                "Fehler: Der bisherige Tunnel «%ls» konnte nicht vollständig wiederhergestellt werden. Die Konfiguration liegt in %ls.\n",
            ),
            &[Arg::S(&u.stem), Arg::S(&keep)],
        ));
    }
    restored
}

/// `FinishTunnelTx`: nach Erfolg Sicherung und Klartext-Altbestand sicher loeschen.
pub fn finish_tunnel_tx(paths: &Paths, u: &TunnelUndo) {
    let Some(f) = tunnel_files(paths, &u.stem) else { return };
    let fail = |p: &str| {
        warn(&cfmt(
            t("WARNUNG: %ls liess sich nicht löschen (Fehler %lu).\n"),
            &[Arg::S(p), Arg::U(last_error().into())],
        ))
    };
    if u.had_final && !wipe_file(&f.bak) {
        fail(&f.bak);
    }
    if file_exists(&f.legacy) && !wipe_file(&f.legacy) {
        fail(&f.legacy);
    }
}

/// `InstallTunnelTx`: Tunnel transaktional installieren bzw. ersetzen. `keep_undo`: Sicherung und Altbestand
/// bleiben liegen, das Ergebnis beschreibt den bisherigen Stand (Abschluss spaeter mit `finish_tunnel_tx` oder
/// Ruecksetzen mit `rollback_tunnel(.., true, ..)`). `None` = fehlgeschlagen (Meldung ausgegeben, zurueckgesetzt).
pub fn install_tunnel_tx(
    paths: &Paths,
    scm: &Scm,
    stem: &str,
    plain: &[u8],
    sid: Option<&str>,
    keep_undo: bool,
) -> Option<TunnelUndo> {
    let Some(f) = tunnel_files(paths, stem) else {
        print_error(stem, ERROR_FILENAME_EXCED_RANGE);
        return None;
    };
    if leftover_tunnel_bak(stem, &f.bak) {
        return None;
    }
    // 1. Neue Fassung verschluesselt und geprueft neben die bisherige legen.
    if let Err(e) = write_tunnel_dpapi(stem, plain, &f.staged) {
        print_error(&f.staged, e);
        return None;
    }
    // 2. Bisherigen Stand festhalten: Dienst, dessen Konfigurationspfad, Datei als Sicherung.
    let old = match existing(scm, paths, stem) {
        Existing::Unknown => {
            wipe_file(&f.staged);
            print_error(stem, ERROR_ACCESS_DENIED);
            return None;
        }
        Existing::Own => Some(Owner::Own),
        Existing::Ours => Some(Owner::App),
        Existing::None | Existing::Foreign => None,
    };
    let state = old.map_or(TState::Missing, |o| query_service(scm, o, stem));
    let mut u = TunnelUndo {
        stem: stem.to_string(),
        had_final: file_exists(&f.final_path),
        old,
        was_running: matches!(state, TState::Running | TState::StartPending),
        old_conf: old.and_then(|o| service_conf_path(scm, o, stem)).unwrap_or_default(),
    };
    if u.had_final {
        // nie eine .bak ersetzen
        if let Err(e) = move_file(&f.final_path, &f.bak, MOVEFILE_WRITE_THROUGH) {
            wipe_file(&f.staged);
            print_error(&f.final_path, e);
            u.had_final = false;
            return None;
        }
    }
    // 3. Alten Dienst anhalten (eigener) bzw. entfernen (WireGuard-App), neue Datei einsetzen, Dienst bereitstellen.
    let mut e = 0u32;
    let mut what = String::new();
    let mut moved = false;
    if let Some(owner) = u.old {
        out(&cfmt(t("Bestehender Tunnel «%ls» wird ersetzt.\n"), &[Arg::S(stem)]));
        (e, what) = match owner {
            Owner::Own => (stop_service(scm, owner, stem, TUNNEL_WAIT_MS), t("Tunnel anhalten").to_string()),
            Owner::App => {
                (delete_tunnel_service(scm, owner, stem).err().unwrap_or(0), t("Tunnel-Dienst entfernen").to_string())
            }
        };
    }
    if e == 0 {
        match move_file(&f.staged, &f.final_path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) {
            Err(me) => {
                e = me;
                what = f.final_path.clone();
            }
            Ok(()) => {
                moved = true;
                what = t("Tunnel-Dienst anlegen").to_string();
                let ready = match u.old {
                    Some(Owner::Own) => set_own_command(scm, paths, stem),
                    _ => create_own_service(scm, paths, stem, sid),
                };
                e = ready.err().unwrap_or(0);
                // Lief der bisherige, muss auch der neue laufen: sonst zurueck zum bisherigen
                if e == 0 && u.was_running {
                    e = start_tunnel(scm, stem);
                    what = t("Tunnel starten").to_string();
                }
            }
        }
    }
    if e != 0 {
        print_error(&what, e);
        // Rueckabwicklung: neuen (evtl. halb installierten) Dienst und neue Datei entfernen, alten Stand zurueck.
        rollback_tunnel(paths, scm, &u, moved, sid);
        return None;
    }
    // 4. Erfolg: Starttyp/Rechte, Zustand wie vorher, Sicherung und Klartext-Altbestand sicher loeschen.
    if !prepare_tunnel_service(scm, stem, sid) {
        warn(&cfmt(
            t("WARNUNG: Rechte für «%ls» nicht vollständig gesetzt (erst «wgas install»?).\n"),
            &[Arg::S(stem)],
        ));
    }
    if !keep_undo {
        finish_tunnel_tx(paths, &u);
    }
    Some(u)
}
