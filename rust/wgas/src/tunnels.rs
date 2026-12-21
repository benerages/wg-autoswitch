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
use crate::scm::{Scm, TState, enum_tunnels, query_tunnel, svc_name};
use crate::store::paths::Paths;
use crate::win::{Local, last_error, wide};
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

/// `GrantServiceControl`: Dienst-ACL um Start/Stop/Status fuer `sid` ergaenzen.
fn grant_service_control(svc: &Scm, sid: &str) -> bool {
    let sid_w = wide(sid);
    let mut psid: PSID = std::ptr::null_mut();
    // SAFETY: sid_w nullterminiert; psid wird freigegeben.
    if unsafe { ConvertStringSidToSidW(sid_w.as_ptr(), &mut psid) } == 0 {
        return false;
    }
    let _psid = Local(psid);
    let mut need = 0u32;
    let mut probe = [0u8; 8];
    // SAFETY: Groesse 0 fragt die noetige Groesse ab.
    unsafe {
        QueryServiceObjectSecurity(svc.raw(), DACL_SECURITY_INFORMATION, probe.as_mut_ptr().cast(), 0, &mut need)
    };
    if need == 0 {
        return false;
    }
    // 8-Byte-ausgerichteter Puffer fuer den Sicherheitsbeschreiber
    let mut sd = vec![0u64; usize::try_from(need).unwrap_or(0).div_ceil(8)];
    // SAFETY: sd fasst need Bytes.
    if unsafe {
        QueryServiceObjectSecurity(svc.raw(), DACL_SECURITY_INFORMATION, sd.as_mut_ptr().cast(), need, &mut need)
    } == 0
    {
        return false;
    }
    let (mut present, mut defaulted) = (0, 0);
    let mut old: *mut ACL = std::ptr::null_mut();
    // SAFETY: sd ist ein gueltiger Beschreiber.
    if unsafe { GetSecurityDescriptorDacl(sd.as_mut_ptr().cast(), &mut present, &mut old, &mut defaulted) } == 0 {
        return false;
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
    if unsafe { SetEntriesInAclW(1, &ea, if present != 0 { old } else { std::ptr::null() }, &mut new_acl) }
        != ERROR_SUCCESS
    {
        return false;
    }
    let _acl = Local(new_acl.cast());
    // SAFETY: nsd wird initialisiert.
    let mut nsd: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
    let nsd_p: *mut SECURITY_DESCRIPTOR = &mut nsd;
    // SAFETY: nsd_p gueltig; new_acl lebt bis zum Ende der Funktion.
    unsafe {
        InitializeSecurityDescriptor(nsd_p.cast(), SECURITY_DESCRIPTOR_REVISION) != 0
            && SetSecurityDescriptorDacl(nsd_p.cast(), 1, new_acl, 0) != 0
            && SetServiceObjectSecurity(svc.raw(), DACL_SECURITY_INFORMATION, nsd_p.cast()) != 0
    }
}

/// `PrepareTunnelService`: Starttyp "Manuell" + Rechte fuer den Dienst (falls `svc_sid` bekannt).
pub fn prepare_tunnel_service(scm: &Scm, tunnel: &str, svc_sid: Option<&str>) -> bool {
    let Ok(h) = scm.service(&svc_name(tunnel), READ_CONTROL | WRITE_DAC | SERVICE_CHANGE_CONFIG) else {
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
        ok = grant_service_control(&h, sid) && ok;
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
    for name in &known {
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
