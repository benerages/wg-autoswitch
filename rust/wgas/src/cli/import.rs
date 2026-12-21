//! `wgas import <a.conf|a.conf.dpapi> [...]` und `wgas remove <tunnel> [/force]` (`CmdImport`, `CmdRemove` mit
//! `ReadTunnelConf`, `ReadTunnelDpapi`, `SameFile`, `InstallFromStoredFile`, `AdoptImportedDefault` in src/wgas.cpp).
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::Ctx;
use super::common::{
    commit_failsafe, configured_tunnels, file_exists, notify_service, print_error, require_admin, tunnel_label,
};
use super::out::{Mode, err, out, warn};
use super::setconfig::commit_config;
use crate::cfmt::{Arg, cfmt};
use crate::config::load_config;
use crate::i18n::t;
use crate::scm::{Scm, TState, TUNNEL_WAIT_MS, query_tunnel, stop_tunnel};
use crate::store::acl::{SDDL_ADMIN_DIR, admin_sddl, config_is_secure, create_secure_dir, service_sid};
use crate::store::files::read_small_file;
use crate::store::paths::Paths;
use crate::store::registry::failsafe_read;
use crate::tunnelconf::{Issue, check};
use crate::tunnels::{
    DPAPI_SUFFIX, MAX_TUNNEL_FILE_BYTES, PLAIN_SUFFIX, install_tunnel_tx, prepare_tunnel_service, remove_tunnel,
    run_wireguard, tunnel_file_path, tunnel_service_conf_path, wait_service_exists,
};
use crate::win::{Handle, last_error, wide};
use wgas_core::backup::K_MAX_TUNNEL_BYTES;
use wgas_core::config::add_tunnel;
use wgas_core::types::K_MAX_TUNNELS;
use wgas_core::validate::{is_valid_tunnel_name, str_ieq};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_SERVICE_DOES_NOT_EXIST, GENERIC_READ,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GetFileInformationByHandle, GetFileSizeEx, OPEN_EXISTING, ReadFile,
};
use windows_sys::Win32::System::Services::SC_MANAGER_CONNECT;

fn w16(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// Meldung zu `check` ausgeben; true = in Ordnung.
pub(super) fn check_conf(path: &str, buf: &[u8]) -> bool {
    match check(buf) {
        Ok(()) => true,
        Err(Issue::Utf16) => {
            err(&cfmt(t("Fehler: %ls ist UTF-16. Bitte als UTF-8 oder ANSI speichern.\n"), &[Arg::S(path)]));
            false
        }
        Err(Issue::TwoInterfaces) => {
            err(&cfmt(t("Fehler: %ls enthält mehr als eine [Interface]-Sektion.\n"), &[Arg::S(path)]));
            false
        }
        Err(Issue::Missing(what)) => {
            err(&cfmt(
                t("Fehler: %ls ist keine vollständige WireGuard-Konfiguration («%hs» fehlt).\n"),
                &[Arg::S(path), Arg::S(what)],
            ));
            false
        }
    }
}

fn too_big_or_unreadable(path: &str) {
    err(&cfmt(t("Fehler: %ls ist leer, zu gross oder nicht lesbar.\n"), &[Arg::S(path)]));
}

/// `ReadTunnelConf`: Klartext-.conf lesen (1 .. 64 KiB) und pruefen.
fn read_tunnel_conf(path: &str) -> Option<Vec<u8>> {
    let w = wide(path);
    // SAFETY: w nullterminiert.
    let h = unsafe {
        CreateFileW(w.as_ptr(), GENERIC_READ, FILE_SHARE_READ, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut())
    };
    let Some(h) = Handle::new(h) else {
        print_error(path, last_error());
        return None;
    };
    let mut size = 0i64;
    // SAFETY: gueltiges Handle.
    let sized = unsafe { GetFileSizeEx(h.raw(), &mut size) } != 0;
    let ok_size = sized && size > 0 && size <= i64::from(K_MAX_TUNNEL_BYTES);
    let mut buf = vec![0u8; if ok_size { usize::try_from(size).unwrap_or(0) } else { 0 }];
    let mut got = 0u32;
    let want = u32::try_from(buf.len()).unwrap_or(0);
    // SAFETY: buf fasst want Bytes.
    let read = ok_size && unsafe { ReadFile(h.raw(), buf.as_mut_ptr(), want, &mut got, std::ptr::null_mut()) } != 0;
    drop(h);
    if !read || got != want {
        crate::win::secure_zero(&mut buf);
        too_big_or_unreadable(path);
        return None;
    }
    if !check_conf(path, &buf) {
        crate::win::secure_zero(&mut buf);
        return None;
    }
    Some(buf)
}

/// `ReadTunnelDpapi`: gesicherte <name>.conf.dpapi dieses Rechners entschluesseln und pruefen.
fn read_tunnel_dpapi(path: &str, stem: &str) -> Option<Vec<u8>> {
    let enc = match read_small_file(path, MAX_TUNNEL_FILE_BYTES, false) {
        Ok(e) => e,
        Err(e) => {
            print_error(path, e);
            return None;
        }
    };
    let mut plain = match crate::store::dpapi::unprotect_tunnel(stem, &enc) {
        Ok(p) => p,
        Err(ue) => {
            err(&cfmt(
                t(
                    "Fehler: %ls lässt sich nicht entschlüsseln (Fehler %lu). Verschlüsselte Tunneldateien gelten nur auf dem Rechner, auf dem sie gespeichert wurden, und nur unter ihrem ursprünglichen Namen.\n",
                ),
                &[Arg::S(path), Arg::U(ue.into())],
            ));
            return None;
        }
    };
    if plain.is_empty() || plain.len() > K_MAX_TUNNEL_BYTES as usize {
        crate::win::secure_zero(&mut plain);
        too_big_or_unreadable(path);
        return None;
    }
    if !check_conf(path, &plain) {
        crate::win::secure_zero(&mut plain);
        return None;
    }
    Some(plain)
}

/// `SameFile`: gleiches Volume, gleiche Datei-ID - unabhaengig von der Schreibweise des Pfads.
pub(super) fn same_file(a: &str, b: &str) -> bool {
    let info = |p: &str| -> Option<BY_HANDLE_FILE_INFORMATION> {
        let w = wide(p);
        // SAFETY: w nullterminiert.
        let h = Handle::new(unsafe {
            CreateFileW(
                w.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        })?;
        // SAFETY: fi beschreibbar.
        let mut fi: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: gueltiges Handle.
        (unsafe { GetFileInformationByHandle(h.raw(), &mut fi) } != 0).then_some(fi)
    };
    match (info(a), info(b)) {
        (Some(x), Some(y)) => {
            x.dwVolumeSerialNumber == y.dwVolumeSerialNumber
                && x.nFileIndexHigh == y.nFileIndexHigh
                && x.nFileIndexLow == y.nFileIndexLow
        }
        _ => false,
    }
}

/// `InstallFromStoredFile`: Quelle IST die gespeicherte Datei - nur den Dienst (neu) einrichten. Nutzt ein
/// vorhandener Dienst gleichen Namens eine andere Datei, wird er transaktional umgestellt.
fn install_from_stored_file(p: &Paths, scm: &Scm, stem: &str, stored: &str, plain: &[u8], sid: Option<&str>) -> bool {
    let before = query_tunnel(scm, stem);
    if before == TState::Error {
        print_error(stem, ERROR_ACCESS_DENIED);
        return false;
    }
    if before != TState::Missing {
        let same = tunnel_service_conf_path(scm, stem).is_some_and(|conf| same_file(&conf, stored));
        if !same {
            return install_tunnel_tx(p, scm, stem, plain, sid, false).is_some();
        }
    } else {
        let rc = run_wireguard(p, "/installtunnelservice", stored);
        if rc != 0 || !wait_service_exists(scm, stem, true) {
            print_error("wireguard.exe /installtunnelservice", if rc != 0 { rc } else { ERROR_SERVICE_DOES_NOT_EXIST });
            return false;
        }
        let se = stop_tunnel(scm, stem, TUNNEL_WAIT_MS); // ab jetzt entscheidet WG-AutoSwitch
        if se != 0 {
            warn(&cfmt(
                t("WARNUNG: %ls fehlgeschlagen (Fehler %lu).\n"),
                &[Arg::S(t("Tunnel anhalten")), Arg::U(se.into())],
            ));
        }
    }
    if !prepare_tunnel_service(scm, stem, sid) {
        warn(&cfmt(
            t("WARNUNG: Rechte für «%ls» nicht vollständig gesetzt (erst «wgas install»?).\n"),
            &[Arg::S(stem)],
        ));
    }
    true
}

/// `AdoptImportedDefault`: ist der Standardtunnel nicht installiert (Beispielkonfiguration), den ersten Import
/// eintragen (ueber denselben gepruefen Weg wie setconfig); danach Fail-safe nachfuehren.
fn adopt_imported_default(p: &Paths, scm: &Scm, imported: &str, sid: Option<&str>) -> bool {
    if !file_exists(&p.cfg) {
        return true;
    }
    if let Err(e) = config_is_secure(p) {
        warn(&cfmt(t("WARNUNG: %ls\n"), &[Arg::S(&e)])); // nichts aus einer unsicheren Datei uebernehmen
        return true;
    }
    let Ok(mut cfg) = load_config(&p.cfg) else { return true }; // fehlerhafte Konfiguration nicht still ersetzen
    if query_tunnel(scm, &tunnel_label(&cfg, cfg.default_tunnel)) == TState::Missing {
        let Some(idx) = add_tunnel(&mut cfg, &w16(imported)) else {
            err(&cfmt(t("Fehler: config.ini enthält schon %d Tunnel.\n"), &[Arg::I(K_MAX_TUNNELS as i64)]));
            return false;
        };
        cfg.default_tunnel = idx;
        let Some(committed) = commit_config(p, &cfg, sid) else { return false };
        cfg = committed;
        out(&cfmt(t("default_tunnel = %ls in config.ini eingetragen.\n"), &[Arg::S(imported)]));
    }
    commit_failsafe(&cfg)
}

/// Endung pruefen (ohne Gross/klein) und Tunnelnamen davor liefern; `(stem, dpapi)`.
fn split_name(base: &str) -> Option<(&str, bool)> {
    let ends = |sfx: &str| {
        base.len() > sfx.len()
            && base.get(base.len().saturating_sub(sfx.len())..).is_some_and(|e| e.eq_ignore_ascii_case(sfx))
    };
    let dpapi = ends(DPAPI_SUFFIX);
    let sfx = if dpapi { DPAPI_SUFFIX } else { PLAIN_SUFFIX };
    if !dpapi && !ends(PLAIN_SUFFIX) {
        return None;
    }
    base.get(..base.len().saturating_sub(sfx.len())).map(|s| (s, dpapi))
}

pub fn import(ctx: &Ctx, files: &[String]) -> i32 {
    if !require_admin() {
        return 1;
    }
    let p = &ctx.paths;
    if !file_exists(&p.wg_exe) {
        print_error(t("WireGuard für Windows nicht installiert"), ERROR_FILE_NOT_FOUND);
        return 1;
    }
    let sid = service_sid();
    let sid = sid.as_deref();
    if let Err(e) = create_secure_dir(&p.data_dir, &admin_sddl(true, sid))
        .and_then(|()| create_secure_dir(&p.tun_dir, SDDL_ADMIN_DIR))
    {
        print_error(t("Dateirechte setzen"), e);
        return 1;
    }
    let Some(scm) = Scm::open(SC_MANAGER_CONNECT) else {
        print_error(t("Dienststeuerung öffnen"), last_error());
        return 1;
    };
    let mut first_imported: Option<String> = None;
    let mut failures = 0u32;
    let mut any_plain = false;
    for src in files {
        let base = src.rsplit(['\\', '/']).next().unwrap_or(src);
        // <name>.conf (Klartext) oder <name>.conf.dpapi (Sicherung aus dem Tunnelordner dieses Rechners)
        let Some((stem, is_dpapi)) = split_name(base) else {
            err(&cfmt(t("Fehler: %ls – erwartet wird eine .conf- oder .conf.dpapi-Datei.\n"), &[Arg::S(src)]));
            failures = failures.saturating_add(1);
            continue;
        };
        if !is_valid_tunnel_name(&w16(stem)) {
            err(&cfmt(
                t("Fehler: Dateiname «%ls» ist kein gültiger Tunnelname (A-Z a-z 0-9 _ = + . -, max. 32).\n"),
                &[Arg::S(base)],
            ));
            failures = failures.saturating_add(1);
            continue;
        }
        let read = if is_dpapi { read_tunnel_dpapi(src, stem) } else { read_tunnel_conf(src) };
        let Some(mut buf) = read else {
            failures = failures.saturating_add(1);
            continue;
        };
        let body = buf.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&buf); // UTF-8-BOM
        let stored = if is_dpapi { tunnel_file_path(p, stem, true).filter(|s| same_file(src, s)) } else { None };
        // Verschluesselt und transaktional - ein Fehler laesst den bisherigen Tunnel unangetastet.
        let ok = match &stored {
            Some(s) => install_from_stored_file(p, &scm, stem, s, body, sid),
            None => install_tunnel_tx(p, &scm, stem, body, sid, false).is_some(),
        };
        crate::win::secure_zero(&mut buf);
        if !ok {
            failures = failures.saturating_add(1);
            continue;
        }
        if !is_dpapi {
            any_plain = true;
        }
        if first_imported.is_none() {
            first_imported = Some(stem.to_string());
        }
        out(&cfmt(t("Tunnel «%ls» importiert.\n"), &[Arg::S(stem)]));
    }
    if let Some(first) = first_imported {
        if !adopt_imported_default(p, &scm, &first, sid) {
            failures = failures.saturating_add(1);
        }
        if super::out::mode() != Mode::Gui && any_plain {
            out(&cfmt(
                t(
                    "\nSICHERHEIT: Die Quelldatei enthält den privaten Schlüssel. Bitte löschen,\n            die Kopie liegt geschützt in %ls.\n",
                ),
                &[Arg::S(&p.tun_dir)],
            ));
        }
        if !notify_service() {
            failures = failures.saturating_add(1);
        }
    }
    if failures > 0 { 1 } else { 0 }
}

/// `CmdRemove`; `force` (/force): auch entfernen, wenn sich eine vorhandene config.ini nicht lesen laesst.
pub fn remove(ctx: &Ctx, name: &str, force: bool) -> i32 {
    if !require_admin() {
        return 1;
    }
    let p = &ctx.paths;
    let nw = w16(name);
    if !is_valid_tunnel_name(&nw) {
        err(t("Ungültiger Tunnelname.\n"));
        return 2;
    }
    // Einen Tunnel, den config.ini oder der Fail-safe noch braucht, nicht entfernen.
    match load_config(&p.cfg) {
        Ok(cfg) => {
            if configured_tunnels(&cfg).iter().any(|t| str_ieq(&w16(t), &nw)) {
                err(&cfmt(
                    t(
                        "Fehler: config.ini verwendet «%ls» noch (Standardtunnel oder Regel). Bitte zuerst dort einen anderen Tunnel wählen.\n",
                    ),
                    &[Arg::S(name)],
                ));
                return 1;
            }
        }
        Err(e) if file_exists(&p.cfg) && !force => {
            // Ungueltige Datei: ob sie den Tunnel noch braucht, laesst sich nicht pruefen - nicht still entfernen.
            err(&cfmt(
                t(
                    "Fehler: config.ini ist ungültig (%ls), daher lässt sich nicht prüfen, ob sie «%ls» noch verwendet. Bitte zuerst die Konfiguration korrigieren, oder trotzdem entfernen mit «wgas remove %ls /force».\n",
                ),
                &[Arg::S(&e), Arg::S(name), Arg::S(name)],
            ));
            return 1;
        }
        Err(_) => {}
    }
    if failsafe_read().is_some_and(|f| str_ieq(&w16(&f), &nw)) {
        err(&cfmt(
            t(
                "Fehler: «%ls» ist der Fail-safe-Tunnel. Bitte zuerst einen anderen installierten Standardtunnel festlegen und übernehmen.\n",
            ),
            &[Arg::S(name)],
        ));
        return 1;
    }
    let Some(scm) = Scm::open(SC_MANAGER_CONNECT) else {
        print_error(t("Dienststeuerung öffnen"), last_error());
        return 1;
    };
    let removed = remove_tunnel(p, &scm, name); // Dateien erst nach erfolgreicher Deinstallation
    drop(scm);
    if !removed {
        return 1;
    }
    out(&cfmt(t("Tunnel «%ls» entfernt.\n"), &[Arg::S(name)]));
    if notify_service() { 0 } else { 1 }
}
