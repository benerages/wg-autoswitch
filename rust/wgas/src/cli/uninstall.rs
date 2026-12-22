//! `wgas uninstall [/purge] [/nofiles]` (`CmdUninstall`, `PurgeData`, `CleanDir` in src/wgas.cpp).
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::Ctx;
use super::common::{SVC_NAME, print_error};
use super::out::{err, out, warn};
use crate::cfmt::{Arg, cfmt};
use crate::i18n::t;
use crate::scm::{self, Owner, SVC_WAIT_MS, Scm};
use crate::store::acl::service_sid;
use crate::store::files::{is_reparse_point, wipe_file};
use crate::store::paths::Paths;
use crate::store::registry;
use crate::tunnels::{Existing, delete_own_service, existing, remove_tunnel, tunnel_stem_from_file};
use crate::win::{last_error, wide};
use std::os::windows::fs::MetadataExt;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SERVICE_DOES_NOT_EXIST,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, DeleteFileW, FILE_ATTRIBUTE_DIRECTORY, MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW, RemoveDirectoryW,
};
use windows_sys::Win32::System::Services::{SERVICE_QUERY_STATUS, SERVICE_STOP};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Flags {
    /// auch Tunnel und Konfiguration entfernen
    pub purge: bool,
    /// Programmdateien nicht anfassen - das MSI-Paket entfernt sie selbst. Sonst wuerde ein verzoegertes Loeschen beim
    /// Neustart eine bis dahin neu installierte wgas.exe treffen.
    pub keep_files: bool,
}

impl Flags {
    /// Unbekannte Argumente werden wie in 1.10 ignoriert.
    pub fn parse(args: &[String]) -> Flags {
        let has = |name: &str| {
            args.iter().any(|a| {
                a.strip_prefix("--").or_else(|| a.strip_prefix('/')).is_some_and(|n| n.eq_ignore_ascii_case(name))
            })
        };
        Flags { purge: has("purge"), keep_files: has("nofiles") }
    }
}

fn missing(e: u32) -> bool {
    matches!(e, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)
}

/// Datei loeschen; fehlt sie, ist das kein Fehler.
fn delete_file(path: &str) -> Result<(), u32> {
    let w = wide(path);
    // SAFETY: w nullterminiert.
    if unsafe { DeleteFileW(w.as_ptr()) } != 0 {
        return Ok(());
    }
    let e = last_error();
    if missing(e) { Ok(()) } else { Err(e) }
}

/// Leeren Ordner (oder eine Umleitung) entfernen; fehlt er, ist das kein Fehler.
fn remove_dir(path: &str) -> Result<(), u32> {
    let w = wide(path);
    // SAFETY: w nullterminiert.
    if unsafe { RemoveDirectoryW(w.as_ptr()) } != 0 {
        return Ok(());
    }
    let e = last_error();
    if missing(e) { Ok(()) } else { Err(e) }
}

fn wipe(path: &str) -> Result<(), u32> {
    if wipe_file(path) { Ok(()) } else { Err(last_error()) }
}

/// Namen der Dateien (nicht Ordner) in `dir`; fehlt der Ordner, keine.
fn file_names(dir: &str) -> Result<Vec<String>, u32> {
    let code = |e: std::io::Error| e.raw_os_error().and_then(|c| u32::try_from(c).ok()).unwrap_or(ERROR_PATH_NOT_FOUND);
    let entries = match std::fs::read_dir(dir).map_err(code) {
        Ok(e) => e,
        Err(e) if missing(e) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(code)?;
        if entry.metadata().map_err(code)?.file_attributes() & FILE_ATTRIBUTE_DIRECTORY == 0 {
            // Namen mit einzelnen Surrogaten sind so nicht oeffenbar: der Ordner bleibt stehen und wird gemeldet
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    Ok(names)
}

/// `CleanDir`: Ordner leeren und entfernen (Umleitungen werden nur entfernt, nie durchlaufen). `overwrite`: Dateien
/// vor dem Loeschen ueberschreiben.
pub fn clean_dir(dir: &str, overwrite: bool) -> bool {
    if is_reparse_point(dir) {
        return remove_dir(dir).is_ok();
    }
    let mut ok = true;
    for name in file_names(dir).unwrap_or_default() {
        let file = format!(r"{dir}\{name}");
        if let Err(e) = if overwrite { wipe(&file) } else { delete_file(&file) } {
            print_error(&file, e);
            ok = false;
        }
    }
    remove_dir(dir).is_ok() && ok
}

/// `PurgeData`: alle Tunnel ueber denselben Weg wie "remove", Schluesseldateien ueberschrieben, dann Konfiguration und
/// Ordner. `false`, wenn etwas zurueckbleibt.
pub fn purge_data(p: &Paths, scm: &Scm) -> bool {
    // Strenger als 1.10: durch eine Umleitung hindurch wuerden fremde Dateien ueberschrieben und geloescht.
    if let Some(dir) = [&p.data_dir, &p.tun_dir].into_iter().find(|d| is_reparse_point(d)) {
        print_error(dir, ERROR_ACCESS_DENIED);
        return false;
    }
    let mut ok = true;
    match file_names(&p.tun_dir) {
        Err(e) => {
            print_error(&p.tun_dir, e);
            ok = false;
        }
        Ok(mut names) => {
            // Tunnel zuerst: solange einer laeuft, haelt er WireGuards log.bin offen
            names.sort_by_key(|n| tunnel_stem_from_file(n).is_none());
            for name in names {
                if let Some(stem) = tunnel_stem_from_file(&name) {
                    let had_service = matches!(existing(scm, p, &stem), Existing::Own | Existing::Ours);
                    if !remove_tunnel(p, scm, &stem) {
                        ok = false;
                    } else if had_service {
                        out(&cfmt(t("Tunnel «%ls» entfernt.\n"), &[Arg::S(&stem)]));
                    }
                } else {
                    let file = format!(r"{}\{name}", p.tun_dir);
                    if let Err(e) = wipe(&file) {
                        print_error(&file, e);
                        ok = false;
                    }
                }
            }
        }
    }
    ok &= clean_dir(&format!(r"{}\edit", p.tun_dir), true);
    ok &= clean_dir(&format!(r"{}\update", p.data_dir), false);
    // Konfiguration samt Sicherung/Zwischenstand und die Protokolle der Updates (sonst bliebe der Ordner stehen).
    for file in [
        p.cfg.clone(),
        format!("{}.tmp", p.cfg),
        format!("{}.bak", p.cfg),
        format!(r"{}\update.log", p.data_dir),
        format!(r"{}\update-msi.log", p.data_dir),
    ] {
        if let Err(e) = delete_file(&file) {
            print_error(&file, e);
            ok = false;
        }
    }
    if ok && let Err(e) = remove_dir(&p.tun_dir).and_then(|()| remove_dir(&p.data_dir)) {
        print_error(&p.data_dir, e);
        ok = false;
    }
    ok
}

/// Dienst anhalten, seine Firewall-Rechte zuruecknehmen und ihn loeschen. `false` = er besteht noch.
fn remove_service(scm: &Scm) -> bool {
    let svc = match scm.service(SVC_NAME, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE) {
        Ok(s) => s,
        Err(ERROR_SERVICE_DOES_NOT_EXIST) => return true,
        Err(e) => {
            print_error(t("Dienst löschen"), e);
            return false;
        }
    };
    let mut ok = true;
    if let Err(e) = scm::stop_and_wait(&svc, SVC_WAIT_MS) {
        print_error(t("Dienst anhalten"), e);
        ok = false;
    }
    // Firewall-Rechte der Portal-Anmeldung zuruecknehmen, solange sich die Dienst-SID noch aufloesen laesst.
    let revoked = match service_sid() {
        Some(sid) => crate::wfp::grant_service(&sid, false),
        None => Err(last_error()),
    };
    if let Err(e) = revoked {
        warn(&cfmt(
            t("WARNUNG: Firewall-Rechte der Portal-Anmeldung nicht entfernt (Fehler 0x%08lX).\n"),
            &[Arg::U(e.into())],
        ));
    }
    match scm::delete_service(&svc) {
        Ok(()) => out(t("Dienst entfernt.\n")),
        Err(e) => {
            print_error(t("Dienst löschen"), e);
            ok = false;
        }
    }
    ok
}

/// Daten- und Tunnelordner gehoeren SYSTEM/Administratoren (oder fehlen)? Ohne Installation darf jeder Benutzer Ordner
/// unter ProgramData anlegen - einen untergeschobenen raeumt der Administrator-Prozess nicht auf.
fn own_folders(p: &Paths) -> bool {
    for dir in [&p.data_dir, &p.tun_dir] {
        if let Err(e) = crate::store::acl::check_dir_owner(dir)
            && !missing(e)
        {
            print_error(dir, e);
            return false;
        }
    }
    true
}

pub fn run(ctx: &Ctx, flags: Flags) -> i32 {
    let p = &ctx.paths;
    let Some(scm) = Scm::open_connect() else {
        print_error(t("Dienststeuerung öffnen"), last_error());
        return 1;
    };
    // Ohne entfernten Dienst keine Daten loeschen (der Dienst wuerde sonst ohne Konfiguration weiterlaufen).
    if !remove_service(&scm) {
        return 1;
    }
    for key in [registry::EVENT_KEY, registry::REG_KEY] {
        if let Err(e) = registry::delete_key(key) {
            warn(&cfmt(t("WARNUNG: %ls fehlgeschlagen (Fehler %lu).\n"), &[Arg::S(key), Arg::U(e.into())]));
        }
    }
    registry::delete_autostart();

    let mut had_fail = false;
    let dir = [Arg::S(&p.data_dir)];
    if !flags.purge {
        out(&cfmt(
            t("Konfiguration und Tunnel bleiben erhalten (%ls). Alles entfernen: wgas uninstall /purge\n"),
            &dir,
        ));
    } else if stop_own_tunnels(&scm) && own_folders(p) && purge_data(p, &scm) {
        out(t("Konfiguration und Tunnel-Dateien entfernt.\n"));
    } else {
        err(&cfmt(
            t("Fehler: Nicht alle Tunnel-Dateien konnten entfernt werden (siehe oben); %ls bitte prüfen.\n"),
            &dir,
        ));
        had_fail = true;
    }
    // Ihr Programm verschwindet: eigene Tunneldienste gehen mit, die Tunneldateien bleiben (ausser /purge)
    if !remove_own_tunnels(p, &scm) {
        had_fail = true;
    }
    if !flags.keep_files {
        remove_programs(p);
    }
    i32::from(had_fail)
}

/// Alle eigenen Tunneldienste; `false` = Liste unvollstaendig (Meldung ausgegeben).
fn own_tunnels(scm: &Scm) -> (Vec<scm::Known>, bool) {
    let (mut known, ok) = scm::enum_tunnels(Some(scm), None);
    if !ok {
        print_error(t("Tunnel-Dienste auflisten"), last_error());
    }
    known.retain(|k| k.owner == Owner::Own);
    (known, ok)
}

/// Eigene Tunnel anhalten, auch solche ohne Tunneldatei: sie halten sonst log.bin im Tunnelordner offen.
fn stop_own_tunnels(scm: &Scm) -> bool {
    let (known, mut ok) = own_tunnels(scm);
    for k in known {
        let e = scm::stop_service(scm, Owner::Own, &k.name, scm::TUNNEL_WAIT_MS);
        if e != 0 {
            print_error(t("Tunnel anhalten"), e);
            ok = false;
        }
    }
    ok
}

/// Alle eigenen Tunneldienste und die Laufzeitkopien entfernen; `false` = etwas bleibt zurueck (Meldung ausgegeben).
fn remove_own_tunnels(p: &Paths, scm: &Scm) -> bool {
    let (known, mut ok) = own_tunnels(scm);
    for k in known {
        if let Err(e) = delete_own_service(scm, &k.name) {
            print_error(t("Tunnel-Dienst entfernen"), e);
            ok = false;
        }
    }
    if let Err(e) = crate::runtime::remove_all(p) {
        print_error(&format!(r"{}\runtime", p.prog_dir), e);
        ok = false;
    }
    // erst danach: sind die Kopien weg, laeuft sicher kein Tunnelprozess mehr, der den Treiber noch benutzt
    if ok {
        crate::runtime::delete_driver(p);
    }
    ok
}

fn delete_at_reboot(path: &str) {
    let w = wide(path);
    // SAFETY: w nullterminiert; kein Ziel = beim Neustart loeschen.
    unsafe { MoveFileExW(w.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
}

fn delete_or_defer(path: &str) {
    if delete_file(path).is_err() {
        delete_at_reboot(path);
    }
}

fn remove_programs(p: &Paths) {
    for f in crate::runtime::FILES.iter().chain(&[crate::runtime::LICENSES]) {
        delete_or_defer(&format!(r"{}\{f}", p.prog_dir));
    }
    if crate::process::own_path().is_ok_and(|own| own.eq_ignore_ascii_case(&p.exe)) {
        delete_at_reboot(&p.exe); // laufende Datei
        delete_or_defer(&p.gui_exe);
        delete_at_reboot(&p.prog_dir);
        out(&cfmt(t("%ls wird beim nächsten Neustart gelöscht.\n"), &[Arg::S(&p.prog_dir)]));
    } else {
        delete_or_defer(&p.exe);
        delete_or_defer(&p.gui_exe);
        let _ = remove_dir(&p.prog_dir);
    }
}
