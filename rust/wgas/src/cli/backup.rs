//! `wgas backup <datei>` und `wgas export <datei.zip>` (`CmdBackup`, `CmdExport`, `CollectBackup`, `ListSavedTunnels`,
//! `ListUnsavedTunnels`, `WriteVerifiedFile` in src/wgas.cpp).
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::Ctx;
use super::common::{file_exists, print_error};
use super::out::{err, out, warn};
use super::password::err_zip_ascii;
use crate::cfmt::{Arg, cfmt};
use crate::config::{full_path, load_config};
use crate::crypto::backup::{self, Container};
use crate::crypto::zipaes::{self, ZipFile};
use crate::i18n::t;
use crate::scm::{Scm, enum_tunnels};
use crate::store::files::{create_new, read_small_file, write_flush};
use crate::store::paths::Paths;
use crate::tunnels::{DPAPI_SUFFIX, PLAIN_SUFFIX, read_tunnel_config};
use crate::win::{Secret, last_error, wide};
use std::os::windows::fs::MetadataExt;
use wgas_core::backup::{
    K_BACKUP_CONFIG, K_BACKUP_MAX_ENTRIES, K_BACKUP_TUNNEL, K_MAX_CONFIG_BYTES, K_MAX_TUNNEL_BYTES,
};
use wgas_core::validate::is_valid_tunnel_name;
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_FILE_TOO_LARGE, ERROR_FILENAME_EXCED_RANGE, ERROR_INVALID_DATA,
    ERROR_NOT_ENOUGH_MEMORY, ERROR_PATH_NOT_FOUND, ERROR_READ_FAULT, MAX_PATH,
};
use windows_sys::Win32::Storage::FileSystem::{
    DeleteFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, MOVEFILE_REPLACE_EXISTING,
    MOVEFILE_WRITE_THROUGH, MoveFileExW,
};

/// `AppendName`: Komma-Liste «a», «b» fuer Meldungen mit mehreren Tunneln.
pub fn name_list<S: AsRef<str>>(names: &[S]) -> String {
    names.iter().map(|n| format!("«{}»", n.as_ref())).collect::<Vec<_>>().join(", ")
}

/// Tunnelname zu einer gespeicherten Datei (ohne Zwischenstaende .tmp und Sicherungen .bak).
fn saved_stem(file: &str) -> Option<&str> {
    let stem = [DPAPI_SUFFIX, PLAIN_SUFFIX].iter().find_map(|sfx| {
        let (stem, end) = file.split_at_checked(file.len().checked_sub(sfx.len())?)?;
        (!stem.is_empty() && end.eq_ignore_ascii_case(sfx)).then_some(stem)
    })?;
    is_valid_tunnel_name(&stem.encode_utf16().collect::<Vec<u16>>()).then_some(stem)
}

/// `ListSavedTunnels`: Namen der von WG-AutoSwitch gespeicherten Tunnel, je Name einmal. Kein Tunnelordner = keine.
/// `None` = Meldung ist ausgegeben.
fn list_saved_tunnels(p: &Paths, max: usize) -> Option<Vec<String>> {
    let fail = |e: std::io::Error| {
        let code = e.raw_os_error().and_then(|c| u32::try_from(c).ok()).unwrap_or(ERROR_READ_FAULT);
        print_error(&p.tun_dir, code);
    };
    let missing = |e: &std::io::Error| {
        let gone = |c: u32| i32::try_from(c).ok() == e.raw_os_error();
        gone(ERROR_FILE_NOT_FOUND) || gone(ERROR_PATH_NOT_FOUND)
    };
    let dir = match std::fs::read_dir(&p.tun_dir) {
        Ok(d) => d,
        Err(e) if missing(&e) => return Some(Vec::new()),
        Err(e) => {
            fail(e);
            return None;
        }
    };
    let mut names: Vec<String> = Vec::new();
    for entry in dir {
        // Eine unvollstaendige Liste ergaebe eine unvollstaendige Sicherung: dann lieber abbrechen
        let (file, meta) = match entry.and_then(|e| Ok((e.file_name(), e.metadata()?))) {
            Ok(x) => x,
            Err(e) => {
                fail(e);
                return None;
            }
        };
        if meta.file_attributes() & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            continue;
        }
        let Some(stem) = file.to_str().and_then(saved_stem) else { continue };
        if names.iter().any(|n| n.eq_ignore_ascii_case(stem)) {
            continue;
        }
        if names.len() >= max {
            err(&cfmt(
                t("Fehler: Zu viele Tunnel (höchstens %d).\n"),
                &[Arg::I(i64::try_from(max).unwrap_or(i64::MAX))],
            ));
            return None;
        }
        names.push(stem.to_string());
    }
    Some(names)
}

/// `ListUnsavedTunnels`: Tunnel, die die Regeln verwenden oder als Dienst installiert sind, aber nicht gespeichert -
/// z. B. in der WireGuard-App angelegt. Ihre Schluessel kennt WG-AutoSwitch nicht; die Sicherung nennt sie, statt sie
/// still wegzulassen.
fn unsaved_tunnels(p: &Paths, saved: &[String]) -> Vec<String> {
    let cfg = load_config(&p.cfg).ok();
    let scm = Scm::open_connect();
    let scm_error = last_error();
    let (known, ok) = enum_tunnels(scm.as_ref(), cfg.as_deref());
    if !ok {
        let e = if scm.is_some() { last_error() } else { scm_error };
        warn(&cfmt(
            t("WARNUNG: %ls fehlgeschlagen (Fehler %lu).\n"),
            &[Arg::S(t("Tunnel-Dienste auflisten")), Arg::U(if e != 0 { e } else { ERROR_NOT_ENOUGH_MEMORY }.into())],
        ));
    }
    known.into_iter().map(|k| k.name).filter(|k| !saved.iter().any(|s| s.eq_ignore_ascii_case(k))).collect()
}

/// `WriteVerifiedFile`: neue Nachbardatei schreiben, auf die Platte bringen, zuruecklesen und mit `verify` pruefen, dann
/// per Umbenennen ersetzen. Bei jedem Fehler bleibt eine vorhandene Zieldatei unveraendert. `fail`: Meldung mit %lu,
/// wenn die Pruefung scheitert. `false` = Meldung ist ausgegeben.
pub fn write_verified_file(target: &str, data: &[u8], verify: impl Fn(&[u8]) -> bool, fail: &str) -> bool {
    let tmp = format!("{target}.{}.tmp", std::process::id());
    if tmp.encode_utf16().count() >= MAX_PATH as usize {
        print_error(target, ERROR_FILENAME_EXCED_RANGE);
        return false;
    }
    let (tmp_w, target_w) = (wide(&tmp), wide(target));
    // SAFETY: tmp_w nullterminiert.
    let discard = || unsafe { DeleteFileW(tmp_w.as_ptr()) };
    let file = match create_new(&tmp, None) {
        Ok(f) => f,
        Err(e) => {
            print_error(&tmp, e);
            return false;
        }
    };
    let wrote = write_flush(&file, data);
    drop(file);
    if wrote.is_ok() {
        let checked = read_small_file(&tmp, backup::MAX_FILE_BYTES, true)
            .and_then(|back| if back == data && verify(&back) { Ok(()) } else { Err(ERROR_INVALID_DATA) });
        if let Err(e) = checked {
            discard();
            err(&cfmt(fail, &[Arg::U(e.into())]));
            return false;
        }
    }
    let moved = wrote.and_then(|()| {
        let flags = MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH;
        // SAFETY: Pfade nullterminiert.
        if unsafe { MoveFileExW(tmp_w.as_ptr(), target_w.as_ptr(), flags) } != 0 { Ok(()) } else { Err(last_error()) }
    });
    if let Err(e) = moved {
        discard();
        print_error(target, e);
        return false;
    }
    true
}

/// `CollectBackup`: config.ini und alle gespeicherten Tunnel (entschluesselt). `None` = Meldung ist ausgegeben.
fn collect(p: &Paths) -> Option<(Container, Vec<String>)> {
    if !file_exists(&p.cfg) {
        err(&cfmt(t("Fehler: Keine config.ini vorhanden (%ls) – es gibt nichts zu sichern.\n"), &[Arg::S(&p.cfg)]));
        return None;
    }
    let mut c = Container::new();
    let max = usize::try_from(K_MAX_CONFIG_BYTES).unwrap_or(0);
    let added = read_small_file(&p.cfg, max, true).and_then(|cfg| c.add(K_BACKUP_CONFIG, "config.ini", &cfg));
    added.map_err(|e| print_error(&p.cfg, e)).ok()?;
    let names = list_saved_tunnels(p, K_BACKUP_MAX_ENTRIES.saturating_sub(1))?;
    for name in &names {
        let added = read_tunnel_config(p, name).and_then(|plain| {
            c.add(K_BACKUP_TUNNEL, name, &plain).map_err(|e| if too_large(&plain) { ERROR_FILE_TOO_LARGE } else { e })
        });
        if let Err(e) = added {
            err(&cfmt(
                t("Fehler: Tunnel «%ls» lässt sich nicht sichern (Fehler %lu). Die Sicherung wurde abgebrochen.\n"),
                &[Arg::S(name), Arg::U(e.into())],
            ));
            return None;
        }
    }
    Some((c, names))
}

fn too_large(data: &[u8]) -> bool {
    u32::try_from(data.len()).map_or(true, |n| n > K_MAX_TUNNEL_BYTES)
}

fn count(names: &[String]) -> Arg<'static> {
    Arg::I(i64::try_from(names.len()).unwrap_or(i64::MAX))
}

/// `CmdBackup`.
pub fn backup(ctx: &Ctx, file: &str, pw: &Secret) -> i32 {
    let p = &ctx.paths;
    let Some((plain, names)) = collect(p) else { return 1 };
    let unsaved = unsaved_tunnels(p, &names);
    let enc = match backup::encrypt(plain.bytes(), pw, backup::ITERATIONS) {
        Ok(e) => e,
        Err(e) => {
            print_error(t("Sicherung verschlüsseln"), e);
            return 1;
        }
    };
    let verify = |back: &[u8]| backup::decrypt(back, pw).is_ok_and(|d| *d == *plain.bytes());
    let fail = t("Fehler: Die geschriebene Sicherung liess sich nicht prüfen (Fehler %lu) und wurde verworfen.\n");
    if !write_verified_file(file, &enc, verify, fail) {
        return 1;
    }
    let full = full_path(file).unwrap_or_else(|_| file.to_string());
    out(&cfmt(
        t(
            "Sicherung gespeichert: %ls\nInhalt: config.ini und %d Tunnel, verschlüsselt mit AES-256-GCM (Schlüssel aus dem Passwort, PBKDF2-HMAC-SHA256).\n",
        ),
        &[Arg::S(&full), count(&names)],
    ));
    if !names.is_empty() {
        out(t(
            "WICHTIG: Die Datei enthält die privaten Schlüssel der Tunnel und ist nur durch das Passwort geschützt. Ohne das Passwort lässt sie sich nicht wiederherstellen.\n",
        ));
    }
    if !unsaved.is_empty() {
        warn(&cfmt(
            t(
                "WARNUNG: Nicht in der Sicherung: %ls. Diese Tunnel sind nicht in WG-AutoSwitch gespeichert (zum Beispiel in der WireGuard-App angelegt) oder fehlen. Zum Mitsichern ihre .conf-Datei mit «wgas import» (oder Seite «Tunnel» › Importieren) übernehmen und die Sicherung wiederholen.\n",
            ),
            &[Arg::S(&name_list(&unsaved))],
        ));
    }
    0
}

/// `CmdExport`: alle gespeicherten Tunnel als <name>.conf in einem ZIP mit AES-256.
pub fn export(ctx: &Ctx, file: &str, pw: &Secret) -> i32 {
    let p = &ctx.paths;
    if !zipaes::password_ok(pw) {
        err_zip_ascii();
        return 1;
    }
    let Some(names) = list_saved_tunnels(p, zipaes::MAX_FILES) else { return 1 };
    if names.is_empty() {
        err(t("Fehler: In WG-AutoSwitch sind keine Tunnel gespeichert – es gibt nichts zu exportieren.\n"));
        return 1;
    }
    let mut plains: Vec<(String, Secret)> = Vec::with_capacity(names.len());
    for name in &names {
        let plain = read_tunnel_config(p, name).and_then(|c| match c.len() {
            0 => Err(ERROR_INVALID_DATA),
            _ if too_large(&c) => Err(ERROR_FILE_TOO_LARGE),
            _ => Ok(c),
        });
        match plain {
            Ok(c) => plains.push((format!("{name}.conf"), c)),
            Err(e) => {
                err(&cfmt(
                    t(
                        "Fehler: Tunnel «%ls» lässt sich nicht exportieren (Fehler %lu). Der Export wurde abgebrochen.\n",
                    ),
                    &[Arg::S(name), Arg::U(e.into())],
                ));
                return 1;
            }
        }
    }
    let files: Vec<ZipFile> = plains.iter().map(|(name, data)| ZipFile { name, data }).collect();
    let zip = match zipaes::build(&files, pw) {
        Ok(z) => z,
        Err(e) => {
            print_error(t("ZIP-Archiv verschlüsseln"), e);
            return 1;
        }
    };
    let verify = |back: &[u8]| zipaes::verify(back, &files, pw).is_ok();
    let fail = t("Fehler: Das geschriebene ZIP-Archiv liess sich nicht prüfen (Fehler %lu) und wurde verworfen.\n");
    if !write_verified_file(file, &zip, verify, fail) {
        return 1;
    }
    let full = full_path(file).unwrap_or_else(|_| file.to_string());
    out(&cfmt(
        t(
            "Tunnel exportiert: %ls\nInhalt: %d Tunnel als .conf-Dateien, verschlüsselt mit AES-256 (ZIP). Öffnen mit 7-Zip, WinRAR oder Keka – der Windows-Explorer kann solche ZIP-Archive nicht entpacken.\n",
        ),
        &[Arg::S(&full), count(&names)],
    ));
    out(t(
        "WICHTIG: Das Archiv enthält die privaten Schlüssel der Tunnel und ist nur durch das Passwort geschützt. Die Dateinamen (Tunnelnamen) sind darin lesbar.\n",
    ));
    let unsaved = unsaved_tunnels(p, &names);
    if !unsaved.is_empty() {
        warn(&cfmt(
            t(
                "WARNUNG: Nicht im Export: %ls. Diese Tunnel sind nicht in WG-AutoSwitch gespeichert (zum Beispiel in der WireGuard-App angelegt) oder fehlen.\n",
            ),
            &[Arg::S(&name_list(&unsaved))],
        ));
    }
    0
}
