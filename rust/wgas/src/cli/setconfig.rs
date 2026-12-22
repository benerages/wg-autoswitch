//! `wgas setconfig <datei> [/force]` und der einzige Weg, config.ini zu schreiben (`CmdSetConfig`,
//! `CommitConfigBytes`, `CommitConfig` in src/wgas.cpp).
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::Ctx;
use super::common::{commit_failsafe, file_exists, notify_service, print_error, require_admin, validate_config};
use super::out::err;
use crate::cfmt::{Arg, cfmt};
use crate::config::load_config;
use crate::i18n::t;
use crate::store::acl::{admin_sddl, create_secure_dir, service_sid};
use crate::store::files::{is_reparse_point, read_small_file, write_new_secure_file};
use crate::store::paths::Paths;
use crate::win::{last_error, set_last_error, wide};
use wgas_core::backup::K_MAX_CONFIG_BYTES;
use wgas_core::config::write_config;
use wgas_core::types::Config;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_FILENAME_EXCED_RANGE, ERROR_INVALID_DATA, MAX_PATH,
};
use windows_sys::Win32::Storage::FileSystem::{
    CopyFileW, DeleteFileW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
};

/// Passt `s` in einen Puffer von MAX_PATH Zeichen (wie `FormatExact(.., MAX_PATH, ..)`)?
pub(super) fn fits_path(s: &str) -> bool {
    s.encode_utf16().count() < MAX_PATH as usize
}

pub(super) fn delete(path: &str) -> bool {
    let w = wide(path);
    // SAFETY: w nullterminiert.
    if unsafe { DeleteFileW(w.as_ptr()) } != 0 {
        return true;
    }
    let e = last_error();
    drop(w);
    set_last_error(e); // Aufrufer werten diesen Fehler aus
    false
}

/// `CommitConfigBytes`: Zwischenstand im geschuetzten Datenordner neu anlegen, pruefen, bisherige Datei als
/// config.ini.bak sichern, atomar mit Write-Through tauschen. Bei Erfolg die neue Konfiguration.
pub fn commit_config_bytes(p: &Paths, data: &[u8], sid: Option<&str>) -> Option<Box<Config>> {
    let what = t("config.ini schreiben");
    let sddl = admin_sddl(false, sid);
    let staged = format!("{}.tmp", p.cfg);
    let bak = format!("{}.bak", p.cfg);
    if !fits_path(&staged) || !fits_path(&bak) {
        print_error(what, ERROR_FILENAME_EXCED_RANGE);
        return None;
    }
    if is_reparse_point(&p.cfg) || is_reparse_point(&bak) {
        print_error(t("Dateirechte setzen"), ERROR_ACCESS_DENIED);
        return None;
    }
    if !delete(&staged) {
        let e = last_error();
        if e != ERROR_FILE_NOT_FOUND {
            print_error(what, e);
            return None;
        }
    }
    if let Err(e) = write_new_secure_file(&staged, data, &sddl) {
        print_error(what, e);
        return None;
    }
    let (v, cfg) = validate_config(&staged);
    let Some(cfg) = cfg.filter(|_| v > 0) else {
        delete(&staged);
        return None;
    };
    let (cfg_w, bak_w, staged_w) = (wide(&p.cfg), wide(&bak), wide(&staged));
    // SAFETY: Pfade nullterminiert.
    if file_exists(&p.cfg) && unsafe { CopyFileW(cfg_w.as_ptr(), bak_w.as_ptr(), 0) } == 0 {
        let e = last_error();
        delete(&staged);
        print_error(t("Sicherung config.ini.bak anlegen"), e);
        return None;
    }
    // SAFETY: Pfade nullterminiert.
    if unsafe { MoveFileExW(staged_w.as_ptr(), cfg_w.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) }
        == 0
    {
        let e = last_error();
        delete(&staged);
        print_error(what, e);
        return None;
    }
    Some(cfg)
}

/// `CommitConfig`: `cfg` als config.ini (UTF-16 LE mit BOM) ueber denselben gepruefen Weg schreiben.
pub fn commit_config(p: &Paths, cfg: &Config, sid: Option<&str>) -> Option<Box<Config>> {
    // wie wchar_t text[65536] mit BOM an erster Stelle
    let mut text = vec![0u16; 65536];
    let ok = text.get_mut(1..).is_some_and(|rest| write_config(cfg, rest));
    if !ok {
        print_error(t("config.ini schreiben"), ERROR_INVALID_DATA);
        return None;
    }
    if let Some(first) = text.first_mut() {
        *first = 0xFEFF;
    }
    let n = text.iter().position(|&c| c == 0).unwrap_or(text.len());
    let bytes: Vec<u8> = text.iter().take(n).flat_map(|u| u.to_le_bytes()).collect();
    commit_config_bytes(p, &bytes, sid)
}

/// `CmdSetConfig`: Quelle (von der Oberflaeche im Temp-Ordner erzeugt) einmal streng lesen, nie loeschen. Eine
/// vorhandene, aber ungueltige config.ini wird nur mit /force ersetzt.
pub fn run(ctx: &Ctx, src: &str, force: bool) -> i32 {
    if !require_admin() {
        return 1;
    }
    let p = &ctx.paths;
    let sid = service_sid();
    if let Err(e) = create_secure_dir(&p.data_dir, &admin_sddl(true, sid.as_deref())) {
        print_error(t("Dateirechte setzen"), e);
        return 1;
    }
    if file_exists(&p.cfg)
        && !force
        && let Err(e) = load_config(&p.cfg)
    {
        err(&cfmt(
            t(
                "Fehler: Die bisherige config.ini ist ungültig (%ls).\nSie wird nur mit «wgas setconfig <datei> /force» ersetzt; die alte Datei bleibt dann als config.ini.bak erhalten.\n",
            ),
            &[Arg::S(&e)],
        ));
        return 1;
    }
    let data = match read_small_file(src, K_MAX_CONFIG_BYTES as usize, true) {
        Ok(d) => d,
        Err(e) => {
            print_error(src, e);
            return 1;
        }
    };
    let Some(cfg) = commit_config_bytes(p, &data, sid.as_deref()) else { return 1 };
    let failsafe_ok = commit_failsafe(&cfg);
    let notified = notify_service();
    if failsafe_ok && notified { 0 } else { 1 }
}
