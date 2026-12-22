//! `wgas restore <datei>` (`CmdRestore`, `RestoreEntries`, `CheckRestoreConfig`, `TunnelUnchanged` in src/wgas.cpp).
//! Alles oder nichts: scheitert ein Tunnel oder config.ini, werden schon eingespielte Tunnel zurueckgesetzt.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::Ctx;
use super::backup::name_list;
use super::common::{commit_failsafe, configured_tunnels, file_exists, notify_service, print_error};
use super::import::{check_conf, same_file};
use super::out::{err, out, warn};
use super::setconfig::{commit_config_bytes, delete, fits_path};
use crate::cfmt::{Arg, cfmt};
use crate::config::load_config;
use crate::crypto::backup::{self, Entry};
use crate::i18n::t;
use crate::scm::{Scm, TState, query_tunnel};
use crate::store::acl::{SDDL_ADMIN_DIR, admin_sddl, create_secure_dir, service_sid};
use crate::store::files::{read_small_file, write_new_secure_file};
use crate::store::paths::Paths;
use crate::tunnels::{
    Existing, TunnelUndo, existing, finish_tunnel_tx, install_tunnel_tx, leftover_tunnel_bak, read_tunnel_config,
    rollback_tunnel, tunnel_config_exists, tunnel_file_path, tunnel_files, tunnel_service_conf_path,
};
use crate::win::{Secret, last_error};
use wgas_core::backup::{K_BACKUP_CONFIG, K_BACKUP_TUNNEL};
use windows_sys::Win32::Foundation::{
    ERROR_BAD_FORMAT, ERROR_FILE_NOT_FOUND, ERROR_FILENAME_EXCED_RANGE, ERROR_INVALID_DATA, ERROR_INVALID_PASSWORD,
};
use windows_sys::Win32::System::Services::{SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE};

/// `CheckRestoreConfig`: Inhalt wie bei setconfig pruefen, ohne die aktive Datei anzufassen.
fn check_config(p: &Paths, data: &[u8], sid: Option<&str>) -> bool {
    let staged = format!("{}.restore.tmp", p.cfg);
    if !fits_path(&staged) {
        print_error(t("config.ini schreiben"), ERROR_FILENAME_EXCED_RANGE);
        return false;
    }
    let cleared = if delete(&staged) { 0 } else { last_error() };
    if cleared != 0 && cleared != ERROR_FILE_NOT_FOUND {
        print_error(&staged, cleared);
        return false;
    }
    if let Err(e) = write_new_secure_file(&staged, data, &admin_sddl(false, sid)) {
        print_error(&staged, e);
        return false;
    }
    let checked = load_config(&staged);
    delete(&staged);
    if let Err(e) = checked {
        err(&cfmt(t("Fehler: Die Konfiguration in der Sicherung ist ungültig: %ls\n"), &[Arg::S(&e)]));
        return false;
    }
    true
}

/// Vor jeder Aenderung: Konfiguration und Tunnel gueltig, keine liegengebliebene .bak, WireGuard vorhanden.
fn check_all(p: &Paths, config: &[u8], tunnels: &[&Entry], sid: Option<&str>) -> bool {
    if !check_config(p, config, sid) {
        return false;
    }
    for e in tunnels {
        if !check_conf(&e.name, e.data) {
            return false;
        }
        let Some(f) = tunnel_files(p, &e.name) else {
            print_error(&e.name, ERROR_FILENAME_EXCED_RANGE);
            return false;
        };
        if leftover_tunnel_bak(&e.name, &f.bak) {
            return false;
        }
    }
    if !tunnels.is_empty()
        && let Err(e) = crate::runtime::source(p)
    {
        print_error(t("WireGuard-Bestandteile bereitstellen"), e);
        return false;
    }
    true
}

/// `TunnelUnchanged`: gleicher Inhalt, Dienst nutzt die gespeicherte Datei? Dann nicht neu installieren - ein laufender
/// Tunnel wird so nicht unterbrochen.
fn unchanged(p: &Paths, scm: &Scm, name: &str, data: &[u8]) -> bool {
    query_tunnel(scm, name) != TState::Missing
        && tunnel_file_path(p, name, true)
            .filter(|f| file_exists(f))
            .zip(tunnel_service_conf_path(scm, name))
            .is_some_and(|(stored, conf)| same_file(&conf, &stored))
        && read_tunnel_config(p, name).is_ok_and(|cur| *cur == *data)
}

#[derive(Default)]
struct Counts {
    added: i64,
    replaced: i64,
    unchanged: i64,
}

/// Tunnel ergaenzen bzw. gleichnamige ersetzen; andere bleiben unberuehrt. `false`: beim ersten Fehler abgebrochen.
fn restore_tunnels(
    p: &Paths,
    scm: &Scm,
    tunnels: &[&Entry],
    sid: Option<&str>,
    undo: &mut Vec<TunnelUndo>,
    n: &mut Counts,
) -> bool {
    for e in tunnels {
        let name = [Arg::S(&e.name)];
        let data = e.data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(e.data); // UTF-8-BOM wie import
        if unchanged(p, scm, &e.name, data) {
            n.unchanged = n.unchanged.saturating_add(1);
            out(&cfmt(t("Tunnel «%ls» ist unverändert.\n"), &name));
            continue;
        }
        let existed =
            matches!(existing(scm, p, &e.name), Existing::Own | Existing::Ours) || tunnel_config_exists(p, &e.name);
        let Some(u) = install_tunnel_tx(p, scm, &e.name, data, sid, true) else {
            err(&cfmt(t("Fehler: Tunnel «%ls» konnte nicht wiederhergestellt werden (siehe oben).\n"), &name));
            return false;
        };
        undo.push(u);
        let counter = if existed { &mut n.replaced } else { &mut n.added };
        *counter = counter.saturating_add(1);
        out(&cfmt(t("Tunnel «%ls» wiederhergestellt.\n"), &name));
    }
    true
}

/// Eingespielte Tunnel rueckwaerts zuruecksetzen.
fn roll_back(p: &Paths, scm: &Scm, undo: &[TunnelUndo], sid: Option<&str>) {
    let mut failed = Vec::new();
    for u in undo.iter().rev() {
        if !rollback_tunnel(p, scm, u, true, sid) {
            failed.push(u.stem.as_str());
        }
    }
    if !failed.is_empty() {
        err(&cfmt(
            t(
                "Fehler: Die Wiederherstellung wurde abgebrochen. Regeln und Einstellungen sind unverändert, aber diese Tunnel liessen sich nicht auf den bisherigen Stand zurücksetzen (siehe oben): %ls\n",
            ),
            &[Arg::S(&name_list(&failed))],
        ));
    } else if !undo.is_empty() {
        err(t(
            "Fehler: Die Wiederherstellung wurde abgebrochen. Alle bereits eingespielten Tunnel sind wieder auf dem bisherigen Stand; Regeln und Einstellungen sind unverändert.\n",
        ));
    }
}

/// `RestoreEntries`: alles pruefen -> Tunnel -> config.ini (verweist auf die Tunnel) -> Fail-safe -> Dienst neu laden.
fn restore_entries(p: &Paths, entries: &[Entry]) -> i32 {
    let sid = service_sid();
    let sid = sid.as_deref();
    if let Err(e) = create_secure_dir(&p.data_dir, &admin_sddl(true, sid))
        .and_then(|()| create_secure_dir(&p.tun_dir, SDDL_ADMIN_DIR))
    {
        print_error(t("Dateirechte setzen"), e);
        return 1;
    }
    let tunnels: Vec<&Entry> = entries.iter().filter(|e| e.kind == K_BACKUP_TUNNEL).collect();
    let config = entries.iter().find(|e| e.kind == K_BACKUP_CONFIG);
    let Some(config) = config.filter(|c| check_all(p, c.data, &tunnels, sid)) else {
        out(t("Es wurde nichts geändert.\n"));
        return 1;
    };
    let Some(scm) = Scm::open(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE) else {
        print_error(t("Dienststeuerung öffnen"), last_error());
        return 1;
    };
    let mut undo = Vec::new();
    let mut n = Counts::default();
    let tunnels_ok = restore_tunnels(p, &scm, &tunnels, sid, &mut undo, &mut n);
    // Regeln und Einstellungen ersetzen (bisherige Datei bleibt als config.ini.bak)
    let had_cfg = file_exists(&p.cfg);
    let committed = if tunnels_ok { commit_config_bytes(p, config.data, sid) } else { None };
    let Some(cfg) = committed else {
        roll_back(p, &scm, &undo, sid);
        notify_service();
        return 1;
    };
    undo.iter().for_each(|u| finish_tunnel_tx(p, u)); // erst jetzt die Sicherungen (.bak) loeschen

    // Regeln, die auf Tunnel verweisen, die es hier nicht gibt (weder installiert noch in der Sicherung)
    let mut missing = configured_tunnels(&cfg);
    missing.retain(|name| query_tunnel(&scm, name) == TState::Missing && !tunnel_config_exists(p, name));
    drop(scm);
    let failsafe_ok = commit_failsafe(&cfg);
    let notified = notify_service();
    out(&cfmt(
        t(
            "Wiederherstellung abgeschlossen: Regeln und Einstellungen ersetzt. Tunnel: %d neu, %d ersetzt, %d unverändert.\n",
        ),
        &[Arg::I(n.added), Arg::I(n.replaced), Arg::I(n.unchanged)],
    ));
    if had_cfg {
        out(t("Die bisherige config.ini ist als config.ini.bak gesichert.\n"));
    }
    if !missing.is_empty() {
        warn(&cfmt(
            t(
                "WARNUNG: Die Regeln verwenden Tunnel, die es auf diesem PC nicht gibt und die nicht in der Sicherung sind: %ls. Bitte importieren («wgas import» oder Seite «Tunnel» › Importieren) oder in den Regeln einen anderen Tunnel wählen.\n",
            ),
            &[Arg::S(&name_list(&missing))],
        ));
    }
    i32::from(!(failsafe_ok && notified))
}

/// `CmdRestore`.
pub fn run(ctx: &Ctx, file: &str, pw: &Secret) -> i32 {
    let name = [Arg::S(file)];
    let raw = match read_small_file(file, backup::MAX_FILE_BYTES, false) {
        Ok(r) => r,
        Err(ERROR_INVALID_DATA) => {
            err(&cfmt(t("Fehler: %ls ist leer oder zu gross für eine Sicherung.\n"), &name));
            return 1;
        }
        Err(e) => {
            print_error(file, e);
            return 1;
        }
    };
    let plain = match backup::decrypt(&raw, pw) {
        Ok(p) => p,
        Err(e) => {
            match e {
                ERROR_BAD_FORMAT => err(&cfmt(
                    t("Fehler: %ls ist keine WG-AutoSwitch-Sicherung (oder stammt aus einer neueren Version).\n"),
                    &name,
                )),
                ERROR_INVALID_PASSWORD => {
                    err(t("Fehler: Falsches Passwort, oder die Sicherung ist beschädigt bzw. wurde verändert.\n"))
                }
                _ => print_error(t("Sicherung entschlüsseln"), e),
            }
            return 1;
        }
    };
    let Some(entries) = backup::parse(&plain) else {
        err(t("Fehler: Der Inhalt der Sicherung ist ungültig.\n"));
        return 1;
    };
    restore_entries(&ctx.paths, &entries)
}
