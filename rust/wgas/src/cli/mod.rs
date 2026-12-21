//! Kommandozeile: Aufruf, Ausgabe-Modi und Verteilung auf die Befehle (wie `wmain`/`Dispatch` in src/wgas.cpp).
//! Exitcodes: 0 OK, 1 Fehler, 2 Aufruf falsch.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

#[cfg(windows)]
pub mod backup;
#[cfg(windows)]
mod check;
#[cfg(windows)]
pub mod common;
#[cfg(windows)]
mod import;
#[cfg(windows)]
pub mod install;
pub mod out;
#[cfg(windows)]
pub mod password;
#[cfg(windows)]
mod pipecmd;
#[cfg(windows)]
mod restore;
#[cfg(windows)]
pub mod setconfig;
#[cfg(windows)]
mod status;
#[cfg(windows)]
pub mod uninstall;
#[cfg(windows)]
pub use status::format_local_time as status_time;

use crate::cfmt::{Arg, cfmt};
use crate::i18n::t;
use crate::store::paths::Paths;
use out::{Mode, err, out};

/// Gemeinsamer Zustand eines Befehls.
pub struct Ctx {
    pub paths: Paths,
}

/// Fuehrt die Kommandozeile aus (`args` ohne Programmname) und liefert den Exitcode.
pub fn run(args: &[String]) -> i32 {
    #[cfg(windows)]
    if args.first().is_some_and(|a| is(a, "service")) {
        return crate::service::run();
    }
    #[cfg(windows)]
    crate::i18n::set_lang(crate::i18n::lang_for_cli());
    let mut rest: &[String] = args;
    match args.first().map(String::as_str) {
        Some(a) if a.eq_ignore_ascii_case("--gui") => {
            out::set_mode(Mode::Gui);
            rest = args.get(1..).unwrap_or(&[]);
        }
        Some(a) if a.eq_ignore_ascii_case("--silent") => {
            out::set_mode(Mode::Silent);
            rest = args.get(1..).unwrap_or(&[]);
        }
        _ => out::set_mode(Mode::Console),
    }
    let Some(paths) = Paths::init() else {
        err(t("Umgebungsvariablen ProgramFiles/ProgramData fehlen.\n"));
        out::finish(1);
        return 1;
    };
    let ctx = Ctx { paths };
    let rc = dispatch(&ctx, rest);
    out::finish(rc);
    rc
}

fn is(a: &str, name: &str) -> bool {
    a.eq_ignore_ascii_case(name)
}

fn dispatch(ctx: &Ctx, args: &[String]) -> i32 {
    let Some(cmd) = args.first() else {
        usage(ctx);
        if out::mode() != Mode::Gui {
            out(t(
                "\nTipp: Die Oberfläche wgas-gui.exe erledigt alles per Mausklick.\nKommandozeile: Start > «cmd» > Rechtsklick «Als Administrator ausführen».\n",
            ));
        }
        return 2;
    };
    #[cfg(windows)]
    if let Some(purpose) = password_cmd(args) {
        return run_with_password(ctx, purpose, args);
    }
    #[cfg(windows)]
    if let Some(admin) = find_admin_cmd(args) {
        return run_admin(ctx, admin, args);
    }
    if is(cmd, "version") || is(cmd, "--version") {
        out(&format!("WG-AutoSwitch {}\n", crate::VERSION));
        return 0;
    }
    #[cfg(windows)]
    if let Some(rc) = dispatch_user(ctx, args) {
        return rc;
    }
    usage(ctx);
    2
}

/// backup, restore, export mit Datei und hoechstens einem weiteren Argument.
#[cfg(windows)]
fn password_cmd(args: &[String]) -> Option<password::Purpose> {
    use password::Purpose;
    let cmd = args.first().filter(|_| matches!(args.len(), 2 | 3))?;
    [("backup", Purpose::Backup), ("restore", Purpose::Restore), ("export", Purpose::Export)]
        .into_iter()
        .find_map(|(name, p)| is(cmd, name).then_some(p))
}

/// `DispatchBackup`, `DispatchExport`: Passwort VOR der Admin-Sperre abfragen (Tippen haelt keine andere Admin-Aktion
/// auf).
#[cfg(windows)]
fn run_with_password(ctx: &Ctx, purpose: password::Purpose, args: &[String]) -> i32 {
    use password::Purpose;
    let pwfile = match args.get(2) {
        None => None,
        Some(a) => match a.split_at_checked("/pwfile:".len()) {
            Some((opt, path)) if is(opt, "/pwfile:") && !path.is_empty() => Some(path),
            _ => {
                usage(ctx);
                return 2;
            }
        },
    };
    let file = args.get(1).cloned().unwrap_or_default();
    if !common::require_admin() {
        return 1;
    }
    let Some(pw) = password::get(pwfile, purpose) else { return 1 };
    let Some(lock) = common::acquire_admin_lock() else { return 1 };
    let (name, rc) = match purpose {
        Purpose::Backup => ("backup", backup::backup(ctx, &file, &pw)),
        Purpose::Restore => ("restore", restore::run(ctx, &file, &pw)),
        Purpose::Export => ("export", backup::export(ctx, &file, &pw)),
    };
    drop(lock);
    common::audit_admin(name, &[file], rc == 0);
    rc
}

/// Befehle ohne Adminrechte (status, check, Pipe-Befehle); `None` = keiner davon.
#[cfg(windows)]
fn dispatch_user(ctx: &Ctx, args: &[String]) -> Option<i32> {
    let cmd = args.first()?.as_str();
    let n = args.len();
    let arg1 = args.get(1).map(String::as_str);
    Some(if is(cmd, "status") {
        status::run(ctx)
    } else if is(cmd, "check") {
        check::check(ctx)
    } else if is(cmd, "disconnect") {
        pipecmd::pipe_command("disconnect")
    } else if is(cmd, "auto") {
        pipecmd::pipe_command("auto")
    } else if is(cmd, "resume") {
        pipecmd::pipe_command("resume")
    } else if is(cmd, "portal") && (n == 1 || (n == 2 && arg1.is_some_and(|a| is(a, "stop")))) {
        pipecmd::portal(n == 2)
    } else if (is(cmd, "connect") || is(cmd, "pause")) && n == 2 {
        let verb = if is(cmd, "connect") { "connect" } else { "pause" };
        pipecmd::with_arg(verb, arg1.unwrap_or(""))
    } else {
        return None;
    })
}

/// Aendernde Admin-Befehle (`kAdminCmds`): laufen unter der systemweiten Sperre; eine Tabelle fuer Erkennung und
/// Ausfuehrung, damit ein Befehl nicht an einer Stelle fehlen und still etwas anderes ausfuehren kann.
#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum AdminCmd {
    Install,
    Uninstall,
    Import,
    Remove,
    SetConfig,
    Update,
    Reload,
}

#[cfg(windows)]
struct AdminCmdInfo {
    name: &'static str,
    id: AdminCmd,
    min_args: usize,
    /// `None` = beliebig viele
    max_args: Option<usize>,
    /// Ergebnis ins Ereignisprotokoll (wer hat was geaendert)
    audit: bool,
}

#[cfg(windows)]
const ADMIN_CMDS: [AdminCmdInfo; 7] = [
    AdminCmdInfo { name: "install", id: AdminCmd::Install, min_args: 0, max_args: None, audit: true },
    AdminCmdInfo { name: "uninstall", id: AdminCmd::Uninstall, min_args: 0, max_args: None, audit: false },
    AdminCmdInfo { name: "import", id: AdminCmd::Import, min_args: 1, max_args: None, audit: true },
    AdminCmdInfo { name: "remove", id: AdminCmd::Remove, min_args: 1, max_args: Some(2), audit: true },
    AdminCmdInfo { name: "setconfig", id: AdminCmd::SetConfig, min_args: 1, max_args: Some(2), audit: true },
    AdminCmdInfo { name: "update", id: AdminCmd::Update, min_args: 1, max_args: Some(1), audit: false },
    AdminCmdInfo { name: "reload", id: AdminCmd::Reload, min_args: 0, max_args: None, audit: false },
];

#[cfg(windows)]
fn is_force_arg(a: &str) -> bool {
    is(a, "/force") || is(a, "--force")
}

/// `FindAdminCmd`: `None` = kein Admin-Befehl bzw. falsche Argumente.
#[cfg(windows)]
fn find_admin_cmd(args: &[String]) -> Option<&'static AdminCmdInfo> {
    let cmd = args.first()?;
    let c = ADMIN_CMDS.iter().find(|c| is(cmd, c.name))?;
    let n = args.len().saturating_sub(1);
    if n < c.min_args || c.max_args.is_some_and(|m| n > m) {
        return None;
    }
    if matches!(c.id, AdminCmd::Remove | AdminCmd::SetConfig) && n == 2 && !args.get(2).is_some_and(|a| is_force_arg(a))
    {
        return None;
    }
    // update entsteht in Task 15; bis dahin Hilfetext wie ein unbekannter Befehl.
    if c.id == AdminCmd::Update {
        return None;
    }
    Some(c)
}

#[cfg(windows)]
fn run_admin(ctx: &Ctx, c: &AdminCmdInfo, args: &[String]) -> i32 {
    if !common::require_admin() {
        return 1;
    }
    let rest = args.get(1..).unwrap_or(&[]);
    // "install /nolock" nur aus dem Update, das die Sperre bereits haelt.
    let no_lock = c.id == AdminCmd::Install && rest.first().is_some_and(|a| is(a, "/nolock"));
    let lock = if no_lock { None } else { common::acquire_admin_lock() };
    if lock.is_none() && !no_lock {
        return 1;
    }
    let rc = match c.id {
        AdminCmd::Reload => check::reload(ctx),
        AdminCmd::SetConfig => setconfig::run(ctx, rest.first().map_or("", String::as_str), rest.len() == 2),
        AdminCmd::Import => import::import(ctx, rest),
        AdminCmd::Remove => import::remove(ctx, rest.first().map_or("", String::as_str), rest.len() == 2),
        AdminCmd::Install => install::run(ctx),
        AdminCmd::Uninstall => uninstall::run(ctx, uninstall::Flags::parse(rest)),
        AdminCmd::Update => {
            err(t("Ungültiges Argument.\n"));
            2
        }
    };
    drop(lock);
    if c.audit {
        common::audit_admin(c.name, rest, rc == 0);
    }
    rc
}

/// Hilfetext (`Usage` in src/wgas.cpp).
pub fn usage(ctx: &Ctx) {
    out(&format!("WG-AutoSwitch {}\n\n", crate::VERSION));
    out(&cfmt(
        t(
            "Oberfläche: wgas-gui.exe (Tray). Kommandozeile:\n  wgas install                 Dienst installieren und starten (Admin)\n  wgas uninstall [/purge] [/nofiles]  Dienst entfernen; /purge auch Tunnel und Konfiguration,\n                               /nofiles Programmdateien behalten (Admin)\n  wgas import <a.conf> [...]   Tunnel importieren (.conf, oder gesicherte .conf.dpapi) (Admin)\n  wgas remove <tunnel> [/force]  Tunnel entfernen; /force auch bei ungültiger config.ini (Admin)\n  wgas status                  Zustand, Netze und Soll-Zustand anzeigen\n  wgas check                   config.ini prüfen, Merkmale des Netzes zeigen (Admin)\n  wgas reload                  config.ini neu laden (Admin)\n  wgas connect <tunnel>        manuell verbinden (bis zum nächsten Netzwechsel)\n  wgas disconnect              manuell trennen (bis zum nächsten Netzwechsel)\n  wgas auto                    manuelle Wahl aufheben\n  wgas pause <minuten>         Automatik anhalten (0 = fortsetzen)\n  wgas resume                  Automatik fortsetzen\n  wgas portal [stop]           Portal-Anmeldung: Tunnel aus, nur der Browser kurz im Netz (max. 5 Min.)\n  wgas backup <datei>          Regeln, Einstellungen und Tunnel verschlüsselt sichern (Admin)\n  wgas restore <datei>         Sicherung einspielen: Regeln/Einstellungen ersetzen, Tunnel ergänzen (Admin)\n  wgas export <datei.zip>      Tunnel als ZIP mit AES-256 exportieren (für 7-Zip, WinRAR) (Admin)\n                               Passwort: Abfrage, oder /pwfile:<datei> (UTF-8, wird danach gelöscht)\n  wgas version                 Version anzeigen\n\nKonfiguration: %ls\n",
        ),
        &[Arg::S(&ctx.paths.cfg)],
    ));
}
