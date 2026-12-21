//! Kommandozeile: Aufruf, Ausgabe-Modi und Verteilung auf die Befehle (wie `wmain`/`Dispatch` in src/wgas.cpp).
//! Exitcodes: 0 OK, 1 Fehler, 2 Aufruf falsch.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

pub mod out;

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
    if is(cmd, "version") || is(cmd, "--version") {
        out(&format!("WG-AutoSwitch {}\n", crate::VERSION));
        return 0;
    }
    usage(ctx);
    2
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
