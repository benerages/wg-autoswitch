//! Befehle an den laufenden Dienst (`PipeCommand`, `CmdPortal` in src/wgas.cpp): disconnect, auto, resume,
//! connect <tunnel>, pause <minuten>, portal [stop].
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::common::print_error;
use super::out::{err, out};
use crate::browser;
use crate::cfmt::{Arg, cfmt};
use crate::i18n::t;
use crate::pipe::client::transact;
use windows_sys::Win32::Foundation::ERROR_TIMEOUT;

fn timeout_text() -> &'static str {
    t(
        "Fehler: Der Dienst hat nicht rechtzeitig geantwortet; die Umschaltung läuft eventuell noch. Ergebnis mit «wgas status» prüfen.\n",
    )
}

/// Antwort pruefen: `Some(Antwort)` bei Erfolg, sonst ist die Meldung ausgegeben.
fn ask(req: &str) -> Option<String> {
    match transact(req, 1024) {
        Err(ERROR_TIMEOUT) => {
            // Zeitlimit ist nicht "nicht erreichbar" - der Dienst schaltet evtl. noch
            err(timeout_text());
            None
        }
        Err(e) => {
            print_error(t("Dienst nicht erreichbar"), e);
            None
        }
        Ok(rsp) => match strip_prefix_i(&rsp, "ERR\t") {
            Some(text) => {
                err(&cfmt(t("Fehler: %ls\n"), &[Arg::S(text)]));
                None
            }
            None => Some(rsp),
        },
    }
}

fn strip_prefix_i<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| s.get(prefix.len()..).unwrap_or(""))
}

/// `PipeCommand`.
pub fn pipe_command(req: &str) -> i32 {
    if ask(req).is_none() {
        return 1;
    }
    out("OK\n");
    0
}

/// connect/pause mit einem Argument: Anfrage passt in 64 Zeichen (wie `FormatExact(req, 64, ...)`), sonst 2.
pub fn with_arg(verb: &str, arg: &str) -> i32 {
    let req = format!("{verb}\t{arg}");
    if req.encode_utf16().count() >= 64 {
        err(t("Ungültiges Argument.\n"));
        return 2;
    }
    pipe_command(&req)
}

/// `CmdPortal`: Dienst schaltet die Portal-Anmeldung ein, danach startet der Browser als aufrufender Benutzer.
pub fn portal(stop: bool) -> i32 {
    if stop {
        return pipe_command("portal\tstop");
    }
    let req = match browser::default_browser_path() {
        Some(b) => format!("portal\tstart\t{b}"),
        None => "portal\tstart".to_string(),
    };
    let Some(rsp) = ask(&req) else { return 1 };
    // Pfad kommt vom Dienst; launch prueft ihn trotzdem, bevor er gestartet wird.
    let path = strip_prefix_i(&rsp, "OK\t").unwrap_or("");
    if let Err(le) = browser::launch(path) {
        print_error(t("Browser starten"), le);
        // Ohne Browser hat die Portal-Anmeldung keinen Zweck: sofort beenden, Tunnel zurueck.
        let _ = transact("portal\tstop", 64);
        return 1;
    }
    out(&cfmt(
        t(
            "Portal-Anmeldung läuft: Der Tunnel ist aus, nur %ls erhält höchstens 5 Minuten Netzzugang.\nNach erfolgreicher Anmeldung schaltet WG-AutoSwitch automatisch zurück. Vorzeitig beenden: wgas portal stop\n",
        ),
        &[Arg::S(path)],
    ));
    0
}
