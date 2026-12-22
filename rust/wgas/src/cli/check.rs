//! `wgas check` und `wgas reload` (`CmdCheck`, `CmdReload` in src/wgas.cpp).
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::Ctx;
use super::common::{
    check_encoding, commit_failsafe, notify_service, print_error, print_snapshot, print_suggestions, require_admin,
    tunnel_label, validate_config,
};
use super::out::{err, out, warn};
use crate::cfmt::{Arg, cfmt};
use crate::i18n::t;
use crate::net::{collect_interfaces, connectivity};
use crate::store::acl::{config_is_secure, secure_data_dir, service_sid};
use crate::tunnels::prepare_all_tunnels;
use crate::win::last_error;
use wgas_core::decide::decide;

/// `CmdCheck`: prueft nur - kein Fail-safe-Schreiben, keine Uebernahme.
pub fn check(ctx: &Ctx) -> i32 {
    if !require_admin() {
        return 1;
    }
    let p = &ctx.paths;
    out(&cfmt(t("Datei: %ls\n"), &[Arg::S(&p.cfg)]));
    let secure = match config_is_secure(p) {
        Ok(()) => true,
        Err(e) => {
            warn(&cfmt(t("WARNUNG: %ls\n"), &[Arg::S(&e)]));
            false
        }
    };
    check_encoding(&p.cfg);
    let (v, cfg) = validate_config(&p.cfg);
    let cfg = if v > 0 { cfg } else { None };
    out(t("\nAktuelle Netze:\n"));
    let snap = collect_interfaces(cfg.as_deref(), true);
    let conn = connectivity();
    print_snapshot(cfg.as_deref(), &snap, conn);
    if let Some(c) = cfg.as_deref() {
        let ifs = if snap.ok { snap.ifs.as_slice() } else { &[] };
        let d = decide(c, ifs, conn, snap.ok, false);
        let why = if d.captive_hold { t(" (wartet auf Captive-Portal-Anmeldung)") } else { "" };
        out(&cfmt(t("\nEntscheid jetzt: %ls%ls\n"), &[Arg::S(&tunnel_label(c, d.tunnel)), Arg::S(why)]));
    }
    print_suggestions(cfg.as_deref(), &snap);
    if cfg.is_some() && secure { 0 } else { 1 }
}

fn not_taken() {
    out(t("Nicht übernommen – der Dienst arbeitet mit der bisherigen Konfiguration weiter.\n"));
}

/// `CmdReload`: eine als unsicher erkannte Datei wird weder "geheilt" noch uebernommen.
pub fn reload(ctx: &Ctx) -> i32 {
    if !require_admin() {
        return 1;
    }
    let p = &ctx.paths;
    if let Err(e) = config_is_secure(p) {
        err(&cfmt(t("Fehler: %ls\n"), &[Arg::S(&e)]));
        not_taken();
        return 1;
    }
    let Some(sid) = service_sid() else {
        print_error(t("Dienst-SID ermitteln"), last_error());
        return 1;
    };
    if let Err(e) = secure_data_dir(p, &sid) {
        print_error(t("Dateirechte setzen"), e);
        return 1;
    }
    prepare_all_tunnels(p, Some(&sid)); // meldet Probleme selbst als Warnung
    check_encoding(&p.cfg);
    let (v, cfg) = validate_config(&p.cfg);
    let Some(c) = cfg.filter(|_| v > 0) else {
        not_taken();
        return 1;
    };
    let failsafe_ok = commit_failsafe(&c);
    let notified = notify_service();
    if failsafe_ok && notified { 0 } else { 1 }
}
