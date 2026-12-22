//! `wgas status` (`CmdStatus` in src/wgas.cpp): Zustand vom Dienst ueber die Pipe, sonst lokal berechnet.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::Ctx;
use super::common::{SVC_NAME, print_error, print_snapshot, tunnel_label, ws};
use super::out::out;
use crate::cfmt::{Arg, cfmt};
use crate::config::load_config;
use crate::i18n::t;
use crate::net::{Snapshot, collect_interfaces, connectivity};
use crate::pipe::client::{RSP_CHARS, transact};
use crate::scm::{Owner, Scm, TState, enum_tunnels, query_service, query_tunnel};
use crate::win::last_error;
use wgas_core::decide::decide;
use wgas_core::status::{StatusModel, parse_status};
use wgas_core::types::{Connectivity, LeakMode};
use wgas_core::validate::str_ieq;
use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
use windows_sys::Win32::Globalization::{GetTimeFormatEx, TIME_NOSECONDS};
use windows_sys::Win32::System::Services::{
    QueryServiceStatus, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_STATUS, SERVICE_STOPPED,
};
use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};

fn state_text(s: TState) -> &'static str {
    match s {
        TState::Running => t("AN"),
        TState::StartPending => t("startet"),
        TState::Missing => t("nicht installiert"),
        TState::Error => "?",
        _ => t("aus"),
    }
}

fn tstate(v: i32) -> TState {
    match v {
        0 => TState::Missing,
        1 => TState::Stopped,
        2 => TState::StartPending,
        3 => TState::Running,
        4 => TState::StopPending,
        _ => TState::Error,
    }
}

/// `FormatLocalTime`: FILETIME (UTC) als lokale Uhrzeit nach dem Gebietsschema, Ersatz HH:MM bzw. "?".
pub fn format_local_time(t: u64) -> String {
    let ft = FILETIME { dwLowDateTime: (t & 0xFFFF_FFFF) as u32, dwHighDateTime: (t >> 32) as u32 };
    // SAFETY: Strukturen ohne Zeiger.
    let (mut utc, mut loc): (SYSTEMTIME, SYSTEMTIME) = unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
    // SAFETY: Ein- und Ausgaben gueltig.
    if unsafe { FileTimeToSystemTime(&ft, &mut utc) } == 0
        || unsafe { SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut loc) } == 0
    {
        return "?".to_string();
    }
    let mut buf = [0u16; 32];
    // SAFETY: buf fasst 32 Zeichen; nullptr = Gebietsschema des Benutzers.
    let n = unsafe { GetTimeFormatEx(std::ptr::null(), TIME_NOSECONDS, &loc, std::ptr::null(), buf.as_mut_ptr(), 32) };
    if n > 0 {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        return String::from_utf16_lossy(buf.get(..len).unwrap_or(&[]));
    }
    format!("{:02}:{:02}", loc.wHour, loc.wMinute)
}

pub fn run(ctx: &Ctx) -> i32 {
    let Some(scm) = Scm::open(SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE) else {
        print_error(t("Dienststeuerung öffnen"), last_error());
        return 1;
    };
    match scm.service(SVC_NAME, SERVICE_QUERY_STATUS) {
        Err(_) => out(t("Dienst          : nicht installiert\n")),
        Ok(svc) => {
            // SAFETY: ss beschreibbar.
            let mut ss: SERVICE_STATUS = unsafe { std::mem::zeroed() };
            // SAFETY: gueltiges Handle.
            unsafe { QueryServiceStatus(svc.raw(), &mut ss) };
            let s = match ss.dwCurrentState {
                SERVICE_RUNNING => t("läuft"),
                SERVICE_STOPPED => t("gestoppt"),
                _ => t("wechselt Zustand"),
            };
            out(&cfmt(t("Dienst          : %ls\n"), &[Arg::S(s)]));
        }
    }
    // Ist der Dienst erreichbar, vollstaendigen Zustand ueber die Pipe anzeigen (klappt auch ohne Adminrechte).
    if let Ok(rsp) = transact("status", RSP_CHARS) {
        drop(scm);
        print_service_status(&rsp);
        return 0;
    }
    let cfg = load_config(&ctx.paths.cfg);
    if let Err(e) = &cfg {
        out(&cfmt(t("Konfiguration   : %ls\n"), &[Arg::S(e)]));
    }
    let cfg = cfg.ok();
    let (known, ok) = enum_tunnels(Some(&scm), cfg.as_deref());
    if !ok {
        out(t("Hinweis: Die Liste der Tunnel-Dienste ist unvollständig.\n"));
    }
    for name in known.iter().map(|k| k.name.as_str()) {
        let s = query_tunnel(&scm, name);
        let def = cfg.as_deref().is_some_and(|c| str_ieq(&w16(name), &w16(&tunnel_label(c, c.default_tunnel))));
        out(&cfmt(
            "Tunnel %-9ls: %ls%ls\n",
            &[Arg::S(name), Arg::S(state_text(s)), Arg::S(if def { t("  (Standard)") } else { "" })],
        ));
    }
    print_shadowed(&scm, known.iter().map(|k| k.name.clone()));
    drop(scm);
    out(t("\nAktuelle Netze:\n"));
    let snap = collect_interfaces(cfg.as_deref(), true);
    let conn = connectivity();
    print_snapshot(cfg.as_deref(), &snap, conn);
    if let Some(c) = cfg.as_deref() {
        let ifs = if snap.ok { snap.ifs.as_slice() } else { &[] };
        let d = decide(c, ifs, conn, snap.ok, false);
        let why = if d.captive_hold {
            t(" (wartet auf Captive-Portal-Anmeldung)")
        } else if d.fail_safe {
            t(" (Fail-safe)")
        } else if d.conflict {
            t(" (Regelkonflikt -> Standard)")
        } else {
            ""
        };
        out(&cfmt(t("\nSoll-Zustand    : %ls%ls\n"), &[Arg::S(&tunnel_label(c, d.tunnel)), Arg::S(why)]));
    }
    0
}

fn w16(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// Anzeige des vom Dienst gemeldeten Zustands.
fn print_service_status(rsp: &str) {
    let mut sm = Box::new(StatusModel::zeroed());
    parse_status(&w16(rsp), &mut sm);
    let mode = ws(&sm.mode);
    if mode == "paused" {
        out(&cfmt(t("Automatik       : pausiert bis %ls\n"), &[Arg::S(&format_local_time(sm.paused_until))]));
    } else if mode == "manual" {
        let m = ws(&sm.manual_tunnel);
        if m.is_empty() {
            out(t("Automatik       : manuell getrennt bis zum nächsten Netzwechsel\n"));
        } else {
            out(&cfmt(
                t("Automatik       : manuell verbunden mit «%ls» bis zum nächsten Netzwechsel\n"),
                &[Arg::S(&m)],
            ));
        }
    } else {
        out(t("Automatik       : aktiv\n"));
    }
    if sm.portal_login_left > 0 {
        let left = i64::from(sm.portal_login_left);
        out(&cfmt(
            t(
                "Portal-Anmeldung: aktiv, noch %d:%02d Min. – Tunnel aus, nur der Browser im Netz (beenden: wgas portal stop)\n",
            ),
            &[Arg::I(left / 60), Arg::I(left % 60)],
        ));
    }
    let cfg_err = ws(&sm.cfg_err);
    if !sm.cfg_valid && !cfg_err.is_empty() {
        out(&cfmt(t("Konfiguration   : %ls\n"), &[Arg::S(&cfg_err)]));
    }
    let c = &sm.cfg;
    let def_name =
        (c.default_tunnel >= 0 && c.default_tunnel < c.tunnel_count).then(|| tunnel_label(c, c.default_tunnel));
    let n_tun = usize::try_from(sm.n_tun).unwrap_or(0);
    for ti in sm.tun.iter().take(n_tun) {
        let name = ws(&ti.name);
        let def = def_name.as_deref().is_some_and(|d| str_ieq(&w16(&name), &w16(d)));
        out(&cfmt(
            "Tunnel %-9ls: %ls%ls\n",
            &[Arg::S(&name), Arg::S(state_text(tstate(ti.state))), Arg::S(if def { t("  (Standard)") } else { "" })],
        ));
    }
    if !sm.tun_list_ok {
        out(t("Hinweis: Die Liste der Tunnel-Dienste ist unvollständig.\n"));
    }
    if let Some(scm) = Scm::open_connect() {
        print_shadowed(&scm, sm.tun.iter().take(n_tun).map(|ti| ws(&ti.name)));
    }
    out(t("\nAktuelle Netze:\n"));
    // vom Dienst gemeldet statt aus dem Fail-safe-Kennzeichen geraten
    let n_if = usize::try_from(sm.n_if).unwrap_or(0);
    let snap = Snapshot { ok: sm.snap_ok, ifs: sm.ifs.iter().take(n_if).copied().collect() };
    print_snapshot(sm.cfg_valid.then_some(&sm.cfg), &snap, Connectivity(u8::try_from(sm.conn).unwrap_or(0)));
    let target = ws(&sm.target);
    let why = if sm.captive {
        t(" (wartet auf Captive-Portal-Anmeldung)")
    } else if sm.failsafe {
        t(" (Fail-safe)")
    } else if sm.conflict {
        t(" (Regelkonflikt -> Standard)")
    } else if sm.captive_expired {
        t(" (Captive-Portal-Wartezeit abgelaufen)")
    } else {
        ""
    };
    let target_txt = if target.is_empty() { t("kein Tunnel") } else { target.as_str() };
    out(&cfmt(t("\nSoll-Zustand    : %ls%ls\n"), &[Arg::S(target_txt), Arg::S(why)]));
    if sm.fallback_active {
        out(&cfmt(
            t("Ersatztunnel    : aktiv, weil «%ls» nicht antwortet (bis zum nächsten Netzwechsel)\n"),
            &[Arg::S(&ws(&sm.fallback_from))],
        ));
    }
    if !c.health_check {
        out(t("Überwachung     : aus\n"));
    } else if c.fallback_tunnel >= 0 && c.fallback_tunnel < c.tunnel_count {
        out(&cfmt(t("Überwachung     : an, Ersatztunnel «%ls»\n"), &[Arg::S(&tunnel_label(c, c.fallback_tunnel))]));
    } else {
        out(t("Überwachung     : an\n"));
    }
    if sm.guard_known {
        let mode = match c.leak_mode {
            LeakMode::OFF => t("aus"),
            LeakMode::STRICT => t("streng"),
            _ => t("beim Umschalten"),
        };
        let active = if sm.guard_active {
            t(" – Sperre aktiv: nur Tunnel, wireguard.exe, DHCP und DNS dürfen ins Netz")
        } else {
            ""
        };
        out(&cfmt(t("Leak-Schutz     : %ls%ls\n"), &[Arg::S(mode), Arg::S(active)]));
        if sm.guard_failed {
            out(t(
                "WARNUNG: Die Sperre liess sich nicht setzen – Datenverkehr ausserhalb des Tunnels wird nicht blockiert (Details im Ereignisprotokoll).\n",
            ));
        }
    }
    if sm.portal && !sm.captive && !sm.captive_expired && sm.portal_login_left == 0 {
        out(t(
            "Hinweis: Captive Portal erkannt. Zum Anmelden: wgas portal (öffnet den Standardbrowser oder Edge, der Tunnel ist dabei kurz aus).\n",
        ));
    }
}

/// Tunnel, die es unter demselben Namen auch in der WireGuard-App gibt: sagen, welcher gilt.
fn print_shadowed(scm: &Scm, names: impl Iterator<Item = String>) {
    for name in names {
        if [Owner::Own, Owner::App].iter().all(|&o| query_service(scm, o, &name) != TState::Missing) {
            out(&cfmt(
                t("Hinweis: «%ls» gibt es auch in der WireGuard-App. Verwendet wird der Tunnel von WG-AutoSwitch.\n"),
                &[Arg::S(&name)],
            ));
        }
    }
}
