//! Statusantwort der Pipe (`BuildStatus` in src/wgas.cpp): Tab-getrennte Zeilen, gelesen von `parse_status` in
//! wgas-core (Oberflaeche, `wgas status`). Felder mit Steuerzeichen werden zu '?' (`SanitizeField`).
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use crate::cli::common::{mac_to_str, ws};
use crate::engine::Engine;
use crate::scm::TState;
use std::fmt::Write;
use wgas_core::decide::match_rule;
use wgas_core::status::K_STATUS_PROTO_MAJOR;
use wgas_core::types::K_NO_TUNNEL;

/// Antwortpuffer des Dienstes (`kPipeRspChars`), mit Nullzeichen.
pub const RSP_CHARS: usize = 32768;

/// Tunnel fuer TUN-Zeilen (Zustand und Zaehler, nur fuer laufende Tunnel gelesen).
pub struct TunStatus {
    pub name: String,
    pub state: TState,
    pub rx: u64,
    pub tx: u64,
}

/// Was die Hauptschleife zur Statusantwort beitraegt.
pub struct StatusInputs {
    /// SEQ: Zaehler des Zustandssignals
    pub seq: u64,
    pub now_ms: u64,
    /// TUNOK: Dienstliste vollstaendig
    pub tun_ok: bool,
    pub tunnels: Vec<TunStatus>,
}

/// `SanitizeField`: Steuerzeichen -> '?', hoechstens `cap - 1` Zeichen (UTF-16).
fn sanitize(s: &str, cap: usize) -> String {
    let w: Vec<u16> = s
        .encode_utf16()
        .take(cap.saturating_sub(1))
        .map(|c| if c < 0x20 || c == 0x7F { u16::from(b'?') } else { c })
        .collect();
    String::from_utf16_lossy(&w)
}

fn b(v: bool) -> i32 {
    i32::from(v)
}

pub fn build_status(e: &Engine, inp: &StatusInputs) -> String {
    let st = &e.st;
    let c = &*e.cfg;
    let mut o = String::new();
    let mode = if st.paused_until != 0 {
        "paused"
    } else if st.manual {
        "manual"
    } else {
        "auto"
    };
    let manual = if st.manual { st.manual_tunnel.as_str() } else { "" };
    let _ = write!(
        o,
        "V\t{K_STATUS_PROTO_MAJOR}\nSEQ\t{}\nVER\t{}\nSVC\t{mode}\t{}\t{manual}\n",
        inp.seq,
        crate::VERSION,
        st.paused_until
    );
    let _ = writeln!(o, "CFG\t{}\t{}", b(st.cfg_valid), sanitize(&st.cfg_err, 512));
    let tunnel_at = |idx: i32| if idx >= 0 { e.tunnel_name(idx) } else { String::new() };
    let _ = writeln!(
        o,
        "OPT\t{}\t{}\t{}\t{}",
        c.debounce_ms,
        b(c.no_network_on),
        b(c.captive_wait),
        tunnel_at(c.default_tunnel)
    );
    // OPT2: eigene Zeile, damit aeltere Oberflaechen OPT unveraendert lesen
    let _ = writeln!(o, "OPT2\t{}\t{}", b(c.health_check), tunnel_at(c.fallback_tunnel));
    let d = &st.last_decision;
    let _ = write!(
        o,
        "TARGET\t{}\t{}\t{}\t{}\nCONN\t{}\n",
        st.last_target,
        b(d.captive_hold),
        b(d.fail_safe),
        b(d.conflict),
        st.last_conn.0
    );
    let snap = e.last_snap();
    let _ = write!(o, "SNAP\t{}\nPORTAL\t{}\nCAPTIVETO\t{}\n", b(snap.ok), b(st.last_portal), b(st.captive.expired));
    let _ = writeln!(o, "WHY\t{}", sanitize(&st.last_why, 768));
    let _ = write!(
        o,
        "PLOGIN\t{}\nPLEND\t{}\t{}\n",
        e.portal_seconds_left(inp.now_ms),
        st.portal_end_seq,
        st.portal_end_reason
    );
    let _ = writeln!(o, "HEALTH\t{}\t{}\t{}", st.health_seq, st.health_event, st.health_event_tunnel);
    let _ = writeln!(
        o,
        "FALLBACK\t{}\t{}",
        b(st.fallback_active),
        if st.fallback_active { st.fallback_from.as_str() } else { "" }
    );
    let _ = writeln!(
        o,
        "GUARD\t{}\t{}\t{}\t{}\t{}",
        b(e.guard_active()),
        c.leak_mode.0,
        st.guard_seq,
        st.guard_event,
        b(st.guard_err_logged)
    );
    // START: nur bei einem Startfehler, sonst bleibt der Statusblock wie bisher
    if let Some((err, secs)) = e.start_error(inp.now_ms) {
        let _ = writeln!(o, "START\t{err}\t{secs}");
    }
    for f in &snap.ifs {
        let mac = if f.has_mac { mac_to_str(&f.gw_mac) } else { String::new() };
        let bssid = if f.has_bssid { mac_to_str(&f.bssid) } else { String::new() };
        let ssid = if f.has_ssid { sanitize(&ws(&f.ssid), 256) } else { String::new() };
        // WLAN-Name ohne gueltiges UTF-8: nur zur Anzeige, als eigenes letztes Feld; das SSID-Feld bleibt leer.
        let lossy = if f.ssid_lossy { sanitize(&ws(&f.ssid), 33) } else { String::new() };
        let r = match_rule(c, f);
        let rule = usize::try_from(r).ok().and_then(|i| c.rules.get(i)).map(|r| ws(&r.name)).unwrap_or_default();
        let _ = writeln!(
            o,
            "IF\t{}\t{}\t{mac}\t{}\t{ssid}\t{bssid}\t{rule}\t{lossy}",
            f.kind.0,
            sanitize(&ws(&f.alias), 256),
            sanitize(&ws(&f.dns_suffix), 256)
        );
    }
    let _ = writeln!(o, "TUNOK\t{}", b(inp.tun_ok));
    for t in &inp.tunnels {
        let (rx, tx) = if t.state == TState::Running { (t.rx, t.tx) } else { (0, 0) };
        let _ = writeln!(o, "TUN\t{}\t{}\t{rx}\t{tx}", t.name, t.state as i32);
    }
    if st.cfg_valid {
        let n = usize::try_from(c.rule_count).unwrap_or(0);
        for r in c.rules.iter().take(n) {
            let mac = if r.has_mac { mac_to_str(&r.gw_mac) } else { String::new() };
            let bssid = if r.has_bssid { mac_to_str(&r.bssid) } else { String::new() };
            let ssid = if r.has_ssid { sanitize(&ws(&r.ssid), 256) } else { String::new() };
            let kind = if r.has_kind { i32::from(r.kind.0) } else { -1 };
            let dns = if r.has_dns { ws(&r.dns_suffix) } else { String::new() };
            let tunnel = if r.tunnel == K_NO_TUNNEL { "none".to_string() } else { e.tunnel_name(r.tunnel) };
            let _ = writeln!(o, "RULE\t{}\t{kind}\t{ssid}\t{bssid}\t{mac}\t{dns}\t{tunnel}", ws(&r.name));
        }
    }
    // wie Appendf in wchar_t out[kPipeRspChars] mit _TRUNCATE
    crate::engine::truncate_units(&o, RSP_CHARS.saturating_sub(1))
}
