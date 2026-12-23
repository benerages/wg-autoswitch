//! Auswertung (`Evaluate`, `Describe` in src/wgas.cpp). In C++ schaltet `Evaluate` synchron; hier endet die
//! Auswertung mit `Action::Apply`, der Rest (Wiederholungen, Antwort) folgt in `applied` auf `Event::Applied`.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::{Action, CAPTIVE_TIMEOUT_MS, Engine, Pending, RETRY_MS, Timer, World, log, truncate_units};
use crate::cfmt::{Arg, cfmt};
use crate::cli::common::{conn_name, kind_name, ws};
use crate::i18n::t;
use crate::store::eventlog::Level;
use wgas_core::decide::{captive_remaining, captive_update, decide, match_rule, net_fingerprint};
use wgas_core::types::Connectivity;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_SERVICE_DISABLED, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_REQUEST_TIMEOUT,
    ERROR_TIMEOUT,
};

/// Ende der Portal-Anmeldung: Netzwechsel oder kein Netz (`kPortalEndNetwork`).
const PORTAL_END_NETWORK: i32 = 4;
/// `wchar_t lastWhy[768]`
const WHY_UNITS: usize = 767;

/// `SwitchErrorText`: Antwort auf einen gescheiterten Schaltbefehl (Ursache + naechster Schritt).
pub(super) fn switch_error_text(e: u32) -> String {
    match e {
        ERROR_SERVICE_DOES_NOT_EXIST => {
            t("ERR\tDer Tunnel ist nicht (mehr) installiert. Bitte auf der Seite «Tunnel» importieren.").to_string()
        }
        ERROR_SERVICE_DISABLED => {
            t("ERR\tDer WireGuard-Tunneldienst ist deaktiviert. Abhilfe: «wgas reload» als Administrator.").to_string()
        }
        ERROR_ACCESS_DENIED => {
            t("ERR\tKeine Berechtigung für den Tunneldienst. Abhilfe: «wgas reload» als Administrator.").to_string()
        }
        ERROR_TIMEOUT | ERROR_SERVICE_REQUEST_TIMEOUT => t(
            "ERR\tDer Tunneldienst hat nicht rechtzeitig reagiert. Bitte erneut versuchen; Details auf der Seite «Protokoll».",
        )
        .to_string(),
        _ => {
            let sys = crate::cli::common::sys_message(e);
            cfmt(
                t("ERR\tTunnel konnte nicht geschaltet werden: %ls (Fehler %lu). Details auf der Seite «Protokoll»."),
                &[Arg::S(if sys.is_empty() { "-" } else { &sys }), Arg::U(e.into())],
            )
        }
    }
}

impl Engine {
    /// `Describe`: Netze und Konnektivitaet fuer Protokoll und Status (WHY).
    fn describe(&self, snap: &crate::net::Snapshot, conn: Connectivity) -> String {
        let mut out = String::new();
        if !snap.ok {
            out.push_str(t("Netzwerkzustand nicht lesbar. "));
        } else if snap.ifs.is_empty() {
            out.push_str(t("Kein Netz verbunden. "));
        }
        if snap.ok {
            for f in &snap.ifs {
                let r = match_rule(&self.cfg, f);
                let alias = ws(&f.alias);
                match usize::try_from(r).ok().and_then(|i| self.cfg.rules.get(i)) {
                    Some(rule) => out.push_str(&cfmt(
                        t("%ls «%ls»: Regel %ls. "),
                        &[Arg::S(kind_name(f.kind)), Arg::S(&alias), Arg::S(&ws(&rule.name))],
                    )),
                    None => out.push_str(&cfmt(
                        t("%ls «%ls»: unbekanntes Netz. "),
                        &[Arg::S(kind_name(f.kind)), Arg::S(&alias)],
                    )),
                }
            }
        }
        out.push_str(&cfmt(t("Konnektivität: %ls."), &[Arg::S(conn_name(conn))]));
        truncate_units(&out, WHY_UNITS)
    }

    /// `Evaluate`: bis zum Schalten. `reply`: Antwort an die Pipe nach dem Schalten.
    pub(super) fn evaluate(&mut self, from_retry: bool, reply: Option<String>, w: &World, a: &mut Vec<Action>) {
        if !from_retry {
            self.st.retry_stage = 0;
            self.cancel(Timer::Retry, a);
        }
        let (snap, conn) = super::measure(w);
        let ok = snap.ok;
        let ifs = if ok { snap.ifs.as_slice() } else { &[] };
        let fp = net_fingerprint(ifs);
        self.st.last_fp = fp;
        self.st.last_fp_valid = ok; // sonst ist fp nur der Fingerabdruck "kein Netz" und taugt nicht als Bezug
        self.st.last_conn = conn;
        // Schaltdauer: ab dem ersten Netzereignis seit der letzten Bewertung (sonst ab jetzt)
        let t0 = std::mem::take(&mut self.st.switch_t0);
        self.st.last_why = self.describe(&snap, conn);
        self.last_snap = snap.clone();

        // Captive Portal: Windows-Meldung unabhaengig vom Modus merken; mit "wait" den Tunnel hoechstens
        // CAPTIVE_TIMEOUT_MS je Netz-Episode zurueckhalten, danach bleibt er an.
        let now = w.now_ms;
        let portal = ok && conn == Connectivity::CONSTRAINED;
        if ok && fp != self.st.captive.fp {
            self.st.portal_logged = false;
        }
        if ok && captive_update(&mut self.st.captive, fp, conn, now, CAPTIVE_TIMEOUT_MS) {
            log(
                a,
                Level::Warning,
                cfmt(
                    t(
                        "Captive-Portal-Anmeldung nicht innerhalb von 5 Minuten abgeschlossen: Tunnel wird wieder eingeschaltet. %ls",
                    ),
                    &[Arg::S(&self.st.last_why)],
                ),
            );
        }
        self.st.last_portal = portal;
        // Portal-Anmeldung endet, sobald ein anderes oder gar kein Netz verbunden ist (Grund 4).
        if self.st.portal_active && ok && (ifs.is_empty() || fp != self.st.portal_fp) {
            self.st.portal_active = false;
            self.cancel(Timer::Portal, a);
            self.st.portal_end_pending = PORTAL_END_NETWORK;
        }
        let d = decide(&self.cfg, ifs, conn, ok && self.st.cfg_valid, self.st.captive.expired);
        self.st.last_decision = d;

        // Manuelle Wahl gilt bis zum naechsten echten Netzwechsel; bei unklarem Zustand gewinnt Fail-safe.
        let state_known = ok && self.st.cfg_valid;
        if self.st.manual && state_known && self.st.manual_fp_pending {
            self.st.manual_fp = fp;
            self.st.manual_fp_pending = false;
        }
        if self.st.fallback_active && state_known && self.st.fallback_fp_pending {
            self.st.fallback_fp = fp;
            self.st.fallback_fp_pending = false;
        }
        if self.st.manual && state_known && fp != self.st.manual_fp {
            self.st.manual = false;
            log(a, Level::Info, t("Netzwechsel: manuelle Wahl aufgehoben, Automatik entscheidet wieder.").to_string());
        }
        let use_manual = self.st.manual && state_known && !self.st.portal_active;
        // Ersatztunnel gilt wie die manuelle Wahl bis zum naechsten echten Netzwechsel.
        if self.st.fallback_active && state_known && fp != self.st.fallback_fp {
            self.fallback_clear(a);
        }
        if self.st.fallback_active
            && (self.cfg.fallback_tunnel < 0 || self.cfg.fallback_tunnel >= self.cfg.tunnel_count)
        {
            self.fallback_clear(a);
        }
        let use_fallback = self.st.fallback_active && !use_manual && !self.st.portal_active && d.tunnel >= 0;
        // Portal-Anmeldung uebersteuert Regeln und manuelle Wahl: Tunnel aus (eigener Zustand, manual bleibt).
        let target = if self.st.portal_active {
            String::new()
        } else if use_manual {
            self.st.manual_tunnel.clone()
        } else if use_fallback {
            self.tunnel(self.cfg.fallback_tunnel)
        } else {
            self.tunnel(d.tunnel)
        };
        self.st.last_target = target.clone();
        if use_fallback {
            let more = cfmt(t(" Ersatztunnel, weil «%ls» nicht antwortet."), &[Arg::S(&self.st.fallback_from)]);
            self.st.last_why = truncate_units(&format!("{}{more}", self.st.last_why), WHY_UNITS);
        }

        let hold = !use_manual && !self.st.portal_active && d.captive_hold;
        let remaining = captive_remaining(&mut self.st.captive, hold, now, CAPTIVE_TIMEOUT_MS);
        if hold {
            if !self.st.captive_logged {
                log(
                    a,
                    Level::Warning,
                    cfmt(
                        t("Captive Portal erkannt: Tunnel wartet höchstens 5 Minuten auf die Anmeldung. %ls"),
                        &[Arg::S(&self.st.last_why)],
                    ),
                );
                self.st.captive_logged = true;
            }
            // Ablauf der Wartezeit weckt den Dienst (sonst kaeme ohne Netzereignis keine Neubewertung).
            let _ = self.arm(Timer::Captive, remaining.saturating_add(500), a);
        } else {
            self.st.captive_logged = false;
            self.cancel(Timer::Captive, a);
            if portal && !self.st.portal_logged && !self.st.captive.expired && !target.is_empty() {
                log(
                    a,
                    Level::Info,
                    cfmt(
                        t(
                            "Captive Portal erkannt; der Tunnel bleibt an. Zum Anmelden «Im Portal anmelden» wählen (Tray-Menü oder wgas portal). %ls",
                        ),
                        &[Arg::S(&self.st.last_why)],
                    ),
                );
            }
        }
        if portal {
            self.st.portal_logged = true;
        }

        // Vor dem Schalten sperren, wenn der Soll-Tunnel erst noch startet (bzw. strict: immer im fremden Netz).
        self.guard_before(&target, d.tunnel >= 0, fp, w, a);
        let why = if self.st.portal_active {
            t("Portal-Anmeldung").to_string()
        } else if use_manual {
            t("(manuell)").to_string()
        } else {
            self.st.last_why.clone()
        };
        a.push(Action::Apply { target: Some(target).filter(|s| !s.is_empty()), why, t0_ms: t0 });
        self.pending = Some(Pending::Evaluate { reply, use_manual });
    }

    /// Ergebnis des Schaltens: Wiederholungen bei Startfehler bzw. unvollstaendiger Dienstliste, Antworten.
    pub(super) fn applied(&mut self, list_ok: bool, err: u32, w: &World, a: &mut Vec<Action>) {
        self.st.tun_list_ok = list_ok;
        self.st.start_err = if self.st.last_target.is_empty() { 0 } else { err };
        self.st.retry_at = 0;
        // Ohne Netz kann kein Tunnel starten: kein Fehler, nur ein Hinweis
        let no_net = self.last_snap.ok && self.last_snap.ifs.is_empty();
        match self.pending.take() {
            Some(Pending::Manual) => {
                self.guard_after(w, a);
                if err == 0 {
                    let m = self.st.manual_tunnel.clone();
                    self.health_follow(&m, true, w, a);
                } else {
                    self.health_stop(a);
                }
                // Unvollstaendige Dienstliste: geschaltet ist trotzdem (OK), aber spaeter erneut, damit auch nicht
                // gelistete Tunnel sicher aus sind (Evaluate wendet die manuelle Wahl wieder an).
                if err == 0
                    && !list_ok
                    && let Some(&ms) = RETRY_MS.get(self.st.retry_stage)
                {
                    let _ = self.arm(Timer::Retry, ms, a);
                    self.st.retry_stage = self.st.retry_stage.saturating_add(1);
                }
                a.push(Action::Pulse); // vor der Antwort: der Client sieht den neuen Zustand
                a.push(Action::Reply(if err == 0 { "OK".to_string() } else { switch_error_text(err) }));
            }
            Some(Pending::Evaluate { reply, use_manual }) => {
                // Ende-Reihenfolge: erst Zieltunnel gestartet (wireguard.exe ist freigegeben), dann Filter weg;
                // danach die Sperre (Portal-Filter und Sperre nie gleichzeitig).
                if self.st.portal_end_pending != 0 {
                    self.portal_finish(a);
                }
                self.guard_after(w, a);
                if err == 0 {
                    let target = self.st.last_target.clone();
                    self.health_follow(&target, use_manual, w, a);
                } else {
                    self.health_stop(a); // Startfehler: Wiederholungen unten, danach erneut health_follow
                }
                a.push(Action::Pulse);
                if err == 0 && list_ok {
                    self.st.retry_stage = 0;
                } else if let Some(&ms) = RETRY_MS.get(self.st.retry_stage) {
                    // Wiederholen bei Startfehler und bei unvollstaendiger Dienstliste; gemeldet wird nur ein
                    // echter Startfehler.
                    if self.st.retry_stage == 0 && err != 0 && no_net {
                        log(
                            a,
                            Level::Info,
                            cfmt(
                                t("Kein Netz: Tunnel «%ls» wird beim nächsten Netz erneut gestartet."),
                                &[Arg::S(&self.st.last_target)],
                            ),
                        );
                    } else if self.st.retry_stage == 0 && err != 0 {
                        log(
                            a,
                            Level::Error,
                            cfmt(
                                t(
                                    "Tunnel «%ls» konnte nicht gestartet werden (Fehler %lu). Neue Versuche nach 30 s, 2 min, 10 min. %ls",
                                ),
                                &[Arg::S(&self.st.last_target), Arg::U(err.into()), Arg::S(&self.st.last_why)],
                            ),
                        );
                    }
                    if self.arm(Timer::Retry, ms, a).is_ok() && err != 0 {
                        self.st.retry_at = w.now_ms.saturating_add(ms);
                    }
                    self.st.retry_stage = self.st.retry_stage.saturating_add(1);
                } else if err != 0 && !no_net {
                    log(
                        a,
                        Level::Error,
                        cfmt(
                            t(
                                "Tunnel «%ls» weiterhin nicht startbar (Fehler %lu). Nächster Versuch beim nächsten Netzwechsel.",
                            ),
                            &[Arg::S(&self.st.last_target), Arg::U(err.into())],
                        ),
                    );
                }
                if let Some(r) = reply {
                    a.push(Action::Reply(r));
                }
            }
            Some(Pending::Restart { .. }) | None => {}
        }
    }
}
