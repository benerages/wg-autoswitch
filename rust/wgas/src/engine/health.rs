//! Tunnel-Ueberwachung und Ersatztunnel (src/wgas.cpp: `HealthRaise`, `HealthStop`, `HealthBaseline`,
//! `HealthFollow`, `HealthTick`). Der Takt laeuft nur, solange ein vom Dienst gestarteter Tunnel laeuft und der Dienst
//! zustaendig ist (keine Pause, keine Portal-Anmeldung, health_check = on); je Takt ein Zaehlerstand.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::{Action, Engine, Pending, Timer, World, log, measure};
use crate::cfmt::{Arg, cfmt};
use crate::i18n::t;
use crate::scm::TState;
use crate::store::eventlog::Level;
use wgas_core::health::{health_backoff_ms, health_on_dead, health_reset, health_update};
use wgas_core::types::{HealthAction, HealthVerdict, K_HEALTH_RESTARTS, K_HEALTH_TICK_MS};
use wgas_core::validate::str_ieq;

/// Ereignisse fuer HEALTH im Status (`HealthEvent` in src/common.h).
pub const HEALTH_RESTARTED: i32 = 1;
pub const HEALTH_FALLBACK: i32 = 2;
pub const HEALTH_STILL_DEAD: i32 = 3;
pub const HEALTH_RECOVERED: i32 = 4;
pub const HEALTH_UNREACHABLE: i32 = 5;

fn ieq(a: &str, b: &str) -> bool {
    let (x, y): (Vec<u16>, Vec<u16>) = (a.encode_utf16().collect(), b.encode_utf16().collect());
    str_ieq(&x, &y)
}

/// Zustand eines Tunnels laut `World.tunnels` (nicht gelistet = nicht installiert).
fn state_of(w: &World, name: &str) -> TState {
    w.tunnels.iter().find(|(n, _)| ieq(n, name)).map_or(TState::Missing, |&(_, s)| s)
}

impl Engine {
    /// Ueberwachter Tunnel ("" = keiner); die Hauptschleife liest dessen Zaehler fuer `World.traffic`.
    pub fn health_tunnel(&self) -> &str {
        &self.st.health_tunnel
    }

    /// Letztes Ereignis der Ueberwachung (HEALTH): Art und Tunnel.
    pub fn health_event(&self) -> (i32, String) {
        (self.st.health_event, self.st.health_event_tunnel.clone())
    }

    fn health_raise(&mut self, ev: i32, tunnel: &str) {
        self.st.health_seq = self.st.health_seq.wrapping_add(1);
        self.st.health_event = ev;
        self.st.health_event_tunnel = tunnel.to_string();
    }

    pub(super) fn health_stop(&mut self, a: &mut Vec<Action>) {
        self.cancel(Timer::Health, a);
        self.st.health_tunnel.clear();
        self.st.health_fails = 0;
        self.st.health_restart_due = false;
    }

    /// Neue Messbasis nach (Neu-)Start: Anlaufzeit beginnt, Zaehler gleich lesen.
    fn health_baseline(&mut self, w: &World) {
        health_reset(&mut self.st.health, w.now_ms);
        if let Some((rx, tx, disc)) = w.traffic {
            let _ = health_update(&mut self.st.health, w.now_ms, rx, tx, disc);
        }
    }

    fn health_arm(&mut self, ms: u64, a: &mut Vec<Action>) {
        if self.arm(Timer::Health, ms, a).is_err() {
            self.health_stop(a); // ohne Zeitgeber keine Ueberwachung
        }
    }

    /// `HealthFollow`: nach jedem Schaltvorgang. Bleibt es derselbe Tunnel im selben Netz, laeuft die Ueberwachung
    /// mit ihren Zaehlern weiter (Netzereignisse setzen sie nicht zurueck).
    pub(super) fn health_follow(&mut self, tunnel: &str, manual: bool, w: &World, a: &mut Vec<Action>) {
        if tunnel.is_empty() || !self.cfg.health_check || self.st.paused_until != 0 || self.st.portal_active {
            self.health_stop(a);
            return;
        }
        if !self.st.health_tunnel.is_empty()
            && ieq(&self.st.health_tunnel, tunnel)
            && self.st.health_fp == self.st.last_fp
            && self.st.health_manual == manual
        {
            return;
        }
        self.st.health_tunnel = tunnel.to_string();
        self.st.health_manual = manual;
        self.st.health_fp = self.st.last_fp;
        self.st.health_fails = 0;
        self.st.health_restart_due = false;
        self.health_baseline(w);
        self.health_arm(K_HEALTH_TICK_MS, a);
    }

    fn recovered(&mut self, name: &str, a: &mut Vec<Action>) {
        self.st.health_fails = 0;
        log(a, Level::Info, cfmt(t("Tunnel «%ls» antwortet wieder."), &[Arg::S(name)]));
        self.health_raise(HEALTH_RECOVERED, name);
        a.push(Action::Pulse);
    }

    /// `HealthTick`: tot -> Neustart, tot -> Neustart, tot -> Ersatztunnel (nur Automatik, nur einmal) oder
    /// Neustarts mit Wartezeit 1 min, 5 min, dann alle 15 min.
    pub(super) fn health_tick(&mut self, w: &World, a: &mut Vec<Action>) {
        if self.st.health_tunnel.is_empty()
            || self.st.paused_until != 0
            || self.st.portal_active
            || !self.cfg.health_check
        {
            self.health_stop(a);
            return;
        }
        let name = self.st.health_tunnel.clone();
        let ts = state_of(w, &name);
        let fb = self.tunnel(self.cfg.fallback_tunnel);
        let fb_installed = !fb.is_empty() && state_of(w, &fb) != TState::Missing;
        if matches!(ts, TState::Stopped | TState::Missing) {
            // Von aussen beendet (WireGuard-Oberflaeche, Absturz): nicht eigenmaechtig wieder starten.
            log(
                a,
                Level::Warning,
                cfmt(
                    t(
                        "Tunnel «%ls» läuft nicht mehr (ausserhalb von WG-AutoSwitch beendet?). Überwachung ruht bis zum nächsten Schaltvorgang.",
                    ),
                    &[Arg::S(&name)],
                ),
            );
            self.health_stop(a);
            self.guard_after(w, a); // strict: Sperre bleibt, aber ohne Freigabe des verschwundenen Adapters
            a.push(Action::Pulse);
            return;
        }
        if self.st.health_restart_due {
            // Wartezeit des Backoffs vorbei. Gerade im Wechsel: naechsten Takt abwarten.
            if ts != TState::Running {
                self.health_arm(K_HEALTH_TICK_MS, a);
                return;
            }
            self.st.health_restart_due = false;
            // Inzwischen wieder Daten empfangen (z. B. Handshake gelungen)? Dann nicht neu starten.
            if let Some((rx, _, _)) = w.traffic
                && self.st.health.have
                && rx > self.st.health.last_rx
            {
                self.recovered(&name, a);
                self.health_baseline(w);
                self.health_arm(K_HEALTH_TICK_MS, a);
                return;
            }
            self.guard_before_restart(w, a);
            a.push(Action::Restart(name));
            self.pending = Some(Pending::Restart { backoff: true, unreachable: false });
            return;
        }
        let Some((rx, tx, disc)) = w.traffic.filter(|_| ts == TState::Running) else {
            // gerade im Wechsel oder nicht lesbar
            self.health_arm(K_HEALTH_TICK_MS, a);
            return;
        };
        let v = health_update(&mut self.st.health, w.now_ms, rx, tx, disc);
        if v == HealthVerdict::ALIVE && self.st.health_fails > 0 {
            self.recovered(&name, a);
        }
        if v != HealthVerdict::DEAD {
            self.health_arm(K_HEALTH_TICK_MS, a);
            return;
        }
        // Ohne Netz verwirft WireGuard ausgehende Pakete ebenfalls: vor einem Urteil nur aus verworfenen Paketen das
        // Netz jetzt pruefen; ohne Netz kein Urteil, die Messung beginnt neu.
        if self.st.health.unreachable {
            let (snap, _) = measure(w);
            if !snap.ok || snap.ifs.is_empty() {
                self.health_baseline(w);
                self.health_arm(K_HEALTH_TICK_MS, a);
                return;
            }
        }
        self.st.health_fails = self.st.health_fails.saturating_add(1);
        let fails = self.st.health_fails;
        let can_fallback =
            !self.st.health_manual && !self.st.fallback_active && !fb.is_empty() && !ieq(&fb, &name) && fb_installed;
        match health_on_dead(fails, can_fallback) {
            HealthAction::RESTART => {
                let unreachable = self.st.health.unreachable;
                let text = if unreachable {
                    t(
                        "Tunnel «%ls» erreicht den Server nicht (kein Handshake seit 30 s). Blockiert das Netz den WireGuard-Port (UDP), oder ist eine Portal-Anmeldung nötig? Neustart %d von 2.",
                    )
                } else {
                    t(
                        "Tunnel «%ls» antwortet nicht (seit 30 s nichts empfangen, obwohl gesendet wurde): Neustart %d von 2.",
                    )
                };
                log(a, Level::Warning, cfmt(text, &[Arg::S(&name), Arg::I(fails.into())]));
                self.guard_before_restart(w, a);
                a.push(Action::Restart(name));
                self.pending = Some(Pending::Restart { backoff: false, unreachable });
            }
            HealthAction::FALLBACK => {
                log(
                    a,
                    Level::Warning,
                    cfmt(
                        t(
                            "Tunnel «%ls» antwortet auch nach 2 Neustarts nicht: Ersatztunnel «%ls» wird verwendet (bis zum nächsten Netzwechsel).",
                        ),
                        &[Arg::S(&name), Arg::S(&fb)],
                    ),
                );
                self.st.fallback_active = true;
                self.st.fallback_fp = self.st.last_fp;
                self.st.fallback_fp_pending = !self.st.last_fp_valid;
                self.st.fallback_from = name;
                self.health_raise(HEALTH_FALLBACK, &fb);
                self.health_stop(a);
                self.evaluate(false, None, w, a); // schaltet um; health_follow ueberwacht dann den Ersatztunnel
            }
            _ => {
                let wait = health_backoff_ms(fails);
                if fails == K_HEALTH_RESTARTS.saturating_add(1) {
                    // einmal melden, danach nur noch protokollieren
                    log(
                        a,
                        Level::Error,
                        cfmt(
                            t(
                                "Tunnel «%ls» antwortet auch nach 2 Neustarts nicht. Weitere Neustarts nach 1 min, 5 min, dann alle 15 min. %ls",
                            ),
                            &[Arg::S(&name), Arg::S(&self.st.last_why)],
                        ),
                    );
                    if self.st.health.unreachable {
                        log(
                            a,
                            Level::Warning,
                            cfmt(
                                t(
                                    "Tunnel «%ls» bekommt keinen Handshake mit dem Server. Das Netz blockiert vermutlich den WireGuard-Port (UDP) oder verlangt eine Portal-Anmeldung.",
                                ),
                                &[Arg::S(&name)],
                            ),
                        );
                    }
                    if !fb.is_empty() && !fb_installed && !self.st.health_manual && !self.st.fallback_active {
                        log(
                            a,
                            Level::Warning,
                            cfmt(
                                t("Ersatztunnel «%ls» ist nicht installiert (wgas import <datei>.conf)."),
                                &[Arg::S(&fb)],
                            ),
                        );
                    }
                    self.health_raise(HEALTH_STILL_DEAD, &name);
                    a.push(Action::Pulse);
                } else {
                    log(
                        a,
                        Level::Warning,
                        cfmt(
                            t("Tunnel «%ls» antwortet weiterhin nicht. Nächster Neustart in %u min."),
                            &[Arg::S(&name), Arg::U(wait / 60_000)],
                        ),
                    );
                }
                self.st.health_restart_due = true;
                self.health_arm(wait, a);
            }
        }
    }

    /// Ergebnis eines Neustarts durch die Ueberwachung.
    pub(super) fn restarted(&mut self, err: u32, w: &World, a: &mut Vec<Action>) {
        let Some(Pending::Restart { backoff, unreachable }) = self.pending.take() else { return };
        self.guard_after(w, a);
        let name = self.st.health_tunnel.clone();
        if err != 0 {
            log(
                a,
                Level::Warning,
                cfmt(
                    t("Tunnel «%ls» liess sich nicht neu starten (Fehler %lu)."),
                    &[Arg::S(&name), Arg::U(err.into())],
                ),
            );
            self.health_stop(a); // evaluate startet die Ueberwachung nach erfolgreichem Start neu
            self.evaluate(false, None, w, a); // Startfehler: uebliche Wiederholungen (30 s, 2 min, 10 min)
            return;
        }
        if backoff {
            log(
                a,
                Level::Info,
                cfmt(
                    t("Tunnel «%ls» nach Wartezeit erneut neu gestartet (Ausfall %d in Folge)."),
                    &[Arg::S(&name), Arg::I(self.st.health_fails.into())],
                ),
            );
            self.health_baseline(w);
            self.health_arm(K_HEALTH_TICK_MS, a);
            return;
        }
        self.health_raise(if unreachable { HEALTH_UNREACHABLE } else { HEALTH_RESTARTED }, &name);
        self.health_baseline(w);
        self.health_arm(K_HEALTH_TICK_MS, a);
        a.push(Action::Pulse);
    }
}
