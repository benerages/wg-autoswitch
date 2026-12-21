//! Schutz vor Datenlecks (src/wgas.cpp: `GuardSwitchEnd`, `GuardSync`, `GuardSwitchStart`, `GuardBefore`,
//! `GuardAfter`, `GuardTimer`, `GuardPreCheck`, `GuardBeforeRestart`). Ein Ort entscheidet: `guard_sync` leitet aus
//! dem Zustand den Soll-Zustand ab (`guard_decide`) und setzt, aktualisiert oder entfernt den Filtersatz. Fehler beim
//! Setzen: einmal protokollieren und ohne Sperre weiter schalten (nie den Tunnelwechsel aufhalten).
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::{Action, Engine, Timer, World, log, measure};
use crate::cfmt::{Arg, cfmt};
use crate::i18n::t;
use crate::store::eventlog::Level;
use wgas_core::decide::{decide, net_fingerprint};
use wgas_core::guard::{guard_begin_switch, guard_decide};
use wgas_core::types::{GuardInput, K_GUARD_SWITCH_MS, LeakMode};
use wgas_core::validate::str_ieq;
use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;

/// Tunnel lief nach 30 s Umschaltung noch nicht: Sperre aufgehoben (`kGuardUnprotected`).
pub const GUARD_UNPROTECTED: i32 = 1;
/// Sperre liess sich nicht setzen: ohne Sperre (`kGuardFailed`).
pub const GUARD_FAILED: i32 = 2;
/// Abstand und Zahl der Versuche, den Tunnel-Adapter zu finden (strict).
const GUARD_LUID_RETRY_MS: u64 = 2000;
const GUARD_LUID_TRIES: u32 = 5;

fn ieq(a: &str, b: &str) -> bool {
    let (x, y): (Vec<u16>, Vec<u16>) = (a.encode_utf16().collect(), b.encode_utf16().collect());
    str_ieq(&x, &y)
}

impl Engine {
    /// Letztes Ereignis des Leckschutzes (GUARD): Zaehler und Art.
    pub fn guard_event(&self) -> (u32, i32) {
        (self.st.guard_seq, self.st.guard_event)
    }

    fn guard_raise(&mut self, ev: i32) {
        self.st.guard_seq = self.st.guard_seq.wrapping_add(1);
        self.st.guard_event = ev;
    }

    pub(super) fn guard_switch_end(&mut self, a: &mut Vec<Action>) {
        if !self.st.guard_switch {
            return;
        }
        self.st.guard_switch = false;
        a.push(Action::Cancel(Timer::Guard));
    }

    pub(super) fn guard_sync(&mut self, w: &World, a: &mut Vec<Action>) {
        let mode = self.cfg.leak_mode;
        if self.st.guard_switch && mode != LeakMode::SWITCHING {
            self.guard_switch_end(a); // Modus geaendert
        }
        // switching: Zeitgrenze erreicht und der Tunnel laeuft noch nicht -> aufheben, melden und in diesem Netz
        // nicht erneut sperren (auch hier: ein langer Startversuch kann die Grenze ueberschreiten).
        let mut cap_hit = false;
        if self.st.guard_switch && !self.st.guard_tunnel_up && w.now_ms >= self.st.guard_switch_until {
            self.guard_switch_end(a);
            self.st.guard_capped = true;
            self.st.guard_cap_fp = self.st.guard_fp;
            cap_hit = self.platform.guard_active(); // nur melden, wenn wirklich gesperrt war
        }
        let input = GuardInput {
            mode,
            want_tunnel: !self.st.guard_target.is_empty(),
            untrusted: self.st.guard_untrusted,
            tunnel_up: self.st.guard_tunnel_up,
            paused: self.st.paused_until != 0,
            manual_off: self.st.manual && self.st.manual_tunnel.is_empty(),
            portal: self.st.portal_active || self.st.portal_end_pending != 0 || self.platform.portal_fw_active(),
            switching: self.st.guard_switch,
            cap_expired: self.st.guard_switch && w.now_ms >= self.st.guard_switch_until,
        };
        let want = guard_decide(&input);
        let was = self.platform.guard_active();
        if !want.on {
            self.st.guard_luid_tries = 0;
            self.st.guard_err_logged = false;
            if was {
                self.platform.guard_stop();
                if !cap_hit {
                    log(a, Level::Info, t("Schutz vor Datenlecks: Sperre aufgehoben.").to_string());
                }
            }
            if cap_hit {
                log(
                    a,
                    Level::Warning,
                    cfmt(
                        t(
                            "Schutz vor Datenlecks: Tunnel «%ls» läuft nach 30 s noch nicht. Sperre aufgehoben – der Datenverkehr ist ungeschützt, bis der Tunnel läuft. %ls",
                        ),
                        &[Arg::S(&self.st.guard_target), Arg::S(&self.st.last_why)],
                    ),
                );
                self.guard_raise(GUARD_UNPROTECTED);
            }
            return;
        }
        let mut luid = 0u64;
        if want.tunnel_permit {
            let target = self.st.guard_target.clone();
            luid = self.platform.tunnel_luid(&target).unwrap_or(0);
            if luid != 0 {
                self.st.guard_luid_tries = 0;
            } else if self.st.guard_luid_tries < GUARD_LUID_TRIES {
                // Adapter (noch) nicht sichtbar: Sperre ohne Freigabe, gleich erneut suchen
                a.push(Action::SetTimer(Timer::Guard, GUARD_LUID_RETRY_MS));
                self.st.guard_luid_tries = self.st.guard_luid_tries.saturating_add(1);
            } else {
                // Eine Sperre ohne Tunnel-Freigabe wuerde auch den laufenden Tunnel blockieren: fail-open.
                if was {
                    self.platform.guard_stop();
                }
                if !self.st.guard_err_logged {
                    log(
                        a,
                        Level::Warning,
                        cfmt(
                            t(
                                "Schutz vor Datenlecks: Adapter des Tunnels «%ls» nicht gefunden. Sperre aufgehoben, der Tunnel läuft ohne sie weiter.",
                            ),
                            &[Arg::S(&target)],
                        ),
                    );
                    self.guard_raise(GUARD_FAILED);
                }
                self.st.guard_err_logged = true;
                return;
            }
        } else {
            self.st.guard_luid_tries = 0;
        }
        let e = self.platform.guard_apply(luid);
        if e != 0 {
            // guard_apply hat dann keinen Filtersatz aktiv gelassen
            if !self.st.guard_err_logged {
                let hint = if e == ERROR_ACCESS_DENIED {
                    t(" Abhilfe: «wgas install» als Administrator erneut ausführen.")
                } else {
                    ""
                };
                log(
                    a,
                    Level::Warning,
                    cfmt(
                        t(
                            "Schutz vor Datenlecks: Firewall-Regeln konnten nicht gesetzt werden (Fehler 0x%08lX). Es wird ohne Sperre weiter geschaltet.%ls",
                        ),
                        &[Arg::U(e.into()), Arg::S(hint)],
                    ),
                );
                self.guard_raise(GUARD_FAILED);
            }
            self.st.guard_err_logged = true;
            return;
        }
        self.st.guard_err_logged = false;
        if !was {
            let text = if mode == LeakMode::STRICT {
                t("Schutz vor Datenlecks (streng): Sperre aktiv, nur der Tunnel «%ls» darf ins Netz.")
            } else {
                t("Schutz vor Datenlecks: Sperre aktiv, bis Tunnel «%ls» läuft (höchstens 30 s).")
            };
            log(a, Level::Info, cfmt(text, &[Arg::S(&self.st.guard_target)]));
        }
    }

    /// switching: Umschaltung zum Soll-Tunnel beginnt -> Zeitgrenze stellen. Laeuft schon eine, bleibt ihr Ende.
    fn guard_switch_start(&mut self, fp: u64, w: &World, a: &mut Vec<Action>) {
        if self.st.guard_capped && fp != self.st.guard_cap_fp {
            self.st.guard_capped = false; // anderes Netz: wieder schuetzen
        }
        let portal = self.st.portal_active || self.st.portal_end_pending != 0;
        if !guard_begin_switch(
            self.cfg.leak_mode,
            !self.st.guard_target.is_empty(),
            self.st.guard_untrusted,
            self.st.guard_tunnel_up,
            self.st.paused_until != 0,
            portal,
            self.st.guard_capped,
        ) {
            return;
        }
        self.st.guard_fp = fp;
        if self.st.guard_switch {
            return;
        }
        a.push(Action::SetTimer(Timer::Guard, K_GUARD_SWITCH_MS));
        self.st.guard_switch = true;
        self.st.guard_switch_until = w.now_ms.saturating_add(K_GUARD_SWITCH_MS);
    }

    /// `GuardBefore`: Sicht der Sperre setzen und - falls der Soll-Tunnel erst startet - sperren.
    pub(super) fn guard_before(&mut self, target: &str, untrusted: bool, fp: u64, w: &World, a: &mut Vec<Action>) {
        self.st.guard_before_fp = fp;
        self.st.guard_target = target.to_string();
        self.st.guard_untrusted = untrusted;
        self.st.guard_tunnel_up = !target.is_empty() && self.platform.tunnel_running(target);
        self.guard_switch_start(fp, w, a);
        self.guard_sync(w, a);
    }

    /// `GuardAfter`: laeuft der Soll-Tunnel (oder ist keiner gewollt), endet die Umschaltung; strict: Freigabe des
    /// Tunnel-Adapters mit seiner (neuen) LUID.
    pub(super) fn guard_after(&mut self, w: &World, a: &mut Vec<Action>) {
        let target = self.st.guard_target.clone();
        self.st.guard_tunnel_up = !target.is_empty() && self.platform.tunnel_running(&target);
        if self.st.guard_tunnel_up || target.is_empty() {
            self.guard_switch_end(a);
            self.st.guard_capped = false;
        }
        self.guard_sync(w, a);
    }

    /// Zeitgeber: Zeitgrenze der Umschaltung (switching) oder erneute Suche des Tunnel-Adapters (strict).
    pub(super) fn guard_timer(&mut self, w: &World, a: &mut Vec<Action>) {
        if self.st.guard_switch {
            let target = self.st.guard_target.clone();
            self.st.guard_tunnel_up = !target.is_empty() && self.platform.tunnel_running(&target);
            if self.st.guard_tunnel_up {
                self.guard_switch_end(a);
                self.st.guard_capped = false;
            } else {
                self.st.guard_switch_until = 0; // Zeitgrenze erreicht: der Zeitgeber zaehlt, nicht die Uhr
            }
        } else if self.st.guard_luid_tries == 0 {
            return;
        }
        self.guard_sync(w, a);
        a.push(Action::Pulse);
    }

    /// Zeitgeber der Sperre nicht stellbar: Zeitgrenze bzw. Suche gelten sofort als abgelaufen.
    pub(super) fn guard_timer_failed(&mut self, w: &World, a: &mut Vec<Action>) {
        self.st.guard_luid_tries = GUARD_LUID_TRIES;
        self.guard_timer(w, a);
    }

    /// `GuardPreCheck`: bei jedem Netzereignis VOR der Entprellung sperren, wenn das Netz einen Tunnel verlangt,
    /// der noch nicht laeuft. Verschaerft nur; aufheben entscheidet die Auswertung nach der Entprellung.
    pub(super) fn guard_pre_check(&mut self, w: &World, a: &mut Vec<Action>) {
        if self.cfg.leak_mode == LeakMode::OFF
            || self.st.paused_until != 0
            || self.st.portal_active
            || self.st.portal_end_pending != 0
        {
            return;
        }
        // Netz ohne blockierende Aufloesung der Gateway-MAC (die Hauptschleife fragt bei Netzereignissen so ab)
        let (snap, conn) = measure(w);
        let ok = snap.ok;
        let ifs = if ok { snap.ifs.as_slice() } else { &[] };
        let fp = net_fingerprint(ifs);
        let known = ok && self.st.cfg_valid;
        let d = decide(&self.cfg, ifs, conn, known, fp == self.st.captive.fp && self.st.captive.expired);
        if d.tunnel < 0 {
            return;
        }
        // Soll wie in der Auswertung: manuelle Wahl und Ersatztunnel gelten nur im selben Netz.
        let use_manual = self.st.manual && known && (self.st.manual_fp_pending || fp == self.st.manual_fp);
        let use_fallback = !use_manual
            && self.st.fallback_active
            && known
            && (self.st.fallback_fp_pending || fp == self.st.fallback_fp)
            && self.cfg.fallback_tunnel >= 0;
        let target = if use_manual {
            self.st.manual_tunnel.clone()
        } else if use_fallback {
            self.tunnel(self.cfg.fallback_tunnel)
        } else {
            self.tunnel(d.tunnel)
        };
        if target.is_empty() {
            return; // manuell getrennt
        }
        // Nichts Neues: Sperre fuer dieses Netz und diesen Tunnel steht schon. Laeuft der Tunnel schon, sperrt
        // switching nicht, und strict behaelt eine bestehende Sperre samt Freigabe.
        let block_set = self.platform.guard_active() && self.st.guard_untrusted && ieq(&target, &self.st.guard_target);
        if block_set && fp == self.st.guard_before_fp {
            return;
        }
        if (self.cfg.leak_mode == LeakMode::SWITCHING || block_set) && self.platform.tunnel_running(&target) {
            return;
        }
        let was = self.platform.guard_active();
        let seq = self.st.guard_seq;
        self.guard_before(&target, true, fp, w, a);
        if self.platform.guard_active() != was || self.st.guard_seq != seq {
            a.push(Action::Pulse); // Oberflaeche: "Datenverkehr blockiert"
        }
    }

    /// `GuardBeforeRestart`: ein Neustart durch die Ueberwachung ist auch ein Umschalten.
    pub(super) fn guard_before_restart(&mut self, w: &World, a: &mut Vec<Action>) {
        if self.cfg.leak_mode != LeakMode::SWITCHING {
            return; // strict: Sperre bleibt einfach bestehen
        }
        self.st.guard_tunnel_up = false;
        let fp = self.st.last_fp;
        self.guard_switch_start(fp, w, a);
        self.guard_sync(w, a);
    }
}
