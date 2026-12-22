//! Portal-Anmeldung (src/wgas.cpp: `PortalStart`, `PortalTick`, `PortalEnd`, `PortalFinish`, `PortalSecondsLeft`):
//! Tunnel aus, Firewall-Regeln lassen nur den Browser (und DHCP/DNS) hoechstens 5 Minuten ins Netz; Ende bei
//! Internet, Zeitlimit, Abbruch oder Netzwechsel.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::{Action, CAPTIVE_TIMEOUT_MS, Engine, Timer, World, log, measure};
use crate::cfmt::{Arg, cfmt};
use crate::i18n::t;
use crate::store::eventlog::Level;
use wgas_core::decide::net_fingerprint;
use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;

/// Gruende fuer das Ende (`kPortalEnd*`).
pub const PORTAL_END_INTERNET: i32 = 1;
pub const PORTAL_END_TIMEOUT: i32 = 2;
pub const PORTAL_END_CANCEL: i32 = 3;
pub const PORTAL_END_NETWORK: i32 = 4;
/// Abstand der Internet-Proben (`kPortalProbeMs`).
pub const PORTAL_PROBE_MS: u64 = 5000;

impl Engine {
    pub fn portal_active(&self) -> bool {
        self.st.portal_active
    }

    /// Letztes Ende der Portal-Anmeldung (PLEND): Zaehler und Grund.
    pub fn portal_end(&self) -> (u32, i32) {
        (self.st.portal_end_seq, self.st.portal_end_reason)
    }

    /// `PortalSecondsLeft`: verbleibende Sekunden (aktiv = mindestens 1), 0 = nicht aktiv.
    pub fn portal_seconds_left(&self, now_ms: u64) -> i32 {
        if !self.st.portal_active {
            return 0;
        }
        let left = if self.st.portal_until > now_ms {
            self.st.portal_until.saturating_sub(now_ms).saturating_add(999) / 1000
        } else {
            0
        };
        i32::try_from(left).unwrap_or(i32::MAX).max(1)
    }

    /// `PortalFinish`: Filter entfernen, protokollieren, PLEND hochzaehlen (nach dem Start des Zieltunnels).
    pub(super) fn portal_finish(&mut self, a: &mut Vec<Action>) {
        let reason = std::mem::take(&mut self.st.portal_end_pending);
        self.platform.portal_fw_stop();
        let text = match reason {
            PORTAL_END_INTERNET => {
                t("Portal-Anmeldung beendet: Internet erreichbar. Firewall-Regeln entfernt, Automatik aktiv.")
            }
            PORTAL_END_TIMEOUT => {
                t("Portal-Anmeldung nach 5 Minuten beendet (Zeitlimit). Firewall-Regeln entfernt, Automatik aktiv.")
            }
            PORTAL_END_CANCEL => t("Portal-Anmeldung abgebrochen. Firewall-Regeln entfernt, Automatik aktiv."),
            _ => t("Portal-Anmeldung beendet: Netzwechsel oder kein Netz. Firewall-Regeln entfernt, Automatik aktiv."),
        };
        log(a, Level::Info, text.to_string());
        self.st.portal_end_seq = self.st.portal_end_seq.wrapping_add(1);
        self.st.portal_end_reason = reason;
    }

    /// `PortalEnd` (Gruende 1-3; Grund 4 erkennt die Auswertung selbst): die Auswertung startet den Zieltunnel,
    /// danach entfernt `portal_finish` die Filter.
    pub(super) fn end_portal(&mut self, reason: i32, reply: Option<String>, w: &World, a: &mut Vec<Action>) {
        if !self.st.portal_active {
            if let Some(r) = reply {
                a.push(Action::Reply(r));
            }
            return;
        }
        self.st.portal_active = false;
        self.cancel(Timer::Portal, a);
        self.st.portal_end_pending = reason;
        self.evaluate(false, reply, w, a);
    }

    /// Pipe "portal\tstart[\t<Browser>]": Filter -> Zeitlimit -> Tunnel aus -> Antwort "OK\t<Browser-Pfad>".
    pub(super) fn portal_start(&mut self, requested: &str, who: &str, w: &World, a: &mut Vec<Action>) {
        if self.st.portal_active {
            a.push(Action::Reply(format!("OK\t{}", self.st.browser_path))); // idempotent
            return;
        }
        let Some(browser) = self.platform.resolve_browser(requested) else {
            a.push(Action::Reply(format!(
                "ERR\t{}",
                t("Kein geeigneter Browser gefunden. Für die Portal-Anmeldung wird Microsoft Edge oder ein für alle Benutzer installierter Browser (Chrome, Firefox, Brave, Vivaldi) benötigt.")
            )));
            return;
        };
        let (snap, _) = measure(w);
        if !snap.ok || snap.ifs.is_empty() {
            a.push(Action::Reply(
                t("ERR\tKein Netz verbunden. Die Portal-Anmeldung braucht eine aktive WLAN- oder LAN-Verbindung.")
                    .to_string(),
            ));
            return;
        }
        let fp = net_fingerprint(&snap.ifs);
        // Portal-Filter haben Vorrang: Sperre vorher aufheben, nie beide zugleich. Scheitert der Start, stellt
        // guard_sync sie wieder her (Zustand unveraendert).
        if self.platform.guard_active() {
            self.platform.guard_stop();
            log(a, Level::Info, t("Schutz vor Datenlecks: Sperre für die Portal-Anmeldung aufgehoben.").to_string());
        }
        self.guard_switch_end(a);
        let e = self.platform.portal_fw_start(&browser);
        if e != 0 {
            self.guard_sync(w, a);
            log(
                a,
                Level::Error,
                cfmt(
                    t("Portal-Anmeldung: Firewall-Regeln konnten nicht gesetzt werden (Fehler 0x%08lX)."),
                    &[Arg::U(e.into())],
                ),
            );
            let text = if e == ERROR_ACCESS_DENIED {
                t("ERR\tKeine Berechtigung für Firewall-Regeln. Abhilfe: «wgas install» als Administrator erneut ausführen.")
                    .to_string()
            } else {
                let sys = crate::cli::common::sys_message(e);
                cfmt(
                    t(
                        "ERR\tFirewall-Regeln für die Portal-Anmeldung konnten nicht gesetzt werden: %ls (Fehler 0x%08lX).",
                    ),
                    &[Arg::S(if sys.is_empty() { "-" } else { &sys }), Arg::U(e.into())],
                )
            };
            a.push(Action::Reply(text));
            return;
        }
        if let Err(te) = self.arm(Timer::Portal, PORTAL_PROBE_MS, a) {
            // ohne Zeitgeber kein sicheres Ende -> nicht starten
            self.platform.portal_fw_stop();
            self.guard_sync(w, a);
            a.push(Action::Reply(cfmt(
                t("ERR\tPortal-Anmeldung konnte nicht gestartet werden (Zeitgeber, Fehler %lu). Bitte erneut versuchen."),
                &[Arg::U(te.into())],
            )));
            return;
        }
        if self.st.paused_until != 0 {
            // Pause wuerde Neubewertungen und damit das Ende blockieren
            self.fallback_clear(a);
            self.cancel(Timer::Pause, a);
            log(a, Level::Info, cfmt(t("Pause aufgehoben. Benutzer: %ls"), &[Arg::S(who)]));
            self.st.paused_until = 0;
        }
        self.fallback_clear(a);
        self.st.portal_active = true;
        self.st.portal_end_pending = 0;
        self.st.portal_fp = fp;
        self.st.portal_until = w.now_ms.saturating_add(CAPTIVE_TIMEOUT_MS);
        self.st.browser_path = browser;
        log(
            a,
            Level::Info,
            cfmt(
                t("Portal-Anmeldung gestartet: Tunnel aus, nur %ls erhält höchstens 5 Minuten Netzzugang."),
                &[Arg::S(&self.st.browser_path)],
            ),
        );
        let reply = format!("OK\t{}", self.st.browser_path);
        self.evaluate(false, Some(reply), w, a);
    }

    /// Zeitgeber der Portal-Anmeldung: Zeitlimit pruefen, sonst Internet testen und neu stellen.
    pub(super) fn portal_tick(&mut self, w: &World, a: &mut Vec<Action>) {
        if !self.st.portal_active {
            return;
        }
        if w.now_ms >= self.st.portal_until {
            self.end_portal(PORTAL_END_TIMEOUT, None, w, a);
            return;
        }
        if self.platform.probe_internet() {
            self.end_portal(PORTAL_END_INTERNET, None, w, a);
            return;
        }
        let left = self.st.portal_until.saturating_sub(w.now_ms);
        if self.arm(Timer::Portal, left.min(PORTAL_PROBE_MS), a).is_err() {
            self.end_portal(PORTAL_END_TIMEOUT, None, w, a); // nie Filter ohne absehbares Ende
        }
    }
}
