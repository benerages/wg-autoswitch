//! Zustand des Dienstes (`SvcState` in src/wgas.cpp). Ueberwachung (Task 8), Leckschutz und Portal-Anmeldung
//! (Task 9) ergaenzen ihre Felder; hier stehen die, die Auswertung, Pause und manuelle Wahl brauchen.

use wgas_core::types::{CaptiveEpisode, Connectivity, Decision, TunnelHealth};

#[derive(Clone, Debug, Default)]
pub struct SvcState {
    pub cfg_valid: bool,
    pub cfg_err: String,
    /// FILETIME (UTC) des Pausenendes; 0 = keine Pause
    pub paused_until: u64,
    /// "wartet auf Portal-Anmeldung" schon protokolliert
    pub captive_logged: bool,
    /// "Portal erkannt, Tunnel bleibt an" schon protokolliert
    pub portal_logged: bool,
    /// Windows meldet Captive Portal (PORTAL im Status)
    pub last_portal: bool,
    /// begrenzte Wartezeit je Netz
    pub captive: CaptiveEpisode,
    /// letzte Dienstliste vollstaendig
    pub tun_list_ok: bool,
    pub retry_stage: usize,
    /// Benutzer hat manuell geschaltet
    pub manual: bool,
    /// "" = manuell getrennt
    pub manual_tunnel: String,
    /// gilt bis sich dieses Netz aendert
    pub manual_fp: u64,
    /// Netz beim Schalten unbekannt: naechstes bekanntes Netz uebernehmen
    pub manual_fp_pending: bool,
    pub last_fp: u64,
    /// last_fp stammt aus einer gelungenen Netzabfrage
    pub last_fp_valid: bool,
    /// Zeitpunkt (ms) des ausloesenden Netzereignisses; 0 = keins offen
    pub switch_t0: u64,
    pub last_conn: Connectivity,
    pub last_decision: Decision,
    pub last_target: String,
    pub last_why: String,
    // Portal-Anmeldung (Task 9)
    pub portal_active: bool,
    pub portal_fp: u64,
    /// Ende beschlossen, Filter noch aktiv (Grund 1..4); 0 = nichts offen
    pub portal_end_pending: i32,
    // Ersatztunnel (Task 8)
    pub fallback_active: bool,
    pub fallback_fp: u64,
    pub fallback_fp_pending: bool,
    pub fallback_from: String,
    // Tunnel-Ueberwachung (Task 8)
    /// ueberwachter Tunnel; "" = keine Ueberwachung (Zeitgeber aus)
    pub health_tunnel: String,
    pub health: TunnelHealth,
    /// Ausfaelle in Folge ohne Lebenszeichen
    pub health_fails: i32,
    /// manuell verbunden: Neustarts ja, Ersatztunnel nein
    pub health_manual: bool,
    /// Backoff laeuft: naechster Takt startet den Tunnel neu
    pub health_restart_due: bool,
    /// Netz, in dem die Ausfaelle gezaehlt werden
    pub health_fp: u64,
    /// HEALTH: zaehlt jedes Ereignis
    pub health_seq: u32,
    pub health_event: i32,
    pub health_event_tunnel: String,
}
