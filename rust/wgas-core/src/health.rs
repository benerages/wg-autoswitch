//! Tunnel-Ueberwachung (src/decide.h: HealthReset, HealthUpdate, HealthOnDead, HealthBackoffMs).
//!
//! Zeiten und Zaehler rechnen wie die vorzeichenlosen C++-Ausdruecke (umlaufend statt Panic), damit
//! auch unerwartete Werte (Zaehler, Uhr) dasselbe Ergebnis liefern.

use crate::types::*;

/// Beim (Neu-)Start: alles auf 0, Anlaufzeit beginnt bei `now_ms`.
pub fn health_reset(h: &mut TunnelHealth, now_ms: u64) {
    *h = TunnelHealth {
        start_ms: now_ms,
        ..TunnelHealth::default()
    };
}

/// Ein Takt der Ueberwachung mit den Adapterzaehlern (empfangen, gesendet, verworfen).
pub fn health_update(
    h: &mut TunnelHealth,
    now_ms: u64,
    rx: u64,
    tx: u64,
    disc: u64,
) -> HealthVerdict {
    // Erste Messung, Zaehler kleiner (Adapter neu) oder grosse Messluecke (Standby): neue Basis, kein Urteil.
    let gap = h.have && (now_ms < h.last_ms || now_ms - h.last_ms > K_HEALTH_GAP_MS);
    if gap {
        h.start_ms = now_ms;
    }
    h.last_ms = now_ms;
    if !h.have || gap || rx < h.last_rx || tx < h.last_tx || disc < h.last_disc {
        h.have = true;
        h.rx_since_ms = now_ms;
        h.last_rx = rx;
        h.last_tx = tx;
        h.last_disc = disc;
        h.tx_at_rx = tx;
        h.disc_at_rx = disc;
        h.disc_seen = false;
        h.unreachable = false;
        return HealthVerdict::WAIT;
    }
    let rx_grew = rx > h.last_rx;
    let disc_grew = disc > h.last_disc;
    h.last_rx = rx;
    h.last_tx = tx;
    h.last_disc = disc;
    if rx_grew {
        h.rx_since_ms = now_ms;
        h.tx_at_rx = tx;
        h.disc_at_rx = disc;
        h.disc_seen = false;
        h.unreachable = false;
        return HealthVerdict::ALIVE; // Lebenszeichen zaehlt auch in der Anlaufzeit
    }
    // Ein Schwall beginnt neu, wenn vorher laenger als K_HEALTH_DEAD_MS nichts verworfen wurde.
    if disc_grew {
        if !h.disc_seen || now_ms.wrapping_sub(h.disc_last_ms) > K_HEALTH_DEAD_MS {
            h.disc_since_ms = now_ms;
        }
        h.disc_seen = true;
        h.disc_last_ms = now_ms;
    }
    if now_ms.wrapping_sub(h.start_ms) < K_HEALTH_GRACE_MS {
        return HealthVerdict::WAIT;
    }
    if now_ms.wrapping_sub(h.rx_since_ms) < K_HEALTH_DEAD_MS {
        return HealthVerdict::QUIET;
    }
    let sent = tx.wrapping_sub(h.tx_at_rx) >= K_HEALTH_TX_BYTES;
    let dropped = disc.wrapping_sub(h.disc_at_rx) >= K_HEALTH_DISCARD_PKTS
        && h.disc_seen
        && now_ms.wrapping_sub(h.disc_since_ms) >= K_HEALTH_DISCARD_WAIT_MS;
    if !sent && !dropped {
        return HealthVerdict::QUIET;
    }
    h.unreachable = !sent;
    HealthVerdict::DEAD
}

/// Nach dem `fails`-ten Ausfall in Folge: erst Neustarts, dann einmal Ersatztunnel, sonst Wartezeit.
pub fn health_on_dead(fails: i32, can_fallback: bool) -> HealthAction {
    if fails <= K_HEALTH_RESTARTS {
        HealthAction::RESTART
    } else if can_fallback {
        HealthAction::FALLBACK
    } else {
        HealthAction::BACKOFF
    }
}

/// Wartezeit vor dem naechsten Neustart im Backoff: 1 min, 5 min, danach alle 15 min.
pub fn health_backoff_ms(fails: i32) -> u64 {
    match fails.saturating_sub(K_HEALTH_RESTARTS) {
        i32::MIN..=1 => 60_000,
        2 => 300_000,
        _ => 900_000,
    }
}
