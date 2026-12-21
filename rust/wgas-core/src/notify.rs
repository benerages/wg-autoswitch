//! Hinweise der Oberflaeche: Tunnelwechsel und Standortzugriff (src/decide.h: SwitchNote*, WifiNameMissing,
//! LocationHintUpdate).

use crate::WChar;
use crate::text::str_copy;
use crate::types::*;
use crate::validate::str_ieq;

/// Statusstand fuer die Schalt-Hinweise (sichere Form von [`SwitchView`]: Text statt Zeiger).
#[derive(Clone, Copy, Debug)]
pub struct SwitchState<'a> {
    pub connected: bool,
    pub automatic: bool,
    pub fallback: bool,
    pub seq: u64,
    /// Soll-Tunnel, leer = kein Tunnel.
    pub target: &'a [WChar],
}

/// Neuer Statusstand. true = Zeitgeber auf `due_ms` stellen (neu wartende Aenderung).
pub fn switch_note_on_status(n: &mut SwitchNotifier, v: &SwitchState, now_ms: u64) -> bool {
    if !v.connected {
        n.have = false;
        n.pending = false;
        return false;
    }
    let restarted = n.have && v.seq < n.seq;
    let into_fallback = v.fallback && !(n.have && n.prev_fallback);
    let rebase = !n.have || restarted || !v.automatic || !n.prev_automatic || into_fallback;
    n.seq = v.seq;
    n.prev_automatic = v.automatic;
    n.prev_fallback = v.fallback;
    if rebase {
        n.have = true;
        n.pending = false;
        str_copy(&mut n.base, v.target);
        return false;
    }
    if str_ieq(v.target, &n.base) {
        n.pending = false;
        return false;
    }
    if n.pending {
        return false;
    }
    n.pending = true;
    n.due_ms = now_ms.wrapping_add(K_SWITCH_NOTE_SETTLE_MS);
    let gap_end = n.last_shown_ms.wrapping_add(K_SWITCH_NOTE_GAP_MS);
    if n.shown_any && gap_end > n.due_ms {
        n.due_ms = gap_end;
    }
    true
}

/// Zeitgeber abgelaufen (v = aktueller Stand). true = Hinweis fuer `v.target` zeigen.
pub fn switch_note_on_timer(n: &mut SwitchNotifier, v: &SwitchState, now_ms: u64) -> bool {
    if !n.pending {
        return false;
    }
    n.pending = false;
    if !n.have || !v.connected || !v.automatic || str_ieq(v.target, &n.base) {
        return false;
    }
    str_copy(&mut n.base, v.target);
    n.shown_any = true;
    n.last_shown_ms = now_ms;
    true
}

/// Grund des Stands und Index der Schnittstelle, deren Regel ihn erklaert (-1 = keine).
pub fn switch_note_reason(c: &Config, if_rule: &[[WChar; K_RULE_LEN]], target: &[WChar]) -> (SwitchReason, i32) {
    let on = !crate::text::wstr(target).is_empty();
    if !on && if_rule.is_empty() {
        return (SwitchReason::OFF_NO_NETWORK, -1);
    }
    let tunnels = &c.tunnels[..(c.tunnel_count.max(0) as usize).min(K_MAX_TUNNELS)];
    let mut idx = -1;
    for (k, rule_name) in if_rule.iter().enumerate() {
        if rule_name[0] == 0 {
            continue;
        }
        if let Some(r) = crate::decide::rules(c).iter().find(|r| str_ieq(&r.name, rule_name)) {
            let matches = if on {
                usize::try_from(r.tunnel).ok().and_then(|t| tunnels.get(t)).is_some_and(|t| str_ieq(t, target))
            } else {
                r.tunnel == K_NO_TUNNEL
            };
            if matches {
                idx = k as i32;
                break;
            }
        }
    }
    let reason = if on {
        SwitchReason::TUNNEL_ON
    } else if idx >= 0 {
        SwitchReason::OFF_TRUSTED
    } else {
        SwitchReason::OFF_UNKNOWN
    };
    (reason, idx)
}

/// Eine WLAN-Schnittstelle ohne SSID und ohne BSSID (Anzeichen fuer fehlenden Standortzugriff).
pub fn wifi_name_missing(ifs: &[IfInfo]) -> bool {
    ifs.iter().any(|f| f.kind == IfKind::WIFI && !f.has_ssid && !f.has_bssid)
}

/// true = Standorthinweis zeigen (Anzeichen besteht seit mindestens [`K_LOCATION_HINT_MS`]).
pub fn location_hint_update(h: &mut LocationHint, valid: bool, missing: bool, now_ms: u64) -> bool {
    if !valid || !missing {
        h.seen = false;
        return false;
    }
    if !h.seen {
        h.seen = true;
        h.since_ms = now_ms;
    }
    now_ms.wrapping_sub(h.since_ms) >= K_LOCATION_HINT_MS
}
