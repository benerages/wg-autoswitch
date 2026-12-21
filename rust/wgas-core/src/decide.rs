//! Regeln, Kernentscheid, Netz-Fingerabdruck und Captive-Portal-Episode (src/decide.h).

use crate::text::wstr;
use crate::types::*;
use crate::validate::{ascii_lower, str_eq, str_ieq};

/// Voreinstellungen einer leeren Konfiguration (`ResetConfig`).
pub fn reset_config(c: &mut Config) {
    *c = Config::zeroed();
    c.debounce_ms = 2500;
    c.default_tunnel = K_NO_TUNNEL;
    c.health_check = true;
    c.fallback_tunnel = K_NO_TUNNEL;
    c.leak_mode = LeakMode::SWITCHING;
}

/// Die gueltigen Regeln: `rule_count` begrenzt auf das Feld (nie darueber hinaus lesen).
pub fn rules(c: &Config) -> &[Rule] {
    &c.rules[..(c.rule_count.max(0) as usize).min(K_MAX_RULES)]
}

/// Alle angegebenen Merkmale muessen passen; eine Regel ohne Merkmal passt nie.
pub fn rule_matches(r: &Rule, f: &IfInfo) -> bool {
    let mut criteria = 0;
    if r.has_kind {
        criteria += 1;
        if r.kind != f.kind {
            return false;
        }
    }
    if r.has_mac {
        criteria += 1;
        if !f.has_mac || r.gw_mac != f.gw_mac {
            return false;
        }
    }
    if r.has_dns {
        criteria += 1;
        if !str_ieq(&r.dns_suffix, &f.dns_suffix) {
            return false;
        }
    }
    if r.has_ssid {
        criteria += 1;
        if !f.has_ssid || !str_eq(&r.ssid, &f.ssid) {
            return false;
        }
    }
    if r.has_bssid {
        criteria += 1;
        if !f.has_bssid || r.bssid != f.bssid {
            return false;
        }
    }
    criteria > 0
}

/// Eine Regel, die den Tunnel ausschaltet, braucht Gateway-MAC plus DNS-Suffix, SSID oder BSSID; Regeln,
/// die einen Tunnel einschalten, duerfen ein einzelnes Merkmal haben.
pub fn rule_strong_enough(r: &Rule) -> bool {
    if !(r.has_kind || r.has_mac || r.has_dns || r.has_ssid || r.has_bssid) {
        return false;
    }
    if r.tunnel != K_NO_TUNNEL {
        return true;
    }
    r.has_mac && (r.has_dns || r.has_ssid || r.has_bssid)
}

/// Index der ersten passenden Regel oder -1.
pub fn match_rule(c: &Config, f: &IfInfo) -> i32 {
    rules(c)
        .iter()
        .position(|r| rule_matches(r, f))
        .map_or(-1, |i| i as i32)
}

const FNV_OFFSET: u64 = 14695981039346656037;
const FNV_PRIME: u64 = 1099511628211;

/// Fingerabdruck der verbundenen Netze (FNV-1a, 64 Bit, reihenfolgeunabhaengig). Die BSSID fliesst nicht
/// ein (Roaming ist kein Netzwechsel). Bit-genau wie `NetFingerprint` in C++.
pub fn net_fingerprint(ifs: &[IfInfo]) -> u64 {
    let mut acc = FNV_OFFSET ^ (ifs.len() as u64).wrapping_mul(0x9e3779b97f4a7c15);
    for f in ifs {
        let mut h = FNV_OFFSET;
        let mut mix = |v: u32| {
            h ^= u64::from(v);
            h = h.wrapping_mul(FNV_PRIME);
        };
        mix(u32::from(f.kind.0) + 1);
        mix(u32::from(f.has_mac));
        if f.has_mac {
            f.gw_mac.iter().for_each(|&b| mix(u32::from(b)));
        }
        mix(0xFD);
        wstr(&f.dns_suffix)
            .iter()
            .for_each(|&c| mix(ascii_lower(c) as u32));
        mix(0xFF);
        mix(u32::from(f.has_ssid));
        if f.has_ssid {
            wstr(&f.ssid).iter().for_each(|&c| mix(c as u32));
        }
        mix(0xFE);
        h ^= h >> 33;
        h = h.wrapping_mul(0xff51afd7ed558ccd);
        h ^= h >> 33;
        acc = acc.wrapping_add(h);
    }
    acc
}

/// Kernentscheid (`Decide`): Regeln, Fail-safe, mehrere Schnittstellen, Captive Portal.
pub fn decide(
    c: &Config,
    ifs: &[IfInfo],
    conn: Connectivity,
    state_known: bool,
    captive_expired: bool,
) -> Decision {
    let mut d = Decision {
        tunnel: K_NO_TUNNEL,
        ..Decision::default()
    };
    if !state_known {
        d.tunnel = c.default_tunnel;
        d.fail_safe = true;
        return d;
    }
    if ifs.is_empty() {
        d.tunnel = if c.no_network_on {
            c.default_tunnel
        } else {
            K_NO_TUNNEL
        };
        return d;
    }
    let mut chosen = K_NO_TUNNEL;
    let mut conflict = false;
    for f in ifs {
        let r = match_rule(c, f);
        let want = if r >= 0 {
            c.rules[r as usize].tunnel
        } else {
            c.default_tunnel
        };
        if want == K_NO_TUNNEL {
            continue;
        }
        if chosen == K_NO_TUNNEL {
            chosen = want;
        } else if chosen != want {
            conflict = true;
        }
    }
    d.conflict = conflict;
    d.tunnel = if conflict { c.default_tunnel } else { chosen };
    if d.tunnel != K_NO_TUNNEL
        && conn == Connectivity::CONSTRAINED
        && c.captive_wait
        && !captive_expired
    {
        d.tunnel = K_NO_TUNNEL;
        d.captive_hold = true;
    }
    d
}

/// Vor `decide`: beendet die Episode bei Netzwechsel oder Internet; true, wenn die Wartezeit gerade ablief.
pub fn captive_update(
    e: &mut CaptiveEpisode,
    fp: u64,
    conn: Connectivity,
    now_ms: u64,
    timeout_ms: u64,
) -> bool {
    if fp != e.fp || conn == Connectivity::INTERNET {
        *e = CaptiveEpisode {
            fp,
            since_ms: 0,
            expired: false,
        };
    }
    if e.since_ms != 0 && !e.expired && now_ms.wrapping_sub(e.since_ms) >= timeout_ms {
        e.expired = true;
        return true;
    }
    false
}

/// Nach `decide`: merkt den Beginn des Zurueckhaltens; verbleibende Wartezeit in ms (0 = keine).
pub fn captive_remaining(e: &mut CaptiveEpisode, hold: bool, now_ms: u64, timeout_ms: u64) -> u64 {
    if !hold {
        return 0;
    }
    if e.since_ms == 0 {
        e.since_ms = if now_ms != 0 { now_ms } else { 1 };
    }
    let elapsed = now_ms.saturating_sub(e.since_ms);
    if elapsed >= timeout_ms {
        1
    } else {
        timeout_ms - elapsed
    }
}
