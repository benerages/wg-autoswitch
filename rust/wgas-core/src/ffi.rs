//! C-Schnittstelle (src/wgas_core.h), die nicht zu einem Fachmodul gehoert.

use crate::types::*;
use core::mem::{offset_of, size_of};

/// Spiegel von `WgasLayout` in src/wgas_core.h.
#[repr(C)]
pub struct Layout {
    pub size: [u32; 11],
    pub offset: [u32; 80],
}

/// Groessen und Feld-Offsets der gespiegelten Typen (Reihenfolge wie in src/wgas_core.h beschrieben).
pub fn layout() -> Layout {
    macro_rules! o {
        ($t:ty, $f:ident) => {
            offset_of!($t, $f) as u32
        };
    }
    Layout {
        size: [
            size_of::<IfInfo>() as u32,
            size_of::<Rule>() as u32,
            size_of::<Config>() as u32,
            size_of::<Decision>() as u32,
            size_of::<CaptiveEpisode>() as u32,
            size_of::<TunnelHealth>() as u32,
            size_of::<GuardInput>() as u32,
            size_of::<GuardWant>() as u32,
            size_of::<SwitchView>() as u32,
            size_of::<SwitchNotifier>() as u32,
            size_of::<LocationHint>() as u32,
        ],
        offset: [
            o!(IfInfo, kind),
            o!(IfInfo, has_mac),
            o!(IfInfo, gw_mac),
            o!(IfInfo, has_ssid),
            o!(IfInfo, ssid),
            o!(IfInfo, ssid_lossy),
            o!(IfInfo, has_bssid),
            o!(IfInfo, bssid),
            o!(IfInfo, dns_suffix),
            o!(IfInfo, alias),
            o!(Rule, name),
            o!(Rule, has_kind),
            o!(Rule, kind),
            o!(Rule, has_mac),
            o!(Rule, gw_mac),
            o!(Rule, has_dns),
            o!(Rule, dns_suffix),
            o!(Rule, has_ssid),
            o!(Rule, ssid),
            o!(Rule, has_bssid),
            o!(Rule, bssid),
            o!(Rule, tunnel),
            o!(Config, debounce_ms),
            o!(Config, default_tunnel),
            o!(Config, no_network_on),
            o!(Config, captive_wait),
            o!(Config, health_check),
            o!(Config, fallback_tunnel),
            o!(Config, leak_mode),
            o!(Config, tunnel_count),
            o!(Config, tunnels),
            o!(Config, rule_count),
            o!(Config, rules),
            o!(Decision, tunnel),
            o!(Decision, captive_hold),
            o!(Decision, fail_safe),
            o!(Decision, conflict),
            o!(CaptiveEpisode, fp),
            o!(CaptiveEpisode, since_ms),
            o!(CaptiveEpisode, expired),
            o!(TunnelHealth, start_ms),
            o!(TunnelHealth, rx_since_ms),
            o!(TunnelHealth, last_ms),
            o!(TunnelHealth, last_rx),
            o!(TunnelHealth, last_tx),
            o!(TunnelHealth, last_disc),
            o!(TunnelHealth, tx_at_rx),
            o!(TunnelHealth, disc_at_rx),
            o!(TunnelHealth, disc_since_ms),
            o!(TunnelHealth, disc_last_ms),
            o!(TunnelHealth, disc_seen),
            o!(TunnelHealth, have),
            o!(TunnelHealth, unreachable),
            o!(GuardInput, mode),
            o!(GuardInput, want_tunnel),
            o!(GuardInput, untrusted),
            o!(GuardInput, tunnel_up),
            o!(GuardInput, paused),
            o!(GuardInput, manual_off),
            o!(GuardInput, portal),
            o!(GuardInput, switching),
            o!(GuardInput, cap_expired),
            o!(GuardWant, on),
            o!(GuardWant, tunnel_permit),
            o!(SwitchView, connected),
            o!(SwitchView, automatic),
            o!(SwitchView, fallback),
            o!(SwitchView, seq),
            o!(SwitchView, target),
            o!(SwitchNotifier, have),
            o!(SwitchNotifier, prev_automatic),
            o!(SwitchNotifier, prev_fallback),
            o!(SwitchNotifier, pending),
            o!(SwitchNotifier, shown_any),
            o!(SwitchNotifier, seq),
            o!(SwitchNotifier, due_ms),
            o!(SwitchNotifier, last_shown_ms),
            o!(SwitchNotifier, base),
            o!(LocationHint, seen),
            o!(LocationHint, since_ms),
        ],
    }
}

/// # Safety
/// `out` zeigt auf einen beschreibbaren `WgasLayout` (oder ist nullptr: dann nichts).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wgas_core_layout(out: *mut Layout) {
    if out.is_null() {
        return;
    }
    // SAFETY: laut Vertrag gueltig und beschreibbar.
    unsafe { out.write(layout()) };
}
