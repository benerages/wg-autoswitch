//! `#[repr(C)]`-Spiegel der Typen aus src/decide.h. Feldreihenfolge und Typen muessen exakt passen;
//! tests/test_decide.cpp vergleicht Groessen und jedes Feld (wgas_core_layout).
//!
//! Aufzaehlungen sind Byte-Huellen statt Rust-`enum`s: Die C++-Seite kann Werte durchreichen, die sie selbst
//! nicht prueft (z. B. aus der Statusantwort der Pipe), und ein unbekannter Wert in einem Rust-`enum` waere
//! undefiniertes Verhalten.
//!
//! Vertrag fuer `bool`-Felder: Eingaben von der C++-Seite enthalten nur 0 oder 1 (auch in unbenutzten Feldern,
//! z. B. `rules[ruleCount..]`); C++ legt solche Structs mit `ZeroBytes`/`ResetConfig` an. Exporte, die ein
//! Struct erst fuellen (Reset), schreiben ueber den Zeiger, ohne vorher eine Rust-Referenz darauf zu bilden.

use crate::WChar;

pub const K_NAME_LEN: usize = 33;
pub const K_SSID_LEN: usize = 33;
pub const K_DNS_LEN: usize = 256;
pub const K_RULE_LEN: usize = 48;
pub const K_ALIAS_LEN: usize = 64;
pub const K_MAX_TUNNELS: usize = 16;
pub const K_MAX_RULES: usize = 32;
pub const K_MAX_IFS: usize = 16;
pub const K_NO_TUNNEL: i32 = -1;

pub const K_HEALTH_TICK_MS: u64 = 10000;
pub const K_HEALTH_GRACE_MS: u64 = 15000;
pub const K_HEALTH_DEAD_MS: u64 = 30000;
pub const K_HEALTH_TX_BYTES: u64 = 512;
pub const K_HEALTH_DISCARD_PKTS: u64 = 8;
pub const K_HEALTH_DISCARD_WAIT_MS: u64 = 15000;
pub const K_HEALTH_GAP_MS: u64 = 3 * K_HEALTH_TICK_MS;
pub const K_HEALTH_RESTARTS: i32 = 2;
pub const K_GUARD_SWITCH_MS: u64 = 30000;
pub const K_SWITCH_NOTE_GAP_MS: u64 = 10000;
pub const K_SWITCH_NOTE_SETTLE_MS: u64 = 3000;
pub const K_LOCATION_HINT_MS: u64 = 10000;

macro_rules! byte_enum {
    ($(#[$m:meta])* $name:ident { $($(#[$vm:meta])* $v:ident = $n:expr),* $(,)? }) => {
        $(#[$m])*
        #[repr(transparent)]
        #[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
        pub struct $name(pub u8);
        impl $name {
            $($(#[$vm])* pub const $v: Self = Self($n);)*
        }
    };
}

byte_enum!(
    /// Art der Netzschnittstelle (`IfKind`).
    IfKind { OTHER = 0, ETHERNET = 1, WIFI = 2, MOBILE = 3 }
);
byte_enum!(
    /// Netzzugang laut Windows (`Connectivity`).
    Connectivity { UNKNOWN = 0, NONE = 1, LOCAL = 2, CONSTRAINED = 3, INTERNET = 4 }
);
byte_enum!(
    /// Schutz vor Datenlecks (`LeakMode`), Werte wie in der Statuszeile GUARD.
    LeakMode { OFF = 0, SWITCHING = 1, STRICT = 2 }
);
byte_enum!(
    /// Urteil der Tunnel-Ueberwachung (`HealthVerdict`).
    HealthVerdict { WAIT = 0, QUIET = 1, ALIVE = 2, DEAD = 3 }
);
byte_enum!(
    /// Vorgehen nach einem Ausfall (`HealthAction`).
    HealthAction { RESTART = 0, FALLBACK = 1, BACKOFF = 2 }
);
byte_enum!(
    /// Grund im Schalt-Hinweis (`SwitchReason`).
    SwitchReason { TUNNEL_ON = 0, OFF_TRUSTED = 1, OFF_NO_NETWORK = 2, OFF_UNKNOWN = 3 }
);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IfInfo {
    pub kind: IfKind,
    pub has_mac: bool,
    pub gw_mac: [u8; 6],
    pub has_ssid: bool,
    pub ssid: [WChar; K_SSID_LEN],
    pub ssid_lossy: bool,
    pub has_bssid: bool,
    pub bssid: [u8; 6],
    pub dns_suffix: [WChar; K_DNS_LEN],
    pub alias: [WChar; K_ALIAS_LEN],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Rule {
    pub name: [WChar; K_RULE_LEN],
    pub has_kind: bool,
    pub kind: IfKind,
    pub has_mac: bool,
    pub gw_mac: [u8; 6],
    pub has_dns: bool,
    pub dns_suffix: [WChar; K_DNS_LEN],
    pub has_ssid: bool,
    pub ssid: [WChar; K_SSID_LEN],
    pub has_bssid: bool,
    pub bssid: [u8; 6],
    pub tunnel: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Config {
    pub debounce_ms: u32,
    pub default_tunnel: i32,
    pub no_network_on: bool,
    pub captive_wait: bool,
    pub health_check: bool,
    pub fallback_tunnel: i32,
    pub leak_mode: LeakMode,
    pub tunnel_count: i32,
    pub tunnels: [[WChar; K_NAME_LEN]; K_MAX_TUNNELS],
    pub rule_count: i32,
    pub rules: [Rule; K_MAX_RULES],
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Decision {
    pub tunnel: i32,
    pub captive_hold: bool,
    pub fail_safe: bool,
    pub conflict: bool,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct CaptiveEpisode {
    pub fp: u64,
    pub since_ms: u64,
    pub expired: bool,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct TunnelHealth {
    pub start_ms: u64,
    pub rx_since_ms: u64,
    pub last_ms: u64,
    pub last_rx: u64,
    pub last_tx: u64,
    pub last_disc: u64,
    pub tx_at_rx: u64,
    pub disc_at_rx: u64,
    pub disc_since_ms: u64,
    pub disc_last_ms: u64,
    pub disc_seen: bool,
    pub have: bool,
    pub unreachable: bool,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct GuardInput {
    pub mode: LeakMode,
    pub want_tunnel: bool,
    pub untrusted: bool,
    pub tunnel_up: bool,
    pub paused: bool,
    pub manual_off: bool,
    pub portal: bool,
    pub switching: bool,
    pub cap_expired: bool,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct GuardWant {
    pub on: bool,
    pub tunnel_permit: bool,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SwitchView {
    pub connected: bool,
    pub automatic: bool,
    pub fallback: bool,
    pub seq: u64,
    /// Soll-Tunnel (nullterminiert), leer = kein Tunnel; nullptr wird wie leer behandelt.
    pub target: *const WChar,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SwitchNotifier {
    pub have: bool,
    pub prev_automatic: bool,
    pub prev_fallback: bool,
    pub pending: bool,
    pub shown_any: bool,
    pub seq: u64,
    pub due_ms: u64,
    pub last_shown_ms: u64,
    pub base: [WChar; K_NAME_LEN],
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct LocationHint {
    pub seen: bool,
    pub since_ms: u64,
}

/// Alle Felder dieser Typen sind Zahlen, `bool`, Felder davon oder Zeiger: Nullbytes sind ein gueltiger Wert.
macro_rules! zeroed_default {
    ($($t:ty),*) => {$(
        impl $t {
            /// Alle Bytes 0 (wie `ZeroBytes` in decide.h).
            pub fn zeroed() -> Self {
                // SAFETY: siehe Makro-Kommentar - jedes Feld akzeptiert das Bitmuster 0.
                unsafe { core::mem::zeroed() }
            }
        }
    )*};
}
zeroed_default!(IfInfo, Rule, Config, SwitchNotifier);
