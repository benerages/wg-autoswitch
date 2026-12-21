//! Schutz vor Datenlecks: Entscheidung ueber den WFP-Filtersatz (src/decide.h: GuardDecide, GuardBeginSwitch).

use crate::types::*;

/// Soll der Filtersatz aktiv sein, und soll der Tunnel-Adapter freigegeben werden?
/// Ein unbekannter Modus verhaelt sich wie `SWITCHING` (wie in C++: nur OFF und STRICT werden gesondert behandelt).
pub fn guard_decide(i: &GuardInput) -> GuardWant {
    if i.mode == LeakMode::OFF || i.paused || i.portal || i.manual_off || !i.want_tunnel || !i.untrusted {
        return GuardWant::default();
    }
    if i.mode == LeakMode::STRICT {
        return GuardWant { on: true, tunnel_permit: i.tunnel_up };
    }
    GuardWant { on: i.switching && !i.cap_expired && !i.tunnel_up, tunnel_permit: false }
}

/// Beginnt eine Umschaltung (nur `SWITCHING`)? `capped_here`: in diesem Netz lief die Zeitgrenze schon ab.
pub fn guard_begin_switch(
    mode: LeakMode,
    want_tunnel: bool,
    untrusted: bool,
    tunnel_up: bool,
    paused: bool,
    portal: bool,
    capped_here: bool,
) -> bool {
    mode == LeakMode::SWITCHING && want_tunnel && untrusted && !tunnel_up && !paused && !portal && !capped_here
}
