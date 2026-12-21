// C-Exporte der Tunnel-Ueberwachung.
use wgas_core::ffi::*;
use wgas_core::types::*;

#[test]
fn health_exports() {
    let mut h = TunnelHealth::default();
    unsafe {
        wgas_health_reset(&mut h, 0);
        assert_eq!(
            wgas_health_update(&mut h, 0, 100, 100, 0),
            HealthVerdict::WAIT
        );
        assert_eq!(
            wgas_health_update(&mut h, 30000, 100, 1000, 0),
            HealthVerdict::DEAD
        );
        assert!(!h.unreachable);
        assert_eq!(wgas_health_on_dead(3, true), HealthAction::FALLBACK);
        assert_eq!(wgas_health_backoff_ms(4), 300_000);
    }
}
