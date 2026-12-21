// Uebernommen aus tests/test_decide.cpp ("Toter Tunnel ...").
use wgas_core::health::*;
use wgas_core::types::*;

const WAIT: HealthVerdict = HealthVerdict::WAIT;
const QUIET: HealthVerdict = HealthVerdict::QUIET;
const ALIVE: HealthVerdict = HealthVerdict::ALIVE;
const DEAD: HealthVerdict = HealthVerdict::DEAD;

fn fresh(now: u64) -> TunnelHealth {
    let mut h = TunnelHealth::default();
    health_reset(&mut h, now);
    h
}

fn up(h: &mut TunnelHealth, now: u64, rx: u64, tx: u64) -> HealthVerdict {
    health_update(h, now, rx, tx, 0)
}

#[test]
fn idle_tunnel_is_never_dead() {
    let mut h = fresh(1000);
    assert_eq!(up(&mut h, 1000, 0, 0), WAIT);
    let mut dead = false;
    let mut t = 11000;
    while t <= 3_600_000 {
        dead |= up(&mut h, t, 5000, 7000 + if t > 500_000 { 100 } else { 0 }) == DEAD;
        t += 10000;
    }
    assert!(!dead);
}

#[test]
fn only_tx_grows_dead_after_30s() {
    let mut h = fresh(0);
    assert_eq!(up(&mut h, 0, 100, 100), WAIT);
    assert_eq!(up(&mut h, 10000, 100, 400), WAIT);
    assert_eq!(up(&mut h, 20000, 100, 800), QUIET);
    assert_eq!(up(&mut h, 29999, 100, 900), QUIET);
    assert_eq!(up(&mut h, 30000, 100, 1000), DEAD);
}

#[test]
fn tx_threshold_512_bytes() {
    let mut h = fresh(0);
    up(&mut h, 0, 0, 1000);
    for t in [10000, 20000, 30000] {
        up(&mut h, t, 0, 1200);
    }
    assert_eq!(up(&mut h, 40000, 0, 1511), QUIET);
    assert_eq!(up(&mut h, 50000, 0, 1512), DEAD);
}

#[test]
fn grace_period_15s() {
    let mut h = fresh(100_000);
    up(&mut h, 100_000, 0, 0);
    h.rx_since_ms = 60000;
    assert_eq!(up(&mut h, 114_999, 0, 100_000), WAIT);
    assert_eq!(up(&mut h, 115_000, 0, 100_100), DEAD);
}

#[test]
fn rx_returns_alive_window_restarts() {
    let mut h = fresh(0);
    up(&mut h, 0, 0, 0);
    assert_eq!(up(&mut h, 20000, 0, 600), QUIET);
    assert_eq!(up(&mut h, 30000, 50, 700), ALIVE);
    assert_eq!(up(&mut h, 40000, 50, 2000), QUIET);
    assert_eq!(up(&mut h, 59999, 50, 3000), QUIET);
    assert_eq!(up(&mut h, 60000, 50, 3000), DEAD);
    let mut h = fresh(100_000);
    up(&mut h, 100_000, 0, 0);
    assert_eq!(up(&mut h, 105_000, 10, 10), ALIVE);
}

#[test]
fn counters_reset_new_baseline() {
    let mut h = fresh(0);
    up(&mut h, 0, 900_000, 900_000);
    assert_eq!(up(&mut h, 20000, 900_000, 901_000), QUIET);
    assert_eq!(up(&mut h, 30000, 0, 200), WAIT);
    assert_eq!(up(&mut h, 50000, 0, 1000), QUIET);
    assert_eq!(up(&mut h, 60000, 0, 1000), DEAD);
    let mut h = fresh(0);
    up(&mut h, 0, 10, 5000);
    assert_eq!(up(&mut h, 40000, 10, 100), WAIT);
}

#[test]
fn standby_gap_new_baseline_and_grace() {
    let mut h = fresh(0);
    up(&mut h, 0, 100, 100);
    assert_eq!(up(&mut h, 20000, 100, 300), QUIET);
    assert_eq!(up(&mut h, 3_620_000, 100, 5000), WAIT);
    assert_eq!(up(&mut h, 3_630_000, 100, 6000), WAIT);
    assert_eq!(up(&mut h, 3_640_000, 100, 7000), QUIET);
    assert_eq!(up(&mut h, 3_650_000, 100, 8000), DEAD);
    let mut h = fresh(0);
    up(&mut h, 0, 0, 0);
    assert_eq!(up(&mut h, 25000, 0, 600), QUIET);
    assert_eq!(up(&mut h, 55000, 0, 700), DEAD);
}

#[test]
fn clock_going_backwards_is_a_gap() {
    let mut h = fresh(50000);
    up(&mut h, 50000, 0, 0);
    assert_eq!(up(&mut h, 40000, 0, 1000), WAIT);
}

#[test]
fn discards_count_as_sent_unreachable() {
    let mut h = fresh(0);
    assert_eq!(health_update(&mut h, 0, 500, 900, 10), WAIT);
    assert_eq!(health_update(&mut h, 10000, 500, 900, 200), WAIT);
    assert_eq!(health_update(&mut h, 20000, 500, 900, 400), QUIET);
    assert_eq!(health_update(&mut h, 30000, 500, 900, 600), DEAD);
    assert!(h.unreachable);
    let p = K_HEALTH_DISCARD_PKTS;
    let mut h = fresh(0);
    health_update(&mut h, 0, 0, 0, 100);
    assert_eq!(health_update(&mut h, 20000, 0, 0, 100 + p - 1), QUIET);
    assert_eq!(health_update(&mut h, 30000, 0, 0, 100 + p - 1), QUIET);
    assert_eq!(health_update(&mut h, 40000, 0, 0, 100 + p), DEAD);
    let mut h = fresh(0);
    health_update(&mut h, 0, 0, 0, 0);
    assert_eq!(health_update(&mut h, 30000, 0, 1000, 0), DEAD);
    assert!(!h.unreachable);
    let mut h = fresh(0);
    health_update(&mut h, 0, 0, 0, 0);
    assert_eq!(health_update(&mut h, 20000, 0, 600, 50), QUIET);
    assert_eq!(health_update(&mut h, 30000, 0, 1000, 100), DEAD);
    assert!(!h.unreachable);
}

fn idle_200s(h: &mut TunnelHealth, disc_at_10s: u64) {
    health_update(h, 0, 1000, 0, 0);
    let mut t = 10000;
    while t < 200_000 {
        health_update(h, t, 1000, 0, if t >= 10000 { disc_at_10s } else { 0 });
        t += 10000;
    }
}

#[test]
fn healthy_idle_tunnel_burst_is_not_dead() {
    let w = K_HEALTH_DISCARD_WAIT_MS;
    let mut h = fresh(0);
    idle_200s(&mut h, 0);
    assert_eq!(health_update(&mut h, 200_000, 1000, 0, 0), QUIET);
    assert_eq!(health_update(&mut h, 210_000, 1000, 0, 40), QUIET);
    assert_eq!(health_update(&mut h, 220_000, 1100, 500, 40), ALIVE);
    let mut h = fresh(0);
    idle_200s(&mut h, 0);
    assert_eq!(health_update(&mut h, 200_000, 1000, 0, 0), QUIET);
    assert_eq!(health_update(&mut h, 210_000, 1000, 0, 40), QUIET);
    assert_eq!(health_update(&mut h, 210_000 + w - 1, 1000, 0, 60), QUIET);
    assert_eq!(health_update(&mut h, 210_000 + w, 1000, 0, 80), DEAD);
    assert!(h.unreachable);
    assert_eq!(health_update(&mut h, 240_000, 1200, 0, 80), ALIVE);
    assert!(!h.unreachable);
}

#[test]
fn stale_discard_does_not_shorten_wait() {
    let mut h = fresh(0);
    idle_200s(&mut h, 2);
    assert_eq!(health_update(&mut h, 200_000, 1000, 0, 60), QUIET);
    assert_eq!(health_update(&mut h, 210_000, 1100, 0, 60), ALIVE);
    let mut h = fresh(0);
    idle_200s(&mut h, 2);
    assert_eq!(health_update(&mut h, 200_000, 1000, 0, 60), QUIET);
    assert_eq!(health_update(&mut h, 210_000, 1000, 0, 70), QUIET);
    assert_eq!(health_update(&mut h, 220_000, 1000, 0, 80), DEAD);
    let mut h = fresh(0);
    health_update(&mut h, 0, 0, 0, 0);
    let mut dead = false;
    let mut t = 10000;
    while t <= 400_000 && !dead {
        dead = health_update(&mut h, t, 0, 0, (t / 90000) * 5) == DEAD;
        t += 10000;
    }
    assert!(dead);
}

#[test]
fn standby_and_counter_reset_with_discards() {
    let p = K_HEALTH_DISCARD_PKTS;
    let mut h = fresh(0);
    health_update(&mut h, 0, 0, 0, 0);
    assert_eq!(health_update(&mut h, 3_600_000, 0, 0, 900), WAIT);
    assert_eq!(health_update(&mut h, 3_610_000, 0, 0, 900), WAIT);
    assert_eq!(health_update(&mut h, 3_640_000, 0, 0, 900), QUIET);
    let mut h = fresh(0);
    health_update(&mut h, 0, 0, 0, 5000);
    assert_eq!(health_update(&mut h, 10000, 0, 0, 3), WAIT);
    assert_eq!(health_update(&mut h, 40000, 0, 0, 3 + p - 1), QUIET);
    let mut h = fresh(0);
    health_update(&mut h, 0, 0, 0, 0);
    assert_eq!(health_update(&mut h, 20000, 0, 0, 300), QUIET);
    assert_eq!(health_update(&mut h, 30000, 64, 0, 300), ALIVE);
    assert_eq!(health_update(&mut h, 60000, 64, 0, 300), QUIET);
    let mut h = fresh(0);
    health_update(&mut h, 0, 0, 0, 5000);
    assert_eq!(health_update(&mut h, 20000, 0, 0, 3), WAIT);
}

#[test]
fn actions_after_failures() {
    use HealthAction as A;
    assert_eq!(health_on_dead(1, true), A::RESTART);
    assert_eq!(health_on_dead(2, true), A::RESTART);
    assert_eq!(health_on_dead(3, true), A::FALLBACK);
    assert_eq!(health_on_dead(1, false), A::RESTART);
    assert_eq!(health_on_dead(2, false), A::RESTART);
    assert_eq!(health_on_dead(3, false), A::BACKOFF);
    assert_eq!(health_on_dead(9, false), A::BACKOFF);
    assert_eq!(health_backoff_ms(3), 60000);
    assert_eq!(health_backoff_ms(4), 300_000);
    assert_eq!(health_backoff_ms(5), 900_000);
    assert_eq!(health_backoff_ms(50), 900_000);
    assert_eq!(health_backoff_ms(i32::MIN), 60000); // kein Ueberlauf
}
