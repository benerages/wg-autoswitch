// Bausteine des Dienstes, die ohne SCM pruefbar sind: Zeitgeber und Filter der Netz-Benachrichtigungen.
#![cfg(windows)]
use wgas::service::notify::{Applying, is_wireguard_luid};
use wgas::service::timers::{WTimer, arm_abs};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

fn fired(t: &WTimer, ms: u32) -> bool {
    unsafe { WaitForSingleObject(t.raw(), ms) == 0 }
}

#[test]
fn timers_fire_once_cancel_and_absolute() {
    let t = WTimer::new().unwrap();
    t.arm(20).unwrap();
    assert!(fired(&t, 5000));
    assert!(!fired(&t, 50), "einmalig");
    t.arm(100).unwrap();
    t.cancel();
    assert!(!fired(&t, 1000), "abgebrochen");
    // absolute Zeit in der Vergangenheit: sofort (Pause lief waehrend des Standbys ab)
    arm_abs(t.raw(), 116_444_736_000_000_000).unwrap();
    assert!(fired(&t, 5000));
}

#[test]
fn virtual_adapters_ignored_only_while_switching() {
    let prop_virtual = (53u64 << 48) | 0x1234;
    let ethernet = (6u64 << 48) | 0x1234;
    assert!(!is_wireguard_luid(prop_virtual) && !is_wireguard_luid(0));
    {
        let _a = Applying::begin();
        assert!(is_wireguard_luid(prop_virtual));
        assert!(!is_wireguard_luid(ethernet), "echte Netzwechsel waehrend des Schaltens gehen nie verloren");
    }
    assert!(!is_wireguard_luid(prop_virtual));
}

#[test]
fn accepted_stop_is_waited_for_in_every_state() {
    use wgas::scm::becomes_stopped;
    use windows_sys::Win32::System::Services::{
        SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    };
    let run = |states: &[Option<u32>], left: u32| {
        let (mut it, mut slept) = (states.iter().copied(), 0);
        (becomes_stopped(|| it.next().flatten(), left, |ms| slept += ms), slept)
    };
    // WireGuard nimmt den Stopp schon beim Starten an und meldet danach noch kurz START_PENDING (2.0.0: Fehler 1460)
    let states = [SERVICE_START_PENDING, SERVICE_RUNNING, SERVICE_STOP_PENDING, SERVICE_STOPPED].map(Some);
    assert_eq!(run(&states, 10_000), (true, 300));
    assert_eq!(run(&[Some(SERVICE_STOPPED)], 0), (true, 0));
    // Frist abgelaufen bzw. nicht mehr abfragbar
    assert_eq!(run(&[Some(SERVICE_STOP_PENDING); 10], 250), (false, 300));
    assert_eq!(run(&[Some(SERVICE_START_PENDING)], 0), (false, 0));
    assert_eq!(run(&[None], 10_000), (false, 0));
}
