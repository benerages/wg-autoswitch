// Eigene Tunnel (WgAutoSwitchTunnel$...) neben denen der WireGuard-App (WireGuardTunnel$...): welcher gilt, was beim
// Umschalten angehalten wird. Reine Logik, ohne Dienste.
#![cfg(windows)]

use wgas::scm::{Known, MAX_KNOWN, Owner, merge_known, parse_svc_name, services_to_stop, svc_name};

fn merge(cfg: &[&str], services: &[&str]) -> Vec<Known> {
    let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    merge_known(&v(cfg), &v(services))
}

fn known(name: &str, owner: Owner, shadowed: bool) -> Known {
    Known { name: name.into(), owner, shadowed }
}

#[test]
fn service_names_round_trip() {
    assert_eq!(svc_name(Owner::Own, "wg-home"), "WgAutoSwitchTunnel$wg-home");
    assert_eq!(svc_name(Owner::App, "wg-home"), "WireGuardTunnel$wg-home");
    for owner in [Owner::Own, Owner::App] {
        for name in ["a", "a_=+.-b", &"x".repeat(32)] {
            assert_eq!(parse_svc_name(&svc_name(owner, name)), Some((owner, name.to_string())));
        }
    }
    assert_eq!(parse_svc_name("wireguardtunnel$Home"), Some((Owner::App, "Home".into())));
    for bad in [
        "",
        "WgAutoSwitch",
        "WgAutoSwitchTunnel$",
        "WireGuardTunnel$bad name",
        "XWireGuardTunnel$a",
        "WireGuardManager",
    ] {
        assert_eq!(parse_svc_name(bad), None, "{bad}");
    }
    assert_eq!(parse_svc_name(&format!("WireGuardTunnel${}", "x".repeat(33))), None);
}

#[test]
fn own_tunnel_wins_over_app_tunnel_of_same_name() {
    for services in [
        ["WireGuardTunnel$wg-home", "WgAutoSwitchTunnel$wg-home"],
        ["WgAutoSwitchTunnel$wg-home", "WireGuardTunnel$wg-home"],
    ] {
        assert_eq!(merge(&[], &services), [known("wg-home", Owner::Own, true)]);
    }
    // Windows unterscheidet Gross/klein bei Dienst- und Adapternamen nicht; die Schreibweise der Konfiguration bleibt
    let k = merge(&["wg-Home"], &["WireGuardTunnel$WG-HOME", "WgAutoSwitchTunnel$wg-home"]);
    assert_eq!(k, [known("wg-Home", Owner::Own, true)]);
}

#[test]
fn app_tunnels_stay_in_the_list() {
    let k = merge(&["a", "fehlt"], &["Spooler", "WireGuardTunnel$app", "WgAutoSwitchTunnel$b", "WireGuardTunnel$a"]);
    assert_eq!(
        k,
        [
            known("a", Owner::App, false),
            known("fehlt", Owner::Own, false), // kein Dienst: ein neuer waere ein eigener
            known("app", Owner::App, false),
            known("b", Owner::Own, false),
        ]
    );
}

#[test]
fn switching_stops_every_other_service() {
    let k = merge(&["a"], &["WgAutoSwitchTunnel$a", "WireGuardTunnel$a", "WgAutoSwitchTunnel$b", "WireGuardTunnel$c"]);
    let stop = |want: Option<&str>| services_to_stop(&k, want);
    let s = |o: Owner, n: &str| (o, n.to_string());
    // der gleichnamige Tunnel der App wird immer angehalten, nie der gewuenschte eigene
    assert_eq!(stop(Some("A")), [s(Owner::App, "a"), s(Owner::Own, "b"), s(Owner::App, "c")]);
    assert_eq!(stop(Some("c")), [s(Owner::Own, "a"), s(Owner::App, "a"), s(Owner::Own, "b")]);
    assert_eq!(stop(None), [s(Owner::Own, "a"), s(Owner::App, "a"), s(Owner::Own, "b"), s(Owner::App, "c")]);
    assert_eq!(stop(Some("unbekannt")).len(), 4);
}

#[test]
fn limit_of_32_tunnels() {
    let services: Vec<String> =
        (0..40).map(|i| format!("WgAutoSwitchTunnel$t{i}")).chain(["WireGuardTunnel$t0".into()]).collect();
    let k = merge_known(&["cfg".into()], &services);
    assert_eq!(k.len(), MAX_KNOWN);
    // ein gleichnamiger Dienst jenseits der Grenze wird trotzdem zugeordnet
    assert_eq!((k[0].name.as_str(), k[1].name.as_str(), k[1].shadowed), ("cfg", "t0", true));
}
