// Firewall-Filter (AddRules, AddGuardRules, AddInfra in src/portal_fw.cpp) als Tabelle. Hier wird nie ein Filter
// gesetzt: Die Sperre naehme dem Rechner das Netz; die echten Filter vergleicht tests/compat/Test-Service.ps1.
#![cfg(windows)]
use wgas::wfp::filters::{App, Cond, DnsServers, FilterSpec, Layer, User, guard_spec, portal_spec};
use wgas::wfp::{GuardSig, needs_rebuild, next_slot};

fn show(c: &Cond) -> String {
    match c {
        Cond::Loopback => "loopback".into(),
        Cond::App(App::Browser) => "app=browser".into(),
        Cond::App(App::WireGuard) => "app=wireguard".into(),
        Cond::App(App::Service) => "app=wgas".into(),
        Cond::User(User::System) => "user=system".into(),
        Cond::User(User::Service) => "user=dienst".into(),
        Cond::Protocol(p) => format!("proto={p}"),
        Cond::LocalPort(p) => format!("lport={p}"),
        Cond::RemotePort(p) => format!("rport={p}"),
        Cond::IcmpType(p) => format!("icmptype={p}"),
        Cond::IcmpCode(p) => format!("icmpcode={p}"),
        Cond::RemoteV4(a) => format!("addr={}", std::net::Ipv4Addr::from(*a)),
        Cond::RemoteV6(a) => format!("addr={}", std::net::Ipv6Addr::from(*a)),
        Cond::RemoteV6Net(a, n) => format!("net={}/{n}", std::net::Ipv6Addr::from(*a)),
        Cond::LocalInterface(l) => format!("luid={l}"),
    }
}

fn table(specs: &[FilterSpec]) -> Vec<String> {
    specs
        .iter()
        .map(|f| {
            let layer = match f.layer {
                Layer::ConnectV4 => "C4",
                Layer::AcceptV4 => "A4",
                Layer::ConnectV6 => "C6",
                Layer::AcceptV6 => "A6",
            };
            let action = if f.permit { "ja" } else { "NEIN" };
            let conds: Vec<String> = f.conditions.iter().map(show).collect();
            format!("{layer} {} {action} {}", f.weight, conds.join(" ")).trim_end().to_string()
        })
        .collect()
}

/// Zeile fuer alle vier Schichten (AddAll4)
fn all4(rest: &str) -> Vec<String> {
    ["C4", "A4", "C6", "A6"].iter().map(|l| format!("{l} {rest}").trim_end().to_string()).collect()
}

/// AddInfra ohne DNS-Zeilen: DHCP vorher, Nachbarerkennung nachher
const DHCP: [&str; 4] = [
    "C4 12 ja proto=17 lport=68 rport=67",
    "A4 12 ja proto=17 lport=68 rport=67",
    "C6 12 ja proto=17 lport=546 rport=547",
    "A6 12 ja proto=17 lport=546 rport=547",
];
const ND: [&str; 7] = [
    "C6 12 ja proto=58 icmptype=133 icmpcode=0 addr=ff02::2",
    "A6 12 ja proto=58 icmptype=134 icmpcode=0 net=fe80::/10",
    "A6 12 ja proto=58 icmptype=137 icmpcode=0 net=fe80::/10",
    "C6 12 ja proto=58 icmptype=135 icmpcode=0",
    "A6 12 ja proto=58 icmptype=135 icmpcode=0",
    "C6 12 ja proto=58 icmptype=136 icmpcode=0",
    "A6 12 ja proto=58 icmptype=136 icmpcode=0",
];

fn infra(dns: &[&str]) -> Vec<String> {
    DHCP.iter().chain(dns).chain(&ND).map(|s| s.to_string()).collect()
}

fn dns() -> DnsServers {
    let mut six = [0u8; 16];
    six[0] = 0xfd;
    six[15] = 0x53;
    DnsServers { v4: vec![0xC0A8_0101, 0x0808_0808], v6: vec![six] }
}
const DNS_BOTH: [&str; 2] = [
    "C4 12 ja rport=53 proto=17 proto=6 addr=192.168.1.1 addr=8.8.8.8",
    "C6 12 ja rport=53 proto=17 proto=6 addr=fd00::53",
];

#[test]
fn portal_spec_matches_1_10() {
    let mut want = all4("15 ja loopback");
    want.extend(all4("14 ja app=browser"));
    want.extend(all4("14 ja app=wireguard user=system"));
    want.push("C4 13 ja app=wgas user=dienst proto=6 rport=80".into());
    want.push("C6 13 ja app=wgas user=dienst proto=6 rport=80".into());
    want.extend(infra(&DNS_BOTH));
    want.extend(all4("0 NEIN"));
    assert_eq!(table(&portal_spec(true, &dns())), want);
    // ohne WireGuard: keine Ausnahme fuer wireguard.exe, sonst gleich
    want.retain(|l| !l.contains("wireguard"));
    assert_eq!(table(&portal_spec(false, &dns())), want);
}

#[test]
fn guard_spec_matches_1_10() {
    let mut want = all4("15 ja loopback");
    want.extend(all4("14 ja app=wireguard user=system"));
    want.extend(all4("14 ja luid=77"));
    want.extend(infra(&DNS_BOTH));
    want.extend(all4("0 NEIN"));
    assert_eq!(table(&guard_spec(77, &dns())), want);
    // Tunnel laeuft noch nicht: kein Adapter freigegeben; nie eine Ausnahme fuer Browser oder wgas.exe
    want.retain(|l| !l.contains("luid"));
    assert_eq!(table(&guard_spec(0, &dns())), want);
}

#[test]
fn dns_servers_unknown_or_one_family() {
    let rows = |d: &DnsServers| -> Vec<String> {
        table(&guard_spec(0, d)).into_iter().filter(|l| l.contains("rport=53")).collect()
    };
    // unbekannt: Port 53 zu jeder Adresse
    assert_eq!(
        rows(&DnsServers::default()),
        ["C4 12 ja rport=53 proto=17 proto=6", "C6 12 ja rport=53 proto=17 proto=6"]
    );
    // nur IPv4-Server bekannt: IPv6-DNS bleibt gesperrt
    let v4 = DnsServers { v4: vec![0x0101_0101], v6: vec![] };
    assert_eq!(rows(&v4), ["C4 12 ja rport=53 proto=17 proto=6 addr=1.1.1.1"]);
}

#[test]
fn guard_signature_unchanged_no_rebuild() {
    let a = GuardSig { dns: dns(), luid: 7 };
    assert!(!needs_rebuild(Some(&a), &GuardSig { dns: dns(), luid: 7 }));
    assert!(needs_rebuild(None, &a), "kein aktiver Satz");
    assert!(needs_rebuild(Some(&a), &GuardSig { dns: dns(), luid: 8 }), "neuer Tunnel-Adapter");
    assert!(needs_rebuild(Some(&a), &GuardSig { dns: DnsServers::default(), luid: 7 }), "andere DNS-Server");
    // Neuaufbau in der jeweils anderen Unterschicht: der alte Satz bleibt bis zum Ende bestehen
    assert_eq!((next_slot(None), next_slot(Some(0)), next_slot(Some(1))), (0, 1, 0));
}

#[test]
fn browser_outside_program_files_rejected() {
    let pf = std::env::var("ProgramFiles").unwrap();
    // Browsername ausserhalb von Program Files: jeder Benutzer koennte die Datei ablegen
    let tmp = std::env::temp_dir().join(format!("wgas-rs-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let fake = tmp.join("chrome.exe");
    std::fs::write(&fake, b"x").unwrap();
    assert_eq!(wgas::browser::valid_system_browser(&fake.to_string_lossy()), None);
    // Umweg ueber .. und Ordner mit gleichem Anfang
    let up = format!(r"{pf}\..\Windows\chrome.exe");
    assert_eq!(wgas::browser::valid_system_browser(&up), None);
    assert!(!wgas::browser::under_dir(&format!(r"{pf}Evil\chrome.exe"), &pf));
    assert!(wgas::browser::under_dir(&format!(r"{}\x\chrome.exe", pf.to_uppercase()), &format!(r"{pf}\")));
    assert!(!wgas::browser::under_dir(r"\chrome.exe", ""), "leere Variable erlaubt nichts");
    // unbekanntes Programm und fehlende Datei unter Program Files
    assert_eq!(wgas::browser::valid_system_browser(&format!(r"{pf}\gibt-es-nicht\firefox.exe")), None);
    assert_eq!(wgas::browser::valid_system_browser(r"C:\Windows\System32\notepad.exe"), None);
    assert_eq!(wgas::browser::valid_system_browser(""), None);
    let _ = std::fs::remove_dir_all(&tmp);
    // Rueckfall auf Edge, falls installiert: immer ein gepruefter Pfad
    if let Some(p) = wgas::browser::resolve("") {
        assert!(p.to_lowercase().ends_with(r"\msedge.exe"), "{p}");
        assert_eq!(wgas::browser::valid_system_browser(&p), Some(p.clone()));
        assert_eq!(wgas::browser::resolve(&fake.to_string_lossy()), Some(p));
    }
}
