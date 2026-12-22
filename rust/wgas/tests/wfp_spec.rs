// Firewall-Filter (AddRules, AddGuardRules, AddInfra in src/portal_fw.cpp) als Tabelle. Hier wird nie ein Filter
// gesetzt: Die Sperre naehme dem Rechner das Netz; die echten Filter vergleicht tests/compat/Test-Service.ps1.
#![cfg(windows)]
use wgas::wfp::filters::{App, Cond, DnsServers, FilterSpec, Layer, User, guard_spec, portal_spec};
use wgas::wfp::{GuardSig, needs_rebuild, next_slot};

fn show(c: &Cond) -> String {
    match c {
        Cond::Loopback => "loopback".into(),
        Cond::App(App::Browser) => "app=browser".into(),
        Cond::App(App::Tunnel(i)) => format!("app=tunnel{i}"),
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
fn one_host_gives_the_portal_filters_of_1_10() {
    let mut want = all4("15 ja loopback");
    want.extend(all4("14 ja app=browser"));
    want.extend(all4("14 ja app=tunnel0 user=system"));
    want.push("C4 13 ja app=wgas user=dienst proto=6 rport=80".into());
    want.push("C6 13 ja app=wgas user=dienst proto=6 rport=80".into());
    want.extend(infra(&DNS_BOTH));
    want.extend(all4("0 NEIN"));
    assert_eq!(table(&portal_spec(1, &dns())), want);
    // ohne Tunnelprogramm: keine Ausnahme dafuer, sonst gleich
    want.retain(|l| !l.contains("tunnel"));
    assert_eq!(table(&portal_spec(0, &dns())), want);
}

#[test]
fn one_host_gives_the_guard_filters_of_1_10() {
    let mut want = all4("15 ja loopback");
    want.extend(all4("14 ja app=tunnel0 user=system"));
    want.extend(all4("14 ja luid=77"));
    want.extend(infra(&DNS_BOTH));
    want.extend(all4("0 NEIN"));
    assert_eq!(table(&guard_spec(1, 77, &dns())), want);
    // Tunnel laeuft noch nicht: kein Adapter freigegeben; nie eine Ausnahme fuer Browser oder wgas.exe
    want.retain(|l| !l.contains("luid"));
    assert_eq!(table(&guard_spec(1, 0, &dns())), want);
}

#[test]
fn every_tunnel_host_is_allowed_only_as_system() {
    for specs in [guard_spec(3, 77, &dns()), portal_spec(3, &dns())] {
        let rows: Vec<String> = table(&specs).into_iter().filter(|l| l.contains("tunnel")).collect();
        // eine Regel: irgendeines der Programme UND das Konto SYSTEM
        assert_eq!(rows, all4("14 ja app=tunnel0 app=tunnel1 app=tunnel2 user=system"));
    }
}

#[test]
fn guard_without_any_host_fails() {
    // Fehler vor jedem Zugriff auf die Firewall: hier wird nie ein Filter gesetzt
    let mut fw = wgas::wfp::Firewall::default();
    assert_eq!(fw.guard_apply(&[], 0), 2);
    assert_eq!(
        fw.guard_apply(
            &[r"C:gibtes
ichtwgas-tunnel.exe"
                .to_string()],
            0
        ),
        2
    );
    assert!(!fw.guard_active());
}

#[test]
fn dns_servers_unknown_or_one_family() {
    let rows = |d: &DnsServers| -> Vec<String> {
        table(&guard_spec(1, 0, d)).into_iter().filter(|l| l.contains("rport=53")).collect()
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
    let hosts = || vec![r"C:awgas-tunnel.exe".to_string()];
    let a = GuardSig { hosts: hosts(), dns: dns(), luid: 7 };
    assert!(!needs_rebuild(Some(&a), &GuardSig { hosts: hosts(), dns: dns(), luid: 7 }));
    assert!(needs_rebuild(None, &a), "kein aktiver Satz");
    assert!(needs_rebuild(Some(&a), &GuardSig { hosts: hosts(), dns: dns(), luid: 8 }), "neuer Tunnel-Adapter");
    assert!(
        needs_rebuild(Some(&a), &GuardSig { hosts: hosts(), dns: DnsServers::default(), luid: 7 }),
        "andere DNS-Server"
    );
    let two = vec![hosts().remove(0), r"C:wgas-tunnel.exe".to_string()];
    assert!(needs_rebuild(Some(&a), &GuardSig { hosts: two, dns: dns(), luid: 7 }), "neuer Laufzeitordner");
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

#[test]
fn browser_in_a_user_writable_folder_rejected() {
    use wgas::store::acl;
    if !acl::is_elevated_admin() {
        assert!(std::env::var_os("GITHUB_ACTIONS").is_none(), "in der CI muss dieser Test laufen");
        eprintln!("uebersprungen: Ordner unter Program Files anlegen braucht Adminrechte");
        return;
    }
    let pf = std::env::var("ProgramFiles").unwrap();
    let app = format!(r"{pf}\wgas-rs-test-{}", std::process::id());
    let sub = format!(r"{app}\cache");
    let exe = format!(r"{sub}\chrome.exe");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(&exe, b"x").unwrap();
    let admin_dir = acl::SDDL_ADMIN_DIR;
    let admin_file = acl::SDDL_ADMIN_FILE;
    for d in [&app, &sub] {
        acl::apply_sddl(d, admin_dir).unwrap();
    }
    acl::apply_sddl(&exe, admin_file).unwrap();
    let check = wgas::browser::valid_system_browser;
    assert_eq!(check(&exe).as_deref(), Some(exe.as_str()), "nur Administratoren schreiben: erlaubt");
    // Datei, ihr Ordner oder ein Ordner darueber fuer Benutzer beschreibbar
    acl::apply_sddl(&exe, "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FW;;;BU)").unwrap();
    assert_eq!(check(&exe), None, "beschreibbare Datei");
    // bedingte Eintraege: Lesen wie bei Edge erlaubt, Schreiben nicht
    let cond = |r: &str| format!(r#"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(XA;;{r};;;BU;(WIN://SYSAPPID Contains "x"))"#);
    acl::apply_sddl(&exe, &cond("0x1200a9")).unwrap();
    assert!(check(&exe).is_some(), "bedingtes Leserecht");
    acl::apply_sddl(&exe, &cond("FA")).unwrap();
    assert_eq!(check(&exe), None, "bedingtes Schreibrecht");
    acl::apply_sddl(&exe, admin_file).unwrap();
    for d in [&sub, &app] {
        acl::apply_sddl(d, "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)").unwrap();
        acl::apply_sddl(&exe, admin_file).unwrap();
        assert_eq!(check(&exe), None, "beschreibbarer Ordner {d}");
        acl::apply_sddl(d, admin_dir).unwrap();
    }
    // Verzeichnis-Umleitung (Junction) auf einen fremden Ordner
    let evil = std::env::temp_dir().join(format!("wgas-rs-evil-{}", std::process::id()));
    std::fs::create_dir_all(&evil).unwrap();
    std::fs::write(evil.join("chrome.exe"), b"x").unwrap();
    let link = format!(r"{app}\link");
    let ok = std::process::Command::new("cmd").args(["/d", "/c", "mklink", "/J", &link]).arg(&evil).status().unwrap();
    assert!(ok.success());
    assert!(std::path::Path::new(&format!(r"{link}\chrome.exe")).is_file());
    assert_eq!(check(&format!(r"{link}\chrome.exe")), None, "Junction");
    std::fs::remove_dir(&link).unwrap();
    let _ = std::fs::remove_dir_all(&app);
    let _ = std::fs::remove_dir_all(&evil);
}

#[test]
fn installed_browsers_still_accepted() {
    // echte Installationen duerfen an der strengeren Pruefung nicht scheitern
    for (var, rest) in [
        ("ProgramFiles", r"Google\Chrome\Application\chrome.exe"),
        ("ProgramFiles(x86)", r"Microsoft\Edge\Application\msedge.exe"),
        ("ProgramFiles", r"Microsoft\Edge\Application\msedge.exe"),
        ("ProgramFiles", r"Mozilla Firefox\firefox.exe"),
        ("ProgramFiles", r"BraveSoftware\Brave-Browser\Application\brave.exe"),
    ] {
        let Ok(dir) = std::env::var(var) else { continue };
        let p = format!(r"{dir}\{rest}");
        if std::path::Path::new(&p).is_file() {
            eprintln!("installiert: {p}");
            assert_eq!(wgas::browser::valid_system_browser(&p), Some(p));
        }
    }
}
