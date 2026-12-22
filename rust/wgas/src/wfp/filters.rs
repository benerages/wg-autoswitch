//! Filterlisten der Portal-Anmeldung und des Leckschutzes als reine Daten (src/portal_fw.cpp: `AddRules`,
//! `AddGuardRules`, `AddInfra`), nach dem Vorbild von wireguard-windows. Gesetzt werden sie in `session`.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

/// ALE-Schichten: ausgehende Verbindungen (Connect) und eingehende (Accept), je IPv4 und IPv6.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Layer {
    ConnectV4,
    AcceptV4,
    ConnectV6,
    AcceptV6,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum App {
    Browser,
    /// Programm der Tunneldienste, Nummer in der Liste: wgas-tunnel.exe je Laufzeitordner, wireguard.exe
    Tunnel(usize),
    /// diese Programmdatei (wgas.exe)
    Service,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum User {
    /// LocalSystem (Tunneldienste)
    System,
    /// Konto dieses Prozesses (im Dienst: NT SERVICE\WgAutoSwitch)
    Service,
}

/// Bedingung eines Filters. Gleiche Art mehrfach = ODER, verschiedene Arten = UND.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cond {
    Loopback,
    App(App),
    User(User),
    Protocol(u8),
    LocalPort(u16),
    RemotePort(u16),
    IcmpType(u16),
    IcmpCode(u16),
    /// IPv4-Adresse in Host-Reihenfolge
    RemoteV4(u32),
    RemoteV6([u8; 16]),
    RemoteV6Net([u8; 16], u8),
    /// LUID des lokalen Adapters
    LocalInterface(u64),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FilterSpec {
    pub layer: Layer,
    pub weight: u8,
    pub permit: bool,
    pub conditions: Vec<Cond>,
}

/// DNS-Server des Netzes (hoechstens 8 je Familie).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct DnsServers {
    pub v4: Vec<u32>,
    pub v6: Vec<[u8; 16]>,
}

// Gewichte innerhalb der Unterschicht: Ausnahmen vor der Sperre.
const W_LOOPBACK: u8 = 15;
const W_APP: u8 = 14;
const W_PROBE: u8 = 13;
const W_INFRA: u8 = 12;
const W_BLOCK: u8 = 0;
const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMPV6: u8 = 58;

const ALL: [Layer; 4] = [Layer::ConnectV4, Layer::AcceptV4, Layer::ConnectV6, Layer::AcceptV6];

fn permit(out: &mut Vec<FilterSpec>, layers: &[Layer], weight: u8, conditions: &[Cond]) {
    for &layer in layers {
        out.push(FilterSpec { layer, weight, permit: true, conditions: conditions.to_vec() });
    }
}

fn block_all(out: &mut Vec<FilterSpec>) {
    for layer in ALL {
        out.push(FilterSpec { layer, weight: W_BLOCK, permit: false, conditions: Vec::new() });
    }
}

/// Die `hosts` Tunnelprogramme, nur als Dienst (SYSTEM): Jeder Benutzer kann sie starten (wireguard.exe ist auch die
/// Oberflaeche) - eine Freigabe nur nach Programmdatei liesse jedes Programm des Benutzers ueber sie ins Netz.
fn permit_tunnels(out: &mut Vec<FilterSpec>, hosts: usize) {
    if hosts != 0 {
        let c: Vec<Cond> = (0..hosts).map(|i| Cond::App(App::Tunnel(i))).chain([Cond::User(User::System)]).collect();
        permit(out, &ALL, W_APP, &c);
    }
}

/// Portal-Anmeldung: nur der Browser, die `hosts` Tunnelprogramme, die Internet-Probe des Dienstes und die
/// Infrastruktur; alles andere gesperrt.
pub fn portal_spec(hosts: usize, dns: &DnsServers) -> Vec<FilterSpec> {
    let mut o = Vec::new();
    permit(&mut o, &ALL, W_LOOPBACK, &[Cond::Loopback]);
    permit(&mut o, &ALL, W_APP, &[Cond::App(App::Browser)]);
    permit_tunnels(&mut o, hosts);
    permit(
        &mut o,
        &[Layer::ConnectV4, Layer::ConnectV6],
        W_PROBE,
        &[Cond::App(App::Service), Cond::User(User::Service), Cond::Protocol(TCP), Cond::RemotePort(80)],
    );
    infra(&mut o, dns);
    block_all(&mut o);
    o
}

/// Leckschutz: nur die `hosts` Tunnelprogramme, der laufende Tunnel-Adapter (`luid`, 0 = keiner) und die Infrastruktur. Keine
/// Freigabe fuer wgas.exe: der Dienst baut selbst keine Verbindungen auf, solange die Sperre aktiv ist.
pub fn guard_spec(hosts: usize, luid: u64, dns: &DnsServers) -> Vec<FilterSpec> {
    let mut o = Vec::new();
    permit(&mut o, &ALL, W_LOOPBACK, &[Cond::Loopback]);
    permit_tunnels(&mut o, hosts);
    if luid != 0 {
        permit(&mut o, &ALL, W_APP, &[Cond::LocalInterface(luid)]);
    }
    infra(&mut o, dns);
    block_all(&mut o);
    o
}

/// DHCP, DNS zu den DNS-Servern des Netzes, IPv6-Nachbarerkennung.
fn infra(o: &mut Vec<FilterSpec>, dns: &DnsServers) {
    use Cond::{IcmpCode, IcmpType, LocalPort, Protocol, RemotePort, RemoteV4, RemoteV6, RemoteV6Net};
    // DHCP: v4 UDP 68 -> 67, v6 UDP 546 -> 547 (Anfrage ausgehend, Antwort eingehend)
    permit(o, &[Layer::ConnectV4, Layer::AcceptV4], W_INFRA, &[Protocol(UDP), LocalPort(68), RemotePort(67)]);
    permit(o, &[Layer::ConnectV6, Layer::AcceptV6], W_INFRA, &[Protocol(UDP), LocalPort(546), RemotePort(547)]);
    // DNS (UDP oder TCP, Port 53) zu den Servern des Netzes; unbekannt -> Port 53 zu jeder Adresse
    let any = dns.v4.is_empty() && dns.v6.is_empty();
    let port53 = [RemotePort(53), Protocol(UDP), Protocol(TCP)];
    if any || !dns.v4.is_empty() {
        let c: Vec<Cond> = port53.iter().copied().chain(dns.v4.iter().map(|&a| RemoteV4(a))).collect();
        permit(o, &[Layer::ConnectV4], W_INFRA, &c);
    }
    if any || !dns.v6.is_empty() {
        let c: Vec<Cond> = port53.iter().copied().chain(dns.v6.iter().map(|&a| RemoteV6(a))).collect();
        permit(o, &[Layer::ConnectV6], W_INFRA, &c);
    }
    // IPv6-Nachbar-/Routererkennung (ICMPv6 133-137), wie wireguard-windows permitNdp
    let routers = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02]; // ff02::2
    let link_local = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]; // fe80::/10
    let nd = |ty: u16| [Protocol(ICMPV6), IcmpType(ty), IcmpCode(0)];
    let with = |ty: u16, c: Cond| nd(ty).into_iter().chain(Some(c)).collect::<Vec<Cond>>();
    permit(o, &[Layer::ConnectV6], W_INFRA, &with(133, RemoteV6(routers))); // Router Solicitation
    permit(o, &[Layer::AcceptV6], W_INFRA, &with(134, RemoteV6Net(link_local, 10))); // Router Advertisement
    permit(o, &[Layer::AcceptV6], W_INFRA, &with(137, RemoteV6Net(link_local, 10))); // Redirect
    for ty in [135, 136] {
        // Neighbor Solicitation/Advertisement, beide Richtungen
        permit(o, &[Layer::ConnectV6, Layer::AcceptV6], W_INFRA, &nd(ty));
    }
}
