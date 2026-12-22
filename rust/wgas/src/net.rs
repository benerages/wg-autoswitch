//! Netzmerkmale (wie `CollectInterfaces`, `QueryConnectivity`, `TunnelTraffic` in src/common.cpp): aktive
//! Schnittstellen mit Standard-Gateway, Gateway-MAC, DNS-Suffix, bei WLAN SSID/BSSID; WireGuard-Adapter und die
//! von WG-AutoSwitch verwalteten Tunnel zaehlen nicht als Netz.
#![cfg(windows)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use crate::win::{from_wide_ptr, wide};
use wgas_core::text::str_copy;
use wgas_core::types::{Config, Connectivity, IfInfo, IfKind, K_MAX_IFS};
use wgas_core::validate::{contains_i, mac_is_zero, str_ieq};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToGuid, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST,
    GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, GetIfEntry2, GetIpNetEntry2, GetNetworkConnectivityHint,
    IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2, MIB_IPNET_ROW2, ResolveIpNetEntry2,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows_sys::Win32::NetworkManagement::WiFi::{
    WLAN_CONNECTION_ATTRIBUTES, WlanCloseHandle, WlanFreeMemory, WlanOpenHandle, WlanQueryInterface,
    wlan_interface_state_connected, wlan_intf_opcode_current_connection,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, NL_NETWORK_CONNECTIVITY_HINT, NetworkConnectivityLevelHintConstrainedInternetAccess,
    NetworkConnectivityLevelHintInternetAccess, NetworkConnectivityLevelHintLocalAccess,
    NetworkConnectivityLevelHintNone, NlnsIncomplete, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
};

const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
const IF_TYPE_IEEE80211: u32 = 71;
const IF_TYPE_TUNNEL: u32 = 131;
const IF_TYPE_WWANPP: u32 = 243;
const IF_TYPE_WWANPP2: u32 = 244;

/// Netzabfrage: `ok` = Abfrage gelungen (dann auch leer moeglich).
#[derive(Clone)]
pub struct Snapshot {
    pub ok: bool,
    pub ifs: Vec<IfInfo>,
}

fn is_managed_alias(c: &Config, alias: &[u16]) -> bool {
    let n = usize::try_from(c.tunnel_count).unwrap_or(0).min(c.tunnels.len());
    c.tunnels.iter().take(n).any(|t| str_ieq(t, alias))
}

/// Gateway-MAC aus dem Nachbar-Cache, nur falls leer und `resolve`: aktiv aufloesen (ARP/ND).
fn gateway_mac(luid: NET_LUID_LH, sa: *const SOCKADDR, resolve: bool) -> Option<[u8; 6]> {
    if sa.is_null() {
        return None;
    }
    // SAFETY: sa zeigt auf eine Adresse von GetAdaptersAddresses.
    let family = unsafe { (*sa).sa_family };
    if family != AF_INET && family != AF_INET6 {
        return None;
    }
    for attempt in 0..(if resolve { 2 } else { 1 }) {
        let mut row: MIB_IPNET_ROW2 = unsafe { std::mem::zeroed() };
        row.InterfaceLuid = luid;
        // SAFETY: Familie geprueft; die passende Struktur wird kopiert.
        unsafe {
            if family == AF_INET {
                row.Address.Ipv4 = std::ptr::read_unaligned(sa.cast::<SOCKADDR_IN>());
            } else {
                row.Address.Ipv6 = std::ptr::read_unaligned(sa.cast::<SOCKADDR_IN6>());
            }
        }
        // SAFETY: row gueltig.
        let rc = unsafe {
            if attempt == 0 { GetIpNetEntry2(&mut row) } else { ResolveIpNetEntry2(&mut row, std::ptr::null()) }
        };
        if rc == 0 && row.PhysicalAddressLength == 6 && row.State > NlnsIncomplete {
            let mut mac = [0u8; 6];
            mac.copy_from_slice(row.PhysicalAddress.get(..6)?);
            if !mac_is_zero(&mac) {
                return Some(mac);
            }
        }
    }
    None
}

/// SSID/BSSID ueber die WLAN-API (unter Windows 11 24H2+ ohne Standortfreigabe leer). Nur gueltiges UTF-8 taugt
/// zum Vergleich; sonst nur eine Anzeige (`ssid_lossy`), `has_ssid` bleibt false.
fn query_wlan(wlan: &mut Option<WlanHandle>, luid: &NET_LUID_LH, f: &mut IfInfo) {
    let mut guid = unsafe { std::mem::zeroed() };
    // SAFETY: luid gueltig, guid beschreibbar.
    if unsafe { ConvertInterfaceLuidToGuid(luid, &mut guid) } != 0 {
        return;
    }
    if wlan.is_none() {
        let (mut ver, mut h) = (0u32, std::ptr::null_mut());
        // SAFETY: Ausgaben beschreibbar.
        if unsafe { WlanOpenHandle(2, std::ptr::null(), &mut ver, &mut h) } != 0 {
            return;
        }
        *wlan = Some(WlanHandle(h));
    }
    let Some(h) = wlan.as_ref() else { return };
    let (mut size, mut ca, mut vt) = (0u32, std::ptr::null_mut::<core::ffi::c_void>(), 0);
    // SAFETY: Ausgaben beschreibbar; ca wird mit WlanFreeMemory freigegeben.
    let rc = unsafe {
        WlanQueryInterface(
            h.0,
            &guid,
            wlan_intf_opcode_current_connection,
            std::ptr::null(),
            &mut size,
            &mut ca,
            &mut vt,
        )
    };
    if rc != 0 || ca.is_null() {
        return;
    }
    // SAFETY: die WLAN-API liefert eine WLAN_CONNECTION_ATTRIBUTES.
    let attrs = unsafe { &*(ca as *const WLAN_CONNECTION_ATTRIBUTES) };
    if attrs.isState == wlan_interface_state_connected {
        let s = &attrs.wlanAssociationAttributes.dot11Ssid;
        let len = (s.uSSIDLength as usize).min(32);
        let raw = s.ucSSID.get(..len).unwrap_or(&[]);
        match std::str::from_utf8(raw) {
            Ok(v) if !v.is_empty() && v.encode_utf16().count() < f.ssid.len() => {
                str_copy(&mut f.ssid, &v.encode_utf16().collect::<Vec<u16>>());
                f.has_ssid = true;
            }
            Ok(_) => {}
            Err(_) => {
                let lossy: Vec<u16> = String::from_utf8_lossy(raw).encode_utf16().collect();
                str_copy(&mut f.ssid, &lossy);
                f.ssid_lossy = !lossy.is_empty();
            }
        }
        let b = attrs.wlanAssociationAttributes.dot11Bssid;
        if !mac_is_zero(&b) {
            f.bssid = b;
            f.has_bssid = true;
        }
    }
    // SAFETY: von der WLAN-API.
    unsafe { WlanFreeMemory(ca) };
}

struct WlanHandle(windows_sys::Win32::Foundation::HANDLE);

impl Drop for WlanHandle {
    fn drop(&mut self) {
        // SAFETY: eigenes Handle.
        unsafe { WlanCloseHandle(self.0, std::ptr::null()) };
    }
}

/// Adapterliste (GetAdaptersAddresses) in einem 8-Byte-ausgerichteten Puffer; Fehler: Win32-Code.
fn adapters() -> Result<Vec<u64>, u32> {
    // Kein GAA_FLAG_SKIP_DNS_SERVER: sonst bliebe DnsSuffix bei DNSSL (IPv6-RA) leer.
    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size: u32 = 24 * 1024;
    let mut rc = 0;
    for _ in 0..3 {
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        // SAFETY: buf fasst size Bytes, 8-Byte-ausgerichtet.
        rc = unsafe {
            GetAdaptersAddresses(u32::from(AF_UNSPEC), flags, std::ptr::null(), buf.as_mut_ptr().cast(), &mut size)
        };
        match rc {
            0 => return Ok(buf),
            111 => {} // ERROR_BUFFER_OVERFLOW: size ist jetzt die noetige Groesse
            _ => break,
        }
    }
    Err(rc)
}

/// `CollectDnsServers`: DNS-Server der aktiven physischen Adapter (Auswahl wie bei den Netzen: verbunden, mit
/// Gateway, kein Loopback/Tunnel/WireGuard), hoechstens 8 je Familie. Nicht lesbar = keine bekannt.
pub fn dns_servers() -> crate::wfp::filters::DnsServers {
    const MAX_DNS: usize = 8;
    let mut d = crate::wfp::filters::DnsServers::default();
    let Ok(buf) = adapters() else { return d };
    let mut a = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !a.is_null() {
        // SAFETY: verkettete Liste in buf.
        let ad = unsafe { &*a };
        a = ad.Next;
        if ad.OperStatus != IfOperStatusUp
            || ad.IfType == IF_TYPE_SOFTWARE_LOOPBACK
            || ad.IfType == IF_TYPE_TUNNEL
            || ad.FirstGatewayAddress.is_null()
        {
            continue;
        }
        // SAFETY: Text nullterminiert oder nullptr.
        let desc = unsafe { from_wide_ptr(ad.Description) };
        if contains_i(&desc.encode_utf16().collect::<Vec<u16>>(), &wide("WireGuard")) {
            continue;
        }
        let mut s = ad.FirstDnsServerAddress;
        while !s.is_null() {
            // SAFETY: verkettete Liste in buf.
            let srv = unsafe { &*s };
            s = srv.Next;
            let sa = srv.Address.lpSockaddr;
            if sa.is_null() {
                continue;
            }
            // SAFETY: sa zeigt auf eine Adresse in buf; Laenge laut Familie.
            unsafe {
                match (*sa).sa_family {
                    AF_INET if d.v4.len() < MAX_DNS => {
                        let v = std::ptr::read_unaligned(sa.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr;
                        if v != 0 {
                            d.v4.push(u32::from_be(v)); // Host-Reihenfolge
                        }
                    }
                    AF_INET6 if d.v6.len() < MAX_DNS => {
                        d.v6.push(std::ptr::read_unaligned(sa.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte);
                    }
                    _ => {}
                }
            }
        }
    }
    d
}

/// `CollectInterfaces`: aktive Schnittstellen mit Gateway (hoechstens 16). `cfg`: verwaltete Tunnel auslassen.
pub fn collect_interfaces(cfg: Option<&Config>, resolve_mac: bool) -> Snapshot {
    let buf = match adapters() {
        Ok(b) => b,
        Err(232) => return Snapshot { ok: true, ifs: Vec::new() }, // ERROR_NO_DATA
        Err(_) => return Snapshot { ok: false, ifs: Vec::new() },
    };
    let mut ifs = Vec::new();
    let mut wlan: Option<WlanHandle> = None;
    let mut a = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !a.is_null() && ifs.len() < K_MAX_IFS {
        // SAFETY: verkettete Liste in buf.
        let ad = unsafe { &*a };
        a = ad.Next;
        if ad.OperStatus != IfOperStatusUp
            || ad.IfType == IF_TYPE_SOFTWARE_LOOPBACK
            || ad.IfType == IF_TYPE_TUNNEL
            || ad.FirstGatewayAddress.is_null()
        {
            continue;
        }
        // SAFETY: Texte nullterminiert oder nullptr.
        let (desc, alias, dns) =
            unsafe { (from_wide_ptr(ad.Description), from_wide_ptr(ad.FriendlyName), from_wide_ptr(ad.DnsSuffix)) };
        let alias_w: Vec<u16> = alias.encode_utf16().collect();
        if contains_i(&desc.encode_utf16().collect::<Vec<u16>>(), &wide("WireGuard")) {
            continue; // eigene Tunnel-Adapter sind kein Netz
        }
        if !ad.FriendlyName.is_null() && cfg.is_some_and(|c| is_managed_alias(c, &alias_w)) {
            continue;
        }
        let mut f = IfInfo::zeroed();
        f.kind = match ad.IfType {
            IF_TYPE_ETHERNET_CSMACD => IfKind::ETHERNET,
            IF_TYPE_IEEE80211 => IfKind::WIFI,
            IF_TYPE_WWANPP | IF_TYPE_WWANPP2 => IfKind::MOBILE,
            _ => IfKind::OTHER,
        };
        let alias_w = if ad.FriendlyName.is_null() { vec![u16::from(b'?')] } else { alias_w };
        str_copy(&mut f.alias, &alias_w);
        str_copy(&mut f.dns_suffix, &dns.encode_utf16().collect::<Vec<u16>>());
        // IPv4-Gateway bevorzugen; Mobilfunk/Point-to-Point ohne 6-Byte-MAC ueberspringen (keine ARP-Timeouts)
        if f.kind != IfKind::MOBILE && ad.PhysicalAddressLength == 6 {
            'passes: for pass in 0..2 {
                let mut g = ad.FirstGatewayAddress;
                while !g.is_null() {
                    // SAFETY: verkettete Liste der Gateways.
                    let ga = unsafe { &*g };
                    g = ga.Next;
                    let sa = ga.Address.lpSockaddr;
                    if sa.is_null() {
                        continue;
                    }
                    // SAFETY: sa gueltig.
                    let is_v4 = unsafe { (*sa).sa_family } == AF_INET;
                    if (pass == 0) == is_v4
                        && let Some(mac) = gateway_mac(ad.Luid, sa, resolve_mac)
                    {
                        f.gw_mac = mac;
                        f.has_mac = true;
                        break 'passes;
                    }
                }
            }
        }
        if f.kind == IfKind::WIFI {
            query_wlan(&mut wlan, &ad.Luid, &mut f);
        }
        ifs.push(f);
    }
    Snapshot { ok: true, ifs }
}

/// `QueryConnectivity` (GetNetworkConnectivityHint). Die Konstanten heissen in windows-sys wie im SDK.
#[allow(non_upper_case_globals)]
pub fn connectivity() -> Connectivity {
    let mut h: NL_NETWORK_CONNECTIVITY_HINT = unsafe { std::mem::zeroed() };
    // SAFETY: h beschreibbar.
    if unsafe { GetNetworkConnectivityHint(&mut h) } != 0 {
        return Connectivity::UNKNOWN;
    }
    match h.ConnectivityLevel {
        NetworkConnectivityLevelHintNone => Connectivity::NONE,
        NetworkConnectivityLevelHintLocalAccess => Connectivity::LOCAL,
        NetworkConnectivityLevelHintInternetAccess => Connectivity::INTERNET,
        NetworkConnectivityLevelHintConstrainedInternetAccess => Connectivity::CONSTRAINED,
        _ => Connectivity::UNKNOWN,
    }
}

/// LUID des Adapters mit dem Alias `tunnel` (WireGuard benennt den Adapter nach dem Tunnel).
pub fn tunnel_luid(tunnel: &str) -> Option<u64> {
    let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
    let w = wide(tunnel);
    // SAFETY: w nullterminiert.
    if unsafe { ConvertInterfaceAliasToLuid(w.as_ptr(), &mut luid) } != 0 {
        return None;
    }
    // SAFETY: NET_LUID_LH ist eine 64-Bit-Union.
    Some(unsafe { luid.Value })
}

/// `TunnelTraffic`: (empfangen, gesendet, verworfene ausgehende Pakete) des Tunnel-Adapters.
pub fn traffic(tunnel: &str) -> Option<(u64, u64, u64)> {
    let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
    let w = wide(tunnel);
    // SAFETY: w nullterminiert.
    if unsafe { ConvertInterfaceAliasToLuid(w.as_ptr(), &mut luid) } != 0 {
        return None;
    }
    let mut r: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
    r.InterfaceLuid = luid;
    // SAFETY: r gueltig.
    if unsafe { GetIfEntry2(&mut r) } != 0 {
        return None;
    }
    Some((r.InOctets, r.OutOctets, r.OutDiscards))
}
