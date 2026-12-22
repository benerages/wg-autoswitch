//! Netz-Benachrichtigungen (src/wgas.cpp: `OnIpInterface`, `OnUnicastAddress`, `OnConnectivityHint`,
//! `IsWireGuardLuid`, `RefreshWireGuardLuids`). Die Rueckrufe laufen auf Threads des Systems: nur filtern und das
//! Ereignis setzen, keine IP-Helper-Abfragen (Deadlock-Gefahr).
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::EV_NET;
use crate::scm::MAX_KNOWN;
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, IF_TYPE_PROP_VIRTUAL, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
    NotifyIpInterfaceChange, NotifyNetworkConnectivityHintChange, NotifyUnicastIpAddressChange,
};
use windows_sys::Win32::Networking::WinSock::{AF_UNSPEC, IpSuffixOriginRandom, NL_NETWORK_CONNECTIVITY_HINT};
use windows_sys::Win32::System::Threading::SetEvent;

/// Dienst endet: Rueckrufe und Steuerhandler pruefen dies und setzen ihr Ereignis unter derselben Sperre; erst nach
/// dem exklusiven Setzen werden die Handles geschlossen.
pub static STOPPING: RwLock<bool> = RwLock::new(false);

/// LUIDs der bekannten Tunnel-Adapter (0 = frei).
static LUIDS: [AtomicU64; MAX_KNOWN] = [const { AtomicU64::new(0) }; MAX_KNOWN];
/// Ein Tunnel wird gerade geschaltet: Ereignisse neuer virtueller Adapter sind die eigenen.
static APPLYING: AtomicBool = AtomicBool::new(false);

/// `RefreshWireGuardLuids`: nur gefundene Adapter eintragen (ein verschwundener behaelt seine LUID).
pub fn refresh_luids(known: &[crate::scm::Known]) {
    for (slot, k) in LUIDS.iter().zip(known) {
        if let Some(l) = crate::net::tunnel_luid(&k.name)
            && l != 0
        {
            slot.store(l, Ordering::Release);
        }
    }
}

/// Markiert die Dauer eines Schaltvorgangs.
pub struct Applying;

impl Applying {
    pub fn begin() -> Applying {
        APPLYING.store(true, Ordering::Release);
        Applying
    }
}

impl Drop for Applying {
    fn drop(&mut self) {
        APPLYING.store(false, Ordering::Release);
    }
}

/// `IsWireGuardLuid`: Adapter eines bekannten Tunnels, oder ein virtueller waehrend des Schaltens.
pub fn is_wireguard_luid(luid: u64) -> bool {
    if luid != 0 && LUIDS.iter().any(|s| s.load(Ordering::Acquire) == luid) {
        return true;
    }
    // NET_LUID: IfType in den obersten 16 Bit
    (luid >> 48) == u64::from(IF_TYPE_PROP_VIRTUAL) && APPLYING.load(Ordering::Acquire)
}

/// `SignalUnlessStopping`
fn signal_net() {
    let g = STOPPING.read().unwrap_or_else(|p| p.into_inner());
    let ev = EV_NET.load(Ordering::Acquire);
    if !*g && !ev.is_null() {
        // SAFETY: Ereignis lebt, solange STOPPING nicht gesetzt ist (Sperre gehalten).
        unsafe { SetEvent(ev) };
    }
}

unsafe extern "system" fn on_ip_interface(
    _ctx: *const core::ffi::c_void,
    row: *const MIB_IPINTERFACE_ROW,
    _ty: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: row ist null oder gueltig fuer die Dauer des Rueckrufs.
    if let Some(r) = unsafe { row.as_ref() }
        // SAFETY: NET_LUID ist eine 64-Bit-Union.
        && is_wireguard_luid(unsafe { r.InterfaceLuid.Value })
    {
        return; // keine Rueckkopplung
    }
    signal_net();
}

unsafe extern "system" fn on_unicast_address(
    _ctx: *const core::ffi::c_void,
    row: *const MIB_UNICASTIPADDRESS_ROW,
    _ty: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: wie oben.
    if let Some(r) = unsafe { row.as_ref() } {
        // temporaere IPv6-Adressen; eigene Tunnel-Adapter
        // SAFETY: NET_LUID ist eine 64-Bit-Union.
        if r.SuffixOrigin == IpSuffixOriginRandom || is_wireguard_luid(unsafe { r.InterfaceLuid.Value }) {
            return;
        }
    }
    signal_net();
}

unsafe extern "system" fn on_connectivity_hint(_ctx: *const core::ffi::c_void, _hint: NL_NETWORK_CONNECTIVITY_HINT) {
    signal_net();
}

/// Angemeldete Benachrichtigungen; `cancel` wartet laufende Rueckrufe ab.
#[derive(Default)]
pub struct Notifications(Vec<HANDLE>);

impl Notifications {
    /// Alle drei anmelden; Fehlercodes (0 = ok) in der Reihenfolge Schnittstelle, Adresse, Konnektivitaet.
    pub fn register() -> (Notifications, [u32; 3]) {
        let mut hs: [HANDLE; 3] = [std::ptr::null_mut(); 3];
        let [h_if, h_addr, h_hint] = &mut hs;
        let null = std::ptr::null();
        // SAFETY: Rueckrufe sind statische Funktionen, Ausgaben beschreibbar.
        let e = unsafe {
            [
                NotifyIpInterfaceChange(AF_UNSPEC, Some(on_ip_interface), null, false, h_if),
                NotifyUnicastIpAddressChange(AF_UNSPEC, Some(on_unicast_address), null, false, h_addr),
                NotifyNetworkConnectivityHintChange(Some(on_connectivity_hint), null, false, h_hint),
            ]
        };
        (Notifications(hs.into_iter().filter(|h| !h.is_null()).collect()), e)
    }

    pub fn cancel(&mut self) {
        for h in self.0.drain(..) {
            // SAFETY: Handle aus register. STOPPING darf hier nicht gehalten werden (wartet Rueckrufe ab).
            unsafe { CancelMibChangeNotify2(h) };
        }
    }
}

impl Drop for Notifications {
    fn drop(&mut self) {
        self.cancel();
    }
}
