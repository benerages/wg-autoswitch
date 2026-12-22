//! Firewall des Dienstes (src/portal_fw.cpp): Filter der Portal-Anmeldung, Schutz vor Datenlecks, Rechte fuer das
//! Dienstkonto, Internet-Probe. Nie sind beide Filtersaetze zugleich aktiv; ein Fehler beim Leckschutz laesst
//! keinen Satz aktiv (fail-open, der Aufrufer protokolliert).
#![cfg(windows)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

pub mod filters;
mod grant;
pub mod probe;
mod session;

pub use grant::grant_service;

use crate::store::files::file_exists;
use crate::store::paths::Paths;
use filters::{DnsServers, guard_spec, portal_spec};
use session::{AppId, Engine, Identities, UserSd, install};
use windows_sys::Win32::Foundation::{ERROR_BUSY, ERROR_FILE_NOT_FOUND, ERROR_FILENAME_EXCED_RANGE};
use windows_sys::core::GUID;

/// Eigene Unterschicht der Portal-Anmeldung; lebt nur so lange wie die dynamische Sitzung.
const PORTAL_SUBLAYER: GUID = GUID::from_u128(0x6f1c2b7e_3d4a_4b8e_9a51_2c77e0135da4);
/// Leckschutz: zwei Unterschichten im Wechsel. Ein Neuaufbau legt zuerst den neuen Satz in einer neuen Sitzung an
/// und schliesst erst dann die alte - ohne Luecke und ohne Loeschrechte.
const GUARD_SUBLAYERS: [GUID; 2] =
    [GUID::from_u128(0x2b7d4e91_8c3f_4a62_b15e_7d9034c8a201), GUID::from_u128(0x2b7d4e91_8c3f_4a62_b15e_7d9034c8a202)];
/// Leckschutz von `wgas install`: eigene Unterschichten, damit der startende Dienst seinen Satz daneben anlegen kann.
const INSTALLER_SUBLAYERS: [GUID; 2] =
    [GUID::from_u128(0x2b7d4e91_8c3f_4a62_b15e_7d9034c8a203), GUID::from_u128(0x2b7d4e91_8c3f_4a62_b15e_7d9034c8a204)];
const PORTAL_NAME: &str = "WG-AutoSwitch portal sign-in";
const GUARD_NAME: &str = "WG-AutoSwitch leak protection";

/// Eingaben des Leckschutz-Satzes: gleiche Eingaben -> kein Neuaufbau.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct GuardSig {
    /// Programme der Tunneldienste
    pub hosts: Vec<String>,
    pub dns: DnsServers,
    /// 0 = kein Tunnel-Adapter freigegeben
    pub luid: u64,
}

pub fn needs_rebuild(active: Option<&GuardSig>, new: &GuardSig) -> bool {
    active != Some(new)
}

/// Unterschicht fuer den naechsten Satz: die gerade nicht benutzte.
pub fn next_slot(active: Option<usize>) -> usize {
    usize::from(active == Some(0))
}

/// Programme, die Tunnel betreiben: wgas-tunnel.exe jedes Laufzeitordners (waehrend eines Updates mehrere) und
/// wireguard.exe, falls installiert.
pub fn tunnel_hosts(p: &Paths) -> Vec<String> {
    let mut hosts = crate::runtime::hosts(p);
    hosts.sort();
    if file_exists(&p.wg_exe) {
        hosts.push(p.wg_exe.clone());
    }
    hosts
}

/// Programmkennungen; was inzwischen weg ist (alter Laufzeitordner), braucht keine Freigabe mehr.
fn app_ids(hosts: &[String]) -> Result<Vec<AppId>, u32> {
    hosts.iter().filter(|h| file_exists(h)).map(|h| AppId::of(h)).collect()
}

struct ActiveGuard {
    /// haelt die Filter; Schliessen entfernt sie
    _engine: Engine,
    slot: usize,
    sig: GuardSig,
}

/// Beide Filtersaetze des Dienstes.
#[derive(Default)]
pub struct Firewall {
    portal: Option<Engine>,
    guard: Option<ActiveGuard>,
    /// Unterschichten von `wgas install` statt der des Dienstes
    installer: bool,
}

impl Firewall {
    /// Fuer `wgas install`, waehrend der Dienst steht.
    pub fn for_installer() -> Firewall {
        Firewall { installer: true, ..Firewall::default() }
    }

    /// `PortalFwStart`: Filter setzen; 0 oder Fehlercode (dann ist nichts aktiv). `hosts` (siehe `tunnel_hosts`) darf leer sein.
    pub fn portal_start(&mut self, browser: &str, hosts: &[String]) -> u32 {
        if self.portal.is_some() {
            return 0;
        }
        // Die Sperre wuerde den Browser blockieren. Der Dienst hebt sie vorher selbst auf; nur die letzte Sicherung.
        self.guard = None;
        match Self::build_portal(browser, hosts) {
            Ok(engine) => {
                self.portal = Some(engine);
                0
            }
            Err(e) => e,
        }
    }

    fn build_portal(browser: &str, hosts: &[String]) -> Result<Engine, u32> {
        let ids = Identities {
            browser: Some(AppId::of(browser)?),
            service: Some(AppId::of(&own_path()?)?),
            tunnels: app_ids(hosts).unwrap_or_default(),
            system: UserSd::system()?,
            account: Some(UserSd::this_account()?),
        };
        let specs = portal_spec(ids.tunnels.len(), &crate::net::dns_servers());
        install(PORTAL_NAME, PORTAL_SUBLAYER, &specs, &ids)
    }

    pub fn portal_stop(&mut self) {
        self.portal = None;
    }

    pub fn portal_active(&self) -> bool {
        self.portal.is_some()
    }

    /// `GuardFwApply`: Sperre setzen oder auffrischen (`luid` 0 = kein Tunnel-Adapter frei). Baut nur neu auf, wenn
    /// sich Tunnelprogramme, DNS-Server oder LUID geaendert haben. Bei einem Fehler ist danach kein Satz aktiv, auch der alte nicht:
    /// er passt nicht mehr zum Zustand und koennte den Tunnel selbst sperren.
    pub fn guard_apply(&mut self, hosts: &[String], luid: u64) -> u32 {
        if self.portal.is_some() {
            self.guard = None; // Portal-Anmeldung hat Vorrang: nie beide zugleich
            return ERROR_BUSY;
        }
        let sig = GuardSig { hosts: hosts.to_vec(), dns: crate::net::dns_servers(), luid };
        if !needs_rebuild(self.guard.as_ref().map(|g| &g.sig), &sig) {
            return 0;
        }
        let slot = next_slot(self.guard.as_ref().map(|g| g.slot));
        match Self::build_guard(&sig, if self.installer { INSTALLER_SUBLAYERS } else { GUARD_SUBLAYERS }, slot) {
            Ok(engine) => {
                // Der neue Satz steht; erst jetzt schliesst die Zuweisung den alten: keine Luecke.
                self.guard = Some(ActiveGuard { _engine: engine, slot, sig });
                0
            }
            Err(e) => {
                self.guard = None;
                e
            }
        }
    }

    fn build_guard(sig: &GuardSig, [first, second]: [GUID; 2], slot: usize) -> Result<Engine, u32> {
        // Ohne freigegebenes Tunnelprogramm kaeme kein Tunnel zustande: dann lieber keine Sperre.
        let tunnels = app_ids(&sig.hosts)?;
        if tunnels.is_empty() {
            return Err(ERROR_FILE_NOT_FOUND);
        }
        let ids = Identities { browser: None, service: None, tunnels, system: UserSd::system()?, account: None };
        let sublayer = if slot == 0 { first } else { second };
        let specs = guard_spec(ids.tunnels.len(), sig.luid, &sig.dns);
        install(GUARD_NAME, sublayer, &specs, &ids)
    }

    pub fn guard_stop(&mut self) {
        self.guard = None;
    }

    pub fn guard_active(&self) -> bool {
        self.guard.is_some()
    }
}

/// Pfad dieser Programmdatei (kuerzer als MAX_PATH wie in 1.10).
fn own_path() -> Result<String, u32> {
    let p = std::env::current_exe().map_err(|e| e.raw_os_error().map_or(1, i32::cast_unsigned))?;
    let s = p.to_string_lossy().into_owned();
    if s.encode_utf16().count() >= 260 { Err(ERROR_FILENAME_EXCED_RANGE) } else { Ok(s) }
}
