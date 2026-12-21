//! WFP-Sitzung (src/portal_fw.cpp: `PortalFwStart`, `GuardFwApply`, `FilterAdder`, `MakeUserSd`): alle Filter in
//! einer Transaktion einer DYNAMISCHEN Sitzung. Sie verschwinden, sobald das Handle geschlossen wird oder der
//! Prozess endet - auch durch einen Absturz.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::filters::{App, Cond, FilterSpec, Layer, User};
use crate::win::{Local, last_error, wide};
use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, ERROR_INVALID_SECURITY_DESCR, HANDLE};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::PSECURITY_DESCRIPTOR;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows_sys::core::GUID;

/// Benutzer fuer die Freigabe von wireguard.exe: nur LocalSystem. WFP prueft mit dem Recht FWP_ACTRL_MATCH_FILTER
/// (0x1, in SDDL "CC"); GENERIC_ALL im ACE wuerde nicht abgebildet und passte dann nie.
const SYSTEM_ONLY_SDDL: &str = "O:SYD:(A;;CC;;;SY)";

pub fn layer_guid(l: Layer) -> GUID {
    match l {
        Layer::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Layer::AcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        Layer::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        Layer::AcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    }
}

/// Handle der Filter-Engine; beim Schliessen einer dynamischen Sitzung sind alle ihre Objekte weg.
pub struct Engine(HANDLE);

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: eigenes Handle aus FwpmEngineOpen0.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

impl Engine {
    pub fn open(name: &str, dynamic: bool) -> Result<Engine, u32> {
        let mut n = wide(name);
        // SAFETY: mit Nullen gueltig.
        let mut s: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        s.displayData.name = n.as_mut_ptr();
        if dynamic {
            s.flags = FWPM_SESSION_FLAG_DYNAMIC;
            s.txnWaitTimeoutInMSec = 10_000;
        }
        let mut h: HANDLE = std::ptr::null_mut();
        // SAFETY: s und n leben ueber den Aufruf.
        let e = unsafe { FwpmEngineOpen0(std::ptr::null(), RPC_C_AUTHN_WINNT, std::ptr::null(), &s, &mut h) };
        if e == 0 { Ok(Engine(h)) } else { Err(e) }
    }

    pub fn raw(&self) -> HANDLE {
        self.0
    }
}

/// Programmkennung fuer FWPM_CONDITION_ALE_APP_ID.
pub struct AppId(*mut FWP_BYTE_BLOB);

impl AppId {
    pub fn of(path: &str) -> Result<AppId, u32> {
        let p = wide(path);
        let mut b: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        // SAFETY: p nullterminiert; b wird in drop freigegeben.
        let e = unsafe { FwpmGetAppIdFromFileName0(p.as_ptr(), &mut b) };
        if e == 0 { Ok(AppId(b)) } else { Err(e) }
    }
}

impl Drop for AppId {
    fn drop(&mut self) {
        // SAFETY: aus FwpmGetAppIdFromFileName0.
        unsafe { FwpmFreeMemory0((&raw mut self.0).cast()) };
    }
}

/// Sicherheitsbeschreibung (selbstrelativ) fuer FWPM_CONDITION_ALE_USER_ID: Der Filter passt nur, wenn der Benutzer
/// der Verbindung darauf Zugriff haette.
pub struct UserSd {
    size: u32,
    sd: Local,
}

impl UserSd {
    fn from_sddl(sddl: &str) -> Result<UserSd, u32> {
        let s = wide(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let mut size = 0u32;
        // SAFETY: s nullterminiert; sd gehoert danach Local.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(s.as_ptr(), SDDL_REVISION_1, &mut sd, &mut size)
        } == 0
        {
            let e = last_error();
            return Err(if e != 0 { e } else { ERROR_INVALID_SECURITY_DESCR });
        }
        Ok(UserSd { size, sd: Local(sd) })
    }

    pub fn system() -> Result<UserSd, u32> {
        Self::from_sddl(SYSTEM_ONLY_SDDL)
    }

    /// Nur das Konto dieses Prozesses (im Dienst: NT SERVICE\WgAutoSwitch), nicht jeder Prozess mit derselben
    /// Programmdatei: Jeder Benutzer kann wgas.exe starten.
    pub fn this_account() -> Result<UserSd, u32> {
        let sid = crate::store::acl::current_user_sid().ok_or_else(|| last_error().max(1))?;
        Self::from_sddl(&format!("O:SYD:(A;;CC;;;{sid})"))
    }

    fn blob(&self) -> FWP_BYTE_BLOB {
        FWP_BYTE_BLOB { size: self.size, data: self.sd.0.cast() }
    }
}

/// Programme und Benutzer, auf die sich die Filter beziehen.
pub struct Identities {
    pub browser: Option<AppId>,
    pub wireguard: Option<AppId>,
    pub service: Option<AppId>,
    pub system: UserSd,
    pub account: Option<UserSd>,
}

impl Identities {
    fn app(&self, a: App) -> Option<*mut FWP_BYTE_BLOB> {
        match a {
            App::Browser => self.browser.as_ref(),
            App::WireGuard => self.wireguard.as_ref(),
            App::Service => self.service.as_ref(),
        }
        .map(|a| a.0)
    }

    fn user(&self, u: User) -> Option<FWP_BYTE_BLOB> {
        match u {
            User::System => Some(&self.system),
            User::Service => self.account.as_ref(),
        }
        .map(UserSd::blob)
    }
}

/// Werte, auf die eine Bedingung zeigt; leben bis nach FwpmFilterAdd0.
struct Value {
    addr: FWP_BYTE_ARRAY16,
    net: FWP_V6_ADDR_AND_MASK,
    luid: u64,
    sd: FWP_BYTE_BLOB,
}

/// Unterschicht und alle Filter in einer Transaktion anlegen; bei jedem Fehler bleibt nichts zurueck.
pub fn install(name: &str, sublayer: GUID, specs: &[FilterSpec], ids: &Identities) -> Result<Engine, u32> {
    let engine = Engine::open(name, true)?;
    // SAFETY: gueltiges Handle.
    let e = unsafe { FwpmTransactionBegin0(engine.raw(), 0) };
    if e != 0 {
        return Err(e);
    }
    let r = add_all(&engine, name, sublayer, specs, ids).and_then(|()| {
        // SAFETY: Transaktion laeuft.
        match unsafe { FwpmTransactionCommit0(engine.raw()) } {
            0 => Ok(()),
            e => Err(e),
        }
    });
    if let Err(e) = r {
        // SAFETY: gueltiges Handle; ist die Transaktion schon beendet, ohne Wirkung.
        unsafe { FwpmTransactionAbort0(engine.raw()) };
        return Err(e);
    }
    Ok(engine)
}

fn add_all(engine: &Engine, name: &str, sublayer: GUID, specs: &[FilterSpec], ids: &Identities) -> Result<(), u32> {
    let mut n = wide(name);
    // SAFETY: mit Nullen gueltig.
    let mut sl: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
    sl.subLayerKey = sublayer;
    sl.displayData.name = n.as_mut_ptr();
    sl.weight = 0xFFFF;
    // SAFETY: sl und n leben ueber den Aufruf.
    let e = unsafe { FwpmSubLayerAdd0(engine.raw(), &sl, std::ptr::null_mut()) };
    if e != 0 {
        return Err(e);
    }
    for spec in specs {
        // Ein Wert je Bedingung an fester Adresse; `conds` zeigt hinein.
        let mut values: Vec<Value> = spec
            .conditions
            .iter()
            .map(|_| Value {
                addr: FWP_BYTE_ARRAY16 { byteArray16: [0; 16] },
                net: FWP_V6_ADDR_AND_MASK { addr: [0; 16], prefixLength: 0 },
                luid: 0,
                sd: FWP_BYTE_BLOB { size: 0, data: std::ptr::null_mut() },
            })
            .collect();
        let mut conds = spec
            .conditions
            .iter()
            .zip(values.iter_mut())
            .map(|(c, v)| condition(c, v, ids))
            .collect::<Result<Vec<_>, u32>>()?;
        // SAFETY: mit Nullen gueltig.
        let mut f: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        f.displayData.name = n.as_mut_ptr();
        f.layerKey = layer_guid(spec.layer);
        f.subLayerKey = sublayer;
        f.weight.r#type = FWP_UINT8;
        f.weight.Anonymous.uint8 = spec.weight;
        f.numFilterConditions = u32::try_from(conds.len()).map_err(|_| ERROR_INVALID_PARAMETER)?;
        f.filterCondition = if conds.is_empty() { std::ptr::null_mut() } else { conds.as_mut_ptr() };
        f.action.r#type = if spec.permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK };
        let mut id = 0u64;
        // SAFETY: f, conds, values, ids und n leben ueber den Aufruf.
        let e = unsafe { FwpmFilterAdd0(engine.raw(), &f, std::ptr::null_mut(), &mut id) };
        if e != 0 {
            return Err(e);
        }
    }
    Ok(())
}

/// Bedingung fuer WFP; `v` haelt den Wert, auf den sie zeigt. Fehlt eine Kennung, scheitert der ganze Satz: nie eine
/// Bedingung weglassen (der Filter passte dann zu oft).
fn condition(c: &Cond, v: &mut Value, ids: &Identities) -> Result<FWPM_FILTER_CONDITION0, u32> {
    // SAFETY: mit Nullen gueltig (FWP_EMPTY).
    let mut o: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
    o.matchType = FWP_MATCH_EQUAL;
    let val = &mut o.conditionValue;
    let key = match *c {
        Cond::Loopback => {
            val.r#type = FWP_UINT32;
            val.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
            o.matchType = FWP_MATCH_FLAGS_ALL_SET;
            FWPM_CONDITION_FLAGS
        }
        Cond::App(a) => {
            val.r#type = FWP_BYTE_BLOB_TYPE;
            val.Anonymous.byteBlob = ids.app(a).ok_or(ERROR_INVALID_PARAMETER)?;
            FWPM_CONDITION_ALE_APP_ID
        }
        Cond::User(u) => {
            v.sd = ids.user(u).ok_or(ERROR_INVALID_PARAMETER)?;
            val.r#type = FWP_SECURITY_DESCRIPTOR_TYPE;
            val.Anonymous.sd = &mut v.sd;
            FWPM_CONDITION_ALE_USER_ID
        }
        Cond::Protocol(p) => {
            val.r#type = FWP_UINT8;
            val.Anonymous.uint8 = p;
            FWPM_CONDITION_IP_PROTOCOL
        }
        // An den ALE-Schichten stehen ICMP-Typ/-Code in den Port-Feldern (dieselben GUIDs).
        Cond::LocalPort(p) | Cond::IcmpType(p) => {
            val.r#type = FWP_UINT16;
            val.Anonymous.uint16 = p;
            FWPM_CONDITION_IP_LOCAL_PORT
        }
        Cond::RemotePort(p) | Cond::IcmpCode(p) => {
            val.r#type = FWP_UINT16;
            val.Anonymous.uint16 = p;
            FWPM_CONDITION_IP_REMOTE_PORT
        }
        Cond::RemoteV4(a) => {
            val.r#type = FWP_UINT32;
            val.Anonymous.uint32 = a;
            FWPM_CONDITION_IP_REMOTE_ADDRESS
        }
        Cond::RemoteV6(a) => {
            v.addr.byteArray16 = a;
            val.r#type = FWP_BYTE_ARRAY16_TYPE;
            val.Anonymous.byteArray16 = &mut v.addr;
            FWPM_CONDITION_IP_REMOTE_ADDRESS
        }
        Cond::RemoteV6Net(a, prefix) => {
            v.net = FWP_V6_ADDR_AND_MASK { addr: a, prefixLength: prefix };
            val.r#type = FWP_V6_ADDR_MASK;
            val.Anonymous.v6AddrMask = &mut v.net;
            FWPM_CONDITION_IP_REMOTE_ADDRESS
        }
        Cond::LocalInterface(l) => {
            v.luid = l;
            val.r#type = FWP_UINT64;
            val.Anonymous.uint64 = &mut v.luid;
            FWPM_CONDITION_IP_LOCAL_INTERFACE
        }
    };
    o.fieldKey = key;
    Ok(o)
}
