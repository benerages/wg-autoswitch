//! `PortalFwGrantService` (src/portal_fw.cpp): `wgas install`/`uninstall` geben dem Dienstkonto die WFP-Rechte, die
//! es fuer seine eigene dynamische Sitzung braucht, bzw. nehmen sie wieder (Standard: nur OPEN/CLASSIFY).
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::filters::Layer;
use super::session::{Engine, layer_guid};
use crate::win::{Local, wide};
use windows_sys::Win32::Foundation::ERROR_INVALID_SID;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineGetSecurityInfo0, FwpmEngineSetSecurityInfo0, FwpmFreeMemory0, FwpmLayerGetSecurityInfoByKey0,
    FwpmLayerSetSecurityInfoByKey0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSidToSidW, EXPLICIT_ACCESS_W, GRANT_ACCESS, REVOKE_ACCESS, SetEntriesInAclW, TRUSTEE_IS_SID,
    TRUSTEE_IS_UNKNOWN,
};
use windows_sys::Win32::Security::{
    ACE_FLAGS, ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT,
};

/// FWPM_ACTRL_*: ADD 0x1, ADD_LINK 0x2, BEGIN_READ_TXN 0x4, BEGIN_WRITE_TXN 0x8, OPEN 0x40
const ENGINE_RIGHTS: u32 = 0x4F;
/// ADD_LINK | OPEN
const LAYER_RIGHTS: u32 = 0x42;

/// Ausgaben von Fwpm*GetSecurityInfo0; `dacl` zeigt in `sd`, das mit FwpmFreeMemory0 freigegeben wird.
struct Security {
    owner: PSID,
    group: PSID,
    dacl: *mut ACL,
    sacl: *mut ACL,
    sd: PSECURITY_DESCRIPTOR,
}

impl Security {
    fn empty() -> Security {
        let null = std::ptr::null_mut();
        Security { owner: null, group: null, dacl: null.cast(), sacl: null.cast(), sd: null }
    }
}

impl Drop for Security {
    fn drop(&mut self) {
        if !self.sd.is_null() {
            // SAFETY: aus Fwpm*GetSecurityInfo0.
            unsafe { FwpmFreeMemory0(&mut self.sd) };
        }
    }
}

fn check(e: u32) -> Result<(), u32> {
    if e == 0 { Ok(()) } else { Err(e) }
}

/// Eintrag fuer `sid` hinzufuegen (`on`) bzw. alle Eintraege fuer `sid` entfernen.
fn merge_ace(dacl: *const ACL, sid: PSID, mask: u32, inherit: ACE_FLAGS, on: bool) -> Result<Local, u32> {
    // SAFETY: mit Nullen gueltig.
    let mut ea: EXPLICIT_ACCESS_W = unsafe { std::mem::zeroed() };
    ea.grfAccessPermissions = mask;
    ea.grfAccessMode = if on { GRANT_ACCESS } else { REVOKE_ACCESS };
    ea.grfInheritance = inherit;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
    ea.Trustee.ptstrName = sid.cast();
    let mut out: *mut ACL = std::ptr::null_mut();
    // SAFETY: ea und sid gueltig; out wird mit LocalFree freigegeben.
    check(unsafe { SetEntriesInAclW(1, &ea, dacl, &mut out) })?;
    Ok(Local(out.cast()))
}

/// `on`: Rechte geben, der erste Fehler bricht ab. Sonst zuruecknehmen: alle Stellen versuchen (kein Rest eines
/// Dienstkontos, das es gleich nicht mehr gibt) und den ersten Fehler melden.
pub fn grant_service(svc_sid: &str, on: bool) -> Result<(), u32> {
    let s = wide(svc_sid);
    let mut sid: PSID = std::ptr::null_mut();
    // SAFETY: s nullterminiert; sid wird freigegeben.
    if unsafe { ConvertStringSidToSidW(s.as_ptr(), &mut sid) } == 0 {
        return Err(ERROR_INVALID_SID);
    }
    let _sid = Local(sid);
    let engine = Engine::open("WG-AutoSwitch setup", false)?;
    let mut result = change(&engine, None, sid, on);
    // Die vier Schichten zusaetzlich direkt: Filter verlangen ADD_LINK auf ihrer Schicht. Ob die Schichten das
    // Engine-Recht erben, ist nicht dokumentiert - doppelt schadet nicht.
    for layer in [Layer::ConnectV4, Layer::AcceptV4, Layer::ConnectV6, Layer::AcceptV6] {
        if on && result.is_err() {
            break;
        }
        result = result.and(change(&engine, Some(layer), sid, on));
    }
    result
}

/// DACL der Filter-Engine (`None`) oder einer Schicht aendern.
fn change(engine: &Engine, layer: Option<Layer>, sid: PSID, on: bool) -> Result<(), u32> {
    let h = engine.raw();
    let info = DACL_SECURITY_INFORMATION;
    let (no_sid, no_acl) = (std::ptr::null(), std::ptr::null());
    let mut old = Security::empty();
    let Some(layer) = layer else {
        // Oeffnen, Transaktion, eigene Objekte anlegen und verknuepfen; vererbt auf Unterschichten und Filter.
        // Nichts lesen, nichts loeschen.
        // SAFETY: Ausgaben beschreibbar.
        check(unsafe {
            FwpmEngineGetSecurityInfo0(
                h,
                info,
                &mut old.owner,
                &mut old.group,
                &mut old.dacl,
                &mut old.sacl,
                &mut old.sd,
            )
        })?;
        let new = merge_ace(old.dacl, sid, ENGINE_RIGHTS, SUB_CONTAINERS_AND_OBJECTS_INHERIT, on)?;
        // SAFETY: new enthaelt eine gueltige ACL.
        return check(unsafe { FwpmEngineSetSecurityInfo0(h, info, no_sid, no_sid, new.0.cast(), no_acl) });
    };
    let key = layer_guid(layer);
    // SAFETY: wie oben.
    check(unsafe {
        FwpmLayerGetSecurityInfoByKey0(
            h,
            &key,
            info,
            &mut old.owner,
            &mut old.group,
            &mut old.dacl,
            &mut old.sacl,
            &mut old.sd,
        )
    })?;
    let new = merge_ace(old.dacl, sid, LAYER_RIGHTS, NO_INHERITANCE, on)?;
    // SAFETY: wie oben.
    check(unsafe { FwpmLayerSetSecurityInfoByKey0(h, &key, info, no_sid, no_sid, new.0.cast(), no_acl) })
}
