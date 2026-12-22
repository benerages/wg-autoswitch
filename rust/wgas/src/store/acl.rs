//! Dateirechte (wie `IsSecureObject`, `ApplySddl`, `CreateSecureDir`, `ConfigIsSecure`, `IsElevatedAdmin`,
//! `GetServiceSidString`, `AdminSddl` in src/common.cpp). Sicher heisst: kein Reparse-Point, Besitzer ist
//! SYSTEM, Administratoren oder TrustedInstaller, und nur diese duerfen schreiben.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::paths::Paths;
use crate::cfmt::{Arg, cfmt};
use crate::i18n::t;
use crate::win::{Handle, Local, from_wide_ptr, last_error, set_last_error, wide};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_INVALID_PARAMETER, GENERIC_ALL, GENERIC_WRITE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
    GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACE_HEADER, ACL, CheckTokenMembership, CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, GetAce,
    GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, GetTokenInformation, INHERIT_ONLY_ACE, IsWellKnownSid,
    LookupAccountNameW, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, SID_NAME_USE, TOKEN_QUERY, TOKEN_USER, TokenUser, WinBuiltinAdministratorsSid,
    WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_BASIC_INFO, FILE_DELETE_CHILD, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA, FileBasicInfo,
    GetFileInformationByHandleEx, OPEN_EXISTING, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_CALLBACK_ACE_TYPE, ACCESS_DENIED_ACE_TYPE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Dienstkonto (`kSvcAccount`).
pub const SVC_ACCOUNT: &str = r"NT SERVICE\WgAutoSwitch";
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// SDDL wie in src/common.h:76-79.
pub const SDDL_ADMIN_DIR: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
pub const SDDL_ADMIN_FILE: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";

/// `AdminSddl`: Ordner bzw. Datei, mit Leserecht fuer das Dienstkonto, wenn dessen SID bekannt ist.
pub fn admin_sddl(dir: bool, svc_sid: Option<&str>) -> String {
    match (dir, svc_sid.filter(|s| !s.is_empty())) {
        (true, Some(s)) => format!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;{s})"),
        (false, Some(s)) => format!("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{s})"),
        (true, None) => SDDL_ADMIN_DIR.to_string(),
        (false, None) => SDDL_ADMIN_FILE.to_string(),
    }
}

fn is_trusted_sid(sid: PSID) -> bool {
    if sid.is_null() {
        return false;
    }
    // SAFETY: sid zeigt auf eine gueltige SID (aus GetSecurityInfo bzw. einer ACE).
    if unsafe { IsWellKnownSid(sid, WinLocalSystemSid) != 0 || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0 } {
        return true;
    }
    let mut ti: PSID = std::ptr::null_mut();
    let w = wide(TRUSTED_INSTALLER);
    // SAFETY: w nullterminiert; ti wird mit LocalFree freigegeben.
    if unsafe { ConvertStringSidToSidW(w.as_ptr(), &mut ti) } == 0 {
        return false;
    }
    let _free = Local(ti);
    // SAFETY: beide SIDs gueltig.
    unsafe { EqualSid(sid, ti) != 0 }
}

/// Oeffnet Datei oder Ordner ohne Reparse-Points zu folgen; `None`, wenn es fehlt oder ein Reparse-Point ist.
fn open_no_reparse(path: &str, access: u32) -> Result<(Handle, u32), u32> {
    let w = wide(path);
    // SAFETY: w nullterminiert; die uebrigen Argumente sind Werte.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    let h = Handle::new(h).ok_or_else(last_error)?;
    let mut bi: FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: bi ist eine FILE_BASIC_INFO mit passender Groesse.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            h.raw(),
            FileBasicInfo,
            (&mut bi as *mut FILE_BASIC_INFO).cast(),
            std::mem::size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
    if ok == 0 || bi.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(ERROR_ACCESS_DENIED);
    }
    Ok((h, bi.FileAttributes))
}

/// Datei oder Ordner gehoert SYSTEM/Administratoren/TrustedInstaller und nur diese duerfen schreiben.
pub fn is_secure_object(path: &str) -> bool {
    let Ok((h, _)) = open_no_reparse(path, READ_CONTROL) else { return false };
    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: Ausgabezeiger beschreibbar; sd wird mit LocalFree freigegeben.
    let se = unsafe {
        GetSecurityInfo(
            h.raw(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    drop(h);
    let _free = Local(sd);
    if se != 0 || owner.is_null() || dacl.is_null() || !is_trusted_sid(owner) {
        return false;
    }
    let write = FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_WRITE_EA
        | FILE_WRITE_ATTRIBUTES
        | FILE_DELETE_CHILD
        | DELETE
        | WRITE_DAC
        | WRITE_OWNER
        | GENERIC_WRITE
        | GENERIC_ALL;
    // SAFETY: dacl zeigt in sd (gueltig bis _free).
    let count = unsafe { (*dacl).AceCount };
    for i in 0..u32::from(count) {
        let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: i < AceCount.
        if unsafe { GetAce(dacl, i, &mut ace) } == 0 || ace.is_null() {
            return false;
        }
        // SAFETY: jede ACE beginnt mit ACE_HEADER.
        let hdr = unsafe { &*(ace as *const ACE_HEADER) };
        if u32::from(hdr.AceFlags) & INHERIT_ONLY_ACE != 0 || u32::from(hdr.AceType) == ACCESS_DENIED_ACE_TYPE {
            continue;
        }
        // Bedingte Eintraege (z. B. Leserecht am Ordner von Edge) zaehlen, als gelte ihre Bedingung immer.
        if !matches!(u32::from(hdr.AceType), ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE) {
            return false;
        }
        // ACCESS_ALLOWED_ACE und ACCESS_ALLOWED_CALLBACK_ACE: Header (4 Byte), Mask (4 Byte), dann die SID
        // SAFETY: Typ geprueft; Mask folgt dem Header, die SID der Mask.
        let (mask, sid) = unsafe {
            let p = ace.cast::<u8>();
            (std::ptr::read_unaligned(p.add(4).cast::<u32>()), p.add(8) as PSID)
        };
        if mask & write != 0 && !is_trusted_sid(sid) {
            return false;
        }
    }
    true
}

/// Gehoeren beide Dateien demselben Konto? `false` auch, wenn sich ein Besitzer nicht lesen laesst.
pub fn same_owner(a: &str, b: &str) -> bool {
    let owner = |path: &str| {
        let (h, _) = open_no_reparse(path, READ_CONTROL).ok()?;
        let mut owner: PSID = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let null = std::ptr::null_mut();
        // SAFETY: Ausgabezeiger beschreibbar; sd wird mit LocalFree freigegeben, owner zeigt hinein.
        let se = unsafe {
            GetSecurityInfo(
                h.raw(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        (se == 0 && !owner.is_null()).then_some((owner, Local(sd)))
    };
    match (owner(a), owner(b)) {
        // SAFETY: beide SIDs gelten, solange die Beschreiber leben.
        (Some((x, _x)), Some((y, _y))) => unsafe { windows_sys::Win32::Security::EqualSid(x, y) != 0 },
        _ => false,
    }
}

/// `ConfigIsSecure`: Datenordner und config.ini sicher; sonst die Meldung (mit Pfad der config.ini).
pub fn config_is_secure(p: &Paths) -> Result<(), String> {
    if is_secure_object(&p.data_dir) && is_secure_object(&p.cfg) {
        return Ok(());
    }
    Err(cfmt(
        t(
            "Unsichere Dateirechte auf %ls (andere als SYSTEM/Administratoren dürfen schreiben). Bitte Datei prüfen und als Administrator mit «wgas setconfig <Datei>» neu übernehmen; das setzt auch die Rechte neu.",
        ),
        &[Arg::S(&p.cfg)],
    ))
}

/// Besitzer und DACL (geschuetzt) aus `sddl` auf das offene Objekt setzen.
fn apply_sddl_handle(h: &Handle, sddl: &str) -> Result<(), u32> {
    let w = wide(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: w nullterminiert; sd wird freigegeben.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut())
    } == 0
    {
        return Err(last_error());
    }
    let _free = Local(sd);
    let (mut present, mut defaulted) = (0, 0);
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut owner: PSID = std::ptr::null_mut();
    // SAFETY: sd gueltig; Ausgaben beschreibbar.
    let got = unsafe {
        GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) != 0
            && GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted) != 0
    };
    if !got {
        return Err(ERROR_INVALID_PARAMETER);
    }
    // SAFETY: Zeiger zeigen in sd.
    let err = unsafe {
        SetSecurityInfo(
            h.raw(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            owner,
            std::ptr::null_mut(),
            dacl,
            std::ptr::null(),
        )
    };
    if err == 0 { Ok(()) } else { Err(err) }
}

/// `ApplySddl`: Rechte einer vorhandenen Datei/eines Ordners setzen (kein Reparse-Point).
pub fn apply_sddl(path: &str, sddl: &str) -> Result<(), u32> {
    let (h, _) = open_no_reparse(path, READ_CONTROL | WRITE_DAC | WRITE_OWNER)?;
    apply_sddl_handle(&h, sddl)
}

/// Ordner ohne Reparse-Point, der SYSTEM/Administratoren/TrustedInstaller gehoert? Sonst `ERROR_ACCESS_DENIED` bzw. der
/// Fehler beim Oeffnen.
pub fn check_dir_owner(path: &str) -> Result<(), u32> {
    let (h, attrs) = open_no_reparse(path, READ_CONTROL)?;
    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: Ausgaben beschreibbar; sd wird freigegeben.
    let se = unsafe {
        GetSecurityInfo(
            h.raw(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    let _free = Local(sd);
    if se == 0 && attrs & FILE_ATTRIBUTE_DIRECTORY != 0 && is_trusted_sid(owner) {
        Ok(())
    } else {
        Err(ERROR_ACCESS_DENIED)
    }
}

/// `CreateSecureDir`: Ordner mit `sddl` anlegen; ein vorhandener muss ein Ordner ohne Reparse-Point sein und
/// SYSTEM/Administratoren/TrustedInstaller gehoeren (Schutz vor Vorab-Anlage), dann werden die Rechte gesetzt.
pub fn create_secure_dir(path: &str, sddl: &str) -> Result<(), u32> {
    let w_sddl = wide(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: wie apply_sddl_handle.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w_sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(last_error());
    }
    let free_sd = Local(sd);
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let w = wide(path);
    // SAFETY: w nullterminiert, sa gueltig.
    let created = unsafe { CreateDirectoryW(w.as_ptr(), &sa) } != 0;
    let ce = if created { 0 } else { last_error() };
    drop(free_sd);
    if !created && ce != ERROR_ALREADY_EXISTS {
        return Err(ce);
    }
    let (h, attrs) = open_no_reparse(path, READ_CONTROL | WRITE_DAC | WRITE_OWNER)?;
    if attrs & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(ERROR_ACCESS_DENIED);
    }
    if !created {
        let mut owner: PSID = std::ptr::null_mut();
        let mut cur: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: Ausgaben beschreibbar; cur wird freigegeben.
        let se = unsafe {
            GetSecurityInfo(
                h.raw(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut cur,
            )
        };
        let _free = Local(cur);
        if se != 0 || !is_trusted_sid(owner) {
            return Err(ERROR_ACCESS_DENIED);
        }
    }
    apply_sddl_handle(&h, sddl)
}

/// Prozess laeuft mit Administratorrechten (erhoeht).
pub fn is_elevated_admin() -> bool {
    let mut sid = [0u32; 17]; // SECURITY_MAX_SID_SIZE (68 Bytes), 4-Byte-ausgerichtet wie SID
    let mut cb = std::mem::size_of_val(&sid) as u32;
    // SAFETY: sid fasst SECURITY_MAX_SID_SIZE Bytes.
    if unsafe {
        CreateWellKnownSid(WinBuiltinAdministratorsSid, std::ptr::null_mut(), sid.as_mut_ptr().cast(), &mut cb)
    } == 0
    {
        return false;
    }
    let mut member = 0;
    // SAFETY: Token nullptr = eigenes; sid gueltig.
    unsafe { CheckTokenMembership(std::ptr::null_mut(), sid.as_mut_ptr().cast(), &mut member) != 0 && member != 0 }
}

fn sid_to_string(sid: PSID) -> Option<String> {
    let mut s: *mut u16 = std::ptr::null_mut();
    // SAFETY: sid gueltig; s wird freigegeben.
    if unsafe { ConvertSidToStringSidW(sid, &mut s) } == 0 {
        return None;
    }
    let _free = Local(s.cast());
    // SAFETY: nullterminiert.
    Some(unsafe { from_wide_ptr(s) })
}

/// `OwnedByCaller`: gehoert die geoeffnete Datei dem aufrufenden Benutzer (nicht nur einer seiner Gruppen)?
pub fn owned_by_caller(h: &Handle) -> bool {
    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: Ausgaben beschreibbar; sd wird freigegeben.
    let se = unsafe {
        GetSecurityInfo(
            h.raw(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    let _free = Local(sd);
    se == 0 && !owner.is_null() && sid_to_string(owner).is_some_and(|o| Some(o) == current_user_sid())
}

/// SID des eigenen Kontos als Text (S-1-5-21-...).
pub fn current_user_sid() -> Option<String> {
    let mut tok = std::ptr::null_mut();
    // SAFETY: eigenes Prozess-Token zum Lesen oeffnen.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0 {
        return None;
    }
    let tok = Handle::new(tok)?;
    let mut buf = [0u64; 16]; // TOKEN_USER + SID, 8-Byte-ausgerichtet
    let mut len = 0u32;
    // SAFETY: buf fasst 128 Bytes.
    if unsafe { GetTokenInformation(tok.raw(), TokenUser, buf.as_mut_ptr().cast(), 128, &mut len) } == 0 {
        return None;
    }
    // SAFETY: buf enthaelt eine TOKEN_USER.
    let tu = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    sid_to_string(tu.User.Sid)
}

/// `GetServiceSidString`: SID des Dienstkontos `NT SERVICE\WgAutoSwitch` (gibt es nur bei installiertem Dienst
/// bzw. als virtuelles Konto zum Dienstnamen).
pub fn service_sid() -> Option<String> {
    let mut sid = [0u32; 17]; // 68 Bytes, 4-Byte-ausgerichtet
    let mut cb = std::mem::size_of_val(&sid) as u32;
    let mut dom = [0u16; 256];
    let mut cch = dom.len() as u32;
    let mut used: SID_NAME_USE = 0;
    let name = wide(SVC_ACCOUNT);
    // SAFETY: Puffer und Laengen passen zusammen.
    let ok = unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            name.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut cb,
            dom.as_mut_ptr(),
            &mut cch,
            &mut used,
        )
    };
    if ok == 0 {
        let e = last_error();
        drop(name);
        set_last_error(e); // Aufrufer melden diesen Fehler
        return None;
    }
    sid_to_string(sid.as_mut_ptr().cast())
}

/// `SecureDataDir`: Datenordner SYSTEM + Administratoren Vollzugriff, Dienstkonto nur Lesen; config.ini ebenso
/// (falls vorhanden); Tunnelordner (private Schluessel) nur SYSTEM + Administratoren. Wie in 1.10 werden alle drei
/// versucht; Fehler: Code des letzten fehlgeschlagenen Schritts.
pub fn secure_data_dir(p: &Paths, svc_sid: &str) -> Result<(), u32> {
    if svc_sid.is_empty() {
        return Err(windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER);
    }
    let mut result = apply_sddl(&p.data_dir, &admin_sddl(true, Some(svc_sid)));
    if super::files::file_exists(&p.cfg) {
        result = apply_sddl(&p.cfg, &admin_sddl(false, Some(svc_sid))).and(result);
    }
    apply_sddl(&p.tun_dir, SDDL_ADMIN_DIR).and(result)
}
