//! Dateien lesen und sicher loeschen (wie `ReadSmallFile`, `WipeFile` in src/common.cpp).
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use crate::win::{Handle, last_error, set_last_error, wide};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_DATA, ERROR_PATH_NOT_FOUND, ERROR_READ_FAULT,
    ERROR_WRITE_FAULT, GENERIC_READ, GENERIC_WRITE,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, DeleteFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_BASIC_INFO, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FileBasicInfo, FlushFileBuffers,
    GetFileInformationByHandle, GetFileInformationByHandleEx, GetFileSizeEx, OPEN_EXISTING, ReadFile, WriteFile,
};

/// Ganze, kleine Datei lesen: nicht leer, hoechstens `max` Bytes, kein Ordner. `strict`: auch kein Reparse-Point
/// und genau ein Name (kein Hardlink). Fehler: Win32-Code (`ERROR_ACCESS_DENIED`, `ERROR_INVALID_DATA`, ...).
pub fn read_small_file(path: &str, max: usize, strict: bool) -> Result<Vec<u8>, u32> {
    let w = wide(path);
    // SAFETY: w nullterminiert.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ,
            std::ptr::null(),
            OPEN_EXISTING,
            if strict { FILE_FLAG_OPEN_REPARSE_POINT } else { 0 },
            std::ptr::null_mut(),
        )
    };
    let h = Handle::new(h).ok_or_else(last_error)?;
    let mut fi: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: fi beschreibbar.
    if unsafe { GetFileInformationByHandle(h.raw(), &mut fi) } == 0 {
        return Err(last_error());
    }
    if fi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0
        || (strict && (fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 || fi.nNumberOfLinks != 1))
    {
        return Err(ERROR_ACCESS_DENIED);
    }
    let size = fi.nFileSizeLow as usize;
    if fi.nFileSizeHigh != 0 || size == 0 || size > max {
        return Err(ERROR_INVALID_DATA);
    }
    let mut buf = vec![0u8; size];
    let mut got = 0u32;
    // SAFETY: buf fasst size Bytes.
    if unsafe { ReadFile(h.raw(), buf.as_mut_ptr(), fi.nFileSizeLow, &mut got, std::ptr::null_mut()) } == 0 {
        let e = last_error();
        crate::win::secure_zero(&mut buf);
        return Err(e);
    }
    if got != fi.nFileSizeLow {
        crate::win::secure_zero(&mut buf);
        return Err(ERROR_READ_FAULT);
    }
    Ok(buf)
}

/// Datei mit Nullen ueberschreiben (bis 1 MB, kein Reparse-Point) und loeschen. `true` auch, wenn sie fehlt.
pub fn wipe_file(path: &str) -> bool {
    let w = wide(path);
    // SAFETY: w nullterminiert.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            GENERIC_WRITE,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if let Some(h) = Handle::new(h) {
        let mut bi: FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
        // SAFETY: bi passt zur Klasse FileBasicInfo.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                h.raw(),
                FileBasicInfo,
                (&mut bi as *mut FILE_BASIC_INFO).cast(),
                std::mem::size_of::<FILE_BASIC_INFO>() as u32,
            )
        } != 0;
        let mut size = 0i64;
        // SAFETY: size beschreibbar.
        if ok
            && bi.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
            && unsafe { GetFileSizeEx(h.raw(), &mut size) } != 0
            && size > 0
            && size < 1024 * 1024
        {
            let zero = [0u8; 4096];
            let mut left = size;
            while left > 0 {
                let chunk = left.min(4096) as u32;
                let mut written = 0u32;
                // SAFETY: zero fasst 4096 Bytes >= chunk.
                if unsafe { WriteFile(h.raw(), zero.as_ptr(), chunk, &mut written, std::ptr::null_mut()) } == 0
                    || written != chunk
                {
                    break;
                }
                left = left.saturating_sub(i64::from(chunk));
            }
            // SAFETY: gueltiges Handle.
            unsafe { FlushFileBuffers(h.raw()) };
        }
    }
    // SAFETY: w nullterminiert.
    if unsafe { DeleteFileW(w.as_ptr()) } != 0 {
        return true;
    }
    let e = last_error();
    drop(w);
    set_last_error(e); // Aufrufer melden diesen Fehler
    matches!(e, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)
}

/// `FileExists`: vorhandene Datei (kein Ordner).
pub fn file_exists(path: &str) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, GetFileAttributesW, INVALID_FILE_ATTRIBUTES,
    };
    let w = wide(path);
    // SAFETY: w nullterminiert.
    let a = unsafe { GetFileAttributesW(w.as_ptr()) };
    a != INVALID_FILE_ATTRIBUTES && a & FILE_ATTRIBUTE_DIRECTORY == 0
}

/// `IsReparsePoint`.
pub fn is_reparse_point(path: &str) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{GetFileAttributesW, INVALID_FILE_ATTRIBUTES};
    let w = wide(path);
    // SAFETY: w nullterminiert.
    let a = unsafe { GetFileAttributesW(w.as_ptr()) };
    a != INVALID_FILE_ATTRIBUTES && a & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// Datei neu anlegen (CREATE_NEW, exklusiv); ohne `sa` gelten die Rechte des Ordners.
pub fn create_new(path: &str, sa: Option<&SECURITY_ATTRIBUTES>) -> Result<Handle, u32> {
    use windows_sys::Win32::Storage::FileSystem::{CREATE_NEW, FILE_ATTRIBUTE_NORMAL};
    let w = wide(path);
    let sa = sa.map_or(std::ptr::null(), std::ptr::from_ref);
    // SAFETY: w nullterminiert, sa null oder gueltig.
    let h = unsafe {
        CreateFileW(w.as_ptr(), GENERIC_WRITE, 0, sa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, std::ptr::null_mut())
    };
    Handle::new(h).ok_or_else(last_error)
}

/// Alles schreiben und auf die Platte bringen.
pub fn write_flush(h: &Handle, data: &[u8]) -> Result<(), u32> {
    let len = u32::try_from(data.len()).map_err(|_| ERROR_WRITE_FAULT)?;
    let mut written = 0u32;
    // SAFETY: data gueltig fuer len Bytes.
    if unsafe { WriteFile(h.raw(), data.as_ptr(), len, &mut written, std::ptr::null_mut()) } == 0 {
        return Err(last_error());
    }
    if written != len {
        return Err(ERROR_WRITE_FAULT);
    }
    // SAFETY: gueltiges Handle.
    if unsafe { FlushFileBuffers(h.raw()) } == 0 { Err(last_error()) } else { Ok(()) }
}

/// `WriteNewSecureFile`: Datei neu anlegen (CREATE_NEW, Rechte aus `sddl` ab dem ersten Byte), vollstaendig
/// schreiben und auf die Platte bringen; bei einem Fehler wird sie wieder geloescht.
pub fn write_new_secure_file(path: &str, data: &[u8], sddl: &str) -> Result<(), u32> {
    use crate::win::Local;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::PSECURITY_DESCRIPTOR;
    let sddl_w = wide(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: sddl_w nullterminiert; sd wird freigegeben.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(last_error());
    }
    let _sd = Local(sd);
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let h = create_new(path, Some(&sa))?;
    let r = write_flush(&h, data);
    drop(h);
    if r.is_err() {
        let w = wide(path);
        // SAFETY: w nullterminiert.
        unsafe { DeleteFileW(w.as_ptr()) };
    }
    r
}
