//! Pipe-Client (`PipeTransact` in src/common.cpp): eine Anfrage, eine Antwort, nur an den laufenden Dienst
//! WgAutoSwitch (Prozess-ID des Pipe-Servers wird geprueft), Identifikationsebene fuer den Server, Zeitlimit 90 s.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use crate::scm::Scm;
use crate::win::{Handle, last_error, wide};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_IO_PENDING, ERROR_PIPE_BUSY, ERROR_SEM_TIMEOUT, ERROR_SERVICE_NOT_ACTIVE, ERROR_TIMEOUT,
    GENERIC_READ, GENERIC_WRITE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::IO::{CancelIo, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    GetNamedPipeServerProcessId, PIPE_READMODE_MESSAGE, SetNamedPipeHandleState, TransactNamedPipe, WaitNamedPipeW,
};
use windows_sys::Win32::System::Services::{
    QueryServiceStatusEx, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_STATUS_PROCESS,
};
use windows_sys::Win32::System::SystemInformation::GetTickCount64;
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

/// Name der Pipe (`kPipeName`).
pub const PIPE_NAME: &str = r"\\.\pipe\WgAutoSwitch";
/// Antwort des Dienstes in Zeichen (`kPipeRspChars`).
pub const RSP_CHARS: usize = 32768;
/// Warten auf Antwort bzw. freie Pipe (`kPipeClientTimeoutMs` = 2 * kSwitchBudgetMs + 10000).
pub const CLIENT_TIMEOUT_MS: u32 = 90_000;

/// `ServiceProcessId`: Prozess-ID des laufenden Dienstes, 0 wenn er nicht laeuft.
pub fn service_process_id() -> u32 {
    let Some(scm) = Scm::open(SC_MANAGER_CONNECT) else { return 0 };
    let Ok(svc) = scm.service(crate::cli::common::SVC_NAME, SERVICE_QUERY_STATUS) else { return 0 };
    // SAFETY: ssp beschreibbar, Groesse passt.
    let mut ssp: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    let mut need = 0u32;
    let size = u32::try_from(std::mem::size_of::<SERVICE_STATUS_PROCESS>()).unwrap_or(0);
    // SAFETY: Puffer ist ssp mit size Bytes.
    let ok = unsafe {
        QueryServiceStatusEx(
            svc.raw(),
            SC_STATUS_PROCESS_INFO,
            (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast(),
            size,
            &mut need,
        )
    } != 0;
    if ok && ssp.dwCurrentState == SERVICE_RUNNING { ssp.dwProcessId } else { 0 }
}

/// Anfrage `req` senden; Antwort hoechstens `rsp_chars - 1` Zeichen. Fehler: Win32-Code wie `PipeTransact`.
pub fn transact(req: &str, rsp_chars: usize) -> Result<String, u32> {
    if rsp_chars == 0 {
        return Err(windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER);
    }
    let pid = service_process_id();
    if pid == 0 {
        return Err(ERROR_SERVICE_NOT_ACTIVE);
    }
    let name = wide(PIPE_NAME);
    // SAFETY: einfacher Systemaufruf.
    let deadline = unsafe { GetTickCount64() }.saturating_add(u64::from(CLIENT_TIMEOUT_MS));
    let mut pipe: Option<Handle> = None;
    for _ in 0..2 {
        // SAFETY: name nullterminiert. SECURITY_IDENTIFICATION: ein fremder Server koennte uns hoechstens
        // identifizieren, nicht imitieren.
        let h = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                std::ptr::null_mut(),
            )
        };
        if let Some(h) = Handle::new(h) {
            pipe = Some(h);
            break;
        }
        let e = last_error();
        // SAFETY: einfacher Systemaufruf.
        let now = unsafe { GetTickCount64() };
        if e != ERROR_PIPE_BUSY || now >= deadline {
            return Err(e);
        }
        let wait = u32::try_from(deadline.saturating_sub(now)).unwrap_or(CLIENT_TIMEOUT_MS);
        // SAFETY: name nullterminiert.
        if unsafe { WaitNamedPipeW(name.as_ptr(), wait) } == 0 {
            let we = last_error();
            return Err(if we == ERROR_SEM_TIMEOUT { ERROR_TIMEOUT } else { we });
        }
    }
    let Some(h) = pipe else { return Err(ERROR_PIPE_BUSY) };

    let mut server = 0u32;
    // SAFETY: gueltiges Handle.
    if unsafe { GetNamedPipeServerProcessId(h.raw(), &mut server) } == 0 || server != pid {
        return Err(ERROR_ACCESS_DENIED); // Pipe gehoert nicht dem Dienst
    }
    let mode = PIPE_READMODE_MESSAGE;
    // SAFETY: mode lesbar.
    unsafe { SetNamedPipeHandleState(h.raw(), &mode, std::ptr::null(), std::ptr::null()) };

    // SAFETY: manuelles Ereignis, unbenannt.
    let Some(ev) = Handle::new(unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) }) else {
        return Err(last_error());
    };
    // SAFETY: OVERLAPPED darf null sein bis auf das Ereignis.
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    ov.hEvent = ev.raw();
    let req_w: Vec<u16> = req.encode_utf16().collect();
    let req_bytes = u32::try_from(req_w.len().saturating_mul(2)).unwrap_or(u32::MAX);
    let mut rsp = vec![0u16; rsp_chars];
    let rsp_bytes = u32::try_from(rsp_chars.saturating_sub(1).saturating_mul(2)).unwrap_or(u32::MAX);
    let mut n = 0u32;
    // SAFETY: Puffer leben bis nach dem Abschluss der Operation (Warten bzw. CancelIo + GetOverlappedResult unten).
    let mut e = if unsafe {
        TransactNamedPipe(
            h.raw(),
            req_w.as_ptr().cast(),
            req_bytes,
            rsp.as_mut_ptr().cast(),
            rsp_bytes,
            &mut n,
            &mut ov,
        )
    } != 0
    {
        0
    } else {
        last_error()
    };
    if e == ERROR_IO_PENDING {
        // SAFETY: gueltiges Ereignis.
        if unsafe { WaitForSingleObject(ev.raw(), CLIENT_TIMEOUT_MS) } == WAIT_OBJECT_0 {
            // SAFETY: Operation abgeschlossen.
            e = if unsafe { GetOverlappedResult(h.raw(), &ov, &mut n, 0) } != 0 { 0 } else { last_error() };
        } else {
            // SAFETY: abbrechen und auf das Ende warten, bevor die Puffer freigegeben werden.
            unsafe {
                CancelIo(h.raw());
                GetOverlappedResult(h.raw(), &ov, &mut n, 1);
            }
            e = ERROR_TIMEOUT;
        }
    }
    if e != 0 {
        return Err(e);
    }
    let chars = usize::try_from(n / 2).unwrap_or(0).min(rsp.len());
    let text = rsp.get(..chars).unwrap_or(&[]);
    // wie resp[n/2] = 0 in C++: ein eingebettetes Nullzeichen beendet den Text
    let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
    Ok(String::from_utf16_lossy(text.get(..end).unwrap_or(&[])))
}
