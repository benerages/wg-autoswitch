//! Programme starten und auf sie warten (`RunProcessWait` in src/common.cpp).
#![cfg(windows)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use crate::win::{Handle, last_error, wide};
use windows_sys::Win32::Foundation::{ERROR_TIMEOUT, MAX_PATH, WAIT_OBJECT_0};
use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateProcessW, GetExitCodeProcess, PROCESS_INFORMATION, STARTF_USESHOWWINDOW, STARTUPINFOW,
    TerminateProcess, WaitForSingleObject,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

/// Voller Pfad des laufenden Programms (`GetModuleFileNameW`, hoechstens MAX_PATH wie in 1.10).
pub fn own_path() -> Result<String, u32> {
    let mut buf = [0u16; MAX_PATH as usize];
    // SAFETY: buf fasst MAX_PATH Zeichen.
    let n = unsafe { GetModuleFileNameW(std::ptr::null_mut(), buf.as_mut_ptr(), MAX_PATH) };
    match usize::try_from(n).ok().and_then(|n| buf.get(..n)) {
        Some(s) if n != 0 && n < MAX_PATH => Ok(String::from_utf16_lossy(s)),
        _ => Err(last_error()),
    }
}

/// Startet `exe` mit der Befehlszeile `cmd` (ohne Fenster) und wartet hoechstens `timeout_ms`. Ergebnis: Exitcode
/// des Programms, `ERROR_TIMEOUT` oder der Fehler beim Start. `terminate`: bei Zeitueberschreitung beenden.
pub fn run_wait(exe: &str, cmd: &str, timeout_ms: u32, terminate: bool) -> u32 {
    let exe_w = wide(exe);
    let mut cmd_w = wide(cmd);
    // SAFETY: Struktur ohne Pflichtzeiger.
    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = u32::try_from(std::mem::size_of::<STARTUPINFOW>()).unwrap_or(0);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = u16::try_from(SW_HIDE).unwrap_or(0);
    // SAFETY: wie oben.
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: Texte nullterminiert, cmd_w beschreibbar.
    let ok = unsafe {
        CreateProcessW(
            exe_w.as_ptr(),
            cmd_w.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_NO_WINDOW,
            std::ptr::null(),
            std::ptr::null(),
            &si,
            &mut pi,
        )
    } != 0;
    if !ok {
        return last_error();
    }
    let _thread = Handle::new(pi.hThread);
    let process = Handle::new(pi.hProcess);
    let Some(p) = process else { return ERROR_TIMEOUT };
    let mut code = ERROR_TIMEOUT;
    // SAFETY: gueltiges Prozess-Handle.
    if unsafe { WaitForSingleObject(p.raw(), timeout_ms) } == WAIT_OBJECT_0 {
        // SAFETY: wie oben.
        if unsafe { GetExitCodeProcess(p.raw(), &mut code) } == 0 {
            code = last_error();
        }
    } else if terminate {
        // SAFETY: wie oben.
        unsafe {
            TerminateProcess(p.raw(), 1);
            WaitForSingleObject(p.raw(), 5000);
        }
    }
    code
}
