//! wgas-tunnel.exe - hostet genau einen Tunnel als Windows-Dienst (Konto SYSTEM). Angelegt und gesteuert wird der Dienst
//! von wgas.exe; die Arbeit macht tunnel.dll (WireGuard, embeddable-dll-service) mit dem Treiber aus wireguard.dll.
#![cfg_attr(not(test), deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic))]

#[cfg(windows)]
fn main() {
    std::process::exit(run().map_or_else(|e| i32::try_from(e).unwrap_or(1), |()| 0));
}

#[cfg(not(windows))]
fn main() {}

/// Fehler: Win32-Code (wird zum Exitcode).
#[cfg(windows)]
fn run() -> Result<(), u32> {
    use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, ERROR_SERVICE_SPECIFIC_ERROR, GetLastError};
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
        LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW, SetDefaultDllDirectories, SetDllDirectoryW,
    };
    let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    // SAFETY: ohne Argumente.
    let last = || unsafe { GetLastError() };
    // Vor jedem Nachladen: DLLs nur aus dem eigenen Ordner und System32, nie aus dem Arbeitsordner oder PATH.
    // SAFETY: einfache Systemaufrufe; leerer Text ist nullterminiert.
    unsafe {
        if SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32) == 0
            || SetDllDirectoryW(wide("").as_ptr()) == 0
        {
            return Err(last());
        }
    }
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.into_string())
        .collect::<Result<_, _>>()
        .map_err(|_| ERROR_INVALID_PARAMETER)?;
    let data = std::env::var("ProgramData").map_err(|_| ERROR_INVALID_PARAMETER)?;
    let file = wgas_tunnel::tunnel_file(&args, &format!(r"{data}\WgAutoSwitch")).ok_or(ERROR_INVALID_PARAMETER)?;

    let exe = std::env::current_exe().map_err(|_| last())?;
    let dll = exe.parent().and_then(|d| d.join("tunnel.dll").to_str().map(wide)).ok_or(ERROR_INVALID_PARAMETER)?;
    let flags = LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32;
    // SAFETY: voller Pfad, nullterminiert; die Bibliothek bleibt bis zum Prozessende geladen.
    let lib = unsafe { LoadLibraryExW(dll.as_ptr(), std::ptr::null_mut(), flags) };
    if lib.is_null() {
        return Err(last());
    }
    // SAFETY: lib gueltig, Name nullterminiert.
    let Some(entry) = (unsafe { GetProcAddress(lib, c"WireGuardTunnelService".as_ptr().cast()) }) else {
        return Err(last());
    };
    /// `BOOL _cdecl WireGuardTunnelService(LPCWSTR conf_file)`; Go gibt ein Byte (bool) zurueck.
    type TunnelService = unsafe extern "C" fn(*const u16) -> u8;
    // SAFETY: Signatur laut embeddable-dll-service/main.go.
    let entry: TunnelService = unsafe { std::mem::transmute(entry) };
    // Kehrt erst zurueck, wenn der Dienst angehalten ist. Den Zustand meldet tunnel.dll dem Dienst-Manager selbst.
    // SAFETY: Pfad nullterminiert und bis zum Ende gueltig.
    if unsafe { entry(wide(&file).as_ptr()) } != 0 { Ok(()) } else { Err(ERROR_SERVICE_SPECIFIC_ERROR) }
}
