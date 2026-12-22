//! wgas-tunnel.exe - hostet genau einen Tunnel als Windows-Dienst (Konto SYSTEM). Angelegt und gesteuert wird der Dienst
//! von wgas.exe; die Arbeit macht tunnel.dll (WireGuard, embeddable-dll-service) mit dem Treiber aus wireguard.dll.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

#[cfg(windows)]
fn main() {
    std::process::exit(run().map_or_else(|e| i32::try_from(e).unwrap_or(1), |()| 0));
}

#[cfg(not(windows))]
fn main() {}

/// Fehler: Win32-Code (wird zum Exitcode).
#[cfg(windows)]
fn run() -> Result<(), u32> {
    use wgas::store::{acl::is_secure_object, paths::Paths};
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_GEN_FAILURE, ERROR_INVALID_PARAMETER, ERROR_SERVICE_SPECIFIC_ERROR, GetLastError,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
        SetDefaultDllDirectories, SetDllDirectoryW,
    };
    let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    // nie 0: ein Fehler darf nicht als Erfolg enden
    let last = || match unsafe { GetLastError() } {
        0 => ERROR_GEN_FAILURE,
        e => e,
    };
    // Vor jedem Nachladen: ohne eigene Angabe nur aus System32, nie aus Arbeitsordner oder PATH. tunnel.dll laden wir mit
    // vollem Pfad, tunnel.dll holt wireguard.dll ausdruecklich aus dem Programmordner.
    let empty = wide("");
    // SAFETY: einfache Systemaufrufe; leerer Text ist nullterminiert.
    unsafe {
        if SetDllDirectoryW(empty.as_ptr()) == 0 || SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) == 0 {
            return Err(last());
        }
    }
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.into_string())
        .collect::<Result<_, _>>()
        .map_err(|_| ERROR_INVALID_PARAMETER)?;
    let paths = Paths::init().ok_or(ERROR_INVALID_PARAMETER)?;
    let file = wgas_tunnel::tunnel_file(&args, &paths.data_dir).ok_or(ERROR_INVALID_PARAMETER)?;
    // tunnel.dll liest hier als SYSTEM und legt ihr Protokoll (log.bin) an, ohne den Ordner zu pruefen: keine Umleitung,
    // Besitzer und Schreibrechte nur SYSTEM/Administratoren.
    if ![&paths.data_dir, &paths.tun_dir, &file].into_iter().all(|p| is_secure_object(p)) {
        return Err(ERROR_ACCESS_DENIED);
    }

    let exe = std::env::current_exe().map_err(|_| ERROR_GEN_FAILURE)?;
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
