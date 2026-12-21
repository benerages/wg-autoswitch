//! MSI-Paket eines Updates: Auswahl im Update-Ordner und Aufruf von msiexec.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use crate::store::paths::Paths;
use crate::update::log::UpdateLog;
use windows_sys::Win32::Foundation::{
    ERROR_FILENAME_EXCED_RANGE, ERROR_SUCCESS_REBOOT_INITIATED, ERROR_SUCCESS_REBOOT_REQUIRED, MAX_PATH,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

/// Hoechste Laufzeit von msiexec.
const TIMEOUT_MS: u32 = 15 * 60 * 1000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PackageError {
    /// keines oder mehrere fuer diese Architektur
    Missing,
    NotNewer([u32; 3]),
}

/// Genau ein Paket mit gueltigem Namen fuer `arch`, neuer als `current`: Name und Version.
pub fn choose_package(
    names: impl Iterator<Item = String>,
    arch: &str,
    current: [u32; 3],
) -> Result<(String, [u32; 3]), PackageError> {
    let arch: Vec<u16> = arch.encode_utf16().collect();
    let mut found = names.filter_map(|n| {
        let w: Vec<u16> = n.encode_utf16().collect();
        wgas_core::update::parse_msi_package_name(&w, &arch).map(|v| (n, v))
    });
    let (Some((name, version)), None) = (found.next(), found.next()) else { return Err(PackageError::Missing) };
    if version > current { Ok((name, version)) } else { Err(PackageError::NotNewer(version)) }
}

/// Stille Installation. WGAS_INAPP_UPDATE=1: Das Paket beendet die laufende Oberflaeche nicht und richtet den Dienst mit
/// "install /nolock" ein (diese Admin-Aktion haelt die systemweite Sperre bereits).
pub fn command_line(msiexec: &str, package: &str, log: &str) -> String {
    format!(
        "\"{msiexec}\" /i \"{package}\" /qn /norestart MSIRESTARTMANAGERCONTROL=Disable WGAS_INAPP_UPDATE=1 /l*v \"{log}\""
    )
}

/// Protokoll von msiexec im Datenordner.
pub fn log_path(p: &Paths) -> String {
    format!(r"{}\update-msi.log", p.data_dir)
}

/// Paket installieren; Exitcode von msiexec, `ERROR_TIMEOUT` (laeuft weiter) oder der Fehler beim Start.
pub fn install(p: &Paths, package: &str, ulog: &UpdateLog) -> u32 {
    let mut buf = [0u16; MAX_PATH as usize];
    // SAFETY: buf fasst MAX_PATH Zeichen.
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), MAX_PATH) };
    let dir = usize::try_from(n).ok().filter(|&n| n > 0).and_then(|n| buf.get(..n));
    let msiexec = dir.map(|d| format!(r"{}\msiexec.exe", String::from_utf16_lossy(d)));
    let log = log_path(p);
    let fits = |s: &str| s.encode_utf16().count() < MAX_PATH as usize;
    let code = match msiexec {
        Some(exe) if fits(&exe) && fits(&log) => {
            ulog.line(&format!("msiexec startet (Protokoll {log})"));
            crate::process::run_wait(&exe, &command_line(&exe, package, &log), TIMEOUT_MS, false)
        }
        _ => ERROR_FILENAME_EXCED_RANGE,
    };
    ulog.line(&format!("msiexec beendet: Code {code}"));
    code
}

/// Erfolg, auch wenn Windows einen Neustart moechte.
pub fn succeeded(code: u32) -> bool {
    matches!(code, 0 | ERROR_SUCCESS_REBOOT_REQUIRED | ERROR_SUCCESS_REBOOT_INITIATED)
}
