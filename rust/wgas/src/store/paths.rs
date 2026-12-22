//! Feste Pfade wie `InitPaths` in src/common.cpp: Programme unter `%ProgramFiles%\WgAutoSwitch`, Daten unter
//! `%ProgramData%\WgAutoSwitch`, WireGuard unter `%ProgramFiles%\WireGuard`.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

/// Pfade (wie `g_paths`). Jeder Pfad ist kuerzer als `MAX_PATH`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    pub prog_dir: String,
    pub exe: String,
    pub gui_exe: String,
    pub data_dir: String,
    pub cfg: String,
    pub tun_dir: String,
    pub wg_exe: String,
}

const MAX_PATH: usize = 260;

impl Paths {
    /// `None`, wenn `ProgramFiles`/`ProgramData` fehlen oder ein Pfad nicht in `MAX_PATH` passt (wie `FormatExact`).
    pub fn init() -> Option<Paths> {
        let pf = expand("%ProgramFiles%")?;
        let pd = expand("%ProgramData%")?;
        Self::from_dirs(&pf, &pd)
    }

    /// Pfade aus den beiden Ordnern (fuer Tests ohne Umgebung).
    pub fn from_dirs(pf: &str, pd: &str) -> Option<Paths> {
        let fit = |s: String| (s.encode_utf16().count() < MAX_PATH).then_some(s);
        Some(Paths {
            prog_dir: fit(format!(r"{pf}\WgAutoSwitch"))?,
            exe: fit(format!(r"{pf}\WgAutoSwitch\wgas.exe"))?,
            gui_exe: fit(format!(r"{pf}\WgAutoSwitch\wgas-gui.exe"))?,
            data_dir: fit(format!(r"{pd}\WgAutoSwitch"))?,
            cfg: fit(format!(r"{pd}\WgAutoSwitch\config.ini"))?,
            tun_dir: fit(format!(r"{pd}\WgAutoSwitch\tunnels"))?,
            wg_exe: fit(format!(r"{pf}\WireGuard\wireguard.exe"))?,
        })
    }
}

/// `ExpandEnvironmentStringsW`; `None` bei unbekannter Variable (Ergebnis beginnt mit '%') oder ueber `MAX_PATH`.
#[cfg(windows)]
fn expand(var: &str) -> Option<String> {
    use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
    let src: Vec<u16> = var.encode_utf16().chain(Some(0)).collect();
    let mut buf = [0u16; MAX_PATH];
    // SAFETY: src nullterminiert, buf fasst MAX_PATH Einheiten.
    let n = unsafe { ExpandEnvironmentStringsW(src.as_ptr(), buf.as_mut_ptr(), MAX_PATH as u32) };
    let n = usize::try_from(n).ok().filter(|&n| n > 0 && n <= MAX_PATH)?;
    let s = String::from_utf16(buf.get(..n.saturating_sub(1))?).ok()?;
    (!s.starts_with('%')).then_some(s)
}

#[cfg(not(windows))]
fn expand(var: &str) -> Option<String> {
    std::env::var(var.trim_matches('%')).ok()
}
