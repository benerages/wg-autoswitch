//! Aufruf von wgas-tunnel.exe pruefen: Das Programm laeuft als Dienst unter SYSTEM und nimmt nur die verschluesselten
//! Tunneldateien von WG-AutoSwitch an.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

/// Endung der verschluesselten Tunneldateien.
const SUFFIX: &str = ".conf.dpapi";

/// Argumente ohne Programmname. Erlaubt ist genau `/service <data_dir>\tunnels\<Name>.conf.dpapi`; Ergebnis: die Datei.
/// `data_dir`: Datenordner von WG-AutoSwitch (%ProgramData%\WgAutoSwitch).
pub fn tunnel_file(args: &[String], data_dir: &str) -> Option<String> {
    let [verb, file] = args else { return None };
    if verb != "/service" || data_dir.is_empty() {
        return None;
    }
    let dir = format!(r"{data_dir}\tunnels\");
    let (head, name) = file.split_at_checked(dir.len())?;
    let (stem, suffix) = name.split_at_checked(name.len().checked_sub(SUFFIX.len())?)?;
    // Ein gueltiger Tunnelname enthaelt weder Trennzeichen noch ":" - Unterordner, ".." und Datenstroeme fallen weg.
    // WChar ist unter Windows u16, sonst u32
    #[allow(clippy::useless_conversion)]
    let units: Vec<wgas_core::WChar> = stem.encode_utf16().map(wgas_core::WChar::from).collect();
    let ok = !stem.contains('\0')
        && head.eq_ignore_ascii_case(&dir)
        && suffix == SUFFIX
        && wgas_core::validate::is_valid_tunnel_name(&units);
    ok.then(|| file.clone())
}
