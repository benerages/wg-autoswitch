//! `wgas update <ordner>` (`CmdUpdate` in src/wgas.cpp): ein von der Oberflaeche heruntergeladenes Update installieren.
//!
//! Sicherheit: laeuft nur als installierte wgas.exe (Admin-geschuetzter Ordner). SHA256SUMS.txt, die Signatur und das
//! MSI-Paket werden zuerst in einen nur fuer Admins/SYSTEM beschreibbaren Ordner kopiert und DORT geprueft: Signatur
//! mit dem eingebauten Release-Schluessel, Pruefsumme des Pakets, Paketname mit dieser Architektur und neuerer Version.
#![cfg(windows)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

pub mod log;
pub mod msi;

use crate::cfmt::{Arg, cfmt};
use crate::cli::Ctx;
use crate::cli::common::{SVC_NAME, print_error};
use crate::cli::out::{err, out};
use crate::crypto::cng::{sha256_file, verify_ecdsa_p256};
use crate::i18n::t;
use crate::scm::{self, SVC_WAIT_MS, Scm};
use crate::store::acl::{SDDL_ADMIN_DIR, admin_sddl, create_secure_dir, service_sid};
use crate::store::files::{file_exists, read_small_file};
use crate::store::paths::Paths;
use crate::win::{last_error, wide};
use log::UpdateLog;
use msi::PackageError;
use wgas_core::update::parse_sha256sums;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILENAME_EXCED_RANGE, ERROR_LOCK_VIOLATION, ERROR_SERVICE_NOT_ACTIVE,
    ERROR_SERVICE_SPECIFIC_ERROR, ERROR_SHARING_VIOLATION, ERROR_TIMEOUT, MAX_PATH,
};
use windows_sys::Win32::Storage::FileSystem::{
    CopyFileW, DeleteFileW, MOVEFILE_DELAY_UNTIL_REBOOT, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    MoveFileExW, RemoveDirectoryW,
};
use windows_sys::Win32::System::Services::{
    SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING, SERVICE_STOP,
};
use windows_sys::Win32::System::SystemInformation::{GetTickCount, IMAGE_FILE_MACHINE_ARM64};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, IsWow64Process2, Sleep};

include!(concat!(env!("OUT_DIR"), "/keys_gen.rs"));

const SUMS_NAME: &str = "SHA256SUMS.txt";
const SIG_NAME: &str = "SHA256SUMS.txt.sig";
/// Groessengrenzen beim Lesen (`kMaxSumsBytes`)
const MAX_SUMS_BYTES: usize = 64 * 1024;
const MAX_SIG_BYTES: usize = 1024;

/// `NativeArch`: Architektur des Rechners (nicht des Programms, das unter Emulation laufen kann).
fn native_arch() -> &'static str {
    let (mut process, mut native) = (0u16, 0u16);
    // SAFETY: Ausgaben beschreibbar, Pseudo-Handle des eigenen Prozesses.
    let ok = unsafe { IsWow64Process2(GetCurrentProcess(), &mut process, &mut native) } != 0;
    if (ok && native == IMAGE_FILE_MACHINE_ARM64) || cfg!(target_arch = "aarch64") { "arm64" } else { "x64" }
}

fn fits_path(s: &str) -> bool {
    s.encode_utf16().count() < MAX_PATH as usize
}

fn delete_file(path: &str) -> Result<(), u32> {
    let w = wide(path);
    // SAFETY: w nullterminiert.
    if unsafe { DeleteFileW(w.as_ptr()) } != 0 { Ok(()) } else { Err(last_error()) }
}

/// Signatur der Liste `sums` mit einem der `keys`, dann die Pruefsumme von `pkg` gegen ihre Zeile fuer `name`. Fehler:
/// erwartete und tatsaechliche Pruefsumme (leer, soweit nicht ermittelt).
pub fn verify_files(sums: &str, sig: &str, pkg: &str, name: &str, keys: &[[u8; 64]]) -> Result<(), (String, String)> {
    let nothing = || (String::new(), String::new());
    let list = read_small_file(sums, MAX_SUMS_BYTES, true).map_err(|_| nothing())?;
    let signature = read_small_file(sig, MAX_SIG_BYTES, true).map_err(|_| nothing())?;
    if !keys.iter().any(|k| verify_ecdsa_p256(k, &list, &signature)) {
        return Err(nothing());
    }
    let name: Vec<u16> = name.encode_utf16().collect();
    let want = parse_sha256sums(&list, &name).ok_or_else(nothing)?;
    let want = String::from_utf8_lossy(&want).into_owned();
    let actual = sha256_file(pkg).unwrap_or_default();
    // actual hat bei Erfolg immer 64 Zeichen; leer (nicht lesbar) passt nie zu want
    if actual.eq_ignore_ascii_case(&want) { Ok(()) } else { Err((want, actual)) }
}

// ------------------------------------------------------------------ Geschuetzter Arbeitsordner

/// Kopien im geschuetzten Ordner; werden beim Verlassen geloescht, ausser nach `keep`.
struct Staging {
    dir: String,
    files: [String; 3],
    keep: bool,
}

impl Drop for Staging {
    fn drop(&mut self) {
        if self.keep {
            return;
        }
        for f in &self.files {
            let _ = delete_file(f);
        }
        let w = wide(&self.dir);
        // SAFETY: w nullterminiert.
        unsafe { RemoveDirectoryW(w.as_ptr()) };
    }
}

impl Staging {
    /// Kopiert Liste, Signatur und Paket aus `src`. `Err`: Name der fehlenden Datei.
    fn copy_from(&self, src: &str, names: [&str; 3], ulog: &UpdateLog) -> Result<(), String> {
        for f in &self.files {
            let _ = delete_file(f);
        }
        for (name, to) in names.iter().zip(&self.files) {
            let from = format!(r"{src}\{name}");
            let (f, t) = (wide(&from), wide(to));
            // SAFETY: Pfade nullterminiert.
            let copied = fits_path(&from) && unsafe { CopyFileW(f.as_ptr(), t.as_ptr(), 0) } != 0;
            if !copied {
                let e = if fits_path(&from) { last_error() } else { ERROR_FILENAME_EXCED_RANGE };
                ulog.line(&format!("Kopieren in den Update-Ordner fehlgeschlagen: {name} (Fehler {e})"));
                return Err(name.to_string());
            }
        }
        Ok(())
    }
}

// ------------------------------------------------------------------ Programmdateien

/// `MoveFileWithRetry`: Virenscanner, Suchindex oder Defender halten eine eben benutzte Programmdatei manchmal fuer
/// einen Moment ohne Freigabe zum Umbenennen offen (Fehler 5/32/33).
fn move_with_retry(from: &str, to: &str) -> u32 {
    let (f, t) = (wide(from), wide(to));
    let mut attempt = 1;
    loop {
        // SAFETY: Pfade nullterminiert.
        if unsafe { MoveFileExW(f.as_ptr(), t.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) } != 0 {
            return 0;
        }
        let e = last_error();
        let transient = matches!(e, ERROR_SHARING_VIOLATION | ERROR_ACCESS_DENIED | ERROR_LOCK_VIOLATION);
        if !transient || attempt >= 10 {
            return e;
        }
        attempt = i32::saturating_add(attempt, 1);
        // SAFETY: einfacher Systemaufruf.
        unsafe { Sleep(300) };
    }
}

fn word(e: u32) -> &'static str {
    if e == 0 { "ok" } else { "FEHLGESCHLAGEN" }
}

/// Laufende Programme (dieser Prozess, die Oberflaeche) lassen sich nicht ueberschreiben, aber umbenennen: alt ->
/// *.old. msiexec legt die neuen Dateien dann an den freien Originalnamen ab, ohne einen Neustart zu verlangen.
pub struct Swap {
    dir: String,
    /// umbenannt: (Name, voller Pfad, Pfad der alten Fassung)
    moved: Vec<(&'static str, String, String)>,
}

impl Swap {
    pub fn new(dir: &str) -> Swap {
        Swap { dir: dir.to_string(), moved: Vec::new() }
    }

    /// Beide Programme umbenennen; beim ersten Fehler aufhoeren (dann `restore` aufrufen).
    pub fn move_aside(&mut self, ulog: &UpdateLog) -> Result<(), u32> {
        for name in ["wgas.exe", "wgas-gui.exe"] {
            let target = format!(r"{}\{name}", self.dir);
            let mut old = format!("{target}.old");
            if file_exists(&old)
                && let Err(e) = delete_file(&old)
            {
                ulog.line(&format!("Alte Datei {old} noch in Gebrauch (Fehler {e}): anderer Name"));
                // SAFETY: ohne Argumente.
                old = format!("{target}.{}.old", unsafe { GetTickCount() });
            }
            if !fits_path(&old) {
                return Err(ERROR_FILENAME_EXCED_RANGE);
            }
            if !file_exists(&target) {
                continue;
            }
            let e = move_with_retry(&target, &old);
            ulog.line(&format!("Umbenennen {target} -> {old}: {} (Fehler {e})", word(e)));
            if e != 0 {
                return Err(e);
            }
            self.moved.push((name, target, old));
        }
        Ok(())
    }

    /// Alte Fassungen zurueck an ihren Platz (ersetzt schon abgelegte neue); `false`, wenn eine liegen bleibt.
    pub fn restore(&mut self, ulog: &UpdateLog) -> bool {
        self.moved.retain(|(name, target, old)| {
            let e = move_with_retry(old, target);
            ulog.line(&format!("Zurueck {name}: {} (Fehler {e})", word(e)));
            e != 0
        });
        self.moved.is_empty()
    }

    /// Nach Erfolg: die alten Fassungen laufen noch und verschwinden beim Neustart.
    fn delete_at_reboot(&self) {
        for (_, _, old) in &self.moved {
            let w = wide(old);
            // SAFETY: w nullterminiert; kein Ziel = beim Neustart loeschen.
            unsafe { MoveFileExW(w.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
        }
    }
}

// ------------------------------------------------------------------ Dienst

/// `RestartServiceAfterUpdate`: nach einem Abbruch den Dienst wieder starten. Hat er einen Stopp angenommen
/// (`stop_accepted`), zuerst wirklich STOPPED abwarten - ein angenommener Stopp kann noch RUNNING melden, und ein Start
/// davor waere ein Scheinerfolg (der Dienst hielte danach trotzdem an).
fn restart_service(svc: Option<&Scm>, ulog: &UpdateLog, stop_accepted: bool) -> bool {
    let Some(svc) = svc else { return true };
    if stop_accepted && let Err(e) = scm::wait_stopped(svc, 30_000) {
        ulog.line(&format!(
            "Dienst wieder starten: FEHLGESCHLAGEN - der Stopp endete nicht innerhalb von 30 s (Fehler {e})"
        ));
        return false;
    }
    let mut state = 0;
    let result = scm::start_service(svc).and_then(|()| {
        let mut waited = 0u32;
        loop {
            let ss = scm::service_status(svc).ok_or_else(last_error)?;
            state = ss.dwCurrentState;
            match state {
                SERVICE_RUNNING => return Ok(()),
                SERVICE_START_PENDING if waited >= SVC_WAIT_MS => return Err(ERROR_TIMEOUT),
                SERVICE_START_PENDING => {}
                _ => {
                    return Err(match ss.dwWin32ExitCode {
                        ERROR_SERVICE_SPECIFIC_ERROR => ss.dwServiceSpecificExitCode,
                        0 => ERROR_SERVICE_NOT_ACTIVE,
                        e => e,
                    });
                }
            }
            // SAFETY: einfacher Systemaufruf.
            unsafe { Sleep(100) };
            waited = waited.saturating_add(100);
        }
    });
    let e = result.err().unwrap_or(0);
    // Exitcode 0 des Dienstes trotz Fehler gibt es nicht: result ist dann ERROR_SERVICE_NOT_ACTIVE
    ulog.line(&format!("Dienst wieder starten: {} (Fehler {e}, Zustand {state})", word(e)));
    result.is_ok()
}

fn ja_nein(b: bool) -> &'static str {
    if b { "ja" } else { "nein" }
}

// ------------------------------------------------------------------ Ablauf

fn version_args(v: [u32; 3]) -> [Arg<'static>; 3] {
    v.map(|n| Arg::U(n.into()))
}

/// Paket im Quellordner waehlen; `None` = Meldung ist ausgegeben.
fn find_package(src: &str) -> Option<(String, [u32; 3])> {
    let arch = native_arch();
    let files = std::fs::read_dir(src).into_iter().flatten().flatten();
    let names =
        files.filter(|e| e.metadata().is_ok_and(|m| !m.is_dir())).filter_map(|e| e.file_name().into_string().ok());
    let version: Vec<u16> = crate::VERSION.encode_utf16().collect();
    let current = wgas_core::validate::parse_version(&version).unwrap_or([u32::MAX; 3]);
    match msi::choose_package(names, arch, current) {
        Ok(p) => Some(p),
        Err(PackageError::Missing) => {
            err(&cfmt(
                t("Fehler: Im Update-Ordner fehlt das Installationspaket für diese Architektur (%ls).\n"),
                &[Arg::S(arch)],
            ));
            None
        }
        Err(PackageError::NotNewer(v)) => {
            let [a, b, c] = version_args(v);
            err(&cfmt(
                t("Fehler: Update-Version %u.%u.%u ist nicht neuer als %ls.\n"),
                &[a, b, c, Arg::S(crate::VERSION)],
            ));
            None
        }
    }
}

/// Geschuetzten Arbeitsordner anlegen; `None` = Meldung ist ausgegeben.
fn prepare_staging(p: &Paths, package: &str) -> Option<Staging> {
    let dir = format!(r"{}\update", p.data_dir);
    let files = [SUMS_NAME, SIG_NAME, package].map(|n| format!(r"{dir}\{n}"));
    if !files.iter().all(|f| fits_path(f)) {
        print_error(t("Update-Ordner"), ERROR_FILENAME_EXCED_RANGE);
        return None;
    }
    let sid = service_sid();
    if let Err(e) = create_secure_dir(&p.data_dir, &admin_sddl(true, sid.as_deref()))
        .and_then(|()| create_secure_dir(&dir, SDDL_ADMIN_DIR))
    {
        print_error(t("Dateirechte setzen"), e);
        return None;
    }
    Some(Staging { dir, files, keep: false })
}

pub fn run(ctx: &Ctx, src: &str) -> i32 {
    let p = &ctx.paths;
    if !crate::process::own_path().is_ok_and(|own| own.eq_ignore_ascii_case(&p.exe)) {
        err(&cfmt(t("Update nur über die installierte wgas.exe möglich (%ls).\n"), &[Arg::S(&p.exe)]));
        return 1;
    }
    let Some((package, version)) = find_package(src) else { return 1 };
    let Some(mut staging) = prepare_staging(p, &package) else { return 1 };
    let ulog = UpdateLog::open(&format!(r"{}\update.log", p.data_dir));
    let [a, b, c] = version;
    ulog.line(&format!("Update {} -> {a}.{b}.{c} ({}), Paket {package}, Quelle {src}", crate::VERSION, native_arch()));
    if let Err(name) = staging.copy_from(src, [SUMS_NAME, SIG_NAME, &package], &ulog) {
        err(&cfmt(t("Fehler: %ls fehlt im Update-Paket.\n"), &[Arg::S(&name)]));
        return 1;
    }
    // Pruefung im geschuetzten Ordner: Signatur der Pruefsummen, dann Pruefsumme des Pakets.
    let [sums, sig, pkg] = &staging.files;
    if let Err((want, actual)) = verify_files(sums, sig, pkg, &package, &RELEASE_KEYS) {
        ulog.line(&format!("Pruefung fehlgeschlagen (Signatur/Pruefsumme): erwartet {want}, ist {actual}"));
        err(t("Fehler: Das Update-Paket ist nicht gültig signiert oder beschädigt.\n"));
        return 1;
    }
    ulog.line("Signatur und Pruefsumme ok");

    let Some(svc) = stop_service(&ulog) else { return 1 };
    let mut swap = Swap::new(&p.prog_dir);
    if let Err(e) = swap.move_aside(&ulog) {
        ulog.line(&format!("Dateien konnten nicht ersetzt werden (Fehler {e})"));
        if roll_back(&mut swap, svc.as_ref(), &ulog) {
            err(&cfmt(
                t("Fehler: Dateien konnten nicht ersetzt werden (Fehler %lu); alte Version wiederhergestellt.\n"),
                &[Arg::U(e.into())],
            ));
        } else {
            err(&cfmt(
                t(
                    "Fehler: Dateien konnten nicht ersetzt werden (Fehler %lu), und die alte Version liess sich nicht vollständig wiederherstellen. Bitte «wgas install» aus %ls als Administrator ausführen.\n",
                ),
                &[Arg::U(e.into()), Arg::S(&p.prog_dir)],
            ));
        }
        return 1;
    }

    let code = msi::install(p, pkg, &ulog);
    let msi_log = msi::log_path(p);
    if code == ERROR_TIMEOUT {
        // msiexec laeuft noch: nichts zurueckdrehen und nichts loeschen, sonst arbeiten beide gegeneinander.
        staging.keep = true;
        err(&cfmt(
            t(
                "Fehler: Die Installation des Updates dauert ungewöhnlich lange. Bitte später den Zustand prüfen (Protokoll: %ls).\n",
            ),
            &[Arg::S(&msi_log)],
        ));
        return 1;
    }
    if !msi::succeeded(code) || !file_exists(&p.exe) || !file_exists(&p.gui_exe) {
        err(&cfmt(
            t("Fehler: Die Installation des Updates ist fehlgeschlagen (msiexec-Fehler %lu). Protokoll: %ls\n"),
            &[Arg::U(code.into()), Arg::S(&msi_log)],
        ));
        if roll_back(&mut swap, svc.as_ref(), &ulog) {
            err(t("Alte Version wiederhergestellt.\n"));
        } else {
            err(&cfmt(
                t(
                    "Fehler: Die alte Version liess sich nicht vollständig wiederherstellen. Bitte «wgas install» aus %ls als Administrator ausführen.\n",
                ),
                &[Arg::S(&p.prog_dir)],
            ));
        }
        return 1;
    }
    swap.delete_at_reboot();
    ulog.line(&format!("Update auf {a}.{b}.{c} installiert"));
    out(&cfmt(t("Update auf %u.%u.%u installiert.\n"), &version_args(version)));
    0
}

/// Dienst anhalten; steht er nicht sicher, keine Dateien anfassen. `None` = Meldung ist ausgegeben, sonst der Dienst
/// (falls installiert) fuer den spaeteren Neustart.
fn stop_service(ulog: &UpdateLog) -> Option<Option<Scm>> {
    let scm = Scm::open(SC_MANAGER_CONNECT);
    let mut e = last_error();
    let access = SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS;
    let svc = scm.as_ref().and_then(|s| s.service(SVC_NAME, access).map_err(|x| e = x).ok());
    let there = |b: bool| if b { "ok" } else { "FEHLT" };
    ulog.line(&format!(
        "Dienststeuerung: SCM {}, Dienst {} (Fehler {})",
        there(scm.is_some()),
        there(svc.is_some()),
        if svc.is_some() { 0 } else { e }
    ));
    if let Some(s) = &svc {
        let requested = scm::request_stop(s);
        let accepted = requested.is_ok();
        if let Err(e) = requested.and_then(|()| scm::wait_stopped(s, SVC_WAIT_MS)) {
            ulog.line(&format!("Dienst anhalten fehlgeschlagen (Fehler {e}, Stopp angenommen: {})", ja_nein(accepted)));
            // Ein Stopp, der nur laenger dauert, endet trotzdem: Dienst danach wieder starten statt ihn aus zu lassen.
            restart_service(Some(s), ulog, accepted);
            print_error(t("Dienst anhalten"), e);
            return None;
        }
    }
    ulog.line("Dienst angehalten");
    Some(svc)
}

/// Jeden Schritt pruefen: "wiederhergestellt" nur, wenn alle Dateien zurueck sind und der Dienst laeuft.
fn roll_back(swap: &mut Swap, svc: Option<&Scm>, ulog: &UpdateLog) -> bool {
    ulog.line("Rueckabwicklung");
    let files_ok = swap.restore(ulog);
    // Der eigene Stopp ist hier abgeschlossen; msiexec kann den Dienst schon wieder gestartet haben.
    restart_service(svc, ulog, false) && files_ok
}
