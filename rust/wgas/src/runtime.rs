//! Laufzeitkopien der mitgelieferten WireGuard-Bestandteile. Das Paket legt die drei Dateien in den Programmordner;
//! laufen duerfen nur Kopien unter \runtime\<Kennung>\. So ersetzt ein Update nie eine Datei, die ein Tunnel gerade
//! benutzt, und braucht keinen Neustart.
#![cfg(windows)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use crate::crypto::cng::{sha256, sha256_file};
use crate::store::acl::{create_secure_dir, is_secure_object, same_owner};
use crate::store::files::{file_exists, is_reparse_point};
use crate::store::paths::Paths;
use crate::win::{last_error, wide};
use std::os::windows::fs::MetadataExt;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_CRC, ERROR_FILE_NOT_FOUND, ERROR_GEN_FAILURE};
use windows_sys::Win32::Storage::FileSystem::{
    CopyFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, MOVEFILE_WRITE_THROUGH, MoveFileExW,
};

/// Startprogramm der eigenen Tunneldienste.
pub const HOST: &str = "wgas-tunnel.exe";
/// Alles, was ein Tunnel zum Laufen braucht.
pub const FILES: [&str; 3] = [HOST, "tunnel.dll", "wireguard.dll"];
/// Lizenztexte der mitgelieferten Bestandteile.
pub const LICENSES: &str = "LICENSES-WireGuard.txt";
/// Nur Administratoren und SYSTEM schreiben, Benutzer lesen (wie im Programmordner).
const SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

fn code(e: &std::io::Error) -> u32 {
    e.raw_os_error().and_then(|c| u32::try_from(c).ok()).unwrap_or(ERROR_GEN_FAILURE)
}

/// Kennung der drei Dateien in `dir`: Programmversion und Anfang der gemeinsamen SHA-256.
pub fn id(dir: &str) -> Result<String, u32> {
    let mut all = String::new();
    for f in FILES {
        all.push_str(&sha256_file(&format!(r"{dir}\{f}")).ok_or(ERROR_FILE_NOT_FOUND)?);
    }
    let sum = sha256(all.as_bytes()).ok_or(ERROR_GEN_FAILURE)?;
    Ok(format!("{}-{}", crate::VERSION, sum.get(..8).unwrap_or(&sum)))
}

/// Gleiches WireGuard in beiden Ordnern (`tunnel.dll`, `wireguard.dll`)? Dann laeuft ein Tunnel ungestoert weiter.
pub fn same_wireguard(old_dir: &str, new_dir: &str) -> bool {
    FILES.iter().filter(|f| **f != HOST).all(|f| {
        let sum = |dir: &str| sha256_file(&format!(r"{dir}\{f}"));
        sum(old_dir).is_some_and(|s| Some(s) == sum(new_dir))
    })
}

fn runtime_dir(p: &Paths) -> String {
    format!(r"{}\runtime", p.prog_dir)
}

/// Darf `file` neben dem laufenden Programm `exe` uebernommen werden? Nicht, wenn es jemand anders dazugelegt hat (ZIP in
/// einem Ordner, in den alle schreiben): gleicher Besitzer wie das Programm, oder nur Administratoren schreiben.
pub fn trusted(exe: &str, file: &str) -> bool {
    file_exists(file) && (same_owner(exe, file) || is_secure_object(file))
}

/// Ordner mit den mitgelieferten Dateien: der dieses Programms (auch ein entpacktes ZIP), sonst der Programmordner.
pub fn source(p: &Paths) -> Result<String, u32> {
    let exe = crate::process::own_path()?;
    let own = exe.rsplit_once('\\').map_or("", |(dir, _)| dir);
    let complete = |dir: &&str| FILES.iter().all(|f| trusted(&exe, &format!(r"{dir}\{f}")));
    [own, p.prog_dir.as_str()].into_iter().find(complete).map(str::to_string).ok_or(ERROR_FILE_NOT_FOUND)
}

/// Kopie der mitgelieferten Dateien bereitstellen; Ergebnis: voller Pfad des Startprogramms.
pub fn deploy(p: &Paths) -> Result<String, u32> {
    let src = source(p)?;
    // vor "wgas install" (Import aus dem ZIP) fehlt der Programmordner noch; Rechte erbt er von %ProgramFiles%
    match std::fs::create_dir(&p.prog_dir) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(code(&e)),
        _ => {}
    }
    // Von hier laeuft Code als SYSTEM: niemand ausser Administratoren darf Ordner oder Dateien austauschen koennen
    if !is_secure_object(&p.prog_dir) {
        return Err(ERROR_ACCESS_DENIED);
    }
    let dir = runtime_dir(p);
    create_secure_dir(&dir, SDDL)?;
    let host = deploy_in(&src, &dir)?;
    let target = host.rsplit_once('\\').map_or("", |(d, _)| d);
    if is_secure_object(target) && FILES.iter().all(|f| is_secure_object(&format!(r"{target}\{f}"))) {
        return Ok(host);
    }
    Err(ERROR_ACCESS_DENIED)
}

/// WireGuards Treiber aus Windows entfernen (Deinstallation, nachdem die eigenen Dienste weg sind). Er bleibt, solange die
/// WireGuard-App installiert ist oder ein anderes Programm einen Adapter benutzt.
pub fn delete_driver(p: &Paths) {
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW, SetDefaultDllDirectories, SetDllDirectoryW,
    };
    let dll = format!(r"{}\wireguard.dll", p.prog_dir);
    if file_exists(&p.wg_exe) || !is_secure_object(&p.prog_dir) || !is_secure_object(&dll) {
        return;
    }
    let dll = wide(&dll);
    // SAFETY: voller, gepruefter Pfad; WireGuardDeleteDriver ist "BOOL WINAPI (VOID)" (wireguard.h). Ein Fehler heisst: noch
    // in Benutzung oder nicht vorhanden.
    unsafe {
        // auch was wireguard.dll und SetupAPI selbst nachladen, nur aus System32: nie aus dem Ordner dieses Programms
        if SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) == 0 || SetDllDirectoryW([0u16].as_ptr()) == 0 {
            return;
        }
        let lib = LoadLibraryExW(dll.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if lib.is_null() {
            return;
        }
        if let Some(f) = GetProcAddress(lib, c"WireGuardDeleteDriver".as_ptr().cast()) {
            let f: unsafe extern "system" fn() -> i32 = std::mem::transmute(f);
            f();
        }
        FreeLibrary(lib);
    }
}

/// Alle Kopien entfernen (Deinstallation, nachdem die Dienste weg sind).
pub fn remove_all(p: &Paths) -> Result<(), u32> {
    let mut left = Ok(());
    // Ein eben angehaltener Dienstprozess gibt seine Dateien manchmal erst nach einem Moment frei
    for _ in 0..15 {
        clean_unused(p, &[]);
        left = match std::fs::remove_dir(runtime_dir(p)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(code(&e)),
            _ => return Ok(()),
        };
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    left
}

/// Wie `deploy`, mit vorhandenem Zielordner. Erst nach vollstaendiger, geprueter Kopie erscheint der Ordner unter
/// seinem Namen; ein Abbruch hinterlaesst nur einen Zwischenstand, den der naechste Lauf entfernt.
pub fn deploy_in(src: &str, runtime: &str) -> Result<String, u32> {
    let id_src = id(src)?;
    let target = format!(r"{runtime}\{id_src}");
    let host = format!(r"{target}\{HOST}");
    if id(&target).as_ref() == Ok(&id_src) {
        return Ok(host);
    }
    let tmp = format!(r"{runtime}\.{id_src}.tmp");
    remove(&tmp)?;
    std::fs::create_dir(&tmp).map_err(|e| code(&e))?;
    let copied = copy_all(src, &tmp).and_then(|()| if id(&tmp)? == id_src { Ok(()) } else { Err(ERROR_CRC) });
    let done = copied.and_then(|()| remove(&target)).and_then(|()| {
        let (from, to) = (wide(&tmp), wide(&target));
        // SAFETY: Pfade nullterminiert.
        if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_WRITE_THROUGH) } != 0 {
            Ok(())
        } else {
            Err(last_error())
        }
    });
    if done.is_err() {
        let _ = remove(&tmp);
    }
    done.map(|()| host)
}

fn copy_all(src: &str, dst: &str) -> Result<(), u32> {
    for f in FILES {
        let (from, to) = (wide(&format!(r"{src}\{f}")), wide(&format!(r"{dst}\{f}")));
        // SAFETY: Pfade nullterminiert.
        if unsafe { CopyFileW(from.as_ptr(), to.as_ptr(), 1) } == 0 {
            return Err(last_error());
        }
    }
    Ok(())
}

/// Einen Ordner mit unseren drei Dateien entfernen; fehlt er, ist das kein Fehler. Das Startprogramm zuerst: laeuft es
/// noch, scheitert schon das, und der Ordner bleibt vollstaendig.
fn remove(dir: &str) -> Result<(), u32> {
    if is_reparse_point(dir) {
        return std::fs::remove_dir(dir).map_err(|e| code(&e)); // nur die Umleitung selbst
    }
    let gone = |r: std::io::Result<()>| match r {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(code(&e)),
        _ => Ok(()),
    };
    for f in FILES {
        gone(std::fs::remove_file(format!(r"{dir}\{f}")))?;
    }
    gone(std::fs::remove_dir(dir))
}

/// Unterordner (keine Umleitungen).
fn folders(runtime: &str) -> Vec<String> {
    let entries = std::fs::read_dir(runtime).into_iter().flatten().flatten();
    entries
        .filter(|e| {
            e.metadata().is_ok_and(|m| {
                m.file_attributes() & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
                    == FILE_ATTRIBUTE_DIRECTORY
            })
        })
        .filter_map(|e| e.file_name().into_string().ok())
        .map(|n| format!(r"{runtime}\{n}"))
        .collect()
}

/// Alle vorhandenen Startprogramme (Freigabe im Leckschutz): waehrend eines Updates koennen es mehrere sein.
pub fn hosts(p: &Paths) -> Vec<String> {
    hosts_in(&runtime_dir(p))
}

pub fn hosts_in(runtime: &str) -> Vec<String> {
    // ".<Kennung>.tmp" ist ein Zwischenstand
    let staged = |d: &String| d.rsplit_once('\\').is_some_and(|(_, n)| n.starts_with('.'));
    let ready = folders(runtime).into_iter().filter(|d| !staged(d));
    ready.map(|d| format!(r"{d}\{HOST}")).filter(|h| file_exists(h)).collect()
}

/// Kopien entfernen, auf die kein Dienst mehr zeigt (`used`: Startprogramme aller eigenen Dienste). Was noch laeuft,
/// bleibt bis zum naechsten Mal.
pub fn clean_unused(p: &Paths, used: &[String]) {
    clean_unused_in(&runtime_dir(p), used);
}

pub fn clean_unused_in(runtime: &str, used: &[String]) {
    if is_reparse_point(runtime) {
        return; // nie durch eine Umleitung hindurch loeschen
    }
    for dir in folders(runtime) {
        let host = format!(r"{dir}\{HOST}");
        if !used.iter().any(|u| u.eq_ignore_ascii_case(&host)) {
            let _ = remove(&dir);
        }
    }
}
