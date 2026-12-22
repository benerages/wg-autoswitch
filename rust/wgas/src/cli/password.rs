//! Passwort fuer backup, restore und export: aus `/pwfile:<datei>` oder von der Konsole ohne Echo (`GetBackupPassword`,
//! `ReadPasswordFile`, `PromptPassword` in src/wgas.cpp).
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::common::print_error;
use super::out::{Mode, err, mode, out, warn};
use crate::cfmt::{Arg, cfmt};
use crate::crypto::zipaes::password_ok;
use crate::i18n::t;
use crate::win::{Handle, Secret, last_error, wide};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_BEGIN, FILE_DISPOSITION_INFO, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FileDispositionInfo,
    FlushFileBuffers, GetFileInformationByHandle, OPEN_EXISTING, ReadFile, SetFileInformationByHandle,
    SetFilePointerEx, WriteFile,
};
use windows_sys::Win32::System::Console::{
    ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, FlushConsoleInputBuffer, GetConsoleMode,
    GetStdHandle, ReadConsoleW, STD_INPUT_HANDLE, SetConsoleCtrlHandler, SetConsoleMode,
};

/// Zeichen (Codepunkte) eines Passworts (`kMaxPwChars`, `kMinBackupPasswordChars`).
const MAX_CHARS: usize = 256;
const MIN_CHARS: usize = 8;
const MAX_FILE_BYTES: u32 = 4096;

/// Wofuer das Passwort ist: bestimmt Abfragetext, Mindestlaenge, Wiederholung und erlaubte Zeichen.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Purpose {
    Backup,
    Restore,
    Export,
}

fn err_too_long() {
    err(&cfmt(t("Fehler: Das Passwort ist zu lang (höchstens %d Zeichen).\n"), &[Arg::I(MAX_CHARS as i64)]));
}

pub fn err_zip_ascii() {
    err(t(
        "Fehler: Für das ZIP-Archiv nur Buchstaben ohne Umlaute, Ziffern, Leer- und Satzzeichen verwenden (ASCII). Andere Zeichen kodieren ZIP-Programme unterschiedlich; das Archiv liesse sich dann nicht überall öffnen.\n",
    ));
}

/// Mindestlaenge und erlaubte Zeichen fuer neue Passwoerter; Meldung bei `false`.
fn acceptable(pw: &str, purpose: Purpose) -> bool {
    if purpose != Purpose::Restore && pw.chars().count() < MIN_CHARS {
        err(&cfmt(t("Fehler: Das Passwort muss mindestens %d Zeichen lang sein.\n"), &[Arg::I(MIN_CHARS as i64)]));
        return false;
    }
    if purpose == Purpose::Export && !password_ok(pw.as_bytes()) {
        err_zip_ascii();
        return false;
    }
    true
}

/// Passwort (UTF-8) aus `/pwfile` oder von der Konsole; `None` = Meldung ist ausgegeben.
pub fn get(pwfile: Option<&str>, purpose: Purpose) -> Option<Secret> {
    if let Some(path) = pwfile {
        let pw = read_password_file(path)?;
        return std::str::from_utf8(&pw).is_ok_and(|s| acceptable(s, purpose)).then_some(pw);
    }
    let first = prompt(match purpose {
        Purpose::Backup => t("Passwort für die Sicherung: "),
        Purpose::Restore => t("Passwort der Sicherung: "),
        Purpose::Export => t("Passwort für das ZIP-Archiv (ohne Umlaute): "),
    })?;
    if first.is_empty() {
        err(t("Fehler: Kein Passwort angegeben.\n"));
        return None;
    }
    let chars = || char::decode_utf16(first.iter().copied());
    if chars().count() > MAX_CHARS {
        err_too_long();
        return None;
    }
    // Ersatzzeichen nur fuer die Laengenpruefung; ungueltige Eingaben werden unten abgelehnt
    let mut lossy = Secret(Vec::with_capacity(first.len().saturating_mul(4)));
    for c in chars() {
        lossy.0.extend_from_slice(c.unwrap_or(char::REPLACEMENT_CHARACTER).encode_utf8(&mut [0; 4]).as_bytes());
    }
    if !std::str::from_utf8(&lossy).is_ok_and(|s| acceptable(s, purpose)) {
        return None;
    }
    if purpose != Purpose::Restore && *prompt(t("Passwort wiederholen: "))? != *first {
        err(t("Fehler: Die Passwörter stimmen nicht überein.\n"));
        return None;
    }
    if chars().any(|c| c.is_err()) {
        err(t("Fehler: Das Passwort enthält ungültige Zeichen.\n"));
        return None;
    }
    Some(lossy)
}

// ------------------------------------------------------------------ Konsole

static SAVED_MODE: AtomicU32 = AtomicU32::new(0);
static MODE_SAVED: AtomicBool = AtomicBool::new(false);

fn stdin() -> HANDLE {
    // SAFETY: einfacher Systemaufruf.
    unsafe { GetStdHandle(STD_INPUT_HANDLE) }
}

/// Strg+C waehrend der Eingabe: Echo wieder einschalten, dann beendet Windows den Prozess wie gewohnt.
unsafe extern "system" fn restore_echo(_: u32) -> i32 {
    if MODE_SAVED.load(Ordering::Acquire) {
        // SAFETY: Handle der eigenen Konsole.
        unsafe { SetConsoleMode(stdin(), SAVED_MODE.load(Ordering::Acquire)) };
    }
    0
}

/// `PromptPassword`: eine Zeile ohne Echo lesen (UTF-16, ohne Zeilenende).
fn prompt(text: &str) -> Option<Secret<Vec<u16>>> {
    let input = stdin();
    let mut saved = 0u32;
    // SAFETY: saved beschreibbar.
    let console = mode() == Mode::Console
        && !input.is_null()
        && input != INVALID_HANDLE_VALUE
        && unsafe { GetConsoleMode(input, &mut saved) } != 0;
    if !console {
        err(t("Fehler: Keine Konsole für die Passworteingabe. Passwort mit /pwfile:<datei> angeben.\n"));
        return None;
    }
    // Platz fuer 256 Zeichen aus Surrogatpaaren und das Zeilenende
    let mut buf = Secret(vec![0u16; MAX_CHARS * 2 + 8]);
    let cap = u32::try_from(buf.len()).unwrap_or(0).saturating_sub(1);
    let mut got = 0u32;
    SAVED_MODE.store(saved, Ordering::Release);
    MODE_SAVED.store(true, Ordering::Release);
    // SAFETY: restore_echo hat die verlangte Signatur; Konsolen-Handle gueltig.
    unsafe {
        SetConsoleCtrlHandler(Some(restore_echo), 1);
        SetConsoleMode(input, (saved & !ENABLE_ECHO_INPUT) | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
    }
    out(text);
    // SAFETY: buf fasst mehr als cap Zeichen.
    let ok = unsafe { ReadConsoleW(input, buf.0.as_mut_ptr().cast(), cap, &mut got, std::ptr::null()) } != 0;
    let code = last_error();
    // SAFETY: wie oben.
    unsafe {
        SetConsoleMode(input, saved);
        SetConsoleCtrlHandler(Some(restore_echo), 0);
    }
    MODE_SAVED.store(false, Ordering::Release);
    out("\n");
    if !ok {
        print_error(t("Passworteingabe"), code);
        return None;
    }
    buf.0.truncate(usize::try_from(got.min(cap)).unwrap_or(0));
    let mut complete = false; // ganze Zeile gelesen (Zeilenende dabei)?
    while let Some(&c) = buf.0.last().filter(|&&c| c == 0x0A || c == 0x0D) {
        complete |= c == 0x0A;
        buf.0.pop();
    }
    if !complete || buf.len() > MAX_CHARS * 2 {
        // SAFETY: Konsolen-Handle gueltig.
        unsafe { FlushConsoleInputBuffer(input) };
        err_too_long();
        return None;
    }
    Some(buf)
}

// ------------------------------------------------------------------ /pwfile

fn open(path: &str, access: u32, share: u32) -> Result<Handle, u32> {
    let w = wide(path);
    // SAFETY: w nullterminiert.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            access,
            share,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    Handle::new(h).ok_or_else(last_error)
}

/// Datei ueber ihr offenes Handle mit `n` Nullbytes ueberschreiben und zum Loeschen vormerken.
fn wipe_and_delete(h: &Handle, n: u32) -> bool {
    let zero = [0u8; MAX_FILE_BYTES as usize];
    let mut written = 0u32;
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    let size = u32::try_from(std::mem::size_of::<FILE_DISPOSITION_INFO>()).unwrap_or(0);
    // SAFETY: n <= MAX_FILE_BYTES (vom Aufrufer geprueft); info passt zur Klasse FileDispositionInfo.
    unsafe {
        if n > 0
            && n <= MAX_FILE_BYTES
            && SetFilePointerEx(h.raw(), 0, std::ptr::null_mut(), FILE_BEGIN) != 0
            && WriteFile(h.raw(), zero.as_ptr(), n, &mut written, std::ptr::null_mut()) != 0
        {
            FlushFileBuffers(h.raw());
        }
        SetFileInformationByHandle(h.raw(), FileDispositionInfo, (&raw const info).cast(), size) != 0
    }
}

/// Inhalt pruefen: UTF-8, eine Zeile, 1 bis 256 Zeichen; BOM und Zeilenenden am Schluss fallen weg.
fn password_text(raw: &[u8]) -> Option<&[u8]> {
    let raw = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
    let s = std::str::from_utf8(raw).ok()?.trim_end_matches(['\r', '\n']);
    let ok = !s.is_empty() && s.chars().count() <= MAX_CHARS && !s.contains(['\0', '\r', '\n']);
    ok.then_some(s.as_bytes())
}

/// `ReadPasswordFile`: lesen, ueberschreiben und loeschen ueber EIN Handle. Keine Reparse-Points, keine harten Links;
/// geloescht werden nur eigene Dateien des Benutzers (kein Umweg ueber Links auf fremde Dateien). `None` = Meldung ist
/// ausgegeben.
pub fn read_password_file(path: &str) -> Option<Secret> {
    let (h, writable) = match open(path, GENERIC_READ | GENERIC_WRITE | DELETE, 0) {
        // z. B. schreibgeschuetzt: nur lesen
        Err(ERROR_ACCESS_DENIED) => (open(path, GENERIC_READ, FILE_SHARE_READ), false),
        r => (r, true),
    };
    let h = h.map_err(|e| print_error(path, e)).ok()?;
    // SAFETY: mit Nullen gueltig.
    let mut fi: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: fi beschreibbar.
    if unsafe { GetFileInformationByHandle(h.raw(), &mut fi) } == 0
        || fi.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || fi.nNumberOfLinks != 1
    {
        err(&cfmt(
            t("Fehler: Die Passwortdatei %ls wird nicht gelesen (Verknüpfung, harter Link oder Verzeichnis).\n"),
            &[Arg::S(path)],
        ));
        return None;
    }
    let size = if fi.nFileSizeHigh == 0 && fi.nFileSizeLow <= MAX_FILE_BYTES { fi.nFileSizeLow } else { 0 };
    let mut raw = Secret(vec![0u8; usize::try_from(size).unwrap_or(0)]);
    let mut got = 0u32;
    // SAFETY: raw fasst size Bytes.
    let read = size > 0
        && unsafe { ReadFile(h.raw(), raw.0.as_mut_ptr(), size, &mut got, std::ptr::null_mut()) } != 0
        && got == size;
    let wiped = writable && crate::store::acl::owned_by_caller(&h) && wipe_and_delete(&h, size);
    drop(h);
    if !wiped {
        warn(&cfmt(
            t(
                "WARNUNG: Die Passwortdatei %ls wurde nicht gelöscht (sie gehört nicht dem aufrufenden Benutzer oder ist schreibgeschützt). Bitte selbst löschen.\n",
            ),
            &[Arg::S(path)],
        ));
    }
    let pw = if read { password_text(&raw).map(|s| Secret(s.to_vec())) } else { None };
    if pw.is_none() {
        err(&cfmt(
            t("Fehler: Die Passwortdatei %ls ist leer, zu gross oder kein UTF-8 (höchstens %d Zeichen, eine Zeile).\n"),
            &[Arg::S(path), Arg::I(MAX_CHARS as i64)],
        ));
    }
    pw
}
