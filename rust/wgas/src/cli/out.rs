//! Ausgabe der Kommandozeile wie `Out`/`Err`/`Warn` und das Ende von `wmain` in src/wgas.cpp:
//! - Konsole: UTF-16 sofort (wie `_O_U16TEXT`: an die Konsole als Text, umgeleitet als UTF-16 LE),
//! - `--gui`: Sammelpuffer (8192 Einheiten), am Ende Meldungsfenster bei Fehler oder Warnung,
//! - `--silent`: Sammelpuffer, am Ende in der ANSI-Codepage nach stdout (MSI-Protokoll ueber WixQuietExec).
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::sync::Mutex;

/// Groesse des Sammelpuffers in UTF-16-Einheiten (`g_guiOut[8192]`).
pub const GUI_BUF_UNITS: usize = 8192;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Console,
    Gui,
    Silent,
}

#[derive(Clone, Copy)]
enum Stream {
    Out,
    Err,
}

pub struct Output {
    mode: Mode,
    buf: Vec<u16>,
    had_error: bool,
    had_warning: bool,
}

impl Output {
    pub const fn new(mode: Mode) -> Self {
        Output { mode, buf: Vec::new(), had_error: false, had_warning: false }
    }
    pub fn mode(&self) -> Mode {
        self.mode
    }
    pub fn out(&mut self, s: &str) {
        self.write(Stream::Out, s);
    }
    /// Fehlertext: setzt das Fehler-Flag (Exitcode/Meldungsfenster), Konsole: stderr.
    pub fn err(&mut self, s: &str) {
        self.had_error = true;
        self.write(Stream::Err, s);
    }
    /// Warnung: setzt das Warn-Flag (Meldungsfenster im `--gui`-Modus), Text nach stdout.
    pub fn warn(&mut self, s: &str) {
        self.had_warning = true;
        self.write(Stream::Out, s);
    }
    pub fn had_error(&self) -> bool {
        self.had_error
    }
    pub fn had_warning(&self) -> bool {
        self.had_warning
    }
    /// Gesammelter Text (`--gui`/`--silent`).
    pub fn buffer(&self) -> &[u16] {
        &self.buf
    }

    fn write(&mut self, stream: Stream, s: &str) {
        if self.mode == Mode::Console {
            console_write(stream, s);
            return;
        }
        // wie _vsnwprintf_s(..., _TRUNCATE) in einen Puffer fester Groesse: hoechstens GUI_BUF_UNITS - 1
        let room = (GUI_BUF_UNITS - 1).saturating_sub(self.buf.len());
        self.buf.extend(s.encode_utf16().take(room));
    }
}

/// Die Ausgabe des laufenden Befehls (ein Prozess, ein Befehl).
static OUTPUT: Mutex<Output> = Mutex::new(Output::new(Mode::Console));

fn with<R>(f: impl FnOnce(&mut Output) -> R) -> R {
    let mut g = OUTPUT.lock().unwrap_or_else(|p| p.into_inner());
    f(&mut g)
}

/// Bytes fuer eine umgeleitete Konsolenausgabe wie `_O_U16TEXT` (Textmodus): UTF-16 LE, jedes LF als CR LF.
pub fn u16_text_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len().saturating_mul(2));
    for u in s.encode_utf16() {
        if u == u16::from(b'\n') {
            out.extend_from_slice(&[b'\r', 0]);
        }
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

/// Modus festlegen (vor der ersten Ausgabe).
pub fn set_mode(mode: Mode) {
    with(|o| *o = Output::new(mode));
}
pub fn mode() -> Mode {
    with(|o| o.mode())
}
pub fn out(s: &str) {
    with(|o| o.out(s));
}
pub fn err(s: &str) {
    with(|o| o.err(s));
}
pub fn warn(s: &str) {
    with(|o| o.warn(s));
}
pub fn had_error() -> bool {
    with(|o| o.had_error())
}

/// Ende des Befehls wie `wmain`: Meldungsfenster (`--gui`), gesammelte Ausgabe (`--silent`) oder bei eigener
/// Konsole (Doppelklick) auf eine Taste warten.
pub fn finish(exit: i32) {
    let (mode, buf, failed, warned) = with(|o| (o.mode, o.buf.clone(), exit != 0 || o.had_error, o.had_warning));
    match mode {
        Mode::Gui if failed || warned => message_box(&buf, failed),
        Mode::Gui => {}
        Mode::Silent => write_ansi_stdout(&buf),
        Mode::Console => {
            if owns_console() {
                out(crate::i18n::t("\nTaste drücken zum Schliessen …"));
                wait_key();
            }
        }
    }
}

#[cfg(windows)]
mod sys {
    use super::Stream;
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Globalization::{CP_ACP, WideCharToMultiByte};
    use windows_sys::Win32::Storage::FileSystem::WriteFile;
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetConsoleProcessList, GetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE, WriteConsoleW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MB_ICONERROR, MB_ICONWARNING, MB_OK, MB_SETFOREGROUND, MessageBoxW,
    };

    unsafe extern "C" {
        /// UCRT: eine Taste ohne Echo lesen (wie `_getwch()` in wmain).
        fn _getwch() -> u16;
    }

    fn handle(stream: Stream) -> HANDLE {
        // SAFETY: einfacher Systemaufruf ohne Zeiger.
        unsafe { GetStdHandle(if matches!(stream, Stream::Err) { STD_ERROR_HANDLE } else { STD_OUTPUT_HANDLE }) }
    }

    fn write_all(h: HANDLE, bytes: &[u8]) {
        let mut rest = bytes;
        while !rest.is_empty() {
            let n = u32::try_from(rest.len()).unwrap_or(u32::MAX);
            let mut written = 0u32;
            // SAFETY: rest ist gueltig fuer n Bytes; written ist beschreibbar.
            let ok = unsafe { WriteFile(h, rest.as_ptr(), n, &mut written, std::ptr::null_mut()) };
            if ok == 0 || written == 0 {
                return;
            }
            rest = rest.get(written as usize..).unwrap_or(&[]);
        }
    }

    pub fn console_write(stream: Stream, s: &str) {
        let h = handle(stream);
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return;
        }
        let w: Vec<u16> = s.encode_utf16().collect();
        let mut mode = 0u32;
        // SAFETY: h ist ein Handle des Prozesses; mode beschreibbar.
        if unsafe { GetConsoleMode(h, &mut mode) } != 0 {
            let mut done = 0u32;
            let n = u32::try_from(w.len()).unwrap_or(u32::MAX);
            // SAFETY: w gueltig fuer n Einheiten.
            unsafe { WriteConsoleW(h, w.as_ptr().cast(), n, &mut done, std::ptr::null()) };
        } else {
            // umgeleitet: UTF-16 LE mit CR LF wie _O_U16TEXT
            write_all(h, &super::u16_text_bytes(s));
        }
    }

    pub fn to_ansi(w: &[u16]) -> Vec<u8> {
        if w.is_empty() {
            return Vec::new();
        }
        let len = i32::try_from(w.len()).unwrap_or(i32::MAX);
        // SAFETY: Laenge abfragen (Ausgabepuffer nullptr, Groesse 0).
        let need = unsafe {
            WideCharToMultiByte(
                CP_ACP,
                0,
                w.as_ptr(),
                len,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
                std::ptr::null_mut(),
            )
        };
        let Ok(cap) = usize::try_from(need) else { return Vec::new() };
        let mut out = vec![0u8; cap];
        // SAFETY: out hat need Bytes.
        let n = unsafe {
            WideCharToMultiByte(
                CP_ACP,
                0,
                w.as_ptr(),
                len,
                out.as_mut_ptr(),
                need,
                std::ptr::null(),
                std::ptr::null_mut(),
            )
        };
        out.truncate(usize::try_from(n).unwrap_or(0));
        out
    }

    pub fn write_ansi_stdout(w: &[u16]) {
        let h = handle(Stream::Out);
        if h.is_null() || h == INVALID_HANDLE_VALUE || w.is_empty() {
            return;
        }
        write_all(h, &to_ansi(w));
    }

    pub fn message_box(w: &[u16], failed: bool) {
        let text: Vec<u16> = if w.is_empty() {
            crate::i18n::t("Unbekannter Fehler.").encode_utf16().chain(Some(0)).collect()
        } else {
            w.iter().copied().chain(Some(0)).collect()
        };
        let title: Vec<u16> = "WG-AutoSwitch\0".encode_utf16().collect();
        let icon = if failed { MB_ICONERROR } else { MB_ICONWARNING };
        // SAFETY: beide Texte nullterminiert.
        unsafe { MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_OK | MB_SETFOREGROUND | icon) };
    }

    /// Per Doppelklick gestartet? Dann gehoert die Konsole nur diesem Prozess.
    pub fn owns_console() -> bool {
        let mut ids = [0u32; 2];
        // SAFETY: ids fasst 2 Eintraege.
        unsafe { GetConsoleProcessList(ids.as_mut_ptr(), 2) == 1 }
    }

    pub fn wait_key() {
        // SAFETY: CRT-Funktion ohne Argumente.
        unsafe { _getwch() };
    }
}

#[cfg(not(windows))]
mod sys {
    use super::Stream;
    use std::io::Write;
    pub fn console_write(stream: Stream, s: &str) {
        let _ = match stream {
            Stream::Out => std::io::stdout().write_all(s.as_bytes()),
            Stream::Err => std::io::stderr().write_all(s.as_bytes()),
        };
    }
    pub fn to_ansi(w: &[u16]) -> Vec<u8> {
        String::from_utf16_lossy(w).into_bytes()
    }
    pub fn write_ansi_stdout(w: &[u16]) {
        let _ = std::io::stdout().write_all(&to_ansi(w));
    }
    pub fn message_box(_w: &[u16], _failed: bool) {}
    pub fn owns_console() -> bool {
        false
    }
    pub fn wait_key() {}
}

pub use sys::to_ansi;
use sys::{console_write, message_box, owns_console, wait_key, write_ansi_stdout};
