//! Pipe-Server des Dienstes (src/wgas.cpp: `PipeCreate`, `PipeListen`, `PipeStartRead`, `PipeStartWrite`,
//! `PipeReset`, `PipeOnEvent`, `PipeClientUser`, `PipeSquatterPid`). Ein Thread: Overlapped-I/O meldet sich ueber
//! ein Ereignis im einzigen Warteaufruf der Hauptschleife. Eine Instanz, nur lokal, eine Transaktion je Verbindung.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::request::MAX_REQUEST_BYTES;
use super::status::RSP_CHARS;
use crate::win::{Handle, Local, last_error, wide};
use std::ptr::NonNull;
use windows_sys::Win32::Foundation::{
    ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, LookupAccountSidW, PSECURITY_DESCRIPTOR, RevertToSelf, SECURITY_ATTRIBUTES, SID_NAME_USE,
    TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIo, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeServerProcessId, ImpersonateNamedPipeClient,
    PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetCurrentThread, OpenThreadToken, ResetEvent, SetEvent, TerminateProcess,
};

/// Lokal, nur SYSTEM, Administratoren und interaktive Benutzer (lesen/schreiben); Netzwerkanmeldungen verweigert.
pub const PIPE_SDDL: &str = "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";
/// Zeitlimit je Verbindung (`kPipeIdleMs`) bzw. neuer Versuch nach einem Fehler beim Lauschen.
pub const PIPE_IDLE_MS: u64 = 5000;
/// Pipe nicht anlegbar (Name belegt): erneut versuchen (`kPipeRetryMs`).
pub const PIPE_RETRY_MS: u64 = 10_000;
const REQ_CHARS: usize = 512;
const ERROR_BAD_IMPERSONATION_LEVEL: u32 = 1346;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Off,
    Listening,
    Reading,
    Writing,
}

/// Was die Hauptschleife nach einem Pipe-Ereignis tun soll.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Step {
    None,
    /// Verbindung angenommen: Leerlauf-Zeitgeber stellen (`PIPE_IDLE_MS`)
    ArmIdle,
    /// Anfrage gelesen (Bytes wie empfangen): bearbeiten und mit `respond` antworten
    Request(Vec<u8>),
    /// Antwort geschrieben, Verbindung beendet; wieder lauschen
    Closed,
    /// Lesen gescheitert (Client weg, Nachricht zu gross): ohne Antwort getrennt
    Rejected,
}

pub struct PipeServer {
    name: Vec<u16>,
    h: Option<Handle>,
    ev: Handle,
    state: State,
    /// Speicher, in den Windows waehrend laufender I/O schreibt: eigene Zuteilung mit fester Adresse, nur ueber
    /// Rohzeiger angesprochen (keine Referenz und kein `Box`, solange I/O laeuft), freigegeben in `drop`.
    io: NonNull<Io>,
}

#[repr(C)]
struct Io {
    ov: OVERLAPPED,
    req: [u16; REQ_CHARS],
    rsp: [u16; RSP_CHARS],
}

impl PipeServer {
    /// Ereignis anlegen; die Pipe selbst entsteht mit `create`.
    pub fn new(name: &str) -> Result<PipeServer, u32> {
        // SAFETY: manuelles, unbenanntes Ereignis.
        let ev =
            Handle::new(unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) }).ok_or_else(last_error)?;
        Ok(PipeServer {
            name: wide(name),
            h: None,
            ev,
            state: State::Off,
            // SAFETY: Io ist mit Nullen gueltig (OVERLAPPED ohne Zeiger, Zahlenfelder).
            io: NonNull::from(Box::leak(Box::new(unsafe { std::mem::zeroed::<Io>() }))),
        })
    }

    /// Ereignis fuer den Warteaufruf der Hauptschleife.
    pub fn event(&self) -> HANDLE {
        self.ev.raw()
    }

    /// Lauschen ist gescheitert: spaeter `reset` (Leerlauf-Zeitgeber) statt dauerhaft tot.
    pub fn needs_retry(&self) -> bool {
        self.h.is_some() && self.state == State::Off
    }

    pub fn is_created(&self) -> bool {
        self.h.is_some()
    }

    /// `PipeCreate`: erste Instanz des Namens anlegen und lauschen. Fehler: Win32-Code (z. B. Name belegt).
    pub fn create(&mut self) -> Result<(), u32> {
        let sddl = wide(PIPE_SDDL);
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: sddl nullterminiert; sd wird freigegeben.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(last_error());
        }
        let _sd = Local(sd);
        let sa = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let out_bytes = u32::try_from(RSP_CHARS.saturating_mul(2)).unwrap_or(u32::MAX);
        let in_bytes = u32::try_from(REQ_CHARS.saturating_mul(2)).unwrap_or(u32::MAX);
        // SAFETY: Name nullterminiert, sa gueltig.
        let h = unsafe {
            CreateNamedPipeW(
                self.name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                out_bytes,
                in_bytes,
                0,
                &sa,
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(last_error());
        }
        self.h = Handle::new(h);
        self.listen();
        Ok(())
    }

    fn raw(&self) -> HANDLE {
        self.h.as_ref().map_or(INVALID_HANDLE_VALUE, Handle::raw)
    }

    fn ov(&self) -> *mut OVERLAPPED {
        // SAFETY: io ist bis `drop` gueltig; nur die Adresse, keine Referenz.
        unsafe { &raw mut (*self.io.as_ptr()).ov }
    }

    fn rearm(&mut self, state: State) {
        // SAFETY: keine I/O laeuft (vorher abgeschlossen oder abgebrochen).
        unsafe {
            self.ov().write(std::mem::zeroed());
            (*self.ov()).hEvent = self.ev.raw();
        }
        // SAFETY: eigenes Ereignis.
        unsafe { ResetEvent(self.ev.raw()) };
        self.state = state;
    }

    /// `PipeListen`. `false`: Lauschen gescheitert - spaeter erneut versuchen (Leerlauf-Zeitgeber).
    fn listen(&mut self) -> bool {
        self.rearm(State::Listening);
        // SAFETY: ov bleibt bis zum Abschluss gueltig.
        if unsafe { ConnectNamedPipe(self.raw(), self.ov()) } == 0 {
            let e = last_error();
            if e == ERROR_PIPE_CONNECTED {
                // SAFETY: eigenes Ereignis.
                unsafe { SetEvent(self.ev.raw()) };
            } else if e != ERROR_IO_PENDING {
                self.state = State::Off;
                return false;
            }
        }
        true
    }

    /// `PipeReset`: laufende I/O abbrechen, Verbindung trennen, wieder lauschen. `false` wie bei `listen`.
    pub fn reset(&mut self) -> bool {
        if self.h.is_none() {
            return true;
        }
        if self.state != State::Off {
            let mut n = 0u32;
            // SAFETY: gueltiges Handle; auf das Ende der abgebrochenen I/O warten, bevor Puffer wiederverwendet werden.
            unsafe {
                CancelIo(self.raw());
                GetOverlappedResult(self.raw(), self.ov(), &mut n, 1);
            }
        }
        // SAFETY: gueltiges Handle.
        unsafe { DisconnectNamedPipe(self.raw()) };
        self.listen()
    }

    fn start_read(&mut self) -> bool {
        self.rearm(State::Reading);
        let max = u32::try_from(MAX_REQUEST_BYTES).unwrap_or(0);
        // SAFETY: nur die Adresse.
        let req = unsafe { &raw mut (*self.io.as_ptr()).req };
        // SAFETY: req fasst REQ_CHARS Zeichen (> max Bytes) und bleibt bis zum Abschluss gueltig.
        let ok = unsafe { ReadFile(self.raw(), req.cast(), max, std::ptr::null_mut(), self.ov()) };
        ok != 0 || last_error() == ERROR_IO_PENDING
    }

    /// Antwort senden (`PipeStartWrite`); hoechstens 32767 Zeichen wie der Puffer des Dienstes.
    /// `false`: der Client ist schon weg, die Pipe lauscht wieder.
    pub fn respond(&mut self, text: &str) -> bool {
        let mut n = 0usize;
        // SAFETY: keine I/O laeuft (Anfrage fertig gelesen); die Referenz endet vor WriteFile.
        let rsp = unsafe { &mut (*self.io.as_ptr()).rsp };
        for (slot, u) in rsp.iter_mut().zip(text.encode_utf16().take(RSP_CHARS.saturating_sub(1))) {
            *slot = u;
            n = n.saturating_add(1);
        }
        self.rearm(State::Writing);
        let bytes = u32::try_from(n.saturating_mul(2)).unwrap_or(0);
        // SAFETY: nur die Adresse.
        let rsp = unsafe { &raw const (*self.io.as_ptr()).rsp };
        // SAFETY: rsp fasst n Zeichen und bleibt bis zum Abschluss gueltig.
        let ok = unsafe { WriteFile(self.raw(), rsp.cast(), bytes, std::ptr::null_mut(), self.ov()) };
        if ok == 0 && last_error() != ERROR_IO_PENDING {
            self.reset();
            return false;
        }
        true
    }

    /// `PipeOnEvent`: Ergebnis der abgeschlossenen I/O auswerten.
    pub fn on_event(&mut self) -> Step {
        let mut n = 0u32;
        // SAFETY: I/O abgeschlossen (Ereignis gesetzt) oder nie gestartet.
        let ok = unsafe { GetOverlappedResult(self.raw(), self.ov(), &mut n, 0) } != 0;
        match self.state {
            State::Listening => {
                if !ok && last_error() != ERROR_PIPE_CONNECTED {
                    self.reset();
                    return Step::None;
                }
                if !self.start_read() {
                    self.reset();
                    return Step::Rejected;
                }
                Step::ArmIdle
            }
            State::Reading => {
                if !ok {
                    self.reset(); // Client hat geschlossen, Nachricht zu gross, ...
                    return Step::Rejected;
                }
                let len = usize::try_from(n).unwrap_or(0).min(MAX_REQUEST_BYTES);
                // SAFETY: Lesen abgeschlossen, keine I/O laeuft.
                let req = unsafe { &(*self.io.as_ptr()).req };
                let bytes: Vec<u8> = req.iter().flat_map(|u| u.to_le_bytes()).take(len).collect();
                Step::Request(bytes)
            }
            State::Writing => {
                self.reset(); // eine Transaktion pro Verbindung (verhindert Blockieren)
                Step::Closed
            }
            State::Off => Step::None,
        }
    }

    /// `PipeClientUser`: Benutzer der laufenden Anfrage ("DOMAENE\Benutzer", sonst SID, sonst "?"). Die Clients
    /// verbinden mit SECURITY_IDENTIFICATION: genug, um das Token zu lesen, nie um in ihrem Namen zu handeln.
    pub fn client_user(&self) -> String {
        if self.h.is_none() {
            return "?".to_string();
        }
        // SAFETY: gueltiges Pipe-Handle mit verbundenem Client.
        if unsafe { ImpersonateNamedPipeClient(self.raw()) } == 0 {
            return "?".to_string();
        }
        let mut tok: HANDLE = std::ptr::null_mut();
        // SAFETY: Ausgabe beschreibbar.
        let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut tok) } != 0;
        // Sofort zurueck zur eigenen Identitaet. Scheitert das, darf der Dienst-Thread keinesfalls als Benutzer
        // weiterlaufen: Prozess beenden (der SCM startet den Dienst neu).
        // SAFETY: einfache Systemaufrufe.
        if unsafe { RevertToSelf() } == 0 {
            unsafe { TerminateProcess(GetCurrentProcess(), ERROR_BAD_IMPERSONATION_LEVEL) };
        }
        if !opened {
            return "?".to_string();
        }
        let tok = Handle(tok);
        // TOKEN_USER + SECURITY_MAX_SID_SIZE, 8-Byte-ausgerichtet
        let mut buf = [0u64; 12];
        let mut len = 0u32;
        let size = u32::try_from(std::mem::size_of_val(&buf)).unwrap_or(0);
        // SAFETY: buf fasst size Bytes.
        if unsafe { GetTokenInformation(tok.raw(), TokenUser, buf.as_mut_ptr().cast(), size, &mut len) } == 0 {
            return "?".to_string();
        }
        drop(tok);
        // SAFETY: buf enthaelt jetzt ein TOKEN_USER.
        let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        let (mut name, mut dom) = ([0u16; 128], [0u16; 128]);
        let (mut cn, mut cd) = (128u32, 128u32);
        let mut use_: SID_NAME_USE = 0;
        // SAFETY: Puffer passen zu den Laengen.
        if unsafe {
            LookupAccountSidW(std::ptr::null(), sid, name.as_mut_ptr(), &mut cn, dom.as_mut_ptr(), &mut cd, &mut use_)
        } != 0
        {
            let z = |b: &[u16]| {
                let e = b.iter().position(|&c| c == 0).unwrap_or(b.len());
                String::from_utf16_lossy(b.get(..e).unwrap_or(&[]))
            };
            let (n, d) = (z(&name), z(&dom));
            return if d.is_empty() { n } else { format!("{d}\\{n}") };
        }
        let mut s: *mut u16 = std::ptr::null_mut();
        // SAFETY: sid gueltig; s wird freigegeben.
        if unsafe { ConvertSidToStringSidW(sid, &mut s) } != 0 {
            let _free = Local(s.cast());
            // SAFETY: nullterminiert.
            return unsafe { crate::win::from_wide_ptr(s) };
        }
        "?".to_string()
    }
}

impl Drop for PipeServer {
    fn drop(&mut self) {
        // Laufende I/O schreibt in `ov` und die Puffer: abbrechen und abwarten, bevor sie freigegeben werden.
        if self.h.is_some() && self.state != State::Off {
            let mut n = 0u32;
            // SAFETY: gueltiges Handle; ov lebt noch.
            unsafe {
                CancelIo(self.raw());
                GetOverlappedResult(self.raw(), self.ov(), &mut n, 1);
            }
        }
        // SAFETY: aus Box::leak, keine I/O laeuft mehr.
        drop(unsafe { Box::from_raw(self.io.as_ptr()) });
    }
}

/// `PipeSquatterPid`: Prozess-ID des Servers einer fremden Pipe gleichen Namens (0 = unbekannt). Verbindet anonym:
/// der fremde Server kann den Dienst so weder imitieren noch identifizieren.
pub fn squatter_pid(name: &str) -> u32 {
    let n = wide(name);
    for access in [GENERIC_READ, FILE_READ_ATTRIBUTES] {
        // SAFETY: Name nullterminiert.
        let h = unsafe {
            CreateFileW(
                n.as_ptr(),
                access,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
                std::ptr::null_mut(),
            )
        };
        let Some(h) = Handle::new(h) else { continue };
        let mut pid = 0u32;
        // SAFETY: gueltiges Handle.
        if unsafe { GetNamedPipeServerProcessId(h.raw(), &mut pid) } == 0 {
            pid = 0;
        }
        if pid != 0 {
            return pid;
        }
    }
    0
}
