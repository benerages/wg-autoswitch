//! Gemeinsame Bausteine der Befehle (wie die CLI-Helfer in src/wgas.cpp und Anzeige-Helfer in src/common.cpp):
//! Fehlermeldungen mit Systemtext, Adminpruefung und -sperre, Dienst benachrichtigen, Audit-Eintraege, Anzeige
//! der Netzmerkmale, Pruefen der Konfiguration und Nachfuehren des Fail-safe-Tunnels.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::out::{err, out, warn};
use crate::cfmt::{Arg, cfmt};
use crate::config::load_config;
use crate::i18n::t;
use crate::scm::{Scm, TState, query_tunnel};
use crate::store::eventlog::{self, Level};
use crate::store::registry;
use crate::win::{Handle, Local, last_error, wide};
use wgas_core::WChar;
use wgas_core::decide::match_rule;
use wgas_core::text::wstr;
use wgas_core::types::{Config, Connectivity, IfKind};
use windows_sys::Win32::Foundation::{
    ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NOT_ACTIVE, GENERIC_READ, WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, OPEN_EXISTING, ReadFile};
use windows_sys::Win32::System::Diagnostics::Debug::{
    FORMAT_MESSAGE_FROM_SYSTEM, FORMAT_MESSAGE_IGNORE_INSERTS, FormatMessageW,
};
use windows_sys::Win32::System::Services::{
    ControlService, SC_MANAGER_CONNECT, SERVICE_STATUS, SERVICE_USER_DEFINED_CONTROL,
};
use windows_sys::Win32::System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject};
use windows_sys::Win32::System::WindowsProgramming::GetUserNameW;

/// Name des Dienstes (`kSvcName`).
pub const SVC_NAME: &str = "WgAutoSwitch";
/// Benutzerdefinierter Steuercode "Konfiguration neu laden" (`kCtrlReload`).
pub const CTRL_RELOAD: u32 = 128;
const ADMIN_MUTEX: &str = r"Global\WgAutoSwitchAdmin";
const ADMIN_LOCK_MS: u32 = 30_000;

/// Text eines nullterminierten Puffers aus wgas-core.
pub fn ws(buf: &[WChar]) -> String {
    String::from_utf16_lossy(wstr(buf))
}

/// `SysMessage`: Systemtext zu einem Fehlercode, einzeilig, ohne Leerzeichen/Punkte am Ende.
pub fn sys_message(code: u32) -> String {
    let mut buf = [0u16; 256];
    // SAFETY: buf fasst 256 Zeichen; keine Einfuegungen.
    let n = unsafe {
        FormatMessageW(
            FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            std::ptr::null(),
            code,
            0,
            buf.as_mut_ptr(),
            256,
            std::ptr::null(),
        )
    };
    let n = usize::try_from(n).unwrap_or(0).min(buf.len());
    let mut s: String = String::from_utf16_lossy(buf.get(..n).unwrap_or(&[]))
        .chars()
        .map(|c| if matches!(c, '\r' | '\n' | '\t') { ' ' } else { c })
        .collect();
    while s.ends_with(' ') || s.ends_with('.') {
        s.pop();
    }
    s
}

/// `PrintError`: "Fehler: <was> (<code>: <Systemtext>)".
pub fn print_error(what: &str, code: u32) {
    err(&cfmt(t("Fehler: %ls (%lu: %ls)\n"), &[Arg::S(what), Arg::U(code.into()), Arg::S(&sys_message(code))]));
}

/// `RequireAdmin`.
pub fn require_admin() -> bool {
    if crate::store::acl::is_elevated_admin() {
        return true;
    }
    err(t("Dieser Befehl braucht eine Eingabeaufforderung «Als Administrator ausführen».\n"));
    false
}

/// Systemweite Sperre fuer aendernde Admin-Befehle (`AcquireAdminLock`); wird beim Verlassen freigegeben.
pub struct AdminLock(Handle);

impl Drop for AdminLock {
    fn drop(&mut self) {
        // SAFETY: eigenes Mutex-Handle, von diesem Thread gehalten.
        unsafe { ReleaseMutex(self.0.raw()) };
    }
}

/// `None` = nicht erhalten (Meldung ist ausgegeben). `WAIT_ABANDONED` gilt als erhalten (Vorgaenger abgestuerzt).
pub fn acquire_admin_lock() -> Option<AdminLock> {
    let what = t("Sperre für Admin-Aktionen");
    let sddl = wide("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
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
        print_error(what, last_error());
        return None;
    }
    let _free = Local(sd);
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let name = wide(ADMIN_MUTEX);
    // SAFETY: sa und name gueltig.
    let Some(h) = Handle::new(unsafe { CreateMutexW(&sa, 0, name.as_ptr()) }) else {
        print_error(what, last_error());
        return None;
    };
    // SAFETY: gueltiges Handle.
    let w = unsafe { WaitForSingleObject(h.raw(), ADMIN_LOCK_MS) };
    if w == WAIT_OBJECT_0 || w == WAIT_ABANDONED {
        return Some(AdminLock(h));
    }
    let we = last_error();
    drop(h);
    if w == WAIT_TIMEOUT {
        err(t("Fehler: Eine andere Admin-Aktion von WG-AutoSwitch läuft noch. Bitte warten und erneut versuchen.\n"));
    } else {
        print_error(what, we);
    }
    None
}

/// `SendControl`: benutzerdefinierten Steuercode an den Dienst schicken; 0 oder Win32-Fehler.
pub fn send_control(code: u32) -> u32 {
    let Some(scm) = Scm::open(SC_MANAGER_CONNECT) else { return last_error() };
    let svc = match scm.service(SVC_NAME, SERVICE_USER_DEFINED_CONTROL) {
        Ok(s) => s,
        Err(e) => return e,
    };
    // SAFETY: ss beschreibbar.
    let mut ss: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    // SAFETY: gueltiges Dienst-Handle.
    if unsafe { ControlService(svc.raw(), code, &mut ss) } == 0 { last_error() } else { 0 }
}

/// `NotifyService`: false nur bei einem echten Fehler (nicht installiert/gestartet ist nur ein Hinweis).
pub fn notify_service() -> bool {
    match send_control(CTRL_RELOAD) {
        0 => out(t("Dienst hat die Änderung übernommen.\n")),
        ERROR_SERVICE_NOT_ACTIVE => out(t("Hinweis: Dienst läuft nicht («sc start WgAutoSwitch»).\n")),
        ERROR_SERVICE_DOES_NOT_EXIST => out(t("Hinweis: Dienst ist noch nicht installiert («wgas install»).\n")),
        e => {
            print_error(t("Dienst benachrichtigen"), e);
            return false;
        }
    }
    true
}

/// `AuditAdmin`: wer hat was geaendert (Ereignisprotokoll).
pub fn audit_admin(cmd: &str, args: &[String], ok: bool) {
    // wie Appendf in wchar_t detail[768]: hoechstens 767 Zeichen
    let mut detail: Vec<u16> = Vec::new();
    for a in args {
        detail.extend(format!(" \"{a}\"").encode_utf16());
    }
    detail.truncate(767);
    let detail = String::from_utf16_lossy(&detail);
    let mut user = [0u16; 257];
    let mut cch = 257u32;
    // SAFETY: user fasst cch Zeichen.
    let name = if unsafe { GetUserNameW(user.as_mut_ptr(), &mut cch) } != 0 { ws16(&user) } else { "?".to_string() };
    let args = [Arg::S(cmd), Arg::S(&detail), Arg::S(&name)];
    if ok {
        eventlog::log(Level::Info, &cfmt(t("Admin-Aktion «%ls%ls» von %ls ausgeführt."), &args));
    } else {
        eventlog::log(Level::Warning, &cfmt(t("Admin-Aktion «%ls%ls» von %ls fehlgeschlagen."), &args));
    }
}

fn ws16(buf: &[u16]) -> String {
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(buf.get(..n).unwrap_or(&[]))
}

pub use crate::store::files::file_exists;

pub fn kind_name(k: IfKind) -> &'static str {
    match k {
        IfKind::ETHERNET => t("LAN"),
        IfKind::WIFI => t("WLAN"),
        IfKind::MOBILE => t("Mobilfunk"),
        _ => t("Andere"),
    }
}

pub fn kind_key(k: IfKind) -> &'static str {
    match k {
        IfKind::ETHERNET => "ethernet",
        IfKind::WIFI => "wifi",
        IfKind::MOBILE => "mobile",
        _ => "other",
    }
}

pub fn conn_name(c: Connectivity) -> &'static str {
    match c {
        Connectivity::NONE => t("keine"),
        Connectivity::LOCAL => t("nur lokal"),
        Connectivity::CONSTRAINED => t("eingeschränkt (Captive Portal)"),
        Connectivity::INTERNET => "Internet",
        _ => t("unbekannt"),
    }
}

/// `TunnelLabel`: Name des Tunnels `idx` oder "kein Tunnel".
pub fn tunnel_label(c: &Config, idx: i32) -> String {
    match usize::try_from(idx) {
        Ok(i) if idx < c.tunnel_count => c.tunnels.get(i).map(|n| ws(n)).unwrap_or_default(),
        _ => t("kein Tunnel").to_string(),
    }
}

pub fn mac_to_str(m: &[u8; 6]) -> String {
    let [a, b, c, d, e, f] = *m;
    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}

/// `PrintSnapshot`.
pub fn print_snapshot(c: Option<&Config>, s: &crate::net::Snapshot, conn: Connectivity) {
    if !s.ok {
        out(t("  Netzwerkzustand nicht lesbar.\n"));
        return;
    }
    if s.ifs.is_empty() {
        out(t("  Keine verbundene Schnittstelle mit Gateway.\n"));
    }
    for f in &s.ifs {
        out(&format!("  [{}] {}\n", kind_name(f.kind), ws(&f.alias)));
        let mac = mac_to_str(&f.gw_mac);
        let gw = if f.has_mac { mac.as_str() } else { t("(nicht ermittelbar)") };
        out(&cfmt(t("      Gateway-MAC : %ls\n"), &[Arg::S(gw)]));
        let dns = ws(&f.dns_suffix);
        let dns_txt = if dns.is_empty() { t("(keines)") } else { dns.as_str() };
        out(&cfmt(t("      DNS-Suffix  : %ls\n"), &[Arg::S(dns_txt)]));
        if f.kind == IfKind::WIFI {
            let ssid = ws(&f.ssid);
            if f.ssid_lossy {
                out(&cfmt(
                    t("      SSID        : %ls (kein gültiges UTF-8 – für Regeln nicht verwendbar)\n"),
                    &[Arg::S(&ssid)],
                ));
            } else {
                let txt = if f.has_ssid { ssid.as_str() } else { t("(nicht lesbar – Standortdienste?)") };
                out(&format!("      SSID        : {txt}\n"));
            }
            let bssid = mac_to_str(&f.bssid);
            let txt = if f.has_bssid { bssid.as_str() } else { t("(nicht lesbar)") };
            out(&format!("      BSSID       : {txt}\n"));
        }
        if let Some(c) = c {
            let r = match_rule(c, f);
            match usize::try_from(r).ok().and_then(|i| c.rules.get(i)) {
                Some(rule) => out(&cfmt(
                    t("      Regel       : network.%ls -> %ls\n"),
                    &[Arg::S(&ws(&rule.name)), Arg::S(&tunnel_label(c, rule.tunnel))],
                )),
                None => out(&cfmt(
                    t("      Regel       : keine passende -> Standard %ls\n"),
                    &[Arg::S(&tunnel_label(c, c.default_tunnel))],
                )),
            }
        }
    }
    out(&cfmt(t("  Konnektivität: %ls\n"), &[Arg::S(conn_name(conn))]));
}

/// `PrintSuggestions`: Regelvorschlaege fuer Netze ohne passende Regel.
pub fn print_suggestions(c: Option<&Config>, s: &crate::net::Snapshot) {
    let mut k = 0u32;
    for f in &s.ifs {
        if c.is_some_and(|c| match_rule(c, f) >= 0) {
            continue;
        }
        if k == 0 {
            out(t("\nVorschlag für config.ini (Name anpassen; tunnel = none oder ein Tunnelname):\n"));
        }
        k = k.saturating_add(1);
        out(&format!("\n[network.net-{k}]\ntype = {}\n", kind_key(f.kind)));
        if f.has_ssid {
            out(&format!("ssid = {}\n", ws(&f.ssid)));
        }
        if f.has_mac {
            out(&format!("gateway_mac = {}\n", mac_to_str(&f.gw_mac)));
        }
        let dns = ws(&f.dns_suffix);
        if !dns.is_empty() {
            out(&format!("dns_suffix = {dns}\n"));
        }
        out("tunnel = none\n");
        if !f.has_mac {
            out(t("; ACHTUNG: Gateway-MAC nicht ermittelbar – dieses Netz kann nicht als vertraut gelten.\n"));
        } else if dns.is_empty() && !f.has_ssid {
            out(t("; ACHTUNG: nur Gateway-MAC vorhanden – für tunnel = none fehlt ein zweites Merkmal.\n"));
        }
    }
}

/// `CheckEncoding`: warnt, wenn config.ini Nicht-ASCII enthaelt, aber nicht UTF-16 LE ist (erste 4 KiB).
pub fn check_encoding(path: &str) {
    let w = wide(path);
    // SAFETY: w nullterminiert.
    let Some(h) = Handle::new(unsafe {
        CreateFileW(w.as_ptr(), GENERIC_READ, FILE_SHARE_READ, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut())
    }) else {
        return;
    };
    let mut b = [0u8; 4096];
    let mut n = 0u32;
    // SAFETY: b fasst 4096 Bytes.
    let ok = unsafe { ReadFile(h.raw(), b.as_mut_ptr(), 4096, &mut n, std::ptr::null_mut()) } != 0;
    drop(h);
    let data = b.get(..usize::try_from(n).unwrap_or(0)).unwrap_or(&[]);
    if !ok || data.len() < 2 || data.starts_with(&[0xFF, 0xFE]) {
        return;
    }
    if data.iter().any(|&c| c >= 0x80) {
        warn(t(
            "WARNUNG: config.ini enthält Sonderzeichen, ist aber nicht als UTF-16 LE gespeichert.\n         Umlaute in SSIDs werden falsch gelesen. Editor: Speichern unter > Codierung UTF-16 LE.\n",
        ));
    }
}

/// `ValidateConfig`: 0 = ungueltig, 1 = gueltig aber Tunnel fehlen, 2 = alles in Ordnung; dazu die Konfiguration.
pub fn validate_config(path: &str) -> (i32, Option<Box<Config>>) {
    let c = match load_config(path) {
        Ok(c) => c,
        Err(e) => {
            out(&cfmt(t("Konfiguration UNGÜLTIG: %ls\n"), &[Arg::S(&e)]));
            return (0, None);
        }
    };
    out(&cfmt(
        t("Konfiguration gültig. Regeln: %d, Standardtunnel «%ls».\n"),
        &[Arg::I(c.rule_count.into()), Arg::S(&tunnel_label(&c, c.default_tunnel))],
    ));
    let mut result = 2;
    if let Some(scm) = Scm::open(SC_MANAGER_CONNECT) {
        for name in configured_tunnels(&c) {
            if query_tunnel(&scm, &name) == TState::Missing {
                warn(&cfmt(
                    t("WARNUNG: Tunnel «%ls» ist nicht installiert (wgas import <datei>.conf).\n"),
                    &[Arg::S(&name)],
                ));
                result = 1;
            }
        }
    }
    (result, Some(c))
}

/// Tunnelnamen der Konfiguration (die ersten `tunnel_count`).
pub fn configured_tunnels(c: &Config) -> Vec<String> {
    let n = usize::try_from(c.tunnel_count).unwrap_or(0);
    c.tunnels.iter().take(n).map(|t| ws(t)).collect()
}

/// `CommitFailsafe`: einzige Stelle, die den Fail-safe-Tunnel aus einer gueltigen Konfiguration nachfuehrt; nur
/// ein installierter Standardtunnel wird uebernommen.
pub fn commit_failsafe(c: &Config) -> bool {
    if c.default_tunnel < 0 || c.default_tunnel >= c.tunnel_count {
        return false;
    }
    let def = tunnel_label(c, c.default_tunnel);
    let Some(scm) = Scm::open(SC_MANAGER_CONNECT) else {
        print_error(t("Dienststeuerung öffnen"), last_error());
        return false;
    };
    let s = query_tunnel(&scm, &def);
    drop(scm);
    if s == TState::Missing {
        warn(&cfmt(
            t("WARNUNG: Fail-safe-Tunnel nicht geändert – Standardtunnel «%ls» ist nicht installiert.\n"),
            &[Arg::S(&def)],
        ));
        return true;
    }
    if let Err(e) = registry::failsafe_write(&def) {
        print_error(t("Fail-safe-Tunnel speichern"), e);
        return false;
    }
    true
}
