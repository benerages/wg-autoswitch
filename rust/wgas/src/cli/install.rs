//! `wgas install` (`CmdInstall`, `MigrateLegacyTunnels` in src/wgas.cpp): Programme kopieren, Dienst einrichten oder
//! aktualisieren, Ordner und Rechte, Tunnel vorbereiten, Dienst starten.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use super::Ctx;
use super::common::{SVC_NAME, commit_failsafe, file_exists, print_error, validate_config};
use super::out::{self, Mode, out, warn};
use super::takeover::{self, InstallGuard};
use crate::cfmt::{Arg, cfmt};
use crate::i18n::t;
use crate::scm::{self, SVC_WAIT_MS, Scm, TState, query_tunnel};
use crate::store::acl::{
    SDDL_ADMIN_DIR, SVC_ACCOUNT, admin_sddl, config_is_secure, create_secure_dir, secure_data_dir, service_sid,
};
use crate::store::files::{is_reparse_point, read_small_file, wipe_file, write_new_secure_file};
use crate::store::paths::Paths;
use crate::store::registry;
use crate::tunnels::{
    PLAIN_SUFFIX, install_tunnel_tx, prepare_all_tunnels, tunnel_file_path, tunnel_service_conf_path,
    write_tunnel_dpapi,
};
use crate::win::{last_error, secure_zero, wide};
use std::os::windows::fs::MetadataExt;
use wgas_core::backup::K_MAX_TUNNEL_BYTES;
use wgas_core::types::LeakMode;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_GEN_FAILURE};
use windows_sys::Win32::Storage::FileSystem::{
    CopyFileW, CreateDirectoryW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
};
use windows_sys::Win32::System::Services::{
    SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ALL_ACCESS, SERVICE_STOPPED,
};

/// Beschreibung des Dienstes (`kSvcDescription`), uebersetzt in der Sprache des Installierenden.
pub const SVC_DESCRIPTION: &str = "Schaltet WireGuard-Tunnel je nach verbundenem Netz automatisch ein oder aus.";
/// Anzeigename (`kSvcDisplay`).
const SVC_DISPLAY: &str = "WG-AutoSwitch";

/// Vorlage fuer config.ini (`kExampleConfig`), Kommentare in der Sprache des Installierenden. Inhalt wie
/// config.example.ini, Regeln aber nur als auskommentiertes Beispiel.
pub const EXAMPLE_CONFIG: &str = concat!(
    "; WG-AutoSwitch - Konfiguration\r\n",
    "; Am einfachsten in der Oberflaeche wgas-gui.exe bearbeiten (Seiten \"Regeln\" und \"Verhalten\").\r\n",
    "; Von Hand: als UTF-16 LE speichern (Editor: Speichern unter > Codierung \"UTF-16 LE\"),\r\n",
    ";   sonst passen SSIDs mit Umlauten nicht. Danach: wgas reload (als Administrator)\r\n",
    "\r\n",
    "[general]\r\n",
    "default_tunnel = wg-home      ; Tunnel fuer alle unbekannten Netze (und Fail-safe)\r\n",
    "debounce_ms = 2500            ; Ruhezeit nach dem letzten Netzereignis\r\n",
    "no_network = off              ; off = ohne Netz Tunnel aus (spart Akku)\r\n",
    "captive_portal = ignore       ; ignore = Tunnel bleibt auch bei Captive Portal an (empfohlen);\r\n",
    "                              ;   zum Anmelden: Tray > \"Im Portal anmelden\" (max. 5 Min. nur der Browser im Netz)\r\n",
    "                              ; wait = bei Hotel-/Zug-Anmeldeseite Tunnel aus, hoechstens 5 Minuten lang\r\n",
    ";health_check = on            ; on = toten Tunnel erkennen (30 s nichts empfangen, obwohl gesendet wird)\r\n",
    "                              ;   und neu starten; off = keine Ueberwachung\r\n",
    ";fallback_tunnel = wg-backup  ; optional: Ersatztunnel, wenn der Tunnel nach 2 Neustarts weiter ausfaellt\r\n",
    "                              ;   (gilt bis zum naechsten Netzwechsel)\r\n",
    ";leak_protection = switching  ; Schutz vor Datenlecks in fremden Netzen (Tunnel-Netzen):\r\n",
    "                              ;   switching = beim Umschalten alles ausser dem Tunnel sperren, bis er laeuft\r\n",
    "                              ;   (hoechstens 30 s); strict = immer nur der Tunnel; off = keine Sperre\r\n",
    "\r\n",
    "; Regeln: Die erste passende Regel gewinnt; alle angegebenen Merkmale muessen passen.\r\n",
    "; tunnel = none (kein Tunnel) verlangt gateway_mac UND dns_suffix, ssid oder bssid.\r\n",
    "; Einfacher: Seite \"Regeln\" > \"Aus aktuellem Netz\", dann \"Uebernehmen\". Werte des aktuellen Netzes: wgas check\r\n",
    ";[network.home-lan]\r\n",
    ";type = ethernet\r\n",
    ";gateway_mac = 00:11:22:33:44:55\r\n",
    ";dns_suffix = home.lan\r\n",
    ";tunnel = none\r\n",
);

/// UTF-16 LE mit BOM: so liest die Profile-API Umlaute korrekt.
pub fn utf16_with_bom(text: &str) -> Vec<u8> {
    std::iter::once(0xFEFF).chain(text.encode_utf16()).flat_map(u16::to_le_bytes).collect()
}

fn copy_file(from: &str, to: &str) -> Result<(), u32> {
    let (f, t) = (wide(from), wide(to));
    // SAFETY: Pfade nullterminiert.
    if unsafe { CopyFileW(f.as_ptr(), t.as_ptr(), 0) } != 0 { Ok(()) } else { Err(last_error()) }
}

fn warn_failed(what: &str, code: u32) {
    warn(&cfmt(t("WARNUNG: %ls fehlgeschlagen (Fehler %lu).\n"), &[Arg::S(what), Arg::U(code.into())]));
}

/// Meldet den Fehler und bricht den Schritt ab.
fn step<T>(what: &str, r: Result<T, u32>) -> Option<T> {
    r.map_err(|e| print_error(what, e)).ok()
}

pub fn run(ctx: &Ctx) -> i32 {
    let p = &ctx.paths;
    let Some(scm) = Scm::open(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE | SC_MANAGER_ENUMERATE_SERVICE) else {
        print_error(t("Dienststeuerung öffnen"), last_error());
        return 1;
    };
    let mut svc = scm.service(SVC_NAME, SERVICE_ALL_ACCESS).ok();
    // lief die alte Version, startet ein Abbruch sie wieder
    let was_active = svc.as_ref().and_then(scm::service_status).is_some_and(|ss| ss.dwCurrentState != SERVICE_STOPPED);
    // Hat das MSI bzw. "wgas update" ihn angehalten, bleibt er nach einem Fehler aus: ein laufender neuer Dienst sperrte
    // wgas.exe, und die alte Version kaeme nicht zurueck
    let start_anyway = was_active || svc.is_none();
    let Some(done) = set_up(p, &scm, &mut svc, start_anyway) else {
        if let Some(s) = svc.as_ref().filter(|_| was_active) {
            let _ = scm::start_service(s);
        }
        return 1;
    };
    if done.tunnels_ok < 2 && out::mode() != Mode::Gui {
        out(&cfmt(
            t(
                "\nNächste Schritte:\n  1. %ls starten (Tray-Symbol)\n  2. Seite «Tunnel» › Importieren (z. B. Datei aus dem OPNsense-Peer-Generator)\n  3. Tray-Symbol anklicken › Als vertraut speichern (aktuelles Netz), oder Seite «Regeln» › Aus aktuellem Netz, dann Übernehmen\n",
            ),
            &[Arg::S(&p.gui_exe)],
        ));
    }
    i32::from(done.had_fail)
}

struct Done {
    had_fail: bool,
    /// Ergebnis von `validate_config`: 2 = Konfiguration gueltig und alle Tunnel installiert
    tunnels_ok: i32,
}

/// Alle Schritte; `None` = abgebrochen (Meldung ausgegeben). `svc` ist danach der Dienst, falls es ihn gibt.
/// `start_anyway`: den Dienst auch dann starten, wenn vorher etwas fehlschlug.
fn set_up(p: &Paths, scm: &Scm, svc: &mut Option<Scm>, start_anyway: bool) -> Option<Done> {
    // Aktualisierung: alte Version anhalten - Dateien erst ersetzen, wenn sie wirklich steht.
    if let Some(s) = svc.as_ref() {
        step(t("Dienst anhalten"), scm::stop_and_wait(s, SVC_WAIT_MS))?;
    }
    copy_programs(p)?;
    let s = configure_service(p, scm, svc)?;
    register(p);

    let Some(sid) = service_sid() else {
        print_error(t("Dienst-SID ermitteln"), last_error());
        return None;
    };
    let (cfg_secure, mut had_fail) = prepare_data(p, &sid)?;

    // Eigene Tunneldienste laufen aus einer Kopie der mitgelieferten Dateien; ohne sie bleibt alles, wie es ist
    let host = takeover::needed(p, scm)
        .then(|| crate::runtime::deploy(p))
        .and_then(|r| r.map_err(|e| warn_failed(t("WireGuard-Bestandteile bereitstellen"), e)).ok());
    // Der Dienst steht und kann nicht sperren: das uebernimmt dieses Programm, solange ein laufender Tunnel wechselt
    let mode = config_is_secure(p).and_then(|()| crate::config::load_config(&p.cfg));
    let mode = mode.map_or(LeakMode::SWITCHING, |c| c.leak_mode);
    let running = host.as_ref().and_then(|h| takeover::running_to_switch(p, scm, h));
    let guard = match &running {
        Some(name) => InstallGuard::hold(mode, p, name),
        None => InstallGuard::default(),
    };
    // Tunnel: Klartext-Altbestand verschluesseln, Starttyp Manuell + Start/Stop-Recht fuer den Dienst
    let plain = takeover::plain_services(p, scm);
    if host.is_some() && !migrate_legacy_tunnels(p, &sid) {
        warn(t(
            "WARNUNG: Nicht alle Tunnel wurden auf verschlüsselte Speicherung umgestellt; die betroffenen Dateien und Dienste sind unverändert.\n",
        ));
    }
    if let Some(name) = &running {
        guard.refresh(name);
    }
    let changes = host.as_ref().map_or_else(Vec::new, |h| takeover::run(p, scm, &sid, h, &guard, plain));
    prepare_all_tunnels(p, Some(&sid)); // meldet Probleme selbst als Warnung
    // Portal-Anmeldung: Das Dienstkonto darf WFP-Transaktionen oeffnen und eigene Filter anlegen
    // (die Standardrechte der Filter-Engine erlauben das nur Administratoren und Netzwerkdiensten).
    if let Err(e) = crate::wfp::grant_service(&sid, true) {
        warn(&cfmt(
            t(
                "WARNUNG: Firewall-Rechte für die Portal-Anmeldung nicht gesetzt (Fehler 0x%08lX); die Portal-Anmeldung ist nicht verfügbar.\n",
            ),
            &[Arg::U(e.into())],
        ));
    }
    let mut tunnels_ok = 0;
    if cfg_secure {
        let (v, cfg) = validate_config(&p.cfg);
        tunnels_ok = v;
        match cfg {
            Some(c) if v > 0 => had_fail |= !commit_failsafe(&c),
            _ => warn(t("WARNUNG: Konfiguration ungültig – Fail-safe-Tunnel nicht gespeichert.\n")),
        }
    }

    // Gescheitert heisst: das MSI stellt die alte Version wieder her. Vor dem Start, damit der Dienst nicht dazwischenschaltet
    if had_fail {
        takeover::undo(p, scm, &sid, &changes, &guard);
        if !start_anyway {
            return None;
        }
    }
    // Starten - Erfolg erst, wenn der Dienst wirklich laeuft
    match scm::start_and_wait(s, SVC_WAIT_MS) {
        Err(e) => {
            print_error(t("Dienst starten"), e);
            if !had_fail {
                takeover::undo(p, scm, &sid, &changes, &guard);
            }
            had_fail = true;
        }
        Ok(()) => {
            out(&cfmt(
                t("Dienst «%ls» installiert und gestartet (startet automatisch mit Windows).\n"),
                &[Arg::S(SVC_NAME)],
            ));
            guard.hand_over();
        }
    }
    if !had_fail {
        takeover::clean_up(p, scm);
    }
    Some(Done { had_fail, tunnels_ok })
}

/// Programme nach %ProgramFiles%\WgAutoSwitch (nur Administratoren duerfen dort schreiben).
fn copy_programs(p: &Paths) -> Option<()> {
    let own = step(t("Eigener Pfad"), crate::process::own_path())?;
    let dir = wide(&p.prog_dir);
    // SAFETY: dir nullterminiert; Rechte erbt der Ordner von %ProgramFiles%.
    if unsafe { CreateDirectoryW(dir.as_ptr(), std::ptr::null()) } == 0 {
        let e = last_error();
        if e != ERROR_ALREADY_EXISTS {
            print_error(t("Programmordner anlegen"), e);
            return None;
        }
    }
    if own.eq_ignore_ascii_case(&p.exe) {
        return Some(());
    }
    step(t("Kopieren nach Programme"), copy_file(&own, &p.exe))?;
    // Oberflaeche und WireGuard-Bestandteile aus demselben Ordner mitnehmen, falls vorhanden.
    if let Some((folder, _)) = own.rsplit_once('\\') {
        // nur alle zusammen: nie verschiedene Staende mischen
        let files = || crate::runtime::FILES.iter().chain(&[crate::runtime::LICENSES]);
        if files().all(|f| crate::runtime::trusted(&own, &format!(r"{folder}\{f}"))) {
            for f in files() {
                let from = format!(r"{folder}\{f}");
                step(t("Kopieren nach Programme"), copy_file(&from, &format!(r"{}\{f}", p.prog_dir)))?;
            }
        }
        let gui = format!(r"{folder}\wgas-gui.exe");
        if crate::runtime::trusted(&own, &gui) && copy_file(&gui, &p.gui_exe).is_err() {
            warn(t("WARNUNG: wgas-gui.exe liess sich nicht kopieren (läuft sie noch? Im Tray beenden).\n"));
        }
    }
    Some(())
}

/// Dienst anlegen oder aktualisieren: zuerst ohne Konto, dann Dienst-SID + virtuelles Konto.
fn configure_service<'a>(p: &Paths, scm: &Scm, svc: &'a mut Option<Scm>) -> Option<&'a Scm> {
    let bin = format!("\"{}\" service", p.exe);
    let s: &'a Scm = match svc {
        Some(s) => {
            step(t("Dienst aktualisieren"), scm::update_auto_service(s, &bin, SVC_DISPLAY))?;
            s
        }
        None => {
            let new = step(t("Dienst anlegen"), scm::create_auto_service(scm, SVC_NAME, SVC_DISPLAY, &bin))?;
            svc.insert(new)
        }
    };
    step(t("Dienst-SID setzen"), scm::set_unrestricted_sid(s))?;
    step(t("Virtuelles Dienstkonto setzen"), scm::set_account(s, SVC_ACCOUNT))?;
    if let Err(e) = scm::set_description(s, t(SVC_DESCRIPTION)) {
        warn_failed(t("Dienstbeschreibung setzen"), e);
    }
    // Mindestrechte; SeCreateGlobalPrivilege fuer das Zustandssignal an die Oberflaeche.
    if let Err(e) = scm::set_privileges(s, &["SeChangeNotifyPrivilege", "SeCreateGlobalPrivilege"]) {
        warn(&cfmt(
            t("WARNUNG: Dienst-Privilegien konnten nicht eingeschränkt werden (Fehler %lu).\n"),
            &[Arg::U(e.into())],
        ));
    }
    // Neustart nach Absturz UND nach Beenden mit Fehlercode. Fehler wie bei der Dienst-SID: ohne Neustart bliebe ein
    // abgestuerzter Dienst aus (MSI scheitert sichtbar).
    step(t("Neustart nach Fehlern einrichten"), scm::set_restart_on_failure(s))?;
    Some(s)
}

/// Ereignisquelle (der Meldungstext steckt als Ressource in wgas.exe) und Schluessel fuer den Fail-safe-Tunnel.
fn register(p: &Paths) {
    if let Err(e) = registry::register_event_source(&p.exe) {
        warn_failed(t("Ereignisquelle registrieren"), e);
    }
    if let Err(e) = registry::create_settings_key() {
        warn_failed(registry::REG_KEY, e);
    }
}

/// Datenordner, Beispielkonfiguration, Dateirechte (Reparse-Points/fremde Besitzer ablehnen).
/// Ergebnis: (config.ini vertrauenswuerdig, ein Schritt schlug fehl).
fn prepare_data(p: &Paths, sid: &str) -> Option<(bool, bool)> {
    let dirs = create_secure_dir(&p.data_dir, &admin_sddl(true, Some(sid)))
        .and_then(|()| create_secure_dir(&p.tun_dir, SDDL_ADMIN_DIR));
    step(t("Dateirechte setzen"), dirs)?;
    let existed = file_exists(&p.cfg);
    if !existed {
        let text = utf16_with_bom(t(EXAMPLE_CONFIG));
        let wrote = if is_reparse_point(&p.cfg) {
            Err(ERROR_ACCESS_DENIED)
        } else {
            write_new_secure_file(&p.cfg, &text, &admin_sddl(false, Some(sid)))
        };
        step(t("config.ini schreiben"), wrote)?;
        out(&cfmt(t("Beispielkonfiguration angelegt: %ls\n"), &[Arg::S(&p.cfg)]));
    }
    // Eine vorgefundene config.ini, die Nicht-Admins aendern konnten, wird nicht durch neue Rechte "geheilt" und nicht
    // uebernommen (der Dienst bleibt im Fail-safe, bis setconfig sie ersetzt).
    if existed && let Err(msg) = config_is_secure(p) {
        warn(&cfmt(t("WARNUNG: %ls\n"), &[Arg::S(&msg)]));
        return Some((false, false));
    }
    let failed = step(t("Dateirechte setzen"), secure_data_dir(p, sid)).is_none();
    Some((true, failed))
}

/// `MigrateLegacyTunnels`: Klartext-Tunneldateien aus <= 1.5.2 (<name>.conf) auf <name>.conf.dpapi umstellen. Nie ein
/// Schluesselverlust: Dienste laufen ueber `install_tunnel_tx` (Rueckabwicklung bei Fehlern), Klartext wird erst nach
/// gepruefter verschluesselter Kopie geloescht. `false` = nicht alles umgestellt.
fn migrate_legacy_tunnels(p: &Paths, sid: &str) -> bool {
    let Ok(dir) = std::fs::read_dir(&p.tun_dir) else { return !std::path::Path::new(&p.tun_dir).exists() };
    // Namen vorab sammeln: das Umstellen legt im selben Ordner Dateien an und loescht welche
    let mut ok = true;
    let mut stems = Vec::new();
    for entry in dir {
        let Ok((name, meta)) = entry.and_then(|e| Ok((e.file_name(), e.metadata()?))) else {
            ok = false;
            continue;
        };
        if meta.file_attributes() & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            continue;
        }
        let Some(name) = name.to_str() else { continue };
        let Some(dot) = name.rfind('.') else { continue };
        if let Some((stem, ext)) = name.split_at_checked(dot)
            && ext.eq_ignore_ascii_case(PLAIN_SUFFIX)
            && wgas_core::validate::is_valid_tunnel_name(&stem.encode_utf16().collect::<Vec<u16>>())
        {
            stems.push(stem.to_string());
        }
    }
    if stems.is_empty() {
        return ok;
    }
    let Some(scm) = Scm::open(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE) else {
        print_error(t("Dienststeuerung öffnen"), last_error());
        return false;
    };
    for stem in &stems {
        if migrate_one(p, &scm, stem, sid) {
            out(&cfmt(t("Tunnel «%ls» wird jetzt verschlüsselt gespeichert (DPAPI).\n"), &[Arg::S(stem)]));
        } else {
            ok = false;
        }
    }
    ok
}

fn migrate_one(p: &Paths, scm: &Scm, stem: &str, sid: &str) -> bool {
    let (Some(legacy), Some(final_path)) = (tunnel_file_path(p, stem, false), tunnel_file_path(p, stem, true)) else {
        return false;
    };
    let max = usize::try_from(K_MAX_TUNNEL_BYTES).unwrap_or(0);
    let Some(mut plain) = step(&legacy, read_small_file(&legacy, max, true)) else { return false };
    let done = if query_tunnel(scm, stem) != TState::Missing {
        if tunnel_service_conf_path(scm, stem).is_some_and(|c| c.eq_ignore_ascii_case(&legacy)) {
            install_tunnel_tx(p, scm, stem, &plain, Some(sid), false).is_some()
        } else {
            warn(&cfmt(
                t("WARNUNG: Der Dienst von «%ls» verwendet nicht %ls – Datei nicht umgestellt.\n"),
                &[Arg::S(stem), Arg::S(&legacy)],
            ));
            false
        }
    } else if file_exists(&final_path) {
        warn(&cfmt(
            t("WARNUNG: Für «%ls» gibt es schon eine verschlüsselte Datei; %ls bleibt unverändert. Bitte prüfen.\n"),
            &[Arg::S(stem), Arg::S(&legacy)],
        ));
        false
    } else {
        let wrote = step(&final_path, write_tunnel_dpapi(stem, &plain, &final_path)).is_some();
        if wrote && !wipe_file(&legacy) {
            let e = last_error();
            warn(&cfmt(
                t("WARNUNG: %ls liess sich nicht löschen (Fehler %lu).\n"),
                &[Arg::S(&legacy), Arg::U(if e != 0 { e } else { ERROR_GEN_FAILURE }.into())],
            ));
        }
        wrote
    };
    secure_zero(&mut plain); // privater Schluessel
    done
}
