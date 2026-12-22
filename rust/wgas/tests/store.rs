// Speicher und Pruefungen (wie TestDpapi, TestSecureObject, TestReadSmallFileStrict in tests/test_parsers.cpp).
#![cfg(windows)]
use std::path::PathBuf;
use wgas::store::paths::Paths;
use wgas::store::{acl, dpapi, eventlog, files, registry};

const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INVALID_DATA: u32 = 13;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ADMIN_ONLY: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";

fn temp(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("wgas-rs-test-{}-{name}", std::process::id()))
}

fn s(p: &std::path::Path) -> String {
    p.to_string_lossy().into_owned()
}

#[test]
fn dpapi_roundtrip_and_rejections() {
    let conf = b"[Interface]\nPrivateKey = aaaa\n";
    let mut enc = dpapi::protect_tunnel("wg-home", conf).unwrap();
    assert!(enc.len() > conf.len());
    assert_eq!(dpapi::unprotect_tunnel("wg-home", &enc).unwrap(), conf);
    // Datei eines anderen Tunnels (umbenannt oder untergeschoben); Name exakt, nicht ohne Gross/klein
    assert_eq!(dpapi::unprotect_tunnel("wg-office", &enc).err(), Some(ERROR_INVALID_DATA));
    assert!(dpapi::unprotect_tunnel("WG-HOME", &enc).is_err());
    // veraendert, gekuerzt
    let last = enc.len() - 1;
    enc[last] ^= 1;
    assert!(dpapi::unprotect_tunnel("wg-home", &enc).is_err());
    enc[last] ^= 1;
    assert!(dpapi::unprotect_tunnel("wg-home", &enc[..enc.len() / 2]).is_err());
    // ungueltige Parameter
    assert_eq!(dpapi::protect_tunnel("wg-home", b"").err(), Some(ERROR_INVALID_PARAMETER));
    assert_eq!(dpapi::protect_tunnel("", conf).err(), Some(ERROR_INVALID_PARAMETER));
    assert_eq!(dpapi::unprotect_tunnel("", &enc).err(), Some(ERROR_INVALID_PARAMETER));
    assert_eq!(dpapi::unprotect_tunnel("wg-home", &[]).err(), Some(ERROR_INVALID_PARAMETER));
}

#[test]
fn secure_object_checks() {
    let file = temp("acl.ini");
    std::fs::write(&file, b"x").unwrap();
    assert!(!acl::is_secure_object(r"C:\does-not-exist\wgas-test.ini"));
    assert!(!acl::is_secure_object(&s(&file)), "frische Datei im Temp-Ordner ist nicht sicher");
    if !acl::is_elevated_admin() {
        assert!(std::env::var_os("GITHUB_ACTIONS").is_none(), "in der CI muss dieser Test laufen");
        eprintln!("uebersprungen: Dateirechte mit Besitzer Administratoren (keine Adminrechte)");
        let _ = std::fs::remove_file(&file);
        return;
    }
    let f = s(&file);
    acl::apply_sddl(&f, ADMIN_ONLY).unwrap();
    assert!(acl::is_secure_object(&f));
    acl::apply_sddl(&f, "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)").unwrap(); // Lesen fuer alle: sicher
    assert!(acl::is_secure_object(&f));
    acl::apply_sddl(&f, "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FW;;;WD)").unwrap(); // Schreiben fuer alle
    assert!(!acl::is_secure_object(&f));
    acl::apply_sddl(&f, "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x00010000;;;BU)").unwrap(); // nur DELETE
    assert!(!acl::is_secure_object(&f));
    let me = acl::current_user_sid().unwrap();
    acl::apply_sddl(&f, &format!("O:{me}D:P(A;;FA;;;SY)(A;;FA;;;BA)")).unwrap(); // Besitzer: eigenes Konto
    assert!(!acl::is_secure_object(&f));

    // config_is_secure: Datenordner und config.ini muessen beide sicher sein
    let dir = temp("acldir");
    let ds = s(&dir);
    acl::create_secure_dir(&ds, "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)").unwrap();
    let mut p = Paths::from_dirs(r"C:\x", r"C:\y").unwrap();
    p.data_dir = ds.clone();
    p.cfg = format!(r"{ds}\config.ini");
    std::fs::write(&p.cfg, b"x").unwrap();
    acl::apply_sddl(&p.cfg, ADMIN_ONLY).unwrap();
    assert!(acl::config_is_secure(&p).is_ok());
    acl::apply_sddl(&p.cfg, "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FW;;;WD)").unwrap();
    let e = acl::config_is_secure(&p).unwrap_err();
    assert!(e.contains(&p.cfg), "Meldung nennt die Datei: {e}");
    acl::apply_sddl(&p.cfg, ADMIN_ONLY).unwrap();
    acl::apply_sddl(&ds, "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;AU)").unwrap();
    assert!(acl::config_is_secure(&p).is_err());
    // vorhandener Ordner mit fremdem Besitzer wird nicht uebernommen
    acl::apply_sddl(&ds, &format!("O:{me}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")).unwrap();
    assert_eq!(acl::create_secure_dir(&ds, ADMIN_ONLY).err(), Some(ERROR_ACCESS_DENIED));
    acl::apply_sddl(&ds, "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)").unwrap();
    let _ = std::fs::remove_file(&p.cfg);
    let _ = std::fs::remove_dir(&dir);
    let _ = std::fs::remove_file(&file);
}

#[test]
fn read_small_file_strict() {
    let file = temp("read.conf");
    let empty = temp("read-empty.conf");
    let link = temp("read-hardlink.conf");
    let dir = temp("read-dir");
    let _ = std::fs::remove_file(&link);
    let data = b"[Interface]\n";
    std::fs::write(&file, data).unwrap();
    std::fs::write(&empty, b"").unwrap();
    let _ = std::fs::create_dir(&dir);
    let n = data.len();
    assert_eq!(files::read_small_file(&s(&file), 1024, true).unwrap(), data);
    // Grenzen: leer und zu gross ungueltig, genau maxBytes passt
    assert_eq!(files::read_small_file(&s(&file), n - 1, true).err(), Some(ERROR_INVALID_DATA));
    assert_eq!(files::read_small_file(&s(&file), n, true).unwrap().len(), n);
    assert_eq!(files::read_small_file(&s(&empty), 1024, true).err(), Some(ERROR_INVALID_DATA));
    assert_eq!(files::read_small_file(&s(&dir), 1024, false).err(), Some(ERROR_ACCESS_DENIED));
    // Hardlink: streng abgelehnt, sonst erlaubt
    std::fs::hard_link(&file, &link).unwrap();
    assert_eq!(files::read_small_file(&s(&file), 1024, true).err(), Some(ERROR_ACCESS_DENIED));
    assert!(files::read_small_file(&s(&file), 1024, false).is_ok());
    // Symlink (braucht Entwicklermodus oder Adminrechte): streng abgelehnt
    let sym = temp("read-symlink.conf");
    let _ = std::fs::remove_file(&sym);
    if std::os::windows::fs::symlink_file(&file, &sym).is_ok() {
        assert_eq!(files::read_small_file(&s(&sym), 1024, true).err(), Some(ERROR_ACCESS_DENIED));
        let _ = std::fs::remove_file(&sym);
    }
    for p in [&file, &empty, &link] {
        let _ = std::fs::remove_file(p);
    }
    let _ = std::fs::remove_dir(&dir);
}

#[test]
fn wipe_file_overwrites_and_deletes() {
    let f = temp("wipe.txt");
    std::fs::write(&f, b"geheim").unwrap();
    assert!(files::wipe_file(&s(&f)));
    assert!(!f.exists());
    assert!(files::wipe_file(&s(&f)), "fehlende Datei gilt als geloescht");
}

#[test]
fn failsafe_roundtrip_as_admin() {
    if !acl::is_elevated_admin() {
        assert!(std::env::var_os("GITHUB_ACTIONS").is_none(), "in der CI muss dieser Test laufen");
        eprintln!("uebersprungen: HKLM schreiben braucht Adminrechte");
        return;
    }
    let before = registry::failsafe_read();
    registry::failsafe_write("wg-rs-test").unwrap();
    assert_eq!(registry::failsafe_read().as_deref(), Some("wg-rs-test"));
    match before {
        Some(b) => registry::failsafe_write(&b).unwrap(),
        None => registry::failsafe_delete_for_tests(),
    }
}

#[test]
fn service_sid_and_event_log_smoke() {
    if let Some(sid) = acl::service_sid() {
        assert!(sid.starts_with("S-1-5-80-"), "{sid}");
    }
    eventlog::log(eventlog::Level::Info, "wgas Rust-Test: Ereignisprotokoll");
}

#[test]
fn secure_zero_clears_secret_buffers() {
    // volatile, damit der Optimierer das Loeschen vor der Freigabe nicht entfernt (wie SecureZeroMemory)
    let mut key = b"PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=".to_vec();
    wgas::win::secure_zero(&mut key);
    assert!(key.iter().all(|&b| b == 0));
    let mut empty: [u8; 0] = [];
    wgas::win::secure_zero(&mut empty);
}

#[test]
fn secure_data_dir_reports_the_real_error_code() {
    // fehlender Datenordner: der Code von apply_sddl (Pfad nicht gefunden), nicht 0 oder ein alter GetLastError
    let p = Paths::from_dirs(r"C:\x", &s(&temp("gibt-es-nicht"))).unwrap();
    let e = acl::secure_data_dir(&p, "S-1-5-80-1").unwrap_err();
    assert!(e == 2 || e == 3, "Fehlercode {e}");
}
