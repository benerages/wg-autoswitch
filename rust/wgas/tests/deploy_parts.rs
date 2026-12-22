// (Dateiname ohne "install"/"setup"/"update": Windows verlangt fuer solche Programmnamen sonst Adminrechte.)
// Teile von install/uninstall, die ohne Adminrechte pruefbar sind. Installiert wird nie aus einem Unit-Test: den
// ganzen Ablauf vergleicht tests/compat/Compare-Install.ps1 in der CI mit der C++-Version.
#![cfg(windows)]

use std::path::PathBuf;
use wgas::cli::install::{EXAMPLE_CONFIG, SVC_DESCRIPTION, utf16_with_bom};
use wgas::cli::uninstall::{Flags, clean_dir, purge_data};
use wgas::i18n::{Lang, set_lang, t, t_dyn};
use wgas::tunnels::tunnel_stem_from_file;

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("wgas-rs-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn example_config_is_translated_and_valid() {
    // ein Tippfehler im Schluessel fiele sonst nur durch deutsche Kommentare auf einem englischen Windows auf
    assert!(t_dyn(EXAMPLE_CONFIG).is_some());
    assert!(t_dyn(SVC_DESCRIPTION).is_some());
    let dir = temp("example");
    for lang in [Lang::De, Lang::En] {
        set_lang(lang);
        let file = dir.join("config.ini");
        std::fs::write(&file, utf16_with_bom(t(EXAMPLE_CONFIG))).unwrap();
        let c = wgas::config::load_config(file.to_str().unwrap()).unwrap();
        assert_eq!(c.rule_count, 0);
        assert_eq!(wgas::cli::common::configured_tunnels(&c), ["wg-home"]);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn utf16_text_starts_with_bom() {
    assert_eq!(utf16_with_bom("aä"), [0xFF, 0xFE, b'a', 0, 0xE4, 0]);
    assert_eq!(utf16_with_bom(""), [0xFF, 0xFE]);
}

#[test]
fn tunnel_name_from_file_name() {
    for (file, stem) in [
        ("wg-home.conf.dpapi", Some("wg-home")),
        ("wg-home.conf.dpapi.bak", Some("wg-home")),
        ("wg-home.conf.dpapi.tmp", Some("wg-home")),
        ("WG.CONF.DPAPI", Some("WG")),
        ("a.b.conf", Some("a.b")),
        ("wg-home.conf.bak", None),
        ("notes.txt", None),
        (".conf", None),
        ("bad name!.conf", None),
        ("ä.conf", None),
        ("", None),
    ] {
        assert_eq!(tunnel_stem_from_file(file).as_deref(), stem, "{file}");
    }
}

#[test]
fn uninstall_flags_like_1_10() {
    let f = |a: &[&str]| Flags::parse(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    assert_eq!(f(&[]), Flags { purge: false, keep_files: false });
    assert_eq!(f(&["/PURGE"]), Flags { purge: true, keep_files: false });
    assert_eq!(f(&["--nofiles", "--purge"]), Flags { purge: true, keep_files: true });
    // Unbekanntes wird wie in 1.10 ignoriert, loescht aber nie etwas zusaetzlich
    assert_eq!(f(&["purge", "/purg", "/nofiles "]), Flags { purge: false, keep_files: false });
}

#[test]
fn clean_dir_never_follows_junctions() {
    let root = temp("clean");
    let (dir, other) = (root.join("dir"), root.join("other"));
    std::fs::create_dir(&dir).unwrap();
    std::fs::create_dir(&other).unwrap();
    std::fs::write(other.join("keep.txt"), b"wichtig").unwrap();
    let junction = |link: &PathBuf| {
        let ok = std::process::Command::new("cmd").args(["/d", "/c", "mklink", "/J"]).arg(link).arg(&other).output();
        assert!(ok.unwrap().status.success());
    };
    // Ordner mit Dateien: weg
    std::fs::write(dir.join("a.conf"), b"PrivateKey").unwrap();
    std::fs::write(dir.join("b.txt"), b"x").unwrap();
    assert!(clean_dir(dir.to_str().unwrap(), true));
    assert!(!dir.exists());
    // schon weg: kein Fehler
    assert!(clean_dir(dir.to_str().unwrap(), false));
    // der Ordner selbst ist eine Umleitung: nur sie wird entfernt
    junction(&dir);
    assert!(clean_dir(dir.to_str().unwrap(), true));
    assert!(!dir.exists());
    // eine Umleitung im Ordner: nicht durchlaufen, der Ordner bleibt und wird gemeldet
    std::fs::create_dir(&dir).unwrap();
    junction(&dir.join("sub"));
    std::fs::write(dir.join("a.conf"), b"x").unwrap();
    assert!(!clean_dir(dir.to_str().unwrap(), true));
    assert!(!dir.join("a.conf").exists());
    assert_eq!(std::fs::read(other.join("keep.txt")).unwrap(), b"wichtig");
    std::fs::remove_dir(dir.join("sub")).unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn purge_removes_everything_and_accepts_missing_folders() {
    let root = temp("purge");
    let p = wgas::store::paths::Paths::from_dirs(root.to_str().unwrap(), root.to_str().unwrap()).unwrap();
    let scm = wgas::scm::Scm::open_connect().unwrap();
    // 1.10 meldete ohne Datenordner einen Fehler, obwohl nichts zu entfernen war
    assert!(purge_data(&p, &scm));
    std::fs::create_dir_all(format!(r"{}\edit", p.tun_dir)).unwrap();
    std::fs::create_dir_all(format!(r"{}\update", p.data_dir)).unwrap();
    for f in [
        format!(r"{}\wgas-rs-test-gibt-es-nicht.conf.dpapi", p.tun_dir),
        format!(r"{}\notiz.txt", p.tun_dir),
        format!(r"{}\edit\x.conf", p.tun_dir),
        format!(r"{}\update\paket.msi", p.data_dir),
        format!("{}.bak", p.cfg),
        p.cfg.clone(),
    ] {
        std::fs::write(f, b"x").unwrap();
    }
    assert!(purge_data(&p, &scm));
    assert!(!std::path::Path::new(&p.data_dir).exists());
    // Fremdes im Datenordner bleibt stehen und wird gemeldet
    std::fs::create_dir_all(&p.data_dir).unwrap();
    std::fs::write(format!(r"{}\fremd.txt", p.data_dir), b"x").unwrap();
    assert!(!purge_data(&p, &scm));
    assert!(std::path::Path::new(&p.data_dir).join("fremd.txt").exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn purge_never_follows_redirected_folders() {
    // Ohne Installation darf jeder Benutzer Ordner unter ProgramData anlegen: eine untergeschobene Umleitung darf ein
    // "uninstall /purge" des Administrators nie auf fremde Dateien lenken.
    let root = temp("purge-link");
    let other = root.join("other");
    let make = |link: &std::path::Path| {
        std::fs::create_dir_all(other.join("tunnels")).unwrap();
        for f in ["wichtig.txt", "config.ini", "update.log", "tunnels\\wichtig.txt"] {
            std::fs::write(other.join(f), b"wichtig").unwrap();
        }
        let ok = std::process::Command::new("cmd").args(["/d", "/c", "mklink", "/J"]).arg(link).arg(&other).output();
        assert!(ok.unwrap().status.success());
    };
    let intact = || {
        ["wichtig.txt", "config.ini", "update.log", "tunnels\\wichtig.txt"]
            .iter()
            .all(|f| std::fs::read(other.join(f)).is_ok_and(|d| d == b"wichtig"))
    };
    let p = wgas::store::paths::Paths::from_dirs(root.to_str().unwrap(), root.to_str().unwrap()).unwrap();
    let scm = wgas::scm::Scm::open_connect().unwrap();
    // Datenordner selbst umgeleitet
    make(std::path::Path::new(&p.data_dir));
    assert!(!purge_data(&p, &scm));
    assert!(intact(), "Datenordner");
    std::fs::remove_dir(&p.data_dir).unwrap();
    // nur der Tunnelordner
    std::fs::create_dir(&p.data_dir).unwrap();
    make(std::path::Path::new(&p.tun_dir));
    assert!(!purge_data(&p, &scm));
    assert!(intact(), "Tunnelordner");
    std::fs::remove_dir(&p.tun_dir).unwrap();
    let _ = std::fs::remove_dir_all(&root);
}
