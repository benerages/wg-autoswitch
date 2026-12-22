// In-App-Update (`wgas update`): Paketwahl, Signatur und Pruefsumme, Programmdateien umbenennen und zurueck, Protokoll.
// Den ganzen Ablauf mit msiexec prueft packaging/msi/Test-Msi.ps1 in der CI.
// (Dateiname ohne "update": Windows verlangt fuer solche Programmnamen sonst Adminrechte.)
#![cfg(windows)]

use std::path::PathBuf;
use wgas::crypto::cng::{sha256_file, verify_ecdsa_p256};
use wgas::update::log::{UpdateLog, format_line};
use wgas::update::msi::{PackageError, choose_package, command_line};
use wgas::update::{RELEASE_KEYS, Swap, verify_files};

#[path = "../build_rs/keys.rs"]
mod keys;

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("wgas-rs-rel-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn path(p: &std::path::Path) -> String {
    p.to_str().unwrap().to_string()
}

// ------------------------------------------------------------------ Release-Schluessel

#[test]
fn embedded_keys_are_those_of_release_key_h() {
    let header = std::fs::read_to_string("../../src/release_key.h").unwrap();
    assert_eq!(keys::parse_keys(&header).unwrap(), RELEASE_KEYS);
    assert_eq!(RELEASE_KEYS[0][..4], [0xaa, 0xed, 0xb7, 0x8b]);
}

#[test]
fn key_header_is_parsed_strictly() {
    let row = |n: usize| format!("    {{ {} }},\n", vec!["0x0f"; n].join(", "));
    let head = "// Kommentar { 0x01 }\ninline constexpr unsigned char kReleaseKeys[][64] = {\n";
    assert_eq!(keys::parse_keys(&format!("{head}{}}};\n", row(64))).unwrap(), [[0x0f; 64]]);
    assert_eq!(keys::parse_keys(&format!("{head}{}{}}};\n", row(64), row(64))).unwrap().len(), 2);
    for bad in [
        String::new(),
        format!("{head}}};\n"),
        format!("{head}{}}};\n", row(63)),
        format!("{head}{}}};\n", row(65)),
        format!("{head}{}", row(64)),                                   // kein Ende
        format!("{head}{}}};\n", row(64).replacen("0x0f", "0x1ff", 1)), // kein Byte
        format!("{head}{}}};\n", row(64).replacen("0x0f", "KEY", 1)),
    ] {
        assert!(keys::parse_keys(&bad).is_err(), "{bad}");
    }
}

// Testschluessel und Signatur wie TestEcdsaSignature in tests/test_parsers.cpp (NICHT der Release-Schluessel)
const PUB: &str = "8511a409da411961615bf5070e28f5b673fb5b92a4f2b5fc39301bde7078eefa\
                   ed09a235081dc025648e142d8e068b4f8ad65a6c3dd9b34ee99a14a8e81f68e9";
const SIG: &str = "1b81756a95819e6e40a9eb9c62752b104ff2f79e9d90b5ad92cc64f6d4920b1c\
                   20b0908d6f36876425494e55655448c1b3e7d8471ed485b1ab6485cbb8bdd43e";
const MSG: &[u8] =
    b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  wg-autoswitch-1.7.0-windows-x64.msi\n";

fn hex(s: &str) -> [u8; 64] {
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

#[test]
fn signature_like_1_10() {
    let (key, sig) = (hex(PUB), hex(SIG));
    assert!(verify_ecdsa_p256(&key, MSG, &sig));
    assert!(!verify_ecdsa_p256(&key, MSG, &sig[..63]));
    assert!(!verify_ecdsa_p256(&key, MSG, &[]));
    assert!(!verify_ecdsa_p256(&key, &MSG[..MSG.len() - 1], &sig));
    let (mut msg, mut bad, mut other) = (MSG.to_vec(), sig, key);
    msg[0] = b'1';
    bad[63] ^= 1;
    other[10] ^= 1;
    assert!(!verify_ecdsa_p256(&key, &msg, &sig));
    assert!(!verify_ecdsa_p256(&key, MSG, &bad));
    assert!(!verify_ecdsa_p256(&other, MSG, &sig), "kein Punkt der Kurve");
    assert!(!RELEASE_KEYS.iter().any(|k| verify_ecdsa_p256(k, MSG, &sig)), "Testschluessel gilt nicht fuer Releases");
}

#[test]
fn package_must_match_the_signed_list() {
    let d = temp("verify");
    let (sums, sig, pkg) = (path(&d.join("sums")), path(&d.join("sig")), path(&d.join("p.msi")));
    std::fs::write(&sums, MSG).unwrap();
    std::fs::write(&sig, hex(SIG)).unwrap();
    std::fs::write(&pkg, b"abc").unwrap();
    assert_eq!(sha256_file(&pkg).unwrap(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    let name = "wg-autoswitch-1.7.0-windows-x64.msi";
    // Signatur gut, Pruefsumme des Pakets falsch
    let (want, actual) = verify_files(&sums, &sig, &pkg, name, &[hex(PUB)]).unwrap_err();
    assert!(want.starts_with("0123456789abcdef") && actual.starts_with("ba7816bf"));
    // Signatur gut, Paket nicht in der Liste
    assert_eq!(verify_files(&sums, &sig, &pkg, "anders.msi", &[hex(PUB)]).unwrap_err().0, "");
    // ohne gueltige Signatur wird die Liste gar nicht erst gelesen
    assert_eq!(verify_files(&sums, &sig, &pkg, name, &RELEASE_KEYS).unwrap_err(), (String::new(), String::new()));
    // Signatur passt, Inhalt der Liste veraendert
    std::fs::write(&sums, [MSG, b"\n"].concat()).unwrap();
    assert_eq!(verify_files(&sums, &sig, &pkg, name, &[hex(PUB)]).unwrap_err().0, "");
    std::fs::remove_file(&sig).unwrap();
    assert!(verify_files(&sums, &sig, &pkg, name, &[hex(PUB)]).is_err());
    std::fs::remove_dir_all(&d).unwrap();
}

// ------------------------------------------------------------------ Paketwahl

#[test]
fn rejects_older_or_two_packages() {
    let cur = [2, 0, 0];
    let choose = |names: &[&str]| choose_package(names.iter().map(|s| s.to_string()), "x64", cur);
    let good = "wg-autoswitch-2.0.1-windows-x64.msi";
    assert_eq!(choose(&[good]), Ok((good.to_string(), [2, 0, 1])));
    // andere Dateien und die andere Architektur zaehlen nicht
    assert!(choose(&["readme.txt", good, "wg-autoswitch-2.0.1-windows-arm64.msi", "x.msi"]).is_ok());
    assert_eq!(choose(&[]), Err(PackageError::Missing));
    assert_eq!(choose(&["wg-autoswitch-2.0.1-windows-arm64.msi"]), Err(PackageError::Missing));
    assert_eq!(choose(&[good, "wg-autoswitch-2.0.2-windows-x64.msi"]), Err(PackageError::Missing));
    assert_eq!(choose(&["wg-autoswitch-2.0.0-windows-x64.msi"]), Err(PackageError::NotNewer([2, 0, 0])));
    assert_eq!(choose(&["wg-autoswitch-1.10.0-windows-x64.msi"]), Err(PackageError::NotNewer([1, 10, 0])));
}

#[test]
fn msiexec_command_line_like_1_10() {
    assert_eq!(
        command_line(r"C:\Windows\system32\msiexec.exe", r"C:\d\update\p.msi", r"C:\d\update-msi.log"),
        "\"C:\\Windows\\system32\\msiexec.exe\" /i \"C:\\d\\update\\p.msi\" /qn /norestart \
         MSIRESTARTMANAGERCONTROL=Disable WGAS_INAPP_UPDATE=1 /l*v \"C:\\d\\update-msi.log\""
    );
}

// ------------------------------------------------------------------ Protokoll

#[test]
fn update_log_lines_match_1_10() {
    let at = [2026, 2, 3, 4, 5, 6, 7];
    assert_eq!(format_line(at, "Dienst angehalten"), b"2026-02-03 04:05:06.007  Dienst angehalten\r\n");
    assert_eq!(format_line(at, "ü"), "2026-02-03 04:05:06.007  ü\r\n".as_bytes());
    let long = format_line(at, &"x".repeat(5000));
    assert!(long.len() == 1023 && long.ends_with(b"x\r\n"));

    let d = temp("log");
    let file = path(&d.join("update.log"));
    std::fs::write(&file, "alter Inhalt, der laenger ist als eine einzelne neue Zeile im Protokoll des Updates")
        .unwrap();
    let log = UpdateLog::open(&file);
    log.line("eins");
    log.line("zwei");
    // waehrend des Updates lesbar
    let text = std::fs::read_to_string(&file).unwrap();
    let lines: Vec<_> = text.lines().map(|l| &l[25..]).collect();
    assert_eq!(lines, ["eins", "zwei"]);
    drop(log);
    UpdateLog::open(&path(&d.join("fehlt").join("x.log"))).line("kein Absturz ohne Datei");
    std::fs::remove_dir_all(&d).unwrap();
}

// ------------------------------------------------------------------ Programmdateien

fn programs(name: &str) -> (PathBuf, UpdateLog) {
    let d = temp(name);
    std::fs::write(d.join("wgas.exe"), b"alt 1").unwrap();
    std::fs::write(d.join("wgas-gui.exe"), b"alt 2").unwrap();
    let log = UpdateLog::open(&path(&d.join("update.log")));
    (d, log)
}

#[test]
fn programs_move_aside_and_back() {
    let (d, log) = programs("swap");
    let mut swap = Swap::new(&path(&d));
    swap.move_aside(&log).unwrap();
    assert!(!d.join("wgas.exe").exists() && !d.join("wgas-gui.exe").exists());
    assert_eq!(std::fs::read(d.join("wgas.exe.old")).unwrap(), b"alt 1");
    // msiexec hat schon neue Dateien abgelegt und scheitert dann
    std::fs::write(d.join("wgas.exe"), b"neu").unwrap();
    assert!(swap.restore(&log));
    assert_eq!(std::fs::read(d.join("wgas.exe")).unwrap(), b"alt 1");
    assert_eq!(std::fs::read(d.join("wgas-gui.exe")).unwrap(), b"alt 2");
    assert!(!d.join("wgas.exe.old").exists() && !d.join("wgas-gui.exe.old").exists());
    drop(log);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn locked_program_rolls_everything_back() {
    use std::os::windows::fs::OpenOptionsExt;
    let (d, log) = programs("locked");
    // Rest eines frueheren Updates, noch in Gebrauch: anderer Name statt Abbruch
    std::fs::write(d.join("wgas.exe.old"), b"uralt").unwrap();
    let used = std::fs::OpenOptions::new().read(true).share_mode(1).open(d.join("wgas.exe.old")).unwrap();
    // Oberflaeche ohne Freigabe zum Umbenennen offen (wie ein Virenscanner)
    let lock = std::fs::OpenOptions::new().read(true).share_mode(1).open(d.join("wgas-gui.exe")).unwrap();
    let mut swap = Swap::new(&path(&d));
    assert_eq!(swap.move_aside(&log), Err(32)); // ERROR_SHARING_VIOLATION
    assert!(!d.join("wgas.exe").exists());
    assert!(swap.restore(&log));
    assert_eq!(std::fs::read(d.join("wgas.exe")).unwrap(), b"alt 1");
    assert_eq!(std::fs::read(d.join("wgas.exe.old")).unwrap(), b"uralt");
    drop((lock, used, log));
    let text = std::fs::read_to_string(d.join("update.log")).unwrap();
    for needle in [
        "noch in Gebrauch (Fehler 32): anderer Name",
        "wgas-gui.exe.old: FEHLGESCHLAGEN (Fehler 32)",
        "Zurueck wgas.exe: ok (Fehler 0)",
    ] {
        assert!(text.contains(needle), "{needle}\n{text}");
    }
    std::fs::remove_dir_all(&d).unwrap();
}
