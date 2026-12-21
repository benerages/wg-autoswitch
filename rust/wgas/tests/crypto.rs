// Sicherung (WGASBK01) und Tunnel-Export (ZIP mit AES-256, AE-2): gleiche Bytes wie 1.10 und dieselben Fehlerfaelle
// wie TestBackupCrypto/TestZipAes in tests/test_parsers.cpp. Die Dateien in tests/fixtures hat die C++-Version
// geschrieben (build.cmd test -> build\zip-interop).
#![cfg(windows)]

use wgas::crypto::backup::{self, Container, HEADER_BYTES, ITERATIONS, MAX_FILE_BYTES, MIN_ITERATIONS, TAG_BYTES};
use wgas::crypto::zipaes::{self, SALT_BYTES, ZipFile};
use wgas_core::backup::{K_BACKUP_CONFIG, K_BACKUP_TUNNEL};
use windows_sys::Win32::Foundation::{
    ERROR_BAD_FORMAT, ERROR_INVALID_DATA, ERROR_INVALID_PARAMETER, ERROR_INVALID_PASSWORD,
};

const PW: &[u8] = b"richtiges Pferd 9";
const ZIP_PW: &[u8] = b"WG-AutoSwitch test 9";
const TUN1: &[u8] = b"[Interface]\nPrivateKey = aaaa\n\n[Peer]\nPublicKey = bbbb\nAllowedIPs = 0.0.0.0/0\n";
const TUN2: &[u8] = b"[Interface]\r\nPrivateKey = cccc\r\n[Peer]\r\nPublicKey = dddd\r\n";
const CPP_BACKUP: &[u8] = include_bytes!("fixtures/backup-1.10.wgasbackup");
const CPP_ZIP: &[u8] = include_bytes!("fixtures/tunnels-1.10.zip");

fn config() -> Vec<u8> {
    "\u{feff}[general]\r\ndefault_tunnel = wg-home\r\n".encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn container() -> Container {
    let mut c = Container::new();
    c.add(K_BACKUP_CONFIG, "config.ini", &config()).unwrap();
    c.add(K_BACKUP_TUNNEL, "wg-home", TUN1).unwrap();
    c.add(K_BACKUP_TUNNEL, "wg-office", TUN2).unwrap();
    c
}

#[test]
fn backup_from_1_10_decrypts() {
    let plain = backup::decrypt(CPP_BACKUP, PW).unwrap();
    assert_eq!(&*plain, container().bytes());
    let e = backup::parse(&plain).unwrap();
    let got: Vec<_> = e.iter().map(|e| (e.kind, e.name.as_str(), e.data)).collect();
    let cfg = config();
    assert_eq!(
        got,
        [
            (K_BACKUP_CONFIG, "config.ini", &cfg[..]),
            (K_BACKUP_TUNNEL, "wg-home", TUN1),
            (K_BACKUP_TUNNEL, "wg-office", TUN2)
        ]
    );
}

#[test]
fn backup_bytes_match_1_10_with_same_salt() {
    // Salz und Nonce aus der C++-Datei: jede Abweichung in Kopf, Ableitung, AAD oder Tag faellt auf
    let random: [u8; 28] = CPP_BACKUP[12..40].try_into().unwrap();
    let file = backup::encrypt_with(container().bytes(), PW, ITERATIONS, &random).unwrap();
    assert!(file == CPP_BACKUP);
}

#[test]
fn backup_round_trip_and_tampering() {
    let c = container();
    let file = backup::encrypt(c.bytes(), PW, MIN_ITERATIONS).unwrap();
    assert_eq!(file.len(), HEADER_BYTES + c.bytes().len() + TAG_BYTES);
    assert_eq!(&*backup::decrypt(&file, PW).unwrap(), c.bytes());
    let other = backup::encrypt(c.bytes(), PW, MIN_ITERATIONS).unwrap();
    assert_ne!(file[12..40], other[12..40], "Salz und Nonce zufaellig");

    let fails = |data: &[u8], pw: &[u8]| backup::decrypt(data, pw).err();
    assert_eq!(fails(&file, b"richtiges Pferd 8"), Some(ERROR_INVALID_PASSWORD));
    assert_eq!(fails(&file, &PW[..PW.len() - 1]), Some(ERROR_INVALID_PASSWORD));
    assert_eq!(fails(&file, b""), Some(ERROR_INVALID_PASSWORD));
    let n = file.len();
    for (at, x, want) in [
        (n - 1, 0x01, ERROR_INVALID_PASSWORD),
        (n - TAG_BYTES, 0x80, ERROR_INVALID_PASSWORD),
        (HEADER_BYTES + 5, 0x01, ERROR_INVALID_PASSWORD),
        (8, 0x01, ERROR_INVALID_PASSWORD),  // AAD: Iterationen 100001
        (12, 0x01, ERROR_INVALID_PASSWORD), // Salz
        (28, 0x01, ERROR_INVALID_PASSWORD), // Nonce
        (0, 0x01, ERROR_BAD_FORMAT),
        (7, 0x03, ERROR_BAD_FORMAT),  // "WGASBK02"
        (11, 0x80, ERROR_BAD_FORMAT), // Iterationen ueber der Obergrenze
    ] {
        let mut t = file.clone();
        t[at] ^= x;
        assert_eq!(fails(&t, PW), Some(want), "Byte {at}");
    }
    let mut t = file.clone();
    t[8..12].fill(0);
    assert_eq!(fails(&t, PW), Some(ERROR_BAD_FORMAT), "0 Iterationen");
    for cut in [0, 1, 8, 12, HEADER_BYTES, HEADER_BYTES + 3 + TAG_BYTES] {
        assert_eq!(fails(&file[..cut], PW), Some(ERROR_BAD_FORMAT), "gekuerzt auf {cut}");
    }
    assert_eq!(fails(&file[..n - 1], PW), Some(ERROR_INVALID_PASSWORD));
    let mut longer = file.clone();
    longer.push(0);
    assert_eq!(fails(&longer, PW), Some(ERROR_INVALID_PASSWORD));
    longer.resize(MAX_FILE_BYTES + 1, 0);
    assert_eq!(fails(&longer, PW), Some(ERROR_BAD_FORMAT));

    assert_eq!(backup::encrypt(c.bytes(), b"", ITERATIONS).err(), Some(ERROR_INVALID_PARAMETER));
    assert_eq!(backup::encrypt(c.bytes(), PW, MIN_ITERATIONS - 1).err(), Some(ERROR_INVALID_PARAMETER));
    assert_eq!(backup::encrypt(&c.bytes()[..3], PW, ITERATIONS).err(), Some(ERROR_INVALID_PARAMETER));
}

#[test]
fn container_rejects_bad_entries() {
    let mut c = Container::new();
    for (kind, name, data) in [
        (3, "x", &b"x"[..]),
        (K_BACKUP_TUNNEL, "", b"x"),
        (K_BACKUP_TUNNEL, "bad/name", b"x"),
        (K_BACKUP_TUNNEL, "wg", b""),
        (K_BACKUP_CONFIG, &"n".repeat(65), b"x"),
        (K_BACKUP_TUNNEL, "wg", &[b'x'; 64 * 1024 + 1]),
    ] {
        assert_eq!(c.add(kind, name, data), Err(ERROR_INVALID_PARAMETER), "{name}");
    }
    // hoechstens 65 Eintraege; der Puffer waechst dabei mehrmals
    c.add(K_BACKUP_CONFIG, "config.ini", b"x").unwrap();
    for i in 0..64 {
        c.add(K_BACKUP_TUNNEL, &format!("wg-{i}"), &[b'x'; 4096]).unwrap();
    }
    assert_eq!(c.add(K_BACKUP_TUNNEL, "zu-viel", b"x"), Err(ERROR_INVALID_PARAMETER));
    assert_eq!(backup::parse(c.bytes()).unwrap().len(), 65);
    assert!(backup::parse(&c.bytes()[..c.bytes().len() - 1]).is_none());
}

fn interop_files(big: &[u8]) -> [ZipFile<'_>; 3] {
    [
        ZipFile { name: "wg-home.conf", data: TUN1 },
        ZipFile { name: "wg-office.conf", data: TUN2 },
        ZipFile { name: "wg-big.conf", data: big },
    ]
}

/// Wie `big` in TestZipAes: laenger als 4096 Byte, der AES-Zaehler laeuft ueber das erste Byte hinaus.
fn big() -> Vec<u8> {
    (0..5000usize).map(|i| if i % 61 == 60 { b'\n' } else { b'A' + (i % 26) as u8 }).collect()
}

#[test]
fn zip_matches_1_10_with_fixed_salt() {
    let big = big();
    let files = interop_files(&big);
    zipaes::verify(CPP_ZIP, &files, ZIP_PW).unwrap();
    // Salze und Zeitstempel aus der C++-Datei uebernehmen
    let mut salts = Vec::new();
    let mut at = 0;
    for f in &files {
        let salt = at + 30 + f.name.len() + 11;
        salts.push(<[u8; SALT_BYTES]>::try_from(&CPP_ZIP[salt..salt + SALT_BYTES]).unwrap());
        at = salt + SALT_BYTES + 2 + f.data.len() + 10;
    }
    let stamp = <[u8; 4]>::try_from(&CPP_ZIP[10..14]).unwrap();
    assert!(zipaes::build_with(&files, ZIP_PW, &salts, stamp).unwrap() == CPP_ZIP);
}

#[test]
fn zip_round_trip_and_tampering() {
    let files = [ZipFile { name: "wg-home.conf", data: TUN1 }, ZipFile { name: "wg-office.conf", data: TUN2 }];
    let z = zipaes::build(&files, ZIP_PW).unwrap();
    assert_ne!(z, zipaes::build(&files, ZIP_PW).unwrap(), "Salz zufaellig");
    let check = |z: &[u8], f: &[ZipFile], pw: &[u8]| zipaes::verify(z, f, pw).err();
    assert_eq!(check(&z, &files, ZIP_PW), None);
    assert_eq!(check(&z, &files, PW), Some(ERROR_INVALID_PASSWORD));
    assert_eq!(check(&z, &files[..1], ZIP_PW), Some(ERROR_INVALID_DATA));
    assert_eq!(check(&z, &files, b""), Some(ERROR_INVALID_DATA));
    let cd = u32::from_le_bytes(z[z.len() - 6..z.len() - 2].try_into().unwrap()) as usize;
    // Name, Offset, Extrafeld, CRC im zentralen Verzeichnis; Inhalt; Ende
    for at in [cd + 46, cd + 42, cd + 46 + 12, cd + 16, 53 + SALT_BYTES + 2 + 5, z.len() - 1, 6, 30] {
        let mut t = z.clone();
        t[at] ^= 1;
        assert_eq!(check(&t, &files, ZIP_PW), Some(ERROR_INVALID_DATA), "Byte {at}");
    }
    for cut in [0, 29, 60, cd, z.len() - 1] {
        assert_eq!(check(&z[..cut], &files, ZIP_PW), Some(ERROR_INVALID_DATA), "gekuerzt auf {cut}");
    }
}

#[test]
fn zip_rejects_bad_names_and_passwords() {
    let build = |names: &[&str], pw: &[u8]| {
        let files: Vec<_> = names.iter().map(|name| ZipFile { name, data: TUN1 }).collect();
        zipaes::build(&files, pw).err()
    };
    for names in [&["..\\x.conf"][..], &["a/b"], &["c:x"], &["B\u{fc}ro.conf"], &[""], &["."], &[".."], &["a b"], &[]] {
        assert_eq!(build(names, ZIP_PW), Some(ERROR_INVALID_PARAMETER), "{names:?}");
    }
    assert_eq!(build(&["wg-home.conf", "WG-Home.conf"], ZIP_PW), Some(ERROR_INVALID_PARAMETER));
    assert_eq!(build(&[".home.conf"], ZIP_PW), None);
    for pw in [&b""[..], "P\u{e4}sswort-\u{fc} 1".as_bytes(), b"abc\tdefgh"] {
        assert_eq!(build(&["x.conf"], pw), Some(ERROR_INVALID_PARAMETER));
    }
    assert!(zipaes::build(&[ZipFile { name: "x.conf", data: b"" }], ZIP_PW).is_err());
}

// ------------------------------------------------------------------ /pwfile

use wgas::cli::password::{Purpose, get, read_password_file};

fn pwfile(name: &str, data: &[u8]) -> String {
    let p = std::env::temp_dir().join(format!("wgas-rs-pw-{}-{name}", std::process::id()));
    std::fs::write(&p, data).unwrap();
    let p = p.to_str().unwrap().to_string();
    // wie von der Oberflaeche angelegt: Besitzer ist der Benutzer (bei erhoehten Prozessen sonst die Administratoren)
    let sid = wgas::store::acl::current_user_sid().unwrap();
    wgas::store::acl::apply_sddl(&p, &format!("O:{sid}D:(A;;FA;;;{sid})")).unwrap();
    p
}

#[test]
fn password_file_is_read_once_and_deleted() {
    let long = "\u{1F511}".repeat(256); // 256 Zeichen, 512 UTF-16-Einheiten
    for (name, data, want) in [
        ("plain", &b"geheim 123"[..], Some(&b"geheim 123"[..])),
        ("bom", b"\xEF\xBB\xBFgeheim\r\n\r\n", Some(b"geheim")),
        ("utf8", "Pässwort".as_bytes(), Some("Pässwort".as_bytes())),
        ("long", long.as_bytes(), Some(long.as_bytes())),
        ("toolong", &[b'x'; 257], None),
        ("empty", b"", None),
        ("newline", b"\n", None),
        ("twolines", b"a\nb", None),
        ("nul", b"a\0b", None),
        ("ansi", b"P\xE4ss", None),
        ("huge", &[b'x'; 4097], None),
    ] {
        let p = pwfile(name, data);
        assert_eq!(read_password_file(&p).as_deref(), want, "{name}");
        assert!(!std::path::Path::new(&p).exists(), "{name}: Datei geloescht");
    }
}

#[test]
fn password_file_links_are_refused_and_kept() {
    let p = pwfile("target", b"geheim 123");
    let link = format!("{p}.lnk");
    std::fs::hard_link(&p, &link).unwrap();
    assert!(read_password_file(&link).is_none());
    assert_eq!(std::fs::read(&p).unwrap(), b"geheim 123");
    std::fs::remove_file(&link).unwrap();
    // schreibgeschuetzt: lesen, aber stehen lassen
    let mut perm = std::fs::metadata(&p).unwrap().permissions();
    perm.set_readonly(true);
    std::fs::set_permissions(&p, perm.clone()).unwrap();
    assert_eq!(read_password_file(&p).as_deref(), Some(&b"geheim 123"[..]));
    assert!(std::path::Path::new(&p).exists());
    #[allow(clippy::permissions_set_readonly_false)]
    perm.set_readonly(false);
    std::fs::set_permissions(&p, perm).unwrap();
    std::fs::remove_file(&p).unwrap();
    assert!(read_password_file(&p).is_none(), "fehlende Datei");
}

#[test]
fn password_rules_per_command() {
    let ok = |purpose: Purpose, data: &str| get(Some(&pwfile("rule", data.as_bytes())), purpose).is_some();
    assert!(!ok(Purpose::Backup, "1234567") && ok(Purpose::Backup, "12345678"));
    assert!(ok(Purpose::Backup, "\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}\u{e4}"));
    assert!(!ok(Purpose::Backup, "\u{e4}\u{e4}\u{e4}\u{e4}"), "4 Zeichen, 8 Bytes");
    assert!(ok(Purpose::Restore, "1"), "alte Sicherungen mit kurzem Passwort");
    assert!(!ok(Purpose::Export, "1234567") && ok(Purpose::Export, "12345678"));
    assert!(!ok(Purpose::Export, "Pässwort 1"));
}

// ------------------------------------------------------------------ Schreiben mit Rueckleseprobe

#[test]
fn verified_write_never_damages_the_target() {
    use wgas::cli::backup::write_verified_file;
    let dir = std::env::temp_dir().join(format!("wgas-rs-verified-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("a.bin");
    let target = file.to_str().unwrap();
    let fail = "Fehler %lu\n";
    assert!(write_verified_file(target, b"eins", |b| b == b"eins", fail));
    assert_eq!(std::fs::read(&file).unwrap(), b"eins");
    // Pruefung scheitert: alte Datei bleibt, kein Zwischenstand
    assert!(!write_verified_file(target, b"zwei", |_| false, fail));
    assert_eq!(std::fs::read(&file).unwrap(), b"eins");
    assert!(!write_verified_file(dir.to_str().unwrap(), b"zwei", |_| true, fail), "Ziel ist ein Ordner");
    assert!(write_verified_file(target, b"zwei", |_| true, fail));
    assert_eq!(std::fs::read(&file).unwrap(), b"zwei");
    assert!(!write_verified_file(dir.join("fehlt").join("x").to_str().unwrap(), b"x", |_| true, fail));
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    std::fs::remove_dir_all(&dir).unwrap();
}
