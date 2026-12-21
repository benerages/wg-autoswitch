// Klartext-Container der Sicherung (bis 1.9 BackupParse in common.cpp; Faelle aus tests/test_parsers.cpp).
use wgas_core::backup::*;
use wgas_core::ffi::*;
use wgas_core::text::{w, wstr};

/// Container von Hand: u32 Anzahl, je Eintrag u8 Typ | u16 Namenslaenge | Name (UTF-16 LE) | u32 Laenge | Daten.
struct Raw(Vec<u8>);

impl Raw {
    fn new(n: u32) -> Self {
        Raw(n.to_le_bytes().to_vec())
    }
    fn entry(mut self, kind: u8, name: &str, data: &[u8]) -> Self {
        self.0.push(kind);
        let units: Vec<u16> = name.encode_utf16().collect();
        self.0.extend((units.len() as u16).to_le_bytes());
        for u in units {
            self.0.extend(u.to_le_bytes());
        }
        self.0.extend((data.len() as u32).to_le_bytes());
        self.0.extend(data);
        self
    }
}

fn parse(b: &[u8]) -> Option<(usize, Vec<BackupEntryC>)> {
    let mut out = vec![BackupEntryC::ZERO; K_BACKUP_MAX_ENTRIES];
    backup_parse(b, &mut out).map(|n| (n, out))
}

fn valid() -> Raw {
    Raw::new(2).entry(K_BACKUP_CONFIG, "config.ini", b"cfg").entry(K_BACKUP_TUNNEL, "wg-a", b"conf")
}

#[test]
fn valid_container() {
    let r = valid();
    let (n, e) = parse(&r.0).unwrap();
    assert_eq!(n, 2);
    assert_eq!((e[0].kind, wstr(&e[0].name)), (K_BACKUP_CONFIG, &w("config.ini")[..]));
    let (o, l) = (e[1].offset as usize, e[1].len as usize);
    assert_eq!(&r.0[o..o + l], b"conf");
    assert_eq!(wstr(&e[1].name), &w("wg-a")[..]);
}

#[test]
fn every_deviation_is_rejected() {
    let r = valid().0;
    let mut cases: Vec<Vec<u8>> = vec![
        r[..r.len() - 1].to_vec(),     // gekuerzt
        [r.clone(), vec![0]].concat(), // Byte am Ende
        Raw::new(0).0,                 // keine Eintraege
        vec![1, 0, 0],                 // zu kurz fuer die Anzahl
    ];
    for (i, v) in [(0usize, 3u8), (0, 1), (5, 0)] {
        let mut t = r.clone();
        t[i] = v; // Anzahl groesser/kleiner, Namenslaenge 0
        cases.push(t);
    }
    let mut t = r.clone();
    t[..4].copy_from_slice(&u32::MAX.to_le_bytes()); // Anzahl-Ueberlauf
    cases.push(t);
    let mut t = r.clone();
    t[..4].copy_from_slice(&(K_BACKUP_MAX_ENTRIES as u32 + 1).to_le_bytes());
    cases.push(t);
    let mut t = r.clone();
    t[5] = 0xFF;
    t[6] = 0xFF; // Namenslaenge 65535
    cases.push(t);
    cases.push(Raw::new(1).entry(K_BACKUP_TUNNEL, "wg-a", b"x").0); // keine config.ini
    cases.push(valid().entry(K_BACKUP_CONFIG, "config.ini", b"2").0); // zwei config.ini
    cases.push(Raw::new(3).entry(1, "config.ini", b"c").entry(2, "wg-a", b"1").entry(2, "WG-A", b"2").0); // doppelt
    cases.push(Raw::new(2).entry(1, "config.ini", b"c").entry(2, "CON", b"1").0); // ungueltiger Tunnelname
    cases.push(Raw::new(2).entry(1, "config.ini", b"c").entry(3, "wg-a", b"1").0); // unbekannter Typ
    cases.push(Raw::new(2).entry(1, "config.ini", b"c").entry(2, "wg-a", b"").0); // leere Daten
    cases.push(Raw::new(2).entry(1, "config.ini", b"c").entry(2, "wg\0a", b"1").0); // Nullzeichen im Namen
    cases.push(Raw::new(2).entry(1, "config.ini", b"c").entry(2, &"a".repeat(65), b"1").0); // Name zu lang
    let big = vec![b'x'; K_MAX_TUNNEL_BYTES as usize + 1];
    cases.push(Raw::new(2).entry(1, "config.ini", b"c").entry(2, "wg-a", &big).0); // Tunnel zu gross
    for (i, c) in cases.iter().enumerate() {
        let mut out = vec![BackupEntryC::ZERO; K_BACKUP_MAX_ENTRIES];
        out[0].kind = 9;
        assert!(backup_parse(c, &mut out).is_none(), "Fall {i}");
        assert!(out.iter().all(|e| e.kind == 0 && e.len == 0 && e.name[0] == 0), "Fall {i}: nicht genullt");
    }
}

#[test]
fn backup_length_overflow_rejected() {
    // Datenlaenge groesser als der Rest (auch nahe u32::MAX): kein Lesen ueber das Ende, kein Ueberlauf
    for len in [5u32, 0x7FFF_FFFF, u32::MAX] {
        let mut r = Raw::new(1).0;
        r.push(K_BACKUP_CONFIG);
        r.extend(1u16.to_le_bytes());
        r.extend(u16::from(b'c').to_le_bytes());
        r.extend(len.to_le_bytes());
        r.extend(b"abcd");
        assert!(parse(&r).is_none(), "{len}");
    }
    // Namenslaenge groesser als der Rest
    let mut r = Raw::new(1).0;
    r.push(K_BACKUP_CONFIG);
    r.extend(64u16.to_le_bytes());
    r.extend([0x41, 0]);
    assert!(parse(&r).is_none());
}

#[test]
fn capacity_limits() {
    let mut r = Raw::new(K_BACKUP_MAX_ENTRIES as u32).entry(1, "config.ini", b"c");
    for i in 0..K_BACKUP_MAX_ENTRIES - 1 {
        r = r.entry(2, &format!("t{i}"), b"1");
    }
    assert_eq!(parse(&r.0).map(|p| p.0), Some(K_BACKUP_MAX_ENTRIES));
    let mut small = vec![BackupEntryC::ZERO; K_BACKUP_MAX_ENTRIES - 1];
    assert!(backup_parse(&r.0, &mut small).is_none()); // passt nicht in out
}

#[test]
fn ffi_backup_parse() {
    let r = valid().0;
    let mut out = vec![BackupEntryC::ZERO; 4];
    let mut count = -1;
    unsafe {
        assert!(wgas_backup_parse(r.as_ptr(), r.len(), out.as_mut_ptr(), 4, &mut count));
        assert_eq!(count, 2);
        assert!(!wgas_backup_parse(r.as_ptr(), 3, out.as_mut_ptr(), 4, &mut count));
        assert_eq!(count, 0);
        assert!(!wgas_backup_parse(r.as_ptr(), r.len(), out.as_mut_ptr(), 0, &mut count));
        assert!(!wgas_backup_parse(core::ptr::null(), 0, out.as_mut_ptr(), 4, &mut count));
    }
}

#[test]
fn ffi_zeroes_output_on_every_failure() {
    let r = valid().0;
    let mut out = vec![BackupEntryC::ZERO; 4];
    out[0].kind = 7;
    out[3].len = 9;
    let mut count = -1;
    unsafe {
        assert!(!wgas_backup_parse(r.as_ptr(), 3, out.as_mut_ptr(), 4, &mut count));
    }
    assert!(out.iter().all(|e| e.kind == 0 && e.len == 0));
}
