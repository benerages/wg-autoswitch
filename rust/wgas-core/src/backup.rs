//! Klartext-Container der Sicherung (bis 1.9 `BackupParse` in common.cpp).
//!
//! Aufbau: u32 Anzahl, je Eintrag u8 Typ | u16 Namenslaenge (UTF-16-Einheiten) | Name | u32 Datenlaenge | Daten,
//! alles little endian. Jede Laenge wird gegen den Rest geprueft; bekannte Typen, genau eine config.ini, gueltige
//! und eindeutige Tunnelnamen, Groessengrenzen, keine Bytes am Ende. Ohne Allokation und ohne Panic.

use crate::WChar;
use crate::types::K_MAX_TUNNELS;
use crate::validate::{is_valid_tunnel_name, str_ieq};

/// UTF-16-Einheiten eines Namens (`kBackupNameMax`).
pub const K_BACKUP_NAME_MAX: usize = 64;
/// config.ini + je Tunnel-Dienst zwei (`kBackupMaxEntries` = 1 + 2 * kMaxKnown).
pub const K_BACKUP_MAX_ENTRIES: usize = 1 + 2 * crate::status::K_MAX_KNOWN;
pub const K_BACKUP_CONFIG: u8 = 1;
pub const K_BACKUP_TUNNEL: u8 = 2;
/// `kMaxConfigBytes` / `kMaxTunnelBytes` (src/common.h)
pub const K_MAX_CONFIG_BYTES: u32 = 512 * 1024;
pub const K_MAX_TUNNEL_BYTES: u32 = 64 * 1024;

const _: () = assert!(K_MAX_TUNNELS == 16);

/// Ein Eintrag: Typ, Name (nullterminiert), Lage der Daten im Klartext.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BackupEntryC {
    pub kind: u8,
    pub name: [WChar; K_BACKUP_NAME_MAX + 1],
    pub offset: u32,
    pub len: u32,
}

impl BackupEntryC {
    pub const ZERO: Self = BackupEntryC { kind: 0, name: [0; K_BACKUP_NAME_MAX + 1], offset: 0, len: 0 };
}

/// Leser mit Grenzpruefung: jede Laenge gegen den Rest.
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }
    fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_le_bytes([*b.first()?, *b.get(1)?]))
    }
    fn u32(&mut self) -> Option<u32> {
        let b = self.take(4)?;
        Some(u32::from_le_bytes([*b.first()?, *b.get(1)?, *b.get(2)?, *b.get(3)?]))
    }
}

/// Zerlegt den Container in `out`; Anzahl der Eintraege. Bei `None` ist `out` ganz genullt.
pub fn backup_parse(plain: &[u8], out: &mut [BackupEntryC]) -> Option<usize> {
    let n = parse_into(plain, out);
    if n.is_none() {
        out.fill(BackupEntryC::ZERO);
    }
    n
}

fn parse_into(plain: &[u8], out: &mut [BackupEntryC]) -> Option<usize> {
    let mut r = Reader { data: plain, pos: 0 };
    let n = usize::try_from(r.u32()?).ok()?;
    if n == 0 || n > K_BACKUP_MAX_ENTRIES || n > out.len() {
        return None;
    }
    let mut configs = 0;
    for i in 0..n {
        let mut e = BackupEntryC::ZERO;
        e.kind = r.u8()?;
        let name_len = usize::from(r.u16()?);
        if name_len == 0 || name_len > K_BACKUP_NAME_MAX {
            return None;
        }
        for slot in e.name.iter_mut().take(name_len) {
            let unit = r.u16()?;
            if unit == 0 {
                return None; // kein Nullzeichen im Namen
            }
            *slot = WChar::from(unit);
        }
        e.len = r.u32()?;
        e.offset = u32::try_from(r.pos).ok()?;
        r.take(usize::try_from(e.len).ok()?)?;
        if e.len == 0 {
            return None;
        }
        match e.kind {
            K_BACKUP_CONFIG => {
                configs += 1;
                if configs != 1 || e.len > K_MAX_CONFIG_BYTES {
                    return None;
                }
            }
            K_BACKUP_TUNNEL => {
                if !is_valid_tunnel_name(&e.name) || e.len > K_MAX_TUNNEL_BYTES {
                    return None;
                }
                let earlier = out.get(..i)?;
                if earlier.iter().any(|o| o.kind == K_BACKUP_TUNNEL && str_ieq(&o.name, &e.name)) {
                    return None;
                }
            }
            _ => return None,
        }
        *out.get_mut(i)? = e;
    }
    (r.pos == plain.len() && configs == 1).then_some(n)
}
