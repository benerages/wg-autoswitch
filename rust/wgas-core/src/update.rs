//! Parser der Update-Pruefung (bis 1.9 in update.cpp/common.cpp): Release-JSON von GitHub, SHA256SUMS.txt und
//! der Name des MSI-Pakets.
//!
//! Sicherheitsrelevant: Nur Adressen der Form `https://github.com/<repo>/releases/download/<tag>/<datei>` mit
//! genau einem sicheren Tag-Segment und sicherem Dateinamen werden uebernommen; verschachtelte Objekte koennen
//! keine Felder vortaeuschen. Ohne Allokation und ohne Indexierung, die einen Panic ausloesen koennte.

use crate::WChar;
use crate::text::{str_copy, wstr};
use crate::validate::{parse_version, starts_with_i, str_eq};

/// Spiegel von `UpdateInfo` (src/update.h).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct UpdateInfo {
    pub available: bool,
    pub version: [u32; 3],
    pub tag: [WChar; 32],
    pub page_url: [WChar; 256],
    pub pkg_url: [WChar; 512],
    pub pkg_name: [WChar; 128],
    pub sums_url: [WChar; 512],
    pub sig_url: [WChar; 512],
    pub notes: [WChar; 1200],
}

impl UpdateInfo {
    /// Alle Bytes 0.
    pub fn zeroed() -> Self {
        // SAFETY: nur Zahlen, bool und Felder davon.
        unsafe { core::mem::zeroed() }
    }
}

const fn ch(c: char) -> WChar {
    c as WChar
}

/// ASCII-Literal als `WChar`-Feld (zur Uebersetzungszeit).
macro_rules! w {
    ($s:literal) => {{
        const B: &[u8] = $s.as_bytes();
        const N: usize = B.len();
        const W: [WChar; N] = {
            let mut w = [0 as WChar; N];
            let mut i = 0;
            while i < N {
                w[i] = B[i] as WChar;
                i += 1;
            }
            w
        };
        &W
    }};
}

pub const SUMS_NAME: &[WChar] = w!("SHA256SUMS.txt");
pub const SIG_NAME: &[WChar] = w!("SHA256SUMS.txt.sig");

// ---------------------------------------------------------------- Paketname

/// `wg-autoswitch-<x.y.z>-windows-<arch>.msi`, genau so (Kleinschreibung wie im Release; Praefix ohne Rueck-
/// sicht auf Gross/Klein). Liefert die Version.
pub fn parse_msi_package_name(name: &[WChar], arch: &[WChar]) -> Option<[u32; 3]> {
    const PREFIX: &[WChar] = w!("wg-autoswitch-");
    let (name, arch) = (wstr(name), wstr(arch));
    if arch.is_empty() || !starts_with_i(name, PREFIX) {
        return None;
    }
    let v = name.get(PREFIX.len()..)?;
    let dash = v.iter().position(|&c| c == ch('-'))?;
    if dash >= 24 {
        return None;
    }
    let (ver_text, tail) = v.split_at_checked(dash)?;
    if matches!(ver_text.first(), Some(&c) if c == ch('v') || c == ch('V')) {
        return None;
    }
    let ver = parse_version(ver_text)?;
    // "-windows-<arch>.msi" muss in 48 Zeichen passen (Puffer in 1.9)
    const MID: &[WChar] = w!("-windows-");
    const EXT: &[WChar] = w!(".msi");
    if MID.len() + arch.len() + EXT.len() >= 48 {
        return None;
    }
    let rest = tail.strip_prefix(MID)?;
    let rest = rest.strip_prefix(arch)?;
    (rest == EXT).then_some(ver)
}

// ---------------------------------------------------------------- SHA256SUMS.txt

/// Hex-Pruefsumme (64 Zeichen, Schreibweise wie in der Datei) zu `file`; Zeilen "hash␠␠name" oder "hash␠*name",
/// CRLF und ein UTF-8-BOM am Anfang erlaubt. Der Name wird byteweise (UTF-8) verglichen.
pub fn parse_sha256sums(text: &[u8], file: &[WChar]) -> Option<[u8; 64]> {
    let text = text.split(|&b| b == 0).next().unwrap_or(&[]);
    let text = text.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(text);
    let mut name_buf = [0u8; 127];
    let name_len = utf8_of(wstr(file), &mut name_buf)?;
    let want = name_buf.get(..name_len)?;
    if want.is_empty() {
        return None;
    }
    for line in text.split(|&b| b == b'\n') {
        let hash_end = line.iter().position(|&b| b == b' ' || b == b'\t').unwrap_or(line.len());
        let (hash, rest) = line.split_at_checked(hash_end)?;
        let rest = match rest.iter().position(|&b| b != b' ' && b != b'\t') {
            Some(i) => rest.get(i..).unwrap_or(&[]),
            None => &[],
        };
        let name = rest.strip_prefix(b"*").unwrap_or(rest); // sha256sum-Binaermodus
        let end = name.iter().rposition(|&b| b != b'\r' && b != b' ').map_or(0, |i| i + 1);
        let name = name.get(..end).unwrap_or(&[]);
        if hash.len() == 64 && name == want && hash.iter().all(u8::is_ascii_hexdigit) {
            let mut out = [0u8; 64];
            out.copy_from_slice(hash.get(..64)?);
            return Some(out);
        }
    }
    None
}

/// UTF-8 von `s` (einzelne Surrogates als U+FFFD, wie WideCharToMultiByte ohne Flags) in `out`; Laenge oder
/// `None`, wenn es nicht passt.
fn utf8_of(s: &[WChar], out: &mut [u8]) -> Option<usize> {
    let mut o = 0usize;
    for c in chars_of(s) {
        let mut tmp = [0u8; 4];
        for &b in c.encode_utf8(&mut tmp).as_bytes() {
            *out.get_mut(o)? = b;
            o += 1;
        }
    }
    Some(o)
}

/// Zeichen eines `WChar`-Texts (Windows: UTF-16 mit Ersatzzeichen fuer einzelne Surrogates).
#[cfg(windows)]
fn chars_of(s: &[WChar]) -> impl Iterator<Item = char> + '_ {
    char::decode_utf16(s.iter().copied()).map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
}

/// Zeichen eines `WChar`-Texts (Linux: ein Zeichen je Einheit).
#[cfg(not(windows))]
fn chars_of(s: &[WChar]) -> impl Iterator<Item = char> + '_ {
    s.iter().map(|&c| char::from_u32(c).unwrap_or(char::REPLACEMENT_CHARACTER))
}

// ---------------------------------------------------------------- Release-JSON

/// Begrenzter UTF-8-Puffer wie in update.cpp: ein Zeichen nur, wenn es samt Nullzeichen ganz passt.
struct Bytes<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl Bytes<'_> {
    fn fits(&self, n: usize) -> bool {
        self.len + n < self.buf.len()
    }
    fn push(&mut self, b: u8) {
        if self.fits(1)
            && let Some(slot) = self.buf.get_mut(self.len)
        {
            *slot = b;
            self.len += 1;
        }
    }
    /// `AppendUtf8`: Codepunkt 0 wird '?'.
    fn push_cp(&mut self, cp: u32) {
        let cp = if cp == 0 { u32::from(b'?') } else { cp };
        let Some(c) = char::from_u32(cp) else { return };
        let mut tmp = [0u8; 4];
        let enc = c.encode_utf8(&mut tmp).as_bytes();
        if self.fits(enc.len()) {
            for &b in enc {
                if let Some(slot) = self.buf.get_mut(self.len) {
                    *slot = b;
                    self.len += 1;
                }
            }
        }
    }
    fn text(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }
}

fn at(js: &[u8], p: usize) -> Option<u8> {
    js.get(p).copied()
}

fn skip_ws(js: &[u8], p: &mut usize) {
    while matches!(at(js, *p), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        *p += 1;
    }
}

fn read_hex4(js: &[u8], p: &mut usize) -> Option<u32> {
    let digits = js.get(*p..p.checked_add(4)?)?;
    let mut v = 0u32;
    for &d in digits {
        v = v * 16 + char::from(d).to_digit(16)?;
    }
    *p += 4;
    Some(v)
}

/// `ReadJsonRawString`: String ab `js[p] == '"'`, Escapes aufgeloest (UTF-8, Nullzeichen als '?'). `p` steht
/// danach hinter dem schliessenden '"'. `false` ohne '"' am Anfang oder ohne Ende.
fn read_string(js: &[u8], p: &mut usize, mut out: Option<&mut Bytes>) -> bool {
    if at(js, *p) != Some(b'"') {
        return false;
    }
    *p += 1;
    while let Some(mut c) = at(js, *p).filter(|&c| c != b'"') {
        *p += 1;
        if c == b'\\'
            && let Some(e) = at(js, *p)
        {
            *p += 1;
            match e {
                b'n' => c = b'\n',
                b'r' => c = b'\r',
                b't' => c = b'\t',
                b'b' | b'f' => c = b' ',
                b'u' => {
                    let cp = match read_hex4(js, p) {
                        None => u32::from(b'?'),
                        Some(hi @ 0xD800..=0xDBFF) if at(js, *p) == Some(b'\\') && at(js, *p + 1) == Some(b'u') => {
                            let mut p2 = *p + 2;
                            match read_hex4(js, &mut p2) {
                                Some(lo @ 0xDC00..=0xDFFF) => {
                                    *p = p2;
                                    0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                                }
                                _ => u32::from(b'?'),
                            }
                        }
                        Some(0xD800..=0xDFFF) => u32::from(b'?'),
                        Some(cp) => cp,
                    };
                    if let Some(o) = out.as_deref_mut() {
                        o.push_cp(cp);
                    }
                    continue;
                }
                _ => c = e,
            }
        }
        if c == 0 {
            c = b'?';
        }
        if let Some(o) = out.as_deref_mut() {
            o.push(c);
        }
    }
    if *p >= js.len() {
        return false;
    }
    *p += 1; // schliessendes '"'
    true
}

/// `SkipJsonValue`: String, Objekt/Array (Klammertiefe) oder Zahl/Literal.
fn skip_value(js: &[u8], p: &mut usize) {
    skip_ws(js, p);
    match at(js, *p) {
        None => {}
        Some(b'"') => {
            read_string(js, p, None);
        }
        Some(b'{' | b'[') => {
            let mut depth = 0i64;
            while let Some(c) = at(js, *p) {
                if c == b'"' {
                    read_string(js, p, None);
                    continue;
                }
                if c == b'{' || c == b'[' {
                    depth += 1;
                } else if c == b'}' || c == b']' {
                    depth -= 1;
                    if depth <= 0 {
                        *p += 1;
                        return;
                    }
                }
                *p += 1;
            }
        }
        Some(_) => {
            while matches!(at(js, *p), Some(c) if !matches!(c, b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')) {
                *p += 1;
            }
        }
    }
}

/// `Utf8ToWideTrunc`: UTF-8 (ungueltige Folgen als U+FFFD) nach `out`, gekuerzt auf `out.len() - 1` Einheiten.
fn utf8_to_wide(src: &[u8], out: &mut [WChar]) {
    let Some((last, head)) = out.split_last_mut() else { return };
    let mut slots = head.iter_mut();
    let mut n = 0usize;
    'all: for chunk in src.utf8_chunks() {
        let chars = chunk.valid().chars().chain((!chunk.invalid().is_empty()).then_some(char::REPLACEMENT_CHARACTER));
        for c in chars {
            let mut tmp = [0u16; 2];
            #[cfg(windows)]
            let units = c.encode_utf16(&mut tmp).iter().map(|&u| u as WChar);
            #[cfg(not(windows))]
            let units = {
                let _ = &mut tmp;
                core::iter::once(c as WChar)
            };
            for u in units {
                match slots.next() {
                    Some(s) => {
                        *s = u;
                        n += 1;
                    }
                    None => break 'all,
                }
            }
        }
    }
    match head.get_mut(n) {
        Some(s) => *s = 0,
        None => *last = 0,
    }
}

/// Tag als einzelnes Pfadsegment: [A-Za-z0-9._+-], 1..64 Zeichen, nicht mit '.' beginnend, kein "..".
fn is_safe_tag_segment(s: &[WChar]) -> bool {
    let ok = |c: WChar| is_alnum(c) || [ch('.'), ch('_'), ch('-'), ch('+')].contains(&c);
    !s.is_empty()
        && s.len() <= 64
        && s.first() != Some(&ch('.'))
        && s.iter().all(|&c| ok(c))
        && !s.windows(2).any(|w| w == [ch('.'), ch('.')])
}

/// Dateiname eines Release-Assets: [A-Za-z0-9._-], 1..127 Zeichen, kein "..", kein Punkt am Anfang/Ende.
fn is_safe_asset_name(s: &[WChar]) -> bool {
    let ok = |c: WChar| is_alnum(c) || [ch('.'), ch('_'), ch('-')].contains(&c);
    !s.is_empty()
        && s.len() <= 127
        && s.iter().all(|&c| ok(c))
        && !s.windows(2).any(|w| w == [ch('.'), ch('.')])
        && s.first() != Some(&ch('.'))
        && s.last() != Some(&ch('.'))
}

/// [A-Za-z0-9]
fn is_alnum(c: WChar) -> bool {
    u8::try_from(c).is_ok_and(|b| b.is_ascii_alphanumeric())
}

/// Dateiname in `url`, wenn sie genau `prefix` + `<tag>/<datei>` ist (prefix = ".../releases/download/").
fn asset_file_name<'a>(url: &'a [WChar], prefix: &[WChar]) -> Option<&'a [WChar]> {
    if !starts_with_i(url, prefix) {
        return None;
    }
    let rest = url.get(prefix.len()..)?;
    let slash = rest.iter().position(|&c| c == ch('/'))?;
    let (tag, fname) = rest.split_at_checked(slash)?;
    let fname = fname.get(1..)?;
    (is_safe_tag_segment(tag) && is_safe_asset_name(fname)).then_some(fname)
}

/// Prefix "https://github.com/<repo>/releases/download/" in `buf` (hoechstens 199 Zeichen wie in 1.9).
fn download_prefix<'a>(repo: &[WChar], buf: &'a mut [WChar; 200]) -> &'a [WChar] {
    let parts: [&[WChar]; 3] = [w!("https://github.com/"), wstr(repo), w!("/releases/download/")];
    let mut n = 0usize;
    for c in parts.iter().flat_map(|p| p.iter()) {
        if n + 1 >= buf.len() {
            break;
        }
        if let Some(s) = buf.get_mut(n) {
            *s = *c;
            n += 1;
        }
    }
    buf.get(..n).unwrap_or(&[])
}

/// Liest das Release-Objekt: oberste Felder `tag_name`, `html_url`, `body` und `assets[].browser_download_url`
/// (nur Projektadressen; Paket fuer `arch`, SHA256SUMS.txt und .sig). Andere Felder von `u` bleiben.
pub fn parse_release_json(js: &[u8], arch: &[WChar], repo: &[WChar], u: &mut UpdateInfo) {
    if wstr(repo).is_empty() {
        return; // ohne Repository keine Projektadresse
    }
    let mut prefix_buf = [0 as WChar; 200];
    let prefix = download_prefix(repo, &mut prefix_buf);
    let mut tmp = [0u8; 16384];
    let mut p = 0usize;
    skip_ws(js, &mut p);
    if at(js, p) != Some(b'{') {
        return;
    }
    p += 1;
    loop {
        skip_ws(js, &mut p);
        match at(js, p) {
            None | Some(b'}') => break,
            Some(b',') => {
                p += 1;
                continue;
            }
            _ => {}
        }
        let mut key_buf = [0u8; 64];
        let mut key = Bytes { buf: &mut key_buf, len: 0 };
        if !read_string(js, &mut p, Some(&mut key)) {
            break;
        }
        skip_ws(js, &mut p);
        if at(js, p) != Some(b':') {
            break;
        }
        p += 1;
        skip_ws(js, &mut p);
        let k = key.text();
        if at(js, p) == Some(b'"') && (k == b"tag_name" || k == b"html_url" || k == b"body") {
            let mut v = Bytes { buf: &mut tmp, len: 0 };
            if read_string(js, &mut p, Some(&mut v)) {
                let target: &mut [WChar] = match k {
                    b"tag_name" => &mut u.tag,
                    b"html_url" => &mut u.page_url,
                    _ => &mut u.notes,
                };
                utf8_to_wide(v.text(), target);
            }
        } else if at(js, p) == Some(b'[') && k == b"assets" {
            p += 1;
            parse_assets(js, &mut p, arch, prefix, &mut tmp, u);
        } else {
            skip_value(js, &mut p);
        }
    }
}

fn parse_assets(js: &[u8], p: &mut usize, arch: &[WChar], prefix: &[WChar], tmp: &mut [u8], u: &mut UpdateInfo) {
    loop {
        skip_ws(js, p);
        match at(js, *p) {
            None => return,
            Some(b']') => {
                *p += 1;
                return;
            }
            Some(b',') => {
                *p += 1;
                continue;
            }
            Some(b'{') => {}
            Some(_) => {
                // Fremdes Element ueberspringen; ein verirrtes '}' verbraucht skip_value nicht (sonst endlos).
                let before = *p;
                skip_value(js, p);
                if *p == before {
                    *p += 1;
                }
                continue;
            }
        }
        *p += 1;
        loop {
            skip_ws(js, p);
            match at(js, *p) {
                None => break,
                Some(b'}') => {
                    *p += 1;
                    break;
                }
                Some(b',') => {
                    *p += 1;
                    continue;
                }
                _ => {}
            }
            let mut key_buf = [0u8; 64];
            let mut key = Bytes { buf: &mut key_buf, len: 0 };
            if !read_string(js, p, Some(&mut key)) {
                break;
            }
            skip_ws(js, p);
            if at(js, *p) != Some(b':') {
                break;
            }
            *p += 1;
            skip_ws(js, p);
            if at(js, *p) == Some(b'"') && key.text() == b"browser_download_url" {
                let mut v = Bytes { buf: tmp, len: 0 };
                if read_string(js, p, Some(&mut v)) {
                    let mut asset = [0 as WChar; 512];
                    utf8_to_wide(v.text(), &mut asset);
                    take_asset(wstr(&asset), arch, prefix, u);
                }
            } else {
                skip_value(js, p);
            }
        }
    }
}

/// Nur exakt .../releases/download/<tag>/<datei>; Pfadtricks ("/../", %2e, %2f, %5c, weitere Segmente) fallen weg.
fn take_asset(asset: &[WChar], arch: &[WChar], prefix: &[WChar], u: &mut UpdateInfo) {
    let Some(fname) = asset_file_name(asset, prefix) else { return };
    if parse_msi_package_name(fname, arch).is_some() {
        str_copy(&mut u.pkg_url, asset);
        str_copy(&mut u.pkg_name, fname);
    } else if str_eq(fname, SUMS_NAME) {
        str_copy(&mut u.sums_url, asset);
    } else if str_eq(fname, SIG_NAME) {
        str_copy(&mut u.sig_url, asset);
    }
}
