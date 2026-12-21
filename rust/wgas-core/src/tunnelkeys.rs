//! Schluessel im Tunnel-Editor verbergen (bis 1.9 `HideTunnelKeys`/`RestoreTunnelKeys` in common.cpp).
//!
//! PrivateKey und die PresharedKeys (nur bei Peers mit PublicKey) erscheinen im Textfeld als "(hidden)"; die
//! echten Werte bleiben in `HiddenKeys` und werden beim Speichern wieder eingesetzt, PresharedKeys ueber den
//! PublicKey ihres Peers. Ohne Allokation und ohne Panic.

use crate::WChar;
use crate::text::{str_copy, wstr};
use crate::validate::ascii_lower;

pub const K_HIDDEN_KEY_CHARS: usize = 64;
pub const K_HIDDEN_MAX_PEERS: usize = 32;

/// Spiegel von `HiddenKeys` (src/common.h).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HiddenKeys {
    pub priv_key: [WChar; K_HIDDEN_KEY_CHARS],
    pub n_peers: i32,
    pub peer_pub: [[WChar; K_HIDDEN_KEY_CHARS]; K_HIDDEN_MAX_PEERS],
    pub peer_psk: [[WChar; K_HIDDEN_KEY_CHARS]; K_HIDDEN_MAX_PEERS],
}

impl HiddenKeys {
    pub fn zeroed() -> Self {
        // SAFETY: nur Zahlen und Felder davon.
        unsafe { core::mem::zeroed() }
    }
}

const fn ch(c: char) -> WChar {
    c as WChar
}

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

pub const HIDDEN: &[WChar] = w!("(hidden)");

fn is_blank(c: WChar) -> bool {
    c == ch(' ') || c == ch('\t')
}

fn ieq(a: &[WChar], b: &[WChar]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(&x, &y)| ascii_lower(x) == ascii_lower(y))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Other,
    Interface,
    Peer,
    OtherSection,
    KeyValue,
}

/// Eine Zeile: Art, Schluessel und Lage des Werts (Indizes in der Zeile).
#[derive(Clone, Copy)]
struct ConfLine<'a> {
    kind: Kind,
    key: &'a [WChar],
    val: (usize, usize),
}

impl<'a> ConfLine<'a> {
    fn value(&self, line: &'a [WChar]) -> &'a [WChar] {
        line.get(self.val.0..self.val.1).unwrap_or(&[])
    }
}

/// `ParseConfLine`: Abschnitt "[...]" oder "Schluessel = Wert" (Wert ohne Kommentar, getrimmt).
fn parse_line(line: &[WChar]) -> ConfLine<'_> {
    let other = ConfLine { kind: Kind::Other, key: &[], val: (0, 0) };
    let b = line.iter().position(|&c| !is_blank(c)).unwrap_or(line.len());
    let e = line.iter().rposition(|&c| !is_blank(c) && c != ch('\r')).map_or(b, |i| (i + 1).max(b));
    let Some(t) = line.get(b..e) else { return other };
    match t.first() {
        None => return other,
        Some(&c) if c == ch('#') => return other,
        Some(&c) if c == ch('[') => {
            let kind = if ieq(t, w!("[interface]")) {
                Kind::Interface
            } else if ieq(t, w!("[peer]")) {
                Kind::Peer
            } else {
                Kind::OtherSection
            };
            return ConfLine { kind, ..other };
        }
        _ => {}
    }
    let Some(eq) = t.iter().position(|&c| c == ch('=')) else { return other };
    let key = t.get(..eq).unwrap_or(&[]);
    let key_end = key.iter().rposition(|&c| !is_blank(c)).map_or(0, |i| i + 1);
    let key = key.get(..key_end).unwrap_or(&[]);
    let after = eq + 1;
    let v = after + t.get(after..).unwrap_or(&[]).iter().position(|&c| !is_blank(c)).unwrap_or(t.len() - after);
    let ve = v + t.get(v..).unwrap_or(&[]).iter().position(|&c| c == ch('#')).unwrap_or(t.len() - v);
    let ve = t.get(v..ve).unwrap_or(&[]).iter().rposition(|&c| !is_blank(c)).map_or(v, |i| v + i + 1);
    ConfLine { kind: Kind::KeyValue, key, val: (b + v, b + ve) }
}

/// `ForEachConfLine`: (Zeile ohne '\n', folgt '\n'?, Abschnitt, geparste Zeile). Abschnitt: -2 [Interface],
/// 0.. Index des [Peer], -3 sonst.
fn for_each_line<'a>(text: &'a [WChar], mut f: impl FnMut(&'a [WChar], bool, i32, ConfLine<'a>)) {
    let text = wstr(text);
    let (mut section, mut peer) = (-3i32, -1i32);
    let mut rest = text;
    while !rest.is_empty() {
        let (line, lf, next) = match rest.iter().position(|&c| c == ch('\n')) {
            Some(i) => (rest.get(..i).unwrap_or(&[]), true, rest.get(i + 1..).unwrap_or(&[])),
            None => (rest, false, &[][..]),
        };
        let l = parse_line(line);
        match l.kind {
            Kind::Interface => section = -2,
            Kind::Peer => {
                peer = peer.saturating_add(1);
                section = peer;
            }
            Kind::OtherSection => section = -3,
            _ => {}
        }
        f(line, lf, section, l);
        rest = next;
    }
}

fn peer_index(section: i32) -> Option<usize> {
    usize::try_from(section).ok().filter(|&s| s < K_HIDDEN_MAX_PEERS)
}

/// Schreibt in `out`, solange Platz ist (ein Zeichen bleibt fuer das Nullzeichen), und zaehlt die volle Laenge.
struct Out<'a> {
    buf: &'a mut [WChar],
    len: usize,
}

impl Out<'_> {
    fn put(&mut self, s: &[WChar]) {
        for &c in s {
            if self.len.saturating_add(1) < self.buf.len()
                && let Some(slot) = self.buf.get_mut(self.len)
            {
                *slot = c;
            }
            self.len = self.len.saturating_add(1);
        }
    }
    /// Benoetigte Laenge samt Nullzeichen; schreibt das Nullzeichen, wenn Platz ist.
    fn finish(self) -> usize {
        let end = self.len.min(self.buf.len().saturating_sub(1));
        if let Some(slot) = self.buf.get_mut(end) {
            *slot = 0;
        }
        self.len.saturating_add(1)
    }
}

/// Zeile mit ersetztem Wert ausgeben (oder unveraendert).
fn emit(o: &mut Out, line: &[WChar], l: &ConfLine, replace: Option<&[WChar]>, lf: bool) {
    match replace {
        Some(v) => {
            o.put(line.get(..l.val.0).unwrap_or(&[]));
            o.put(v);
            o.put(line.get(l.val.1..).unwrap_or(&[]));
        }
        None => o.put(line),
    }
    if lf {
        o.put(&[ch('\n')]);
    }
}

fn hideable(l: &ConfLine, line: &[WChar]) -> bool {
    let v = l.value(line);
    l.kind == Kind::KeyValue && !v.is_empty() && v.len() < K_HIDDEN_KEY_CHARS && v != HIDDEN
}

/// Ersetzt PrivateKey und die PresharedKeys (nur bei Peers mit PublicKey) durch "(hidden)" und merkt sich die
/// Werte in `k`. Schreibt nach `out` (wenn gross genug) und liefert die benoetigte Laenge samt Nullzeichen.
pub fn hide_tunnel_keys(text: &[WChar], k: &mut HiddenKeys, out: &mut [WChar]) -> usize {
    *k = HiddenKeys::zeroed();
    for_each_line(text, |line, _, section, l| {
        if !hideable(&l, line) {
            return;
        }
        let v = l.value(line);
        if section == -2 && ieq(l.key, w!("PrivateKey")) {
            str_copy(&mut k.priv_key, v);
        } else if let Some(p) = peer_index(section) {
            if ieq(l.key, w!("PublicKey")) {
                if let Some(d) = k.peer_pub.get_mut(p) {
                    str_copy(d, v);
                }
            } else if ieq(l.key, w!("PresharedKey"))
                && let Some(d) = k.peer_psk.get_mut(p)
            {
                str_copy(d, v);
            }
            k.n_peers = k.n_peers.max(section + 1);
        }
    });
    let mut o = Out { buf: out, len: 0 };
    for_each_line(text, |line, lf, section, l| {
        let hide = hideable(&l, line)
            && ((section == -2 && ieq(l.key, w!("PrivateKey")))
                || (ieq(l.key, w!("PresharedKey"))
                    && peer_index(section).and_then(|p| k.peer_pub.get(p)).is_some_and(|pk| pk[0] != 0)));
        emit(&mut o, line, &l, hide.then_some(HIDDEN), lf);
    });
    o.finish()
}

/// Setzt fuer jedes "(hidden)" den gemerkten Schluessel wieder ein. `unknown` = ein "(hidden)" liess sich keinem
/// gemerkten Schluessel zuordnen. Schreibt nach `out` (wenn gross genug); benoetigte Laenge samt Nullzeichen.
pub fn restore_tunnel_keys(text: &[WChar], k: &HiddenKeys, out: &mut [WChar], unknown: &mut bool) -> usize {
    *unknown = false;
    let mut pubs = [[0 as WChar; K_HIDDEN_KEY_CHARS]; K_HIDDEN_MAX_PEERS];
    for_each_line(text, |line, _, section, l| {
        let v = l.value(line);
        if l.kind == Kind::KeyValue
            && ieq(l.key, w!("PublicKey"))
            && !v.is_empty()
            && v.len() < K_HIDDEN_KEY_CHARS
            && let Some(d) = peer_index(section).and_then(|p| pubs.get_mut(p))
        {
            str_copy(d, v);
        }
    });
    let n_peers = usize::try_from(k.n_peers).unwrap_or(0).min(K_HIDDEN_MAX_PEERS);
    let mut o = Out { buf: out, len: 0 };
    for_each_line(text, |line, lf, section, l| {
        let mut real: Option<&[WChar]> = None;
        if l.kind == Kind::KeyValue && l.value(line) == HIDDEN {
            if section == -2 && ieq(l.key, w!("PrivateKey")) {
                real = (k.priv_key[0] != 0).then(|| wstr(&k.priv_key));
            } else if section >= 0 && ieq(l.key, w!("PresharedKey")) {
                let mine = peer_index(section).and_then(|p| pubs.get(p)).filter(|p| p[0] != 0);
                if let Some(mine) = mine {
                    real = k
                        .peer_pub
                        .iter()
                        .zip(k.peer_psk.iter())
                        .take(n_peers)
                        .find(|(pk, psk)| psk[0] != 0 && wstr(*pk) == wstr(mine))
                        .map(|(_, psk)| wstr(psk));
                }
            }
            if real.is_none() {
                *unknown = true;
            }
        }
        emit(&mut o, line, &l, real, lf);
    });
    o.finish()
}
