//! printf-artige Formatierung fuer die uebersetzten Texte (Platzhalter wie in der C++-Version, z. B. `%ls`,
//! `%lu`, `%02d`, `%08lX`, `%-9ls`). Nie ein Panic: fehlt ein Argument oder ist die Umwandlung unbekannt, bleibt
//! der Platzhalter woertlich stehen.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

/// Ein Argument: Text, vorzeichenbehaftete oder vorzeichenlose Zahl.
#[derive(Clone, Copy, Debug)]
pub enum Arg<'a> {
    S(&'a str),
    I(i64),
    U(u64),
}

/// Formatiert `template` mit `args` (Reihenfolge wie die Platzhalter).
pub fn cfmt(template: &str, args: &[Arg]) -> String {
    let mut out = String::with_capacity(template.len().saturating_add(16));
    let mut args = args.iter();
    let mut rest = template;
    while let Some(pos) = rest.find('%') {
        let (lit, spec) = rest.split_at(pos);
        out.push_str(lit);
        match parse_spec(spec) {
            Some((s, used)) => {
                let text = spec.get(..used).unwrap_or(spec);
                if s.conv == '%' {
                    out.push('%');
                } else {
                    match args.next() {
                        Some(a) => out.push_str(&render(&s, a)),
                        None => out.push_str(text),
                    }
                }
                rest = spec.get(used..).unwrap_or("");
            }
            None => {
                out.push('%');
                rest = spec.get(1..).unwrap_or("");
            }
        }
    }
    out.push_str(rest);
    out
}

struct Spec {
    left: bool,
    zero: bool,
    width: usize,
    /// Breite der Zahl wie MSVC (LLP64): ohne/l 32, ll 64, h 16, hh 8 Bit.
    bits: u8,
    conv: char,
}

/// `%[-0][breite][h|l|ll]<s|d|i|u|x|X|c|%>`; Laenge in Bytes des Platzhalters.
fn parse_spec(s: &str) -> Option<(Spec, usize)> {
    let mut chars = s.char_indices().skip(1).peekable();
    let (mut left, mut zero, mut width) = (false, false, 0usize);
    while let Some(&(_, c)) = chars.peek() {
        match c {
            '-' => left = true,
            '0' if width == 0 => zero = true,
            _ => break,
        }
        chars.next();
    }
    while let Some(&(_, c)) = chars.peek() {
        let Some(d) = c.to_digit(10) else { break };
        width = width.checked_mul(10)?.checked_add(d as usize)?;
        chars.next();
    }
    let (mut ls, mut hs) = (0u8, 0u8);
    while let Some(&(_, c)) = chars.peek() {
        match c {
            'l' => ls = ls.saturating_add(1),
            'h' => hs = hs.saturating_add(1),
            _ => break,
        }
        chars.next();
    }
    let bits = match (ls, hs) {
        (0, 1) => 16,
        (0, h) if h >= 2 => 8,
        (l, _) if l >= 2 => 64,
        _ => 32,
    };
    let (i, conv) = chars.next()?;
    matches!(conv, 's' | 'd' | 'i' | 'u' | 'x' | 'X' | 'c' | '%')
        .then(|| (Spec { left, zero, width, bits, conv }, i.saturating_add(conv.len_utf8())))
}

fn render(s: &Spec, a: &Arg) -> String {
    // Zahl wie printf: Bitmuster des Arguments auf die Breite des Platzhalters gekuerzt (Zweierkomplement)
    let raw = match a {
        Arg::I(v) => *v as u64,
        Arg::U(v) => *v,
        Arg::S(_) => 0,
    };
    let unsigned = match s.bits {
        8 => u64::from(raw as u8),
        16 => u64::from(raw as u16),
        64 => raw,
        _ => u64::from(raw as u32),
    };
    let signed = match s.bits {
        8 => i64::from(raw as u8 as i8),
        16 => i64::from(raw as u16 as i16),
        64 => raw as i64,
        _ => i64::from(raw as u32 as i32),
    };
    let body = match (s.conv, a) {
        ('c', Arg::S(v)) => v.chars().next().map(String::from).unwrap_or_default(),
        (_, Arg::S(v)) => (*v).to_string(),
        ('d' | 'i', _) => signed.to_string(),
        ('u', _) => unsigned.to_string(),
        ('x', _) => format!("{unsigned:x}"),
        ('X', _) => format!("{unsigned:X}"),
        (_, _) => signed.to_string(),
    };
    let n = body.chars().count();
    if n >= s.width {
        return body;
    }
    let pad = s.width.saturating_sub(n);
    if s.left {
        format!("{body}{}", " ".repeat(pad))
    } else if s.zero && s.conv != 's' {
        // Nullen nach dem Vorzeichen, wie printf
        match body.strip_prefix('-') {
            Some(digits) => format!("-{}{digits}", "0".repeat(pad)),
            None => format!("{}{body}", "0".repeat(pad)),
        }
    } else {
        format!("{}{body}", " ".repeat(pad))
    }
}
