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
    while let Some(&(_, c)) = chars.peek() {
        if c == 'l' || c == 'h' {
            chars.next();
        } else {
            break;
        }
    }
    let (i, conv) = chars.next()?;
    matches!(conv, 's' | 'd' | 'i' | 'u' | 'x' | 'X' | 'c' | '%')
        .then(|| (Spec { left, zero, width, conv }, i.saturating_add(conv.len_utf8())))
}

fn render(s: &Spec, a: &Arg) -> String {
    let body = match (s.conv, a) {
        ('s', Arg::S(v)) => (*v).to_string(),
        ('d' | 'i', Arg::I(v)) => v.to_string(),
        ('d' | 'i', Arg::U(v)) => v.to_string(),
        ('u', Arg::U(v)) => v.to_string(),
        ('u', Arg::I(v)) => (*v as u64).to_string(),
        ('x', Arg::U(v)) => format!("{v:x}"),
        ('X', Arg::U(v)) => format!("{v:X}"),
        ('x', Arg::I(v)) => format!("{:x}", *v as u64),
        ('X', Arg::I(v)) => format!("{:X}", *v as u64),
        ('c', Arg::S(v)) => v.chars().next().map(String::from).unwrap_or_default(),
        (_, Arg::S(v)) => (*v).to_string(),
        (_, Arg::I(v)) => v.to_string(),
        (_, Arg::U(v)) => v.to_string(),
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
