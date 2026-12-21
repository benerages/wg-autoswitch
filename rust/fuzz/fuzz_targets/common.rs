// Gemeinsam fuer die Fuzz-Ziele: Eingabe als Text (WChar wie wchar_t der Plattform).
// Beginnt die Eingabe mit 0xFF, ist der Rest rohes UTF-16 LE (auch einzelne Surrogates), sonst UTF-8 (verlustbehaftet).
use wgas_core::WChar;

pub fn wtext(data: &[u8]) -> Vec<WChar> {
    match data.split_first() {
        Some((0xFF, rest)) => rest.as_chunks::<2>().0.iter().map(|&c| WChar::from(u16::from_le_bytes(c))).collect(),
        _ => {
            let s = String::from_utf8_lossy(data);
            #[cfg(windows)]
            let v: Vec<WChar> = s.encode_utf16().collect();
            #[cfg(not(windows))]
            let v: Vec<WChar> = s.chars().map(|c| c as WChar).collect();
            v
        }
    }
}
