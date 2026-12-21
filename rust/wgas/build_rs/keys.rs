// Release-Schluessel aus src/release_key.h (einzige Quelle, auch fuer die C++-Oberflaeche und packaging/sign_sums.py)
// bzw. release_key_test.h. Streng: jede Abweichung vom Format bricht den Build ab, statt einen Schluessel zu verlieren.

/// Alle Schluessel (X||Y, je 64 Byte) des Felds `kReleaseKeys`.
pub fn parse_keys(header: &str) -> Result<Vec<[u8; 64]>, String> {
    let code: String = header.lines().map(|l| l.split("//").next().unwrap_or("")).collect::<Vec<_>>().join(" ");
    let (_, body) = code.split_once("kReleaseKeys[][64] = {").ok_or("kReleaseKeys[][64] fehlt")?;
    let (body, _) = body.split_once("};").ok_or("Ende von kReleaseKeys fehlt")?;
    let mut keys = Vec::new();
    let mut rest = body.trim();
    while !rest.is_empty() {
        let (row, tail) = rest
            .strip_prefix('{')
            .and_then(|r| r.split_once('}'))
            .ok_or_else(|| format!("Schluessel {} nicht lesbar", keys.len() + 1))?;
        let bytes = row
            .split(',')
            .map(|b| {
                let hex = b.trim().strip_prefix("0x").filter(|h| h.len() == 2);
                hex.and_then(|h| u8::from_str_radix(h, 16).ok()).ok_or_else(|| format!("kein Byte: {b:?}"))
            })
            .collect::<Result<Vec<u8>, String>>()?;
        let n = bytes.len();
        keys.push(bytes.try_into().map_err(|_| format!("Schluessel mit {n} statt 64 Bytes"))?);
        let tail = tail.trim();
        rest = tail.strip_prefix(',').unwrap_or(tail).trim();
    }
    if keys.is_empty() { Err("kein Schluessel".into()) } else { Ok(keys) }
}
