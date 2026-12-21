// Parser fuer src/i18n_table.h (von build.rs eingebunden; Tests in tests/i18n_table_parse.rs).
// Streng: jede Zeile zwischen `kTrTable[] = {` und `};` (ausser Leerzeilen und //-Kommentaren) gehoert zu einem
// Eintrag `{ L"<schluessel>",` / `nullptr,` / `L"<englisch>" },`; alles andere ist ein Fehler, damit kein Eintrag
// still verloren geht.

/// Eintraege (Schluessel, Englisch) nach Schluessel sortiert; Fehler mit Zeilennummer.
pub fn parse_table(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut lines = text.lines().enumerate().map(|(n, l)| (n + 1, l.trim()));
    loop {
        match lines.next() {
            Some((_, l)) if l.contains("kTrTable[]") && l.ends_with('{') => break,
            Some(_) => {}
            None => return Err("`kTrTable[] = {` nicht gefunden".into()),
        }
    }
    let mut lines = lines.filter(|(_, l)| !l.is_empty() && !l.starts_with("//"));
    let mut entries: Vec<(String, String)> = Vec::new();
    loop {
        let Some((n, line)) = lines.next() else { return Err("Ende `};` von kTrTable fehlt".into()) };
        if line == "};" {
            break;
        }
        let key = line
            .strip_prefix("{ L\"")
            .and_then(|r| r.strip_suffix("\","))
            .ok_or_else(|| format!("Zeile {n}: erwartet {{ L\"<schluessel>\", - gefunden: {line}"))?;
        let key = unescape(key).map_err(|e| format!("Zeile {n}: {e}"))?;
        match lines.next() {
            Some((_, "nullptr,")) => {}
            Some((m, l)) => return Err(format!("Zeile {m}: erwartet nullptr, bei {key:?} - gefunden: {l}")),
            None => return Err(format!("Eintrag {key:?} unvollstaendig")),
        }
        let Some((m, en_line)) = lines.next() else { return Err(format!("Eintrag {key:?} unvollstaendig")) };
        let en = en_line
            .strip_prefix("L\"")
            .and_then(|r| r.strip_suffix("\" },"))
            .ok_or_else(|| format!("Zeile {m}: erwartet L\"<englisch>\" }}, bei {key:?} - gefunden: {en_line}"))?;
        let en = unescape(en).map_err(|e| format!("Zeile {m}: {e}"))?;
        entries.push((key, en));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for w in entries.windows(2) {
        if let [a, b] = w
            && a.0 == b.0
        {
            return Err(format!("doppelter Schluessel {:?}", a.0));
        }
    }
    Ok(entries)
}

/// C-Escapes der Tabelle: \" \\ \n \t \r. Andere Escapes und ein unmaskiertes " (zwei verkettete Literale oder
/// Literal plus Kommentar) sind Fehler.
pub fn unescape(s: &str) -> Result<String, String> {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '"' {
            return Err(format!("unmaskiertes \" in {s:?}"));
        }
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            other => return Err(format!("unbekanntes Escape {other:?} in {s:?}")),
        }
    }
    Ok(out)
}
