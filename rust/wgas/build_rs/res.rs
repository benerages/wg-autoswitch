// Ressourcen-Pruefung fuer build.rs (Tests in tests/build_res.rs).

/// Welche .res gelinkt wird. `res` = WGAS_RES, `require` = WGAS_REQUIRE_RES=1, `exists` prueft den Pfad.
/// Ein gesetztes WGAS_RES muss auf eine vorhandene Datei zeigen (auch ohne require: sonst bricht erst der Linker
/// mit unklarer Meldung ab oder - leer - es fehlt still die Ressource).
pub fn res_to_link(res: Option<&str>, require: bool, exists: impl Fn(&str) -> bool) -> Result<Option<String>, String> {
    match res {
        Some(r) if r.trim().is_empty() => Err("WGAS_RES ist leer".into()),
        Some(r) if !exists(r) => Err(format!("WGAS_RES zeigt auf keine Datei: {r}")),
        Some(r) => Ok(Some(r.to_string())),
        None if require => Err("WGAS_RES fehlt: build.cmd uebersetzt src/wgas.rc und setzt den Pfad der .res".into()),
        None => Ok(None),
    }
}
