# 2.1.0: WireGuard mitliefern

Stand 22.12.2026. Setzt auf 2.0.0 auf (Dienst und Kommandozeile in Rust, Oberfläche in C++). Grundsätze dazu stehen in
`2026-12-21-rust-stage2-service-design.md` (Abschnitt 2.1.0); dieses Dokument ersetzt sie.

## Absicht

Heute braucht man zwei Programme: WG-AutoSwitch und „WireGuard für Windows“. Künftig installiert man nur WG-AutoSwitch.
Die Tunnel laufen dann über WireGuard-Bestandteile, die WG-AutoSwitch selbst mitbringt.

## Entscheidungen des Benutzers

- **Weg 1** (22.12.2026): WireGuards einbettbare Tunnel-Komponente (`tunnel.dll`) und der signierte Treiber
  (`wireguard.dll`), geladen von einem kleinen eigenen Startprogramm.
- **Tunnel aus der WireGuard-App** (22.12.2026): werden weiter erkannt und mitgeschaltet, solange die App installiert ist.
- **Sicherheit vor Programmgrösse** (21.12.2026).

## Ziele

- Neuinstallation ohne WireGuard-App: installieren, `.conf` importieren, Tunnel schaltet. Auf x64 und ARM64.
- Update von 2.0.0 (und jeder Version ab 1.7.2 per MSI): Alle von WG-AutoSwitch gespeicherten Tunnel laufen danach über die
  eingebauten Bestandteile. Schlüssel, Regeln, Fail-safe und Autostart bleiben unverändert.
- Die WireGuard-App kann danach deinstalliert werden, ohne dass Tunnel von WG-AutoSwitch verschwinden. (Heute entfernt
  ihre Deinstallation alle Tunneldienste.)
- Portal-Anmeldung und Leckschutz schützen genauso wie in 2.0.0, für eigene Tunnel und für Tunnel der App.

## Nicht-Ziele

- Keine neue Oberfläche und keine neuen Einstellungen. Anzeige der Handshake-Zeit, schnelleres Umschalten und AmneziaWG
  gehören nicht dazu.
- Tunnel der WireGuard-App werden nicht übernommen oder kopiert (ihre Schlüssel gehören der App).
- WG-AutoSwitch entfernt die WireGuard-App nie selbst.
- Kein Zurück auf 2.0.0 über den Installer (wie bisher: Downgrades sind gesperrt).

## Anti-Ziele (wäre ein Fehlschlag, auch wenn es „funktioniert“)

- Ein Tunnel oder sein Schlüssel geht beim Update verloren.
- `wgas.exe` läuft als SYSTEM oder bekommt mehr Rechte als heute.
- Ein gewöhnlicher Benutzer kann über das neue Startprogramm Code als SYSTEM ausführen oder am Leckschutz vorbeikommen.
- Ein Rechner bleibt auf veralteten WireGuard-Bestandteilen mit bekannter Sicherheitslücke, ohne dass wir es merken.

## Rahmen

- `wireguard.dll` (wireguard-nt 1.1) unverändert aus dem offiziellen Download, SHA-256 fest eingetragen, Signatur von
  WireGuard LLC in der CI geprüft. Lizenz „Prebuilt Binaries License“: Weitergabe nur zusammen mit Software, die sie über
  die Schnittstelle in `wireguard.h` nutzt; keine Werbung mit dem Namen WireGuard.
- `tunnel.dll` (wireguard-windows, MIT) wird in der CI aus einem festen Commit gebaut (zuerst Tag v1.1.1), mit den
  dort festgelegten Versionen von Go und llvm-mingw, alle Downloads mit fester Prüfsumme. Kein eigener Patch.
- Lizenztexte aller mitgelieferten Teile (wireguard-nt, wireguard-windows, Go und die Go-Module) kommen ins Paket.
- Startprogramm in Rust mit derselben Härtung wie `wgas.exe` (statische Laufzeit, CFG), aber ohne CET: `tunnel.dll`
  enthält Go-Code, der seine Stapel selbst wechselt.
- Paketgrösse: geschätzt 4 bis 6 MB statt 1,1 MB, kein festes Ziel.
- Unsere Dateien bleiben ohne Authenticode-Signatur, wie heute.

## Ansätze (betrachtet)

1. **Einbettbare Komponente (gewählt).** Heikle Netzwerklogik (Adressen, Routen, DNS, Roaming, eigener Kill-Switch) bleibt bei
   den WireGuard-Entwicklern. Preis: Go im Build und Verantwortung für WireGuard-Updates.
2. **WireGuard-App automatisch mitinstallieren.** Wenig Arbeit, aber es bleiben zwei Programme.
3. **Treiber direkt aus Rust.** Schnellstes Umschalten, aber der Dienst müsste als SYSTEM laufen, und Routen, DNS und
   Kill-Switch müssten nachgebaut werden.

## Aufbau

### Dateien

Alle in `%ProgramFiles%\WgAutoSwitch` (nur Administratoren schreiben):

| Datei | Zweck |
|---|---|
| `wgas-tunnel.exe` | neu, Rust: hostet genau einen Tunnel als Windows-Dienst |
| `tunnel.dll` | aus wireguard-windows gebaut |
| `wireguard.dll` | signierter Treiber samt Schnittstelle, unverändert |
| Lizenztexte | wie oben |

### `wgas-tunnel.exe`

- Einziger Aufruf: `wgas-tunnel.exe /service "<…\tunnels\name.conf.dpapi>"`. Alles andere endet mit einem Fehlercode.
- Nimmt nur Dateien direkt im Tunnelordner von WG-AutoSwitch mit gültigem Tunnelnamen und der Endung `.conf.dpapi` an.
- Lädt `tunnel.dll` nur mit vollem Pfad aus dem eigenen Ordner; Suchpfade sind auf eigenen Ordner und System32 beschränkt.
- Keine weitere Logik: keine Pipe, kein Netz, keine Ausgabe an Benutzer.

### Dienste

- Name `WgAutoSwitchTunnel$<Tunnel>`, Konto LocalSystem, SID-Typ unrestricted (von WireGuard verlangt), Abhängigkeiten
  `Nsi` und `TcpIp`, Starttyp „Manuell“ (heute ebenso: WG-AutoSwitch entscheidet), Start/Stopp/Status-Recht für
  `NT SERVICE\WgAutoSwitch`.
- `wgas.exe` legt die Dienste selbst an und löscht sie selbst (über die Dienststeuerung statt über `wireguard.exe`).
- `tunnel.dll` meldet sich intern unter dem Namen `WireGuardTunnel$…` an. Bei Diensten mit eigenem Prozess wertet Windows
  diesen Namen nicht aus. **Das wird im ersten Arbeitsschritt mit einem Probebuild in der CI belegt.** Stimmt es nicht,
  entscheidet der Benutzer vor dem Weiterbauen neu: Mit dem heutigen Dienstnamen würde die Deinstallation der
  WireGuard-App auch unsere Tunnel entfernen, ein Ziel fiele also weg.

### Eigene Tunnel und Tunnel der App

- Beide Arten erscheinen in einer Liste, wie heute. Regeln nennen weiterhin nur den Tunnelnamen; `config.ini` ändert sich nicht.
- Gibt es denselben Namen in beiden Arten, gilt der eigene Tunnel. Der gleichnamige der App wird nur noch angehalten, nie
  gestartet, und `status` nennt den Konflikt.
- Beim Umschalten gilt über beide Arten: höchstens ein Tunnel läuft.
- `import`, `restore` und der Editor legen immer eigene Tunnel an. Die WireGuard-App ist dafür nicht mehr nötig.

### Übernahme beim Update

- Läuft in `wgas install` (das ruft auch das MSI auf), je Tunnel einzeln, für jeden Dienst `WireGuardTunnel$<Name>`, dessen
  Datei in unserem Tunnelordner liegt. Alle anderen bleiben unberührt.
- Reihenfolge je Tunnel: neuen Dienst anlegen (angehalten) → alten anhalten → alten entfernen → lief er, neuen starten und
  auf „läuft“ warten. Die Tunneldatei wird dabei nie verändert.
- Scheitert ein Schritt, wird dieser Tunnel auf den alten Dienst zurückgestellt und als Warnung gemeldet; das Update geht
  weiter. Der Tunnel schaltet dann wie bisher über die WireGuard-App. Der nächste `wgas install` versucht es erneut.
- Die Übernahme unterbricht einen laufenden Tunnel für einige Sekunden. **Dabei entsteht keine Schutzlücke** (Festlegung
  beim Schreiben, nach der Vorgabe „Sicherheit zuerst“): Die Sperre des Dienstes endet, sobald er für das Update anhält,
  und WireGuards eigener Schutz endet mit dem Tunnel. Ist der Leckschutz nicht ausgeschaltet und lief ein Tunnel, hält
  deshalb das installierende Programm die Sperre selbst, bis der neue Tunnel läuft.
- Diese Sperre darf nie hängen bleiben: Sie endet mit dem installierenden Programm, bei einem Fehler und in der Einstellung
  „beim Umschalten“ spätestens nach 30 Sekunden. Bei „streng“ übernimmt sie danach wieder der Dienst.

### Leckschutz und Portal-Anmeldung

- Freigegeben werden `wgas-tunnel.exe` und, falls installiert, `wireguard.exe`, beide nur unter SYSTEM. Fehlt die
  WireGuard-App, ist das kein Grund mehr, die Sperre auszulassen.
- Alle übrigen Filter bleiben gleich.

### Updates der mitgelieferten Teile

- Während eines Updates dürfen laufende Tunnel die drei Dateien geöffnet halten. Das Update darf daran nicht scheitern und
  keinen Neustart verlangen. Eine Unterbrechung des Tunnels von einigen Sekunden ist erlaubt, aber nur unter derselben
  Sperre wie bei der Übernahme; danach läuft er mit den neuen Dateien.
- Scheitert das Update, laufen Dienst und Tunnel wieder mit den alten Dateien (wie heute bei `wgas.exe`).
- Ein wöchentlicher CI-Lauf vergleicht die festgelegten Versionen mit den neuesten von WireGuard und legt bei einer neuen
  Version ein Issue im Projekt an. Ein Sicherheitsfix von WireGuard bedeutet ein eigenes Patch-Release.

### Deinstallation

- `uninstall` ohne `/purge` und das MSI lassen Tunneldateien stehen, entfernen aber die eigenen Tunneldienste, weil deren
  Programmdateien verschwinden. Eine spätere Installation legt sie aus den Dateien wieder an.
- `/purge` entfernt wie heute alles Eigene. Tunnel der App bleiben unberührt.
- Der Treiber wird entfernt, wenn ihn niemand sonst benutzt (über die offizielle Schnittstelle); sonst bleibt er stehen.

### Texte, Pakete, Dokumentation

- Hinweise „WireGuard für Windows nicht gefunden“ entfallen in Kommandozeile und Oberfläche.
- Das winget-Paket verliert die Abhängigkeit auf `WireGuard.WireGuard`.
- README, Installationsanleitung und Sicherheitsseite beschreiben die neuen Bestandteile und wer sie aktualisiert.

## Abnahme

In der CI, zusätzlich zu den bestehenden Tests:
- **Ohne WireGuard-App** auf x64 und ARM64: installieren, importieren, schalten, Leckschutz, Portal-Anmeldung, Export,
  Deinstallation. Auf ARM64 laufen damit erstmals Tunnel-Tests.
- **Echter Datenverkehr** durch einen Tunnel zwischen zwei Endpunkten auf dem Runner, mit Handshake.
- **Update** von 1.7.2, 1.9.2, 1.10.0 und 2.0.0 mit laufendem Tunnel; danach WireGuard-App entfernen, Tunnel laufen weiter.
- **Übernahme mit eingebautem Fehler** in jedem Schritt: Der Tunnel läuft danach auf dem alten Dienst.
- **Update von 2.1.0 auf die nächste Version** bei laufendem Tunnel, auch abgebrochen.
- **Keine Schutzlücke durch den angehaltenen Tunnel:** Vom Anhalten des alten bis zum Start des neuen Tunnels kommt mit
  eingeschaltetem Leckschutz kein Verkehr vorbei. Solange nur der Dienst für ein Update steht und der Tunnel läuft, gilt wie
  heute der Schutz von WireGuard selbst (vom Benutzer am 22.12.2026 so freigegeben);
  wird das installierende Programm mittendrin beendet, ist das Netz sofort wieder frei.
- **Gemischt:** eigener und App-Tunnel, auch mit gleichem Namen.
- **Startprogramm:** falsche Aufrufe, fremde Pfade, untergeschobene DLL im Arbeitsordner werden abgewiesen.
- Prüfsummen, Signatur von `wireguard.dll` und Lizenztexte im Paket.
- Gemini-Review nach jedem Teilschritt und Schlussreview. Merge und Release nur mit Zustimmung des Benutzers.

## Teilschritte (Vorschlag; Feinschnitt im Plan)

1. Probebuild von `tunnel.dll` in der CI, Beleg für eigene Dienstnamen und echten Datenverkehr auf x64 und ARM64.
2. `wgas-tunnel.exe` und Einbindung in Build und Paket.
3. Eigene Dienste anlegen, löschen, auflisten; `import`, `remove`, `restore`, Schalten, beide Arten nebeneinander.
4. Leckschutz und Portal-Anmeldung.
5. Übernahme bestehender Tunnel, Deinstallation, Updates bei laufendem Tunnel.
6. Oberfläche, Texte, winget, Versionswächter, Dokumentation, Abnahme, Release 2.1.0.

## Dem Umsetzenden überlassen

- Wie Dateien bei laufendem Tunnel ersetzt werden (Umbenennen wie bei `wgas.exe`, eigener Ordner je Version oder kurzes
  Anhalten), solange die Vorgaben oben gelten.
- Wie der Testverkehr auf dem Runner entsteht; Aufbau der Module; genaue Texte.
- Ob die Oberfläche die Tunnelliste weiter selbst ermittelt oder nur noch aus dem Dienststatus nimmt.
