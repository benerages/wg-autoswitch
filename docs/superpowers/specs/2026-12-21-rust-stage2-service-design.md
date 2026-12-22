# Etappe 2: Dienst und Kommandozeile in Rust (2.0.0), danach WireGuard mitliefern (2.1.0)

Stand 21.12.2026. Fortsetzung von `2026-12-21-rust-migration-design.md` (Etappe 1 = 1.10.0, veröffentlicht).

## Absicht

`wgas.exe` – der Dienst, der Netze erkennt und Tunnel umschaltet, und die Kommandozeile, über die auch die
Oberfläche alle Admin-Aktionen ausführt – wird ein reines Rust-Programm. Warum: Der Dienst verarbeitet Daten aus
dem Netz, aus Dateien und von anderen Prozessen (Pipe) und läuft dauerhaft; Rust schliesst dort ganze
Fehlerklassen aus. Danach (2.1.0) bringt WG-AutoSwitch WireGuard selbst mit, damit Benutzer keine zweite App mehr
installieren müssen.

Entscheidung des Benutzers (21.12.2026): **zwei Releases nacheinander**, damit bei einem Fehler klar ist, welcher
Umbau ihn verursacht:
- **2.0.0** – `wgas.exe` in Rust, Verhalten exakt wie 1.10.0. WireGuard bleibt eine Voraussetzung wie heute.
- **2.1.0** – `tunnel.dll` + `wireguard.dll` mitliefern, eigene Tunneldienste, bestehende Tunnel werden beim Update
  übernommen.
- Die Oberfläche (`wgas-gui.exe`) bleibt bis Etappe 3 in C++.

## Ziele 2.0.0

- `wgas.exe` enthält keinen C++-Code mehr; `src/wgas.cpp` und `src/portal_fw.cpp` werden aus dem Build entfernt.
- Gleiches Verhalten wie 1.10.0, nachprüfbar:
  - gleiche Befehle, Argumente, Exit-Codes (0 OK, 1 Fehler, 2 Aufruf), Ausgaben (Deutsch/Englisch), `--gui`- und
    `--silent`-Modus (Meldungsfenster bzw. ANSI-Ausgabe für das MSI);
  - gleiches Pipe-Protokoll (Statusprotokoll V2, Befehle, Fehlertexte) – die Oberfläche 1.10/2.0 (C++) merkt keinen
    Unterschied;
  - gleiche Dienst-Registrierung (Name, virtuelles Konto `NT SERVICE\WgAutoSwitch`, SID-Typ, Privilegien,
    Wiederherstellung), gleiche Daten-/Tunnelordner mit gleichen ACLs, gleiche Registry-Werte, gleiche
    Global-Ereignisse `Global\WgAutoSwitchState[1]`, gleicher Admin-Mutex;
  - gleiche WFP-Filter für Portal-Anmeldung und Leckschutz (Gewichte, Bedingungen, dynamische Sitzungen,
    Fail-open-Verhalten);
  - gleiche Ereignisprotokoll-Einträge (Quelle `WgAutoSwitch`, IDs 1/2/3, Text in `%1`);
  - gleicher Update-Ablauf `wgas update` inkl. `update.log`, Rückabwicklung und doppelter Signaturprüfung.
- Update auf 2.0.0 funktioniert von **1.7.0 an** (älteste unterstützte Version), per MSI und per In-App-Update,
  bei laufender Oberfläche.
- Bestehende `config.ini`, Tunneldateien (`*.conf.dpapi`), Fail-safe-Wert und WFP-Rechte bleiben gültig.

## Nicht-Ziele 2.0.0

- Keine neuen Funktionen, keine geänderten Texte (ausser Tippfehlern, die beide Sprachen betreffen und im PR
  genannt werden).
- Keine Änderung an der Oberfläche ausser dem, was der Umbau der Übersetzungen verlangt (siehe unten).
- Kein eigenes WireGuard (das ist 2.1.0).

## Anti-Ziele (wäre ein Fehlschlag, auch wenn es „funktioniert“)

- Der Dienst läuft unter einem stärkeren Konto als heute (z. B. SYSTEM) oder bekommt mehr Rechte.
- Ein Panic oder eine Ausnahme beendet den Dienst bei Eingaben von aussen (Pipe, Dateien, Netz).
  Umsetzung (Entscheidung beim Schreiben des Designs): Ein vollständiges Rust-Programm mit Standardbibliothek
  enthält die Panic-Laufzeit zwangsläufig (Startcode, `Vec`/`String`), die Textsuche `:nopanic` kann für
  `wgas.exe` also nicht mehr gelten. Stattdessen:
  - Alle Module, die Eingaben von aussen verarbeiten (`pipe`, Argumente in `cli`, Dateien in `store`, Netzdaten in
    `net`, `engine`), werden mit den clippy-Regeln `indexing_slicing`, `unwrap_used`, `expect_used`, `panic`,
    `arithmetic_side_effects` als Fehler gebaut; Ausnahmen nur einzeln begründet.
  - `wgas-core` und die C++-Oberfläche behalten `:nopanic` unverändert.
  - Release-Profil weiter `panic = "abort"`; Fuzzing deckt Pipe-Anfragen und Argumente ab.
- Der Leckschutz oder die Portal-Freigabe lässt in einem Fehlerfall mehr durch als 1.10 (oder sperrt dauerhaft,
  wo 1.10 „fail open“ ist).
- Ein Update lässt den Dienst gestoppt oder halb installiert zurück.
- Die Oberfläche 1.10 kann mit dem Dienst 2.0 nicht mehr reden (oder umgekehrt, während eines Updates).

## Rahmen (Constraints)

- Rust stabil (gepinnt in `rust/rust-toolchain.toml`), Ziele ARM64 und x64, MSVC-Linker.
- Abhängigkeiten: nur `windows-sys` (bzw. `windows`) von Microsoft; jede weitere wird im PR begründet.
  `Cargo.lock` eingecheckt, Builds mit `--locked`.
- Härtung wie heute: statische C-Laufzeit, Control Flow Guard, CET-Kompatibilität (x64), ASLR/NX; Ressourcen
  (Version, Manifest, Symbol, Event-Message-Datei aus `wgas_msg.mc`) wie heute im Programm.
- Grösse: kein festes Ziel; Sicherheit geht vor (Entscheidung des Benutzers). Das Grössenbudget in `build.cmd`
  wird an das Rust-Programm angepasst.
- Das Release wird nur in der CI signiert (GitHub-Secret), nie mit einem lokalen Schlüssel.

## Ansätze (betrachtet)

1. **Alles auf einmal in einem PR** – ein grosser Wechsel. Verworfen: zu viel auf einmal zu prüfen; ein Fehler im
   Dienst-Kern verdeckt Fehler in Befehlen.
2. **Schrittweise in einem Branch, ein Release (gewählt)** – Rust-`wgas.exe` entsteht in Teilschritten neben der
   C++-Version. Jeder Teilschritt ist für sich testbar und wird von Gemini Neon geprüft. Die C++-`wgas.exe` bleibt
   bis zum letzten Teilschritt das ausgelieferte Programm; erst dann wird umgestellt. Kompatibilitätstests laufen
   gegen beide Versionen.
3. **Befehle einzeln über die bestehende C-Schnittstelle nach Rust verlagern** (wie Etappe 1) – C++-`main` ruft
   Rust-Befehle auf. Verworfen: der Dienst-Kern (Ereignisschleife, Pipe, WFP) ist eng verzahnt; eine Zwischenform
   mit C++-Schleife und Rust-Teilen wäre aufwendiger als der Neubau und würde danach wieder entfernt.

Gewählt: Ansatz 2. Begründung: kleine, prüfbare Schritte, und es gibt jederzeit eine funktionierende Version.

## Aufbau (Entscheidungen)

### Programm

- Neues Binary-Crate `rust/wgas` (Programmname `wgas.exe`), nutzt `wgas-core` als Bibliothek (rlib) und
  `windows-sys`. Die C-Schnittstelle von `wgas-core` bleibt für die C++-Oberfläche bestehen.
- Gliederung in Module mit klaren Grenzen, jeweils mit Tests, wo ohne Windows-Dienst möglich:
  - `cli` – Befehle, Argumente, Ausgabe (`Out`/`Err`/`Warn`, `--gui`/`--silent`, Exit-Codes);
  - `service` – Registrierung beim SCM, Steuerhandler, Ereignisschleife (ein Arbeitsthread, `WaitForMultipleObjects`
    über die gleichen Ereignisse/Timer wie heute), Zustand (`SvcState`);
  - `engine` – die Ablaufsteuerung `Evaluate`/Umschalten/Pause/Manuell/Health/Fallback/Guard/Portal als
    **zustandsbehaftete Logik ohne Windows-Aufrufe**: sie bekommt Ereignisse und Messwerte und liefert Aktionen
    (Tunnel starten/stoppen, Timer stellen, Filter setzen, Protokolleintrag). Die heutige C++-Fassung mischt Logik und
    Aufrufe; die Trennung macht den Dienst-Kern erstmals testbar (Ziel: die bisher ungetesteten Abläufe aus
    `wgas.cpp` bekommen Tests mit simulierten Netzwechseln, Zeit und Fehlern);
  - `pipe` – Pipe-Server (gleiche Sicherheitsbeschreibung, eine Instanz, eine Transaktion je Verbindung,
    Zeitgrenzen), Anfragen → `engine`, Statusblock bauen; Client-Seite (`PipeTransact` mit Prüfung der Server-PID);
  - `net` – Netzabfrage (`GetAdaptersAddresses`, Gateway-MAC, WLAN-API, Konnektivität, Zähler);
  - `scm` – Tunneldienste abfragen/starten/stoppen, `wireguard.exe`-Aufrufe (2.0), Dienst-ACLs;
  - `wfp` – Portal- und Leckschutz-Filter (Nachbau von `portal_fw.cpp`), Rechtevergabe;
  - `store` – Pfade, sichere Ordner/ACL-Prüfungen, DPAPI, `config.ini` lesen/schreiben (Profile-API + `wgas-core`),
    Registry (Fail-safe), Sicherung/Export (BCrypt), Ereignisprotokoll;
  - `update` – `wgas update` (Signatur, Prüfsumme, msiexec, Rückabwicklung, `update.log`).
- `unsafe` nur in den Modulen, die Windows aufrufen, gekapselt in kleinen Funktionen mit sicheren Schnittstellen.
- Kein Panic-Pfad: wie in `wgas-core` (geprüfte Zugriffe), und `:nopanic` in `build.cmd` prüft auch das neue
  Programm.

### Übersetzungen

- Eine einzige Quelle für alle Texte (heute `src/i18n_table.h`), die Rust **und** C++ nutzen. Rust übernimmt die
  Nachschlagefunktion; die C++-Oberfläche ruft sie über die C-Schnittstelle (`T()` leitet weiter). Das Format der
  Quelle und wie die Tabelle zur Übersetzungszeit erzeugt wird, entscheidet der Umsetzende.
- Die bestehenden Prüfungen bleiben: jeder verwendete Schlüssel ist übersetzt (jetzt in C++- **und** Rust-Quellen),
  Platzhalter stimmen überein, eindeutige Schlüssel, Schweizer Schreibweise.
- Sprachwahl wie heute (Dienst: Systemsprache; Kommandozeile: `HKCU\Software\WgAutoSwitch\Language`, sonst
  Benutzersprache).

### Build und Auslieferung

- `build.cmd` baut `wgas.exe` mit `cargo` (Release-Profil wie `wgas-core`), die Oberfläche weiter mit MSVC.
  Ressourcen (Version aus `src/version.h`, Manifest, Symbol, Event-Message-Datei) werden wie heute eingebunden.
- MSI und Paketinhalt unverändert (gleiche Dateinamen, gleiche Custom Actions).
- CI: Rust-Tests und clippy für das neue Crate auf allen Zielen, Fuzzing auch für die Pipe-Anfragen und die
  Kommandozeilen-Argumente, danach der bestehende Build- und MSI-Testablauf.

## Abnahme 2.0.0 (zusätzlich zu den bestehenden Tests)

In der CI, auf x64 und ARM64:
- **Update-Matrix:** von 1.7.x, 1.9.x und 1.10.0 auf 2.0.0 mit laufender alter Oberfläche; danach läuft der Dienst,
  `config.ini`/Tunnel/Fail-safe sind unverändert. Echtes `wgas update` (mit Testschlüssel) ab 1.8 – erst ab dort
  kennen ausgelieferte Versionen einen Testschlüssel; 1.7.x wird per MSI-Upgrade und dem nachgestellten In-App-
  Ablauf aus `Test-Msi.ps1` geprüft (Entscheidung beim Schreiben des Designs; ein Nachbau von 1.7 mit anderem
  Schlüssel wäre nicht mehr das ausgelieferte Programm).
- **Echtes Umschalten (Entscheidung des Benutzers, 21.12.2026):** Die CI installiert auf x64 und ARM64 die offizielle
  WireGuard-App (feste Version, SHA-256 im Repository geprüft) und legt Test-Tunnel an. Damit werden Umschalten über
  die Pipe, Health/Neustart und die Leckschutz-Umschaltung Ende-zu-Ende geprüft, nicht nur simuliert.
- **Pipe-Kompatibilität:** C++-Oberfläche 1.10 gegen Rust-Dienst 2.0 (Status lesen, schalten, Pause, Portal
  starten/stoppen) – automatisiert über die Pipe-Client-Seite der 1.10-Version.
- **Gleiche Ausgaben:** `wgas status`, `check`, `version`, Usage, Fehlermeldungen typischer Fehlbedienungen und die
  Ereignisprotokoll-Texte stimmen zwischen C++-1.10 und Rust-2.0 überein (Vergleich in der CI auf derselben
  Maschine mit demselben Zustand).
- **Dienst-Abläufe:** Tests der `engine` mit simulierten Netzwechseln (vertraut ↔ fremd, kein Netz, Captive
  Portal, Pause, manuell, toter Tunnel, Fallback, Leckschutz-Umschaltung).
- **WFP:** auf dem CI-Runner Filter setzen und wieder entfernen (Portal und Leckschutz), Filterliste gegen die von
  1.10 vergleichen.
- Gemini-Neon-Review in sinnvollen Teilschritten und ein Schlussreview; CI grün; Release erst nach Zustimmung des
  Benutzers.

## Branch und Releases während der Arbeit (Entscheidung beim Schreiben des Designs)

Wie Etappe 1: ein Branch mit Entwurfs-PR, Reviews je Teilschritt, Merge und Release 2.0.0 erst am Ende. Die
Umstellung der Übersetzungen (Teilschritt 1) geht nur mit 2.0.0 hinaus. Braucht es zwischendurch ein
1.10.x-Bugfix-Release von `master`, wird `master` in den Branch übernommen und der Fix auch in Rust nachgezogen.

## Teilschritte 2.0.0 (Vorschlag; Feinschnitt im Plan)

1. Gerüst: Crate `rust/wgas`, Build-Anbindung, Ressourcen, Übersetzungen aus einer Quelle, Ausgabe-Modi,
   `version`/Usage. (Review)
2. Speicher und Prüfungen: Pfade, ACLs, DPAPI, `config.ini`, Registry, Ereignisprotokoll; Befehle `check`,
   `reload`, `setconfig`, `import`, `remove`, `status` (ohne Dienst). (Review)
3. Dienst-Kern: SCM-Anbindung, Ereignisschleife, `engine` mit Tests, Netzabfrage, Tunnel schalten, Health,
   Fallback, Pipe-Server und -Client, `status` über die Pipe. (Review)
4. WFP: Portal-Anmeldung und Leckschutz. (Review)
5. Installation und Pflege: `install`, `uninstall`, `update`, `backup`, `restore`, `export`. (Review)
6. Umstellung: Rust-`wgas.exe` wird ausgeliefert, C++-`wgas.cpp`/`portal_fw.cpp` entfernt, Abnahme-Tests,
   Doku, Version 2.0.0. (Schlussreview)

## 2.1.0: WireGuard mitliefern (Grundsätze; eigenes Detail-Design vor dem Plan)

- `wireguard.dll` (wireguard-nt, signiert von WireGuard LLC) unverändert aus dem offiziellen Download, Version und
  SHA-256 im Repository festgeschrieben und in der CI geprüft; Lizenzbedingungen der „Prebuilt Binaries License“
  einhalten (nur über `wireguard.h`-API, unverändert, nicht zur Werbung).
- `tunnel.dll` (embeddable-dll-service aus wireguard-windows, MIT) wird in der CI aus einem festgeschriebenen
  Commit mit festgeschriebener Go-Version gebaut.
- Tunnel laufen weiter als eigene Windows-Dienste unter SYSTEM; WG-AutoSwitch selbst bleibt beim virtuellen
  Dienstkonto. Ein eigenes kleines Programm hostet den Tunneldienst (damit `wgas.exe` nie als SYSTEM läuft).
- Eigenes Dienst-Präfix (z. B. `WgAutoSwitchTunnel$<Name>`), damit eine zusätzlich installierte WireGuard-App
  unsere Tunnel nicht als ihre behandelt; ob `tunnel.dll` das zulässt, klärt das Detail-Design.
- Beim Update auf 2.1 werden bestehende Tunneldienste (`WireGuardTunnel$…` mit unseren `.conf.dpapi`) auf die eigene
  Laufzeit umgestellt; Rückweg bei Fehlern.
- Portal-Anmeldung und Leckschutz geben dann den eigenen Tunnel-Host statt `wireguard.exe` frei.

## Dem Umsetzenden überlassen

- Format der gemeinsamen Übersetzungsquelle und Erzeugung der Tabellen.
- `windows-sys` oder `windows`; Einbindung der Ressourcen (z. B. `rc.exe` aus `build.rs` oder `build.cmd`).
- Schnitt der Module im Detail, Namen, Fehlerbehandlung im Inneren.
- Wie die Kompatibilitätsvergleiche in der CI technisch umgesetzt werden (solange sie die oben genannten Punkte
  abdecken).
- Feinschnitt der Teilschritte im Plan.
