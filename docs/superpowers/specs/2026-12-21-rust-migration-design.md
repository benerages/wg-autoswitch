# Umbau von WG-AutoSwitch auf Rust – Design

Stand: 21.12.2026 · Ausgangsversion: 1.9.1 (C++, ~19'000 Zeilen) · Freigabe: ausstehend

## Entscheidungen

Vom Benutzer:
- Vorgehen in Etappen (Ansatz A), Reihenfolge Logik/Parser → Dienst → Oberfläche.
- **Grössenbudget:** die Programme dürfen bis etwa **+50 %** wachsen (Dienst ~500 KB, Oberfläche ~570 KB).
  Normales, lesbares Rust mit Standardbibliothek; kein `no_std`. Gilt ab 1.10.0.
- **Älteste Ausgangsversion für das Update auf 2.0: 1.7.0.** Installationen ≤ 1.6 können neue Updates ohnehin
  nicht prüfen (altes Signaturverfahren) und werden von Hand aktualisiert. Migrationen für noch ältere Stände
  (z. B. unverschlüsselte Tunneldateien aus ≤ 1.5.2, `MigrateLegacyTunnels`) werden nicht nach Rust portiert;
  wer so alt ist, installiert zuerst 1.10 (C++) von Hand.

Vom Planer (korrigierbar):
- **Zwischen-Releases erlaubt:** dauert Etappe 2, darf es Releases (1.11, 1.12 …) mit teilweise portiertem
  Dienst geben (C++-Dienst ruft Rust-Teile). 2.0.0 ist das erste Release mit reinem Rust-Dienst.
- **Keine 1.x-Wartungslinie:** es gibt nur `master`; Benutzer erhalten jedes Release über das Tray.
  „Fixes in beiden Codebasen“ heisst nur: was während der Arbeit an einer Etappe in C++ behoben wird, wird
  im laufenden Etappen-Branch mitgezogen.
- **Etappe 1 umfasst alle Windows-unabhängigen Parser,** auch das Sicherungsformat (`BackupParse`) und das
  Ausblenden/Wiederherstellen der Tunnel-Schlüssel (`HideTunnelKeys`/`RestoreTunnelKeys`); sie haben bereits
  einen Fuzzer (`tests/fuzz_parsers.cpp`) und verarbeiten fremde Daten.
- **„MSVC entfernen“ (Etappe 3)** meint nur den C++-Compiler. Linker, `rc.exe` und `mc.exe` aus dem Windows SDK
  bleiben (Ressourcen, Manifest, Ereignis-Meldungstabelle).

## Absicht und Warum

WG-AutoSwitch soll schrittweise von C++ auf Rust umgestellt werden. Ziel ist langfristige Sicherheit und
Wartbarkeit: Speicherfehler in selbst geschriebener Daten­verarbeitung (Config, Release-JSON, Prüfsummen,
Pipe-Protokoll) sollen durch die Sprache ausgeschlossen sein, und neuer Code soll in einer modernen,
gut testbaren Sprache entstehen. Der Funktionsumfang bleibt gleich; Benutzer sollen vom Wechsel nichts
merken ausser einer neuen Versionsnummer.

Jede Etappe wird wie bisher geliefert: eigener Branch und PR, Review durch Gemini 4 Neon (und CodeRabbit),
CI mit Unit- und Installationstests auf x64 und ARM64, danach Release.

## Ziele

1. Am Ende: `wgas.exe` (Dienst + Kommandozeile) und `wgas-gui.exe` (Tray-Oberfläche) sind vollständig in Rust.
2. Jede Etappe ist ein eigenständig auslieferbares, vollständig funktionierendes Release.
3. Verhalten bleibt gleich: Entscheidungen, Meldungen (DE/EN), Exitcodes, Ereignisprotokoll-Texte.
4. Bestehende Installationen aktualisieren sich ohne Eingriff über **Update installieren …** bzw. die MSI.
5. Die bestehenden Testfälle (≈ 285 Entscheidungs- und ≈ 770 Parser-Prüfungen, i18n-Prüfung,
   MSI-Installationstests) gelten weiter und laufen gegen den Rust-Code.

## Nicht-Ziele

- Keine neuen Funktionen während des Umbaus (Fehlerbehebungen ja, in beiden Codebasen, solange beide leben).
- Keine andere Plattform als Windows 11 (x64, ARM64).
- Kein grosses GUI-Framework (kein egui/Tauri/WinUI); kein Webview.
- Kein eigener WireGuard-Client; WireGuard für Windows bleibt die Grundlage.

## Anti-Ziele (wäre ein Fehlschlag, selbst wenn es technisch läuft)

- Ein Update, das bestehende Tunnel, Regeln oder Einstellungen verliert oder den Dienst gestoppt zurücklässt.
- Schwächere Sicherheit als heute: Dienstkonto, Dateirechte (SDDL), WFP-Filter, Signaturprüfung, gehärtete
  Builds (CFG/CET-Äquivalente), keine Zusatz-DLLs im Programmordner.
- Programme über dem Grössenbudget (+50 %, siehe Entscheidungen) oder langsamer; Leerlauf ohne Polling bleibt.
- Monatelang kein Release, weil eine Etappe nicht fertig wird.

## Rahmenbedingungen (Kompatibilität)

Diese Schnittstellen müssen über alle Etappen exakt gleich bleiben:

| Schnittstelle | Heute | Warum fix |
|---|---|---|
| Dienstname, Konto | `WgAutoSwitch`, `NT SERVICE\WgAutoSwitch`, uneingeschränkte Dienst-SID | SCM-Einträge, Dateirechte |
| Programm- und Datenordner | `%ProgramFiles%\WgAutoSwitch`, `%ProgramData%\WgAutoSwitch` | MSI, Rechte, bestehende Daten |
| `config.ini` | UTF-16 LE, gelesen mit `GetPrivateProfileSectionW` (`common.cpp: LoadConfig`) | von Hand bearbeitete Dateien müssen gleich gelesen werden |
| Tunneldateien | DPAPI-verschlüsselt in `tunnels\` | bestehende Tunnel |
| Pipe-Protokoll | Zeilen `TAG\tfeld…` (`BuildStatus`/`ParseStatus`), Befehle `connect`, `portal\tstart` … | während eines Updates sprechen alte Oberfläche und neuer Dienst (und umgekehrt) miteinander |
| Kommandozeile | `wgas install [/nolock]`, `update <ordner>`, `--silent`, `--gui`, `status`, … | MSI-Custom-Actions, Update-Ablauf, Benutzer-Skripte |
| Update-Prüfung | `SHA256SUMS.txt` + `.sig`, eingebauter Release-Schlüssel (`release_key.h`) | Updates von jeder Version ab 1.7.0 |
| Event-Log-Quelle | `WgAutoSwitch`, Meldungs-IDs | Log-Seite der Oberfläche, Benutzer-Filter |
| HKCU-Einstellungen | `kUserKey`, Autostart `kRunKey`/`kRunValue` | Benutzereinstellungen |
| MSI | ProductCode/UpgradeCode-Logik, Custom Actions in `packaging/msi/WgAutoSwitch.wxs` | Upgrades, winget |

## Ansätze (betrachtet)

- **A – In Etappen (gewählt).** Ein Teil nach dem anderen wird in Rust ersetzt; jede Etappe ist ein Release.
  + immer eine funktionierende Version, Fehler fallen früh und klein auf, Reviews bleiben überschaubar
  − zeitweise gemischter Build (C++ ruft Rust über eine C-Schnittstelle), Verbindungscode an den Grenzen
- **B – Komplett neu auf eigenem Branch.** Rust-Version parallel, Umschalten erst bei vollem Funktionsumfang.
  + kein Mischbetrieb  − Monate ohne Release aus dem neuen Code, Fixes doppelt, grosses Abschluss-Risiko
- C – Nur einzelne Parser in Rust, Rest bleibt C++. Verworfen: erfüllt das Ziel „vollständig Rust“ nicht.

Entschieden vom Benutzer am 21.12.2026: **A**, mit der Reihenfolge Logik/Parser → Dienst → Oberfläche.

## Etappen

### Etappe 1 – `wgas-core`: Logik und Parser (Release 1.10.0)

Ein Rust-Crate `wgas-core` (Bibliothek, keine Windows-Aufrufe) enthält:
- die gesamte Entscheidungslogik aus `decide.h`: Regeln, `Decide`, Fingerabdruck, Captive-Episode,
  Tunnel-Überwachung (`HealthUpdate` …), Leak-Schutz-Entscheidung (`GuardDecide` …), Schalt-Hinweise,
  Standorthinweis, Namens-/Wert-Prüfungen (`IsValidTunnelName`, `ParseMac`, `ParseSeconds`, Versionen);
- die reinen Parser/Erzeuger: Abschnittsinhalte von `config.ini` auswerten (Schlüssel, Werte, Fehlertexte),
  `WriteConfigText`, Pipe-Status (`ParseStatus`, Gegenstück zu `BuildStatus`), Release-JSON,
  `SHA256SUMS.txt`, MSI-Paketnamen, Sicherungsformat (`BackupParse`), Tunnel-Schlüssel ausblenden/
  wiederherstellen (`HideTunnelKeys`/`RestoreTunnelKeys`).

Grösse: Mit dem Rust-Teil wachsen beide Programme schon in 1.10.0; das Budget (+50 %) gilt ab hier und wird
in CI geprüft (Build schlägt fehl, wenn eine Datei es überschreitet).

Was **in C++ bleibt** (kommt in Etappe 2): alles mit Windows-Aufrufen, insbesondere das Lesen der Datei mit
`GetPrivateProfileSectionW` – Rust bekommt den Abschnittstext, den Windows geliefert hat. So bleibt das
INI-Verhalten von Windows exakt erhalten, ohne es nachbauen zu müssen. Ebenso bleibt die Signaturprüfung
(BCrypt) vorerst in C++.

Anbindung: `wgas-core` wird als statische Bibliothek (`staticlib`) mit C-Schnittstelle gebaut und in beide
C++-Programme gelinkt. `decide.h` und die betroffenen Funktionen in `common.cpp`/`update.cpp` werden zu
dünnen Weiterleitungen. Datenstrukturen (`Config`, `Rule`, `IfInfo`, `Decision`, `TunnelHealth`, …) haben in
Rust `#[repr(C)]`-Gegenstücke; Grösse und Feld-Offsets werden auf beiden Seiten zur Übersetzungszeit geprüft.

Tests: alle Fälle aus `tests/test_decide.cpp` und `tests/test_parsers.cpp` werden als `cargo test`
übernommen. Die C++-Tests laufen zusätzlich weiter (jetzt gegen den Rust-Code) – doppelte Absicherung,
bis Etappe 2 die C++-Seite ersetzt. Dazu Fuzzing der Parser in CI.

### Etappe 2 – Dienst und Kommandozeile `wgas.exe` in Rust (Release 2.0.0)

`wgas.exe` wird ein reines Rust-Programm (`windows-rs`): Dienststeuerung, Netzwerk-Benachrichtigungen,
Netzabfrage (`GetAdaptersAddresses`, WLAN-API), WireGuard-Tunneldienste steuern, WFP-Filter (Leak-Schutz,
Portal-Anmeldung), Named Pipe, DPAPI, Signaturprüfung, Ereignisprotokoll, alle Befehle inkl. `install`,
`update`, `backup`/`restore`, `--gui`/`--silent`.

Kompatibilitäts-Abnahme in CI (zusätzlich zu den bestehenden MSI-Tests):
- Update auf 2.0 per **echtem `wgas update`** und per MSI, bei laufender alter Oberfläche, ausgehend von
  1.7.x (älteste unterstützte Version), 1.9.x und der letzten 1.x-Version;
- alte C++-Oberfläche (1.10) gegen neuen Rust-Dienst über die Pipe (Status lesen, schalten, Portal);
- bestehende `config.ini` und Tunneldateien aus einer 1.9-Installation werden unverändert übernommen;
- Ausgaben von `wgas status`/`check` und Event-Log-Texte stimmen mit der C++-Version überein.

### Etappe 3 – Oberfläche `wgas-gui.exe` in Rust (Release 2.1.0)

Neu in Rust mit `windows-rs`, weiterhin Win32 + GDI wie heute, gleiches Aussehen und Verhalten: Tray-Symbol,
Flyout, Hauptfenster (Tunnel, Regeln, Verhalten, Protokoll), Tunnel-Editor, Dark Mode, DPI, Update-Ablauf.
Danach ist kein C++ mehr im Projekt; `build.cmd` und MSVC-Abhängigkeiten werden entfernt.

## Werkzeuge und Build (Entscheidungen, die ich getroffen habe)

- Rust stabil, Zielplattformen `x86_64-pc-windows-msvc` und `aarch64-pc-windows-msvc`; die MSVC-Linker
  bleiben (Voraussetzung, solange C++ gelinkt wird).
- Abhängigkeiten minimal: `windows`/`windows-sys` (Microsoft), sonst nur, was die Standardbibliothek nicht
  hat; jede neue Abhängigkeit wird im PR begründet. `Cargo.lock` wird eingecheckt.
- Release-Profil: `panic = "abort"`, LTO, `opt-level` auf Grösse, `codegen-units = 1`, statische
  C-Laufzeit; Härtung (Control Flow Guard, CET-Kompatibilität) über Linker-Optionen wie heute.
- Übersetzungen: die bestehende Tabelle `i18n_table.h` wird in Etappe 2 (nicht 1, Nachtrag 21.12.2026) in ein
  gemeinsames Datenformat überführt, aus dem C++ und Rust lesen; in Etappe 1 liefert Rust nur Fehlercodes mit
  Feldern, die Texte erzeugt C++. Die i18n-Prüfung (jeder verwendete Schlüssel übersetzt) bleibt.
- CI: Rust-Toolchain auf beiden Runnern, `cargo test`, `cargo clippy -D warnings`, Fuzzing-Kurzlauf,
  danach der bestehende Build- und MSI-Testablauf.
- Lokal: Rust wird per `rustup` installiert (einmalig, mit Zustimmung des Benutzers).

## WireGuard integrieren? (geprüft 21.12.2026, Entscheidung in Etappe 2)

Heute setzt WG-AutoSwitch eine installierte „WireGuard für Windows“-App voraus und steuert deren Tunneldienste
(`WireGuardTunnel$<Name>`). Geprüfte Fakten:
- **wireguard-nt** (Treiber + `wireguard.dll`): fertige Pakete von download.wireguard.com, je Architektur eine
  DLL (ARM64 ~680 KB, x64 ~1,35 MB), **signiert von WireGuard LLC** (Treiber in der DLL, keine eigene
  Treibersignierung nötig). Lizenz der fertigen DLL („Prebuilt Binaries License“): Weitergabe zusammen mit
  eigener Software erlaubt, **solange diese die DLL nur über die API in `wireguard.h` nutzt**; DLL unverändert,
  Dateien nicht „WireGuard“ nennen, Name nicht zur Werbung verwenden. Quelltext ist GPLv2.
- **embeddable-dll-service** aus wireguard-windows (MIT): `tunnel.dll`, die einen Tunnel als eigener Windows-Dienst
  betreibt (Export `WireGuardTunnelService(conf)`), muss selbst gebaut werden (Go), braucht `wireguard.dll`.

Optionen:
1. **Wie heute** – WireGuard-App bleibt Voraussetzung. Kein Mehraufwand.
2. **`tunnel.dll` + `wireguard.dll` mitliefern** – kein separates WireGuard nötig; Tunneldienste laufen wie heute
   als eigene SYSTEM-Dienste, WG-AutoSwitch bleibt unprivilegiert (virtuelles Dienstkonto). Mehraufwand: Go im
   CI-Build, Umgang mit gleichnamigen Diensten einer zusätzlich installierten WireGuard-App, Update-
   Verantwortung für die WireGuard-Teile.
3. **`wireguard.dll` direkt aus Rust** – ein Adapter, Konfiguration wird beim Umschalten nur getauscht (sehr
   schnelles Umschalten), Handshake-Zeit direkt lesbar (bessere Tunnel-Überwachung). Aber: Routen, Adressen,
   DNS, Endpunkt-Auflösung und Roaming selbst umsetzen (heute macht das wireguard-windows), und der Dienst müsste
   als **SYSTEM** laufen (Adapter-Zugriff nur SYSTEM/Administratoren) – Abkehr vom minimalen Dienstkonto.

Empfehlung: nicht in Etappe 1 (betrifft nur Dienst und Installation). Im Design von Etappe 2 entscheiden; Neigung
zu Option 2 als erstem Schritt (kein separates WireGuard nötig, Rechte-Trennung bleibt), Option 3 später nur,
wenn schnelleres Umschalten bzw. die Handshake-Überwachung den Rechte-Verlust aufwiegen.

## Offen für den Umsetzenden

- Aufteilung von `wgas-core` in Module; ob `bindgen`/`cbindgen` oder handgeschriebene C-Header.
- Wie Zeichenketten über die Grenze gehen (UTF-16-Puffer fester Länge wie heute vs. Längenangaben).
- Konkrete Fuzzing-Werkzeuge und Laufzeit in CI.
- Ob Etappe 2 intern in Unteretappen (Dienst-Kern, Befehle, WFP) geteilt wird.
