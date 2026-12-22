# 2.1.0: WireGuard mitliefern – Implementierungsplan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** WG-AutoSwitch bringt WireGuard selbst mit; eigene Tunnel laufen ohne die WireGuard-App, bestehende werden beim Update übernommen.

**Architecture:** `wgas-tunnel.exe` (Rust) lädt WireGuards `tunnel.dll` und hostet genau einen Tunnel als Dienst
`WgAutoSwitchTunnel$<Name>`. Das Paket legt die drei Laufzeitdateien in den Programmordner; `wgas install` kopiert sie nach
`runtime\<Kennung>\`, und nur diese Kopien laufen. So ersetzt das MSI nie eine benutzte Datei. `wgas.exe` legt Tunneldienste
über die Dienststeuerung selbst an; Tunnel der WireGuard-App bleiben als zweite Art erhalten.

**Tech Stack:** Rust 1.100.1, `windows-sys` 0.61.2; in der CI Go 1.27.1 und llvm-mingw 20260311 für `tunnel.dll`; WiX 5; PowerShell.

**Spec:** `docs/superpowers/specs/2026-12-22-bundled-wireguard-design.md`

## Global Constraints

- Quellen fest: wireguard-windows Tag `v1.1.1`, Commit `f0605c3e3dcc5ff801e19158fd6255378b99e17c`; wireguard-nt 1.1, ZIP SHA-256
  `dceb30a9bc4be48cce0f74160fc88a585a2c2627366e8f846fc6658f9038dace`; Go-ZIP `a3911b5e…edd95d`, llvm-mingw-ZIP `dd4c67d9…b182e1`
  (volle Werte aus `build.bat` des Tags). Kein eigener Patch an `tunnel.dll`, `wireguard.dll` byteweise unverändert.
- Dienst: `WgAutoSwitchTunnel$<Tunnel>`, LocalSystem, SID-Typ unrestricted, Abhängigkeiten `Nsi`, `TcpIp`, Starttyp Manuell,
  Start/Stopp/Status für `NT SERVICE\WgAutoSwitch`. `wgas.exe` läuft nie als SYSTEM und bekommt keine neuen Rechte.
- Namensgleichheit: Der eigene Tunnel gilt; der gleichnamige der App wird nur angehalten. Höchstens ein Tunnel läuft.
- `config.ini`, Pipe-Protokoll V2 (nur ergänzende Zeilen), Tunneldateien, Sicherungsformat und Registry-Werte bleiben gleich.
- Härtung wie `wgas.exe`; clippy-Verbote (`unwrap`, `expect`, Indexierung, Panic, ungeprüfte Arithmetik) in allen neuen Modulen.
- Dienst-, Firewall- und Installationstests **nur in der CI**, nie auf dem Entwicklungsrechner. Signierung nur in der CI.
- Testdateinamen ohne „install“, „setup“, „update“, „patch“ (Windows verlangt sonst Adminrechte).
- Neue Texte in `src/i18n_table.h` (Deutsch/Englisch, Schweizer Schreibweise).
- Gemini-4-Neon-Review nach Task 3, 6, 9 und als Schlussreview; Merge/Release nur mit Zustimmung des Benutzers.

## Review Focus

- **Kopie der Laufzeit abgebrochen** (Platte voll, Absturz): unvollständiger Ordner wird erkannt, der bisherige läuft weiter – Task 5.
- **App-Tunnel mit gleichem Namen kommt erst später dazu**: Der eigene bleibt massgebend, nie laufen beide – Task 4.
- **Dienst fehlt, Datei ist da** (WireGuard-App vor dem Update deinstalliert): `wgas install` legt den eigenen Dienst an – Task 8.
- **Längster erlaubter Name mit Sonderzeichen** (32 Zeichen, `_=+.-`): Dienstname, Befehlszeile und Rückauswertung stimmen – Task 5.
- **Übernahme hart beendet** (Prozess getötet, Neustart): Netz frei, Tunnel vorhanden, nächster `wgas install` beendet die Arbeit – Task 8.

---

### Task 1: `tunnel.dll` und `wireguard.dll` in der CI

**Files:** Create `packaging/wireguard/versions.json`, `packaging/wireguard/Build-Runtime.ps1`, `packaging/wireguard/LICENSES.txt`; Modify `.github/workflows/build.yml`.

**Interfaces:** Produces `Build-Runtime.ps1 -OutDir <dir>` → `<dir>\{x64,arm64}\{tunnel.dll,wireguard.dll}`; `versions.json` mit
`wireguardWindows{tag,commit}`, `wireguardNt{version,sha256}`, `go{url,sha256}`, `llvmMingw{url,sha256}`.

- [ ] **Step 1:** CI-Schritt „Build WireGuard runtime“ vor „Build ARM64“, danach Prüfung: beide DLLs je Architektur vorhanden; PE-Maschine stimmt;
  `tunnel.dll` exportiert `WireGuardTunnelService`; `Get-AuthenticodeSignature wireguard.dll` = `Valid`, Aussteller enthält `WireGuard LLC`. Erwartet: FAIL (Skript fehlt).
- [ ] **Step 2:** `Build-Runtime.ps1`: Commit holen und gegen `versions.json` prüfen, Go und llvm-mingw mit SHA-256 laden, `go build` mit
  den Schaltern aus `embeddable-dll-service/build.bat` des Tags (`-buildmode c-shared -trimpath -ldflags="-w -s"`, Overlay wie dort), nur amd64 und arm64.
  Icons, `wg.exe` und Signierung des Tags entfallen. Ergebnis im Actions-Cache unter dem Hash von `versions.json`.
- [ ] **Step 3:** `LICENSES.txt`: wireguard-nt „Prebuilt Binaries License“, wireguard-windows MIT, Go BSD und jedes Go-Modul aus
  `go version -m tunnel.dll`. CI-Prüfung: Jedes dort genannte Modul steht in `LICENSES.txt`.
- [ ] **Step 4:** CI grün; Grösse beider DLLs im Protokoll. Commit `build: WireGuard runtime from pinned sources`.

### Task 2: `wgas-tunnel.exe`

**Files:** Create `rust/wgas-tunnel/{Cargo.toml,build.rs,src/main.rs,src/lib.rs}`, `rust/wgas-tunnel/tests/arguments.rs`; Modify `rust/Cargo.toml`, `build.cmd`.

**Interfaces:** Produces `wgas_tunnel::tunnel_file(args: &[String], data_dir: &str) -> Option<String>`; Programm mit Exitcode 87 bei falschem Aufruf.

- [ ] **Step 1:** Test `only_our_tunnel_files_are_accepted`: angenommen wird genau `["/service", "<data>\tunnels\wg-home.conf.dpapi"]` (Gross/klein egal);
  abgelehnt: kein/anderes Argument, drittes Argument, `.conf`, Unterordner, `..`, `/` statt `\`, UNC und `\\?\`, anderer Ordner, ungültiger Tunnelname, `.conf.dpapi.bak`.
- [ ] **Step 2:** FAIL → `tunnel_file` umsetzen (Tunnelname über `wgas_core::validate::is_valid_tunnel_name`) → PASS.
- [ ] **Step 3:** `main`: zuerst `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)` und
  `SetDllDirectoryW("")`, dann `LoadLibraryExW` mit vollem Pfad des eigenen Ordners, `WireGuardTunnelService(LPCWSTR) -> bool` aufrufen.
- [ ] **Step 4:** `build.cmd` baut nach `build\<arch>\wgas-tunnel.exe`, prüft `:hardening … static` und legt die DLLs aus `WGAS_RUNTIME_DIR`
  daneben; ohne die Variable nur ein Hinweis (lokale Builds), in der CI mit `WGAS_REQUIRE_RUNTIME=1` ein Fehler. Commit `wgas-tunnel: host for one tunnel service`.

### Task 3: Beweis – eigener Dienstname und echter Datenverkehr. **Review A**

**Files:** Create `tests/tunnel/peer/{go.mod,go.sum,main.go}`, `tests/tunnel/Test-Host.ps1`; Modify `.github/workflows/build.yml` (x64 und `test-arm64`).

**Interfaces:** Produces `peer.exe <port> <privater Schlüssel> <öffentlicher Schlüssel des Tunnels> <Adresse>` (wireguard-go mit
`tun/netstack`, HTTP-Server auf `<Adresse>:80`, Antwort `wgas-peer`); Funktionen `New-TestTunnel`, `Test-Traffic` für spätere Tests.

- [ ] **Step 1:** `Test-Host.ps1` (nur `GITHUB_ACTIONS`, ohne WireGuard-App): Dienst `WgAutoSwitchTunnel$wgas-ci-t` von Hand anlegen, starten; prüfen:
  Dienst `Running`, Adapter `wgas-ci-t` da, `http://10.215.0.1/` liefert `wgas-peer`; nach dem Stopp Dienst `Stopped`, Adapter weg, kein Verkehr.
- [ ] **Step 2:** Zusätzlich: `tunnel.dll` als Attrappe im Arbeitsordner und in `PATH` wird nicht geladen; Aufruf mit fremder Datei endet mit 87.
- [ ] **Step 3:** Auf x64 und ARM64 grün. **Haltepunkt:** Läuft der Dienst unter dem eigenen Namen nicht, hier anhalten und den Benutzer entscheiden lassen (Spec).
- [ ] **Step 4:** Commit `tests: tunnel host with real traffic`.

### Task 4: Zwei Arten von Tunneln

**Files:** Modify `rust/wgas/src/scm.rs`, `service/host.rs`, `cli/{status,common,import}.rs`; Test `rust/wgas/tests/tunnel_kinds.rs`.

**Interfaces:** Produces
`enum Owner { Own, App }`, `svc_name(owner: Owner, tunnel: &str) -> String`, `parse_svc_name(service: &str) -> Option<(Owner, String)>`,
`struct Known { name: String, owner: Owner, shadowed: bool }` (`shadowed`: gleichnamiger App-Dienst vorhanden),
`merge_known(cfg: &[String], services: &[String]) -> Vec<Known>`, `services_to_stop(known: &[Known], want: Option<&str>) -> Vec<(Owner, String)>`;
`query_tunnel`, `start_tunnel` wirken auf den massgebenden Dienst, `stop_tunnel(scm, owner, name, wait_ms)` auf genau einen.

- [ ] **Step 1:** Tests `own_tunnel_wins_over_app_tunnel_of_same_name` (auch bei anderer Gross-/Kleinschreibung), `app_tunnels_stay_in_the_list`,
  `switching_stops_every_other_service` (gewünscht `a` als eigener: gestoppt werden App-`a`, eigenes `b`, App-`c`), `limit_of_32_tunnels`.
- [ ] **Step 2:** FAIL → umsetzen → PASS. Alle Aufrufer umstellen; `apply_tunnel` nutzt `services_to_stop`.
- [ ] **Step 3:** `wgas status` nennt bei `shadowed` den Konflikt (neuer Text); Statuszeilen `TUN` unverändert, damit die Oberfläche 2.0 weiter liest.
- [ ] **Step 4:** Bestehende Vergleiche mit 1.10.0 grün (nur App-Tunnel). Commit `wgas: own tunnels next to those of the WireGuard app`.

### Task 5: Laufzeit bereitstellen, eigene Dienste anlegen und löschen

**Files:** Create `rust/wgas/src/runtime.rs`, `rust/wgas/tests/runtime_files.rs`; Modify `scm.rs`, `tunnels.rs`, `store/paths.rs`.

**Interfaces:** Produces
`runtime::id(dir: &str) -> Result<String, u32>` (`<Programmversion>-<erste 8 Hexzeichen von SHA-256 über die drei Dateien>`),
`runtime::deploy(p: &Paths) -> Result<String, u32>` (voller Pfad von `runtime\<Kennung>\wgas-tunnel.exe`),
`runtime::clean_unused(p: &Paths, used: &[String])`, `runtime::hosts(p: &Paths) -> Vec<String>` (alle vorhandenen Startprogramme),
`tunnels::own_command(host: &str, conf: &str) -> String`, `tunnels::create_own_service(scm, p, name, sid) -> Result<(), u32>`,
`tunnels::set_own_command(scm, p, name) -> Result<(), u32>`, `tunnels::delete_own_service(scm, name) -> Result<(), u32>`.

- [ ] **Step 1:** Tests mit Temp-Ordnern: `deploy_is_complete_or_absent` (Kopie in `runtime\.<Kennung>.tmp`, dann Umbenennen; Fehler lässt keinen Zielordner zurück),
  `incomplete_or_changed_runtime_is_replaced` (Datei fehlt oder Inhalt geändert), `same_files_are_not_copied_again`,
  `clean_unused_keeps_running_hosts`, `longest_name_round_trip` (32 Zeichen mit `_=+.-` durch `own_command` und `tunnel_service_conf_path`).
- [ ] **Step 2:** FAIL → umsetzen → PASS. `runtime\` erbt die Rechte von „Programme“ und wird vor Gebrauch mit `is_secure_object` geprüft.
- [ ] **Step 3:** CI (`Test-Host.ps1` erweitert): `create_own_service` über `wgas import` siehe Task 6; hier prüft ein CI-Test per `sc.exe qc/qsidtype/sdshow`
  Konto, Typ, Abhängigkeiten, Starttyp und Rechte. Commit `wgas: runtime copies and own tunnel services`.

### Task 6: `import`, `remove`, `restore`, Editor ohne WireGuard-App. **Review B**

**Files:** Modify `rust/wgas/src/tunnels.rs`, `cli/{import,restore,install,backup}.rs`; Create `tests/tunnel/Test-Own.ps1`.

**Interfaces:** Consumes Task 4, 5. `install_tunnel_tx`, `rollback_tunnel`, `TunnelUndo` behalten ihre Aufgabe; `TunnelUndo` bekommt `old_owner: Option<Owner>`.

- [ ] **Step 1:** `Test-Own.ps1` (x64 und ARM64, ohne App): `import` zweier Tunnel, Schalten über den Dienst mit `Test-Traffic`, `remove`, `backup`/`restore`, `export`;
  abgebrochenes `restore` bringt den vorigen Tunnel zurück (Verfahren aus `Compare-Backup.ps1`). Erwartet: FAIL („WireGuard nicht installiert“).
- [ ] **Step 2:** Transaktion auf eigene Dienste umstellen: Reihenfolge und `.bak`-Regeln wie bisher, statt `wireguard.exe` die Funktionen aus Task 5.
  Ein gleichnamiger App-Dienst wird nie verändert. Voraussetzung `wg_exe` entfällt überall; Fehlertexte nennen den Dienstschritt statt `wireguard.exe`.
- [ ] **Step 3:** Compare-Skripte gegen 1.10.0: Dienstname, Befehlszeile und die Hinweise zur fehlenden App als bekannte Abweichung angleichen, alles andere weiter streng.
- [ ] **Step 4:** CI grün. Commit `wgas: tunnels run without the WireGuard app`.

### Task 7: Leckschutz und Portal-Anmeldung

**Files:** Modify `rust/wgas/src/wfp/{mod,filters,session}.rs`, `service/platform.rs`; Test `rust/wgas/tests/wfp_spec.rs`, `tests/compat/Compare-Wfp.ps1`.

**Interfaces:** Produces `Firewall::guard_apply(&mut self, hosts: &[String], luid: u64) -> u32`, `portal_start(&mut self, browser: &str, hosts: &[String]) -> u32`;
`hosts` = `runtime::hosts` + `wireguard.exe`, falls vorhanden. `Cond::App(App::WireGuard)` steht je Host einmal in derselben Regel (WFP verknüpft gleiche Felder mit ODER).

- [ ] **Step 1:** Tests `every_tunnel_host_is_allowed_only_as_system`, `guard_without_any_host_fails` (leere Liste → `ERROR_FILE_NOT_FOUND`), `one_host_gives_the_filters_of_2_0`.
- [ ] **Step 2:** FAIL → umsetzen → PASS. `GuardSig` nimmt die Hostliste auf, damit ein neuer Laufzeitordner den Satz erneuert.
- [ ] **Step 3:** CI ohne App: strenger Leckschutz mit laufendem eigenem Tunnel – `Test-Traffic` geht, `github.com:443` nicht; `wgas-tunnel.exe`, von einem gewöhnlichen
  Benutzer gestartet, kommt nicht ins Netz; Portal-Anmeldung wie bisher. Commit `wgas: firewall rules for the own tunnel host`.

### Task 8: Übernahme bestehender Tunnel ohne Schutzlücke

**Files:** Create `rust/wgas/src/cli/takeover.rs`, `rust/wgas/tests/takeover_steps.rs`, `tests/tunnel/Test-Takeover.ps1`; Modify `cli/install.rs`.

**Interfaces:** Produces
`trait Steps { fn create_own(&mut self, n: &str) -> u32; fn stop_old(&mut self, n: &str) -> u32; fn remove_old(&mut self, n: &str) -> u32; fn start_own(&mut self, n: &str) -> u32; fn delete_own(&mut self, n: &str) -> u32; fn restore_old(&mut self, n: &str, running: bool) -> u32; }`,
`take_over(s: &mut dyn Steps, name: &str, was_running: bool) -> Result<(), (&'static str, u32)>`,
`InstallGuard::hold(mode: LeakMode, p: &Paths) -> InstallGuard` (Freigabe beim Verlassen).

- [ ] **Step 1:** Tests `each_failing_step_returns_to_the_old_service` (je Schritt ein Fehler; danach `delete_own` und `restore_old`, Laufzustand wie zuvor),
  `stopped_tunnels_stay_stopped`, `failed_return_is_reported`, `half_done_takeover_is_finished` (beide Dienste vorhanden; nur eigener vorhanden).
- [ ] **Step 2:** FAIL → umsetzen → PASS.
- [ ] **Step 3:** `wgas install`: `deploy` → für jeden `WireGuardTunnel$`-Dienst mit Datei in unserem Tunnelordner `take_over` → fehlt zu einer gespeicherten Datei jeder
  Dienst, `create_own_service` → vorhandene eigene Dienste mit `set_own_command` auf die neue Laufzeit → `clean_unused`. Fehler je Tunnel als Warnung, Exitcode bleibt 0.
- [ ] **Step 4:** `InstallGuard`: nur wenn `leak_protection` nicht `off` ist und ein eigener oder zu übernehmender Tunnel läuft. Setzt vor dem ersten Anhalten den Satz von `guard_apply` in diesem
  Prozess; `switching`: Ende, wenn der Tunnel läuft, spätestens nach 30 s; `strict`: Ende, wenn der Dienst wieder läuft. Lässt er sich nicht setzen: Warnung, weiter.
- [ ] **Step 5:** `Test-Takeover.ps1`: Tunnel mit 2.0.0 und WireGuard-App anlegen, laufen lassen, `wgas install`; ein Hilfsprozess versucht alle 50 ms eine Verbindung am Tunnel vorbei – von
  `stop_old` bis „läuft“ gelingt keine. Danach WireGuard-App deinstallieren: Tunnel läuft, Verkehr fliesst. `wgas install` mittendrin töten: Netz frei, erneuter Lauf beendet die Übernahme.
- [ ] **Step 6:** Commit `wgas: take over existing tunnels`.

### Task 9: Paket, Deinstallation, Updates bei laufendem Tunnel. **Review C**

**Files:** Modify `packaging/msi/WgAutoSwitch.wxs`, `packaging/msi/Test-Msi.ps1`, `rust/wgas/src/cli/uninstall.rs`, `.github/workflows/build.yml`.

**Interfaces:** Consumes `runtime`, `delete_own_service`, `set_own_command`, `InstallGuard`. Die drei Laufzeitdateien und `LICENSES.txt` sind im MSI und im ZIP.

- [ ] **Step 1:** `Test-Msi.ps1` neu: Installation ohne App auf x64 und ARM64 mit Tunnel und Verkehr; Update 2.1.0 → nächste Version bei laufendem Tunnel: msiexec-Code 0 (kein 3010) in zwei Fällen: DLLs gleich – Tunnel läuft ohne
  Unterbrechung weiter (gleiche Prozess-ID), nach dem nächsten Start aus dem neuen Laufzeitordner; DLLs geändert (Testpaket mit angehängtem Byte an `tunnel.dll`) – Tunnel läuft danach aus dem neuen Ordner, alter Ordner weg; Update abgebrochen (gesperrte Oberfläche): alter Ordner, Tunnel und Dienst laufen; Deinstallation entfernt eigene Dienste und `runtime\`, lässt Tunneldateien stehen; Neuinstallation
  legt die Tunnel wieder an; App-Tunnel bleiben in allen Fällen unberührt. Erwartet: FAIL.
- [ ] **Step 2:** WiX: Komponenten für die drei Dateien und `LICENSES.txt`. `uninstall`: eigene Dienste anhalten und löschen, dann `runtime\` entfernen, dann
  `WireGuardDeleteDriver` aus der mitgelieferten `wireguard.dll` (Fehler = Treiber wird noch gebraucht, nur protokollieren); alles auch mit `/nofiles`.
- [ ] **Step 3:** Laufende Tunnel wechseln beim Update auf die neue Laufzeit sofort (unter `InstallGuard`), wenn sich `tunnel.dll` oder
  `wireguard.dll` geändert haben (`runtime::same_wireguard(old_dir: &str, new_dir: &str) -> bool`); sonst wechselt nur die Befehlszeile für den nächsten Start. So unterbricht ein Update ohne neues WireGuard keinen Tunnel.
- [ ] **Step 4:** CI grün. Commit `msi: bundled WireGuard`.

### Task 10: Oberfläche und Texte

**Files:** Modify `src/{common.h,common.cpp,gui.cpp,gui_editor.cpp,i18n_table.h}`, `rust/wgas/src/cli/{install,status}.rs`, `INSTALLATION.txt`.

- [ ] **Step 1:** `tests/test_parsers.cpp`: `TestTunnelServiceNames` – `ParseTunnelService(const wchar_t* service, wchar_t* tunnel, size_t cap, bool& own)` erkennt beide Präfixe und lehnt andere Namen ab. FAIL → umsetzen → PASS.
- [ ] **Step 2:** `EnumTunnels`, `QueryTunnel` in `common.cpp` nach denselben Regeln wie Task 4; `WireGuardInstalled()` und die davon abhängigen Hinweise und Schaltflächen (gui.cpp:593, 1414, 1459, 3828) entfallen.
- [ ] **Step 3:** Texte mit „WireGuard für Windows nicht gefunden/installiert“ entfernen; Leckschutz-Text nennt „WireGuard“ statt `wireguard.exe`. `test_i18n` grün.
- [ ] **Step 4:** Bildschirmfotos der Seiten „Status“ und „Tunnel“ in der CI (ohne App) als Artefakt. Commit `gui: no WireGuard app needed`.

### Task 11: Versionswächter, winget, Dokumentation

**Files:** Create `.github/workflows/wireguard-watch.yml`, `packaging/wireguard/Check-Versions.ps1`; Modify `packaging/winget/New-WingetManifests.ps1`, `README.md`, `docs/{installation,security,building,features}.md`, `PRIVACY.md`.

- [ ] **Step 1:** `Check-Versions.ps1 -Json <versions.json> -Tags <Datei> -NtIndex <Datei>` → Liste neuer Versionen; Testfälle mit gespeicherten Antworten: gleich, neuer, unlesbar (= Fehler, nie „alles aktuell“).
- [ ] **Step 2:** Workflow montags und von Hand; legt je neuer Version genau ein Issue an (`issues: write`, sonst nur lesen); scheitert sichtbar, wenn die Abfrage scheitert.
- [ ] **Step 3:** winget: Abhängigkeit `WireGuard.WireGuard` entfernen. Doku: was mitgeliefert wird, woher, wer es aktualisiert, Umgang mit einer vorhandenen App; Markenhinweis und Lizenzverweis. Commit `docs: bundled WireGuard`.

### Task 12: Abnahme und Version 2.1.0. **Schlussreview**

**Files:** Modify `tests/compat/{Test-Upgrade.ps1,releases.sha256}`, `src/version.h`, `rust/*/Cargo.toml`.

- [ ] **Step 1:** `Test-Upgrade.ps1`: 1.7.2, 1.9.2, 1.10.0 und 2.0.0 (Prüfsummen aus der signierten Liste) mit laufendem Tunnel, je MSI und In-App; danach App entfernen, Tunnel mit Verkehr; gemischter Fall mit
  einem in der App angelegten Tunnel (nachgebildet mit `wireguard.exe /installtunnelservice` aus fremdem Ordner), auch gleichnamig.
- [ ] **Step 2:** Version 2.1.0; CI komplett grün auf x64 und ARM64; Paketgrösse in README prüfen.
- [ ] **Step 3:** Commit `2.1.0: WireGuard bundled`. Schlussreview (Gemini 4 Neon) über den ganzen Branch, Korrekturen, dann Merge/Release nur mit Zustimmung des Benutzers.
