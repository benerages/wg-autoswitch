# Etappe 2: `wgas.exe` in Rust (2.0.0) – Implementierungsplan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `wgas.exe` (Dienst + Kommandozeile) ist ein reines Rust-Programm mit exakt dem Verhalten von 1.10.0; Release 2.0.0.

**Architecture:** Neues Crate `rust/wgas` (Binary + Bibliothek für Tests) nutzt `wgas-core` und `windows-sys`. Die
Ablaufsteuerung des Dienstes (`engine`) ist reine Logik ohne Windows-Aufrufe (Ereignisse rein, Aktionen raus) und
wird mit simulierten Abläufen getestet; dünne Module setzen die Aktionen über Windows-APIs um. Bis Task 16 entsteht
die Rust-`wgas.exe` neben der C++-Version (`build\<arch>\rust\wgas.exe`) und wird in der CI gegen sie verglichen;
erst Task 16 stellt die Auslieferung um.

**Tech Stack:** Rust 1.100.1 (gepinnt), `windows-sys` 0.61.2, MSVC-Linker, WiX 5 (unverändert), PowerShell-Testskripte
in der CI, offizielle WireGuard-App auf den CI-Runnern.

**Spec:** `docs/superpowers/specs/2026-12-21-rust-stage2-service-design.md` (Gesamtrahmen:
`docs/superpowers/specs/2026-12-21-rust-migration-design.md`). Referenzverhalten: `src/wgas.cpp`, `src/portal_fw.cpp`,
`src/common.cpp` auf `master` (1.10.0).

## Global Constraints

- Verhalten exakt wie 1.10.0: gleiche Befehle, Argumente, Exit-Codes (0/1/2), Ausgaben DE/EN, `--gui`/`--silent`,
  Pipe-Protokoll V2 inkl. `ERR`-Texte, Dienst-Registrierung, Ordner/ACLs (SDDL wie `src/common.h:76-79`), Registry,
  `Global\WgAutoSwitchState[1]`, `Global\WgAutoSwitchAdmin`, WFP-Filter, Ereignisprotokoll (Quelle `WgAutoSwitch`,
  IDs 1/2/3, Text in `%1`), `update.log`-Zeilen.
- Dienst bleibt virtuelles Konto `NT SERVICE\WgAutoSwitch`, SID-Typ unrestricted, Privilegien nur
  `SeChangeNotifyPrivilege` + `SeCreateGlobalPrivilege`. Nie SYSTEM, nie mehr Rechte.
- Module, die Eingaben von aussen verarbeiten (`cli`, `pipe`, `engine`, `net`, `store`, `update`), beginnen mit
  `#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]`;
  Ausnahmen nur mit `#[allow(...)]` und Begründung im Kommentar. Release-Profil `panic = "abort"`.
- Abhängigkeiten: nur `windows-sys = "=0.61.2"` (+ `wgas-core`); `Cargo.lock` eingecheckt, alle cargo-Aufrufe `--locked`.
- Härtung: `+crt-static`, `-C control-flow-guard`, Linker `/CETCOMPAT` (x64), `/DYNAMICBASE /NXCOMPAT`; Ressourcen aus
  `src/wgas.rc` (Version, Manifest, Symbol, Event-Message-Datei aus `src/wgas_msg.mc`).
- Übersetzungen: einzige Quelle bleibt `src/i18n_table.h`; Rust erzeugt seine Tabelle daraus beim Bauen. Die
  C++-Oberfläche bleibt unverändert. (Ruling beim Planen: die Spec nennt „Rust übernimmt die Nachschlagefunktion“;
  die Variante „gleiche Quelle, zwei Nachschlagefunktionen“ erfüllt die eine Quelle, ohne die Oberfläche anzufassen –
  Nicht-Ziel der Spec.)
- Code-Kommentare deutsch, Bezeichner englisch. Release-Signierung nur in der CI.
- Jeder Teilschritt (A–F) endet mit Gemini-4-Neon-Review; Merge/Release erst nach Zustimmung des Benutzers.

## Review Focus

- **Pipe-Anfrage an der Grenze** (511 Zeichen, ohne Tab, mit Nullzeichen, nicht-UTF-16-gerade Bytezahl, Client trennt
  mitten in der Transaktion): Dienst antwortet `ERR`/schliesst, läuft weiter – Test in Task 10.
- **Dienst-Stopp während eines Umschaltens oder einer Portal-Anmeldung**: Filter weg, Status gepulst, Dienst STOPPED
  innerhalb `kSvcWaitMs` – Test in Task 11 (CI-Skript).
- **Netzwechsel-Sturm** (viele Ereignisse in kurzer Zeit, Standby/Resume): genau eine Auswertung nach `debounce_ms`,
  keine Tunnel-Flatterei – Engine-Test in Task 7.
- **Abgebrochenes Update** (msiexec-Fehler, gesperrte `wgas-gui.exe`, Timeout): Rückabwicklung, Dienst läuft – Task 15.
- **Manipulierte Dateien** (`config.ini` mit fremdem Besitzer, Reparse-Point, Hardlink, Tunnel-Datei mit falschem
  DPAPI-Namen): gleiche Ablehnung wie 1.10 – Tests in Task 4.

---

## Teilschritt A – Gerüst

### Task 1: Crate `rust/wgas`, Build und Härtung

**Files:** Create `rust/wgas/Cargo.toml`, `rust/wgas/build.rs`, `rust/wgas/src/main.rs`, `rust/wgas/src/lib.rs`;
Modify `rust/Cargo.toml` (member), `build.cmd`, `.github/workflows/build.yml`, `.gitignore`.

**Interfaces:**
- Produces: Bibliothek `wgas` (Module werden in späteren Tasks ergänzt), Binary `wgas.exe`; `build.cmd` erzeugt
  `build\<arch>\rust\wgas.exe` neben der C++-Version; Umgebungsvariable `WGAS_RES` (Pfad der `.res`) für `build.rs`.

- [ ] **Step 1:** `build.cmd`: nach dem C++-Build `cargo build --release --locked -p wgas --target <triple>` mit den
  RUSTFLAGS der statischen Variante plus `-C link-arg=/CETCOMPAT` (nur x64); `WGAS_RES` = die von `rc.exe` aus
  `src/wgas.rc` erzeugte `.res`; `build.rs` gibt `cargo:rustc-link-arg=<WGAS_RES>` aus (fehlt sie: Build-Fehler).
  Ergebnis nach `build\<arch>\rust\wgas.exe` kopieren.
- [ ] **Step 2:** `build.cmd :hardening <exe>`: `dumpbin /headers` muss `Guard`, `Dynamic base`, `NX compatible` und
  (x64) `CET compatible` zeigen, `dumpbin /dependents` keine `vcruntime`/`ucrtbase`-DLL. Aufruf für beide `wgas.exe`.
- [ ] **Step 3:** `main.rs`: `version` gibt `WG-AutoSwitch 2.0.0-dev` … (zunächst Version aus `src/version.h` über
  `build.rs` als `env!("WGAS_VERSION")`).
- [ ] **Step 4:** `build.cmd` ARM64 + x64, Expected: beide `OK`, `:hardening` ohne Fehler; `wgas.exe version`
  (Rust) gibt dieselbe Versionszeile wie die C++-Version.
- [ ] **Step 5:** CI: Rust-`wgas` in clippy/test auf allen drei Zielen (Linux: `--lib` nur mit `cfg(windows)`-freien
  Modulen; Windows-Module `#[cfg(windows)]`). Commit `wgas: crate, build and hardening checks`.

### Task 2: Übersetzungen aus `src/i18n_table.h`

**Files:** Create `rust/wgas/src/i18n.rs`, `rust/wgas/src/cfmt.rs`; Modify `rust/wgas/build.rs`, `tests/test_i18n.cpp`,
`build.cmd` (Rust-Quellen an `test_i18n` übergeben).

**Interfaces:**
- Produces: `pub enum Lang { De, En }`; `pub fn set_lang(Lang)`; `pub fn lang_for_cli() -> Lang` (HKCU-Wert
  `Language`, sonst `GetUserDefaultUILanguage`); `pub fn lang_for_service() -> Lang` (`GetSystemDefaultUILanguage`);
  `pub fn t(key: &'static str) -> &'static str` (fehlender Schlüssel → Schlüssel selbst); `pub enum Arg<'a> { S(&'a str), I(i64), U(u64) }`;
  `pub fn cfmt(template: &str, args: &[Arg]) -> String` (printf-Teilmenge: `%ls %s %d %u %lu %llu %02x %%`, Breite/
  Nullauffüllung wie C).

- [ ] **Step 1:** Tests `i18n_table_parsed_completely` (Anzahl Einträge = Anzahl `{ L"` in `src/i18n_table.h`,
  im Test aus der Datei gezählt), `known_keys` (`t("Dienst entfernt.")` EN = Text aus der Tabelle; Escapes `\n`, `\t`,
  `\"`, `\xNNNN`, aneinandergereihte `L"…" L"…"` korrekt), `cfmt_matches_c` (Fälle `%ls`, `%5d`, `%02x`, `%lu` mit
  u32::MAX, `%%`, fehlendes Argument → leer wie MSVC nicht definiert: Ruling → Platzhalter bleibt stehen).
- [ ] **Step 2:** FAIL → `build.rs` parst die Tabelle (nur `{ L"…", nullptr|L"…", L"…" }`-Einträge, Kommentare
  überspringen) und schreibt `OUT_DIR/i18n_gen.rs` (sortiertes Feld, binäre Suche) → PASS.
- [ ] **Step 3:** `test_i18n.cpp`: erkennt zusätzlich `t("…")` und `t(\n "…")` in `.rs`-Dateien als Schlüssel;
  `build.cmd test` übergibt `rust\wgas\src\*.rs`. Expected: `0 fehlende Schluessel`.
- [ ] **Step 4:** Commit `wgas: translations from i18n_table.h`.

### Task 3: Ausgabe-Modi, Aufruf, Usage

**Files:** Create `rust/wgas/src/cli/mod.rs`, `rust/wgas/src/cli/out.rs`, `tests/compat/Compare-Cli.ps1`; Modify `main.rs`.

**Interfaces:**
- Produces: `pub enum Mode { Console, Gui, Silent }`; `pub struct Output` mit `out/err/warn(&str)`, `had_error()`,
  `had_warning()`, `finish(exit: i32)` (GUI: Meldungsfenster bei exit≠0 oder err/warn; Silent: ANSI-Codepage nach
  stdout; Console: UTF-16; eigene Konsole → „Taste drücken“ wie `wgas.cpp:4458`); `pub fn run(args: &[String]) -> i32`
  (Dispatch-Gerüst, unbekannt → Usage, 2). `tests/compat/Compare-Cli.ps1 -Cpp <exe> -Rust <exe> -Cases <file>`:
  führt beide mit denselben Argumenten aus (`--silent`), vergleicht stdout und Exit-Code, meldet Abweichungen.

- [ ] **Step 1:** Unit-Tests `gui_buffer_caps_at_8k`, `silent_uses_ansi_cp` (Umwandlung über `WideCharToMultiByte(CP_ACP)`), `err_sets_flag`.
- [ ] **Step 2:** FAIL → implementieren → PASS.
- [ ] **Step 3:** `tests/compat/cli-basic.txt` mit Fällen: ohne Argument, `version`, `--version`, `foo`, `connect`
  (ohne Name), `pause x`; CI-Schritt `Compare-Cli.ps1` gegen `build\x64\wgas.exe`. Expected: `0 Abweichungen`.
- [ ] **Step 4:** Commit `wgas: output modes, dispatch, usage`. **Review A (Gemini Neon).**

## Teilschritt B – Speicher, Prüfungen, Befehle ohne Dienst

### Task 4: `store`: Pfade, sichere Ordner, Dateien, DPAPI, Registry, Ereignisprotokoll

**Files:** Create `rust/wgas/src/store/{mod,paths,acl,files,dpapi,registry,eventlog}.rs`, `rust/wgas/tests/store.rs`.

**Interfaces:**
- Produces: `Paths::init() -> Paths` (Felder wie `g_paths`); `is_secure_object(&Path) -> bool`;
  `create_secure_dir(&Path, sddl: &str) -> Result<(), u32>`; `apply_sddl`; `read_small_file(&Path, max: usize, strict: bool) -> Result<Vec<u8>, u32>`;
  `wipe_file`; `protect_tunnel(name, &[u8]) -> Result<Vec<u8>,u32>` / `unprotect_tunnel(name, &[u8])` (Beschreibung = Name,
  `CRYPTPROTECT_LOCAL_MACHINE|UI_FORBIDDEN`); `failsafe_read() -> Option<String>` / `failsafe_write(&str)`;
  `log(level: Level, text: &str)` (`ReportEventW`, IDs 1/2/3); `service_sid() -> Option<String>`; `is_elevated_admin()`.
  Fehler sind Win32-Codes (`u32`).

- [ ] **Step 1:** Tests (Windows-only, aus `tests/test_parsers.cpp:1241-1427` übernommen): DPAPI-Rundweg und falscher
  Name → Fehler; `is_secure_object` false für Reparse-Point, fremden Besitzer, Schreib-ACE für Users; `read_small_file`
  strict lehnt Hardlink (`nNumberOfLinks != 1`) und Reparse-Point ab; Grenze `max` genau/übers.
- [ ] **Step 2:** FAIL → implementieren → PASS (CI läuft als Admin).
- [ ] **Step 3:** Commit `wgas: store (paths, ACL checks, DPAPI, registry, event log)`.

### Task 5: `config`, `scm`, `net`

**Files:** Create `rust/wgas/src/config.rs`, `rust/wgas/src/scm.rs`, `rust/wgas/src/net.rs`, `rust/wgas/tests/config_load.rs`.

**Interfaces:**
- Consumes: `wgas_core::config::{parse_config_iter, write_config, SectionText}`, `wgas_core::types::*`.
- Produces: `load_config(&Path) -> Result<Box<Config>, String>` (Fehlertext übersetzt, identisch zu `FormatConfigError`
  in `src/common.cpp`); `build_failsafe_config() -> Option<Box<Config>>`; `scm::{TState, query_tunnel, start_tunnel, stop_tunnel, enum_tunnels, tunnel_service_conf_path}`
  (Präfix `WireGuardTunnel$`, max 32); `scm::run_wireguard(args) -> Result<u32,u32>` (verborgen, 60 s);
  `net::{collect_interfaces(resolve_mac: bool) -> Snapshot, connectivity() -> Connectivity, traffic(name) -> Option<(u64,u64,u64)>, tunnel_luid(name)}`
  (Filter wie `common.cpp:735-861`).

- [ ] **Step 1:** Tests `load_config_*` mit denselben INI-Texten und erwarteten Meldungen wie `TestConfigErrors`,
  `TestConfigHealth`, `TestConfigLeak` (Datei in `%TEMP%`, je Fall eigener Name); `snapshot_smoke` (CI-Runner: mind.
  eine Schnittstelle, keine mit Beschreibung „WireGuard“).
- [ ] **Step 2:** FAIL → implementieren → PASS.
- [ ] **Step 3:** Commit `wgas: config loading, tunnel services, network snapshot`.

### Task 6: Befehle ohne laufenden Dienst

**Files:** Create `rust/wgas/src/cli/{admin,check,status,import,remove,setconfig,reload,pipecmd}.rs`,
`tests/compat/cli-admin.txt`; Modify `cli/mod.rs`.

**Interfaces:**
- Consumes: Tasks 3–5; Pipe-Client kommt in Task 10 – bis dahin meldet `status` „Dienst nicht erreichbar“ und rechnet
  lokal (wie 1.10 ohne Dienst).
- Produces: alle Befehle aus der Tabelle in der Spec ausser `service`, `install`, `uninstall`, `update`, `backup`,
  `restore`, `export`; Admin-Lock (`Global\WgAutoSwitchAdmin`, SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)`, 30 s,
  `WAIT_ABANDONED` ok); `audit_admin(cmd, args, ok)`; `send_control(128)`.

- [ ] **Step 1:** `tests/compat/cli-admin.txt`: `check` mit Beispiel-`config.ini`, `setconfig` mit ungültiger Datei
  (5 Fehlerfälle aus `TestConfigErrors`), `import` mit kaputter `.conf` (ohne `[Peer]`, ohne `PrivateKey`), `remove`
  unbekannter Tunnel, `status` ohne Dienst. CI (Admin): `Compare-Cli.ps1` Expected `0 Abweichungen`; Ereignis-
  protokoll-Einträge der Audit-Befehle beider Programme stimmen im Text überein (Skript liest die letzten Einträge).
- [ ] **Step 2:** Implementieren bis `0 Abweichungen`.
- [ ] **Step 3:** Commit `wgas: admin commands without service`. **Review B (Gemini Neon).**

## Teilschritt C – Dienst-Kern

### Task 7: `engine` – Auswertung, Entprellen, Wiederholen, Pause, Manuell, Captive Portal

**Files:** Create `rust/wgas/src/engine/{mod,state,evaluate}.rs`, `rust/wgas/tests/engine_basic.rs`.

**Interfaces:**
- Consumes: `wgas_core::decide::{decide, captive_update, captive_remaining, net_fingerprint}`.
- Produces:
  - `pub enum Event { NetChanged, Debounce, Retry, PauseEnd, Captive, PortalTick, HealthTick, GuardTimer, Reload(Box<Config>, bool /*cfg valid*/, String /*cfg err*/), Resume, Suspend, Request(Request), Applied { ok: bool, err: u32 } }` (`Applied` = Ergebnis einer `Action::Apply`)
  - `pub struct World { now_ms: u64, now_ft: u64, snap: Snapshot, conn: Connectivity, tunnels: Vec<(String, TState)>, traffic: Option<(u64,u64,u64)> }` (Messwerte zum Zeitpunkt des Ereignisses)
  - `pub enum Action { Apply { target: Option<String> }, Restart(String), SetTimer(Timer, u64 /*ms*/), SetTimerAbs(Timer, u64 /*FILETIME*/), Cancel(Timer), Log(Level, String), Guard(GuardCmd), Portal(PortalCmd), Pulse, Reply(String) }`
  - `pub enum Timer { Debounce, Retry, Pause, Captive, Portal, Health, Guard, PipeIdle }`
  - `pub struct Engine { state: SvcState, cfg: Box<Config>, … }`, `Engine::handle(&mut self, ev: Event, w: &World) -> Vec<Action>`
  - Texte (`WHY`, Log) über `i18n::t`/`cfmt`, identisch zu `wgas.cpp`.

- [ ] **Step 1:** Tests `trusted_to_untrusted_switches_after_debounce`, `event_storm_one_evaluation`
  (10× `NetChanged` in 1 s → genau ein `SetTimer(Debounce, debounce_ms)`-Neustart je Ereignis, eine `Apply` nach
  `Debounce`), `no_network_off_unless_no_network_on`, `retry_backoff_30s_2min_10min`, `pause_until_and_resume`,
  `manual_choice_bound_to_fingerprint` (anderes Netz → zurück zur Automatik), `captive_wait_holds_then_expires_after_timeout`,
  `suspend_cancels_debounce_resume_reevaluates`, `invalid_config_uses_failsafe`.
- [ ] **Step 2:** FAIL → Logik aus `wgas.cpp` (`Evaluate`, `SetPause`, Manuell, Captive, Retry) übertragen → PASS.
- [ ] **Step 3:** Commit `wgas: engine (evaluate, debounce, retry, pause, manual, captive)`.

### Task 8: `engine` – Tunnel-Überwachung und Ersatztunnel

**Files:** Create `rust/wgas/src/engine/health.rs`, `rust/wgas/tests/engine_health.rs`.

**Interfaces:** Consumes `wgas_core::health::*`; Produces Behandlung von `Event::HealthTick` (`World.traffic`),
Felder `health*`/`fallback*` in `SvcState`, Status-Felder `HEALTH`/`FALLBACK`.

- [ ] **Step 1:** Tests `dead_tunnel_restarts_twice_then_fallback`, `no_fallback_backoff_1_5_15_min`,
  `recovered_after_restart_logs_event_4`, `unreachable_discards_event_5`, `fallback_cleared_on_network_change`,
  `manual_tunnel_health_restarts_but_no_fallback` (wie `healthManual`).
- [ ] **Step 2:** FAIL → implementieren → PASS. Commit `wgas: engine health and fallback`.

### Task 9: `engine` – Leckschutz und Portal-Anmeldung (Logik)

**Files:** Create `rust/wgas/src/engine/{guard,portal}.rs`, `rust/wgas/tests/engine_guard_portal.rs`.

**Interfaces:**
- Produces: `pub enum GuardCmd { Apply { luid: Option<u64>, dns: Vec<IpAddr> }, Remove }`;
  `pub enum PortalCmd { Start { browser: String, dns: Vec<IpAddr> }, Stop }`; Behandlung von `GuardTimer`, `PortalTick`,
  Anfragen `portal start/stop`; Status-Felder `GUARD`, `PLOGIN`, `PLEND`.

- [ ] **Step 1:** Tests `switching_guard_on_until_tunnel_up_max_30s`, `capped_network_no_new_guard_until_change`,
  `strict_guard_stays_with_tunnel_permit`, `pause_portal_manual_off_remove_guard`, `portal_blocks_switch_commands`,
  `portal_ends_on_internet_timeout_cancel_network_change` (Gründe 1–4), `guard_apply_error_fails_open_logs_once`.
- [ ] **Step 2:** FAIL → implementieren → PASS. Commit `wgas: engine leak guard and portal sign-in`.

### Task 10: `pipe` – Server, Statusblock, Client

**Files:** Create `rust/wgas/src/pipe/{mod,server,status,client,request}.rs`, `rust/wgas/tests/pipe_status.rs`,
`rust/fuzz/fuzz_targets/pipe_request.rs`; Modify `rust/fuzz/Cargo.toml`, `.github/workflows/build.yml` (fuzz-core-Liste).

**Interfaces:**
- Produces: `pub enum Request { Status, PortalStart(Option<String>), PortalStop, Connect(String), Disconnect, Auto, Pause(u32), Resume, Unknown }`,
  `parse_request(&[u16]) -> Request` (Felder wie `NextField`, Grenzen wie `wgas.cpp:1225`); `build_status(&Engine, &World) -> String`
  (Format `wgas.cpp:1149-1220`); `PipeServer` (Name `\\.\pipe\WgAutoSwitch`, SDDL `D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`,
  eine Instanz, `FIRST_PIPE_INSTANCE`, `REJECT_REMOTE_CLIENTS`, Puffer 32768/512, eine Transaktion je Verbindung, 5 s
  Leerlauf, Squatter-Erkennung + 10 s Wiederholung); `client::transact(req: &str) -> Result<String, u32>` (Server-PID =
  Dienst-PID, `SECURITY_IDENTIFICATION`, 90 s).

- [ ] **Step 1:** Tests `status_roundtrip_through_wgas_core` (`build_status` → `wgas_core::status::parse_status` ergibt
  dieselben Werte für einen Engine-Zustand mit 2 Schnittstellen, 3 Tunneln, Regeln, Health, Guard, Portal),
  `request_limits` (511 Zeichen ok, 512 → Unknown/ERR, eingebettetes Nullzeichen, ungerade Bytezahl, `pause\t1441`,
  `connect\t` leer) – Review Focus 1.
- [ ] **Step 2:** Fuzz-Ziel `pipe_request` (Invariante: kein Panic, `parse_request` total). In `fuzz-core` aufnehmen.
- [ ] **Step 3:** FAIL → implementieren → PASS. `wgas status`/`connect`/… nutzen jetzt `client::transact`.
- [ ] **Step 4:** Commit `wgas: pipe server, status block, client`.

### Task 11: Dienst-Host

**Files:** Create `rust/wgas/src/service/{mod,host,notify,events,timers}.rs`, `tests/compat/Install-WireGuard.ps1`,
`tests/compat/wireguard.sha256`, `tests/compat/Test-Service.ps1`; Modify `.github/workflows/build.yml`.

**Interfaces:**
- Consumes: Tasks 4–10.
- Produces: `wgas.exe service` (SCM-Dispatcher, Steuerhandler STOP/SHUTDOWN/POWEREVENT/128, `kSvcWaitMs` = 60 s,
  EcoQoS); Ereignisschleife mit den 12 Handles aus `wgas.cpp:1609`; IP-Helper-Benachrichtigungen
  (`NotifyIpInterfaceChange`, `NotifyUnicastIpAddressChange`, `NotifyNetworkConnectivityHintChange`) mit LUID-Filter
  für WireGuard-Adapter; `Global\WgAutoSwitchState[1]`-Pingpong; führt `Action`s aus (WFP-Aktionen bis Task 12 als
  Protokolleintrag „nicht verfügbar“ und fail-open).

- [ ] **Step 1:** `Install-WireGuard.ps1`: lädt `wireguard-<arch>-0.5.3.msi` von `download.wireguard.com`, prüft SHA-256
  gegen `wireguard.sha256` (beim Anlegen einmal ermitteln und Authenticode „WireGuard LLC“ prüfen), installiert still,
  legt zwei Test-Tunnel (`wgas-ci-a`, `wgas-ci-b`, Endpunkt `192.0.2.1:51820`) über `wgas import` (C++) an.
- [ ] **Step 2:** `Test-Service.ps1`: installiert 1.10-C++ (`wgas install`), stellt den Dienst per
  `sc.exe config WgAutoSwitch binPath= "<rust>\wgas.exe service"` auf Rust um, startet ihn und prüft über die Pipe
  (Rust-Client **und** C++-Client): `status` parsebar, `connect wgas-ci-a` → Dienst `WireGuardTunnel$wgas-ci-a` RUNNING,
  `connect wgas-ci-b` → a STOPPED / b RUNNING, `pause 1` → SVC paused, `resume`, `auto`, `disconnect`; Dienst-Stopp
  während `connect` läuft → STOPPED in < 60 s und kein Tunnel blockiert (Review Focus 2); Neustart danach ok.
- [ ] **Step 3:** CI-Job `service-x64`/`service-arm64` (oder Schritte in `build`/`test-arm64`) führt beide Skripte aus.
  Expected: alle Prüfungen ok.
- [ ] **Step 4:** Commit `wgas: service host, notifications, state events`. **Review C (Gemini Neon).**

## Teilschritt D – WFP

### Task 12: `wfp` – Portal-Filter, Leckschutz-Filter, Rechte, Probe

**Files:** Create `rust/wgas/src/wfp/{mod,session,filters,grant,probe,browser}.rs`, `rust/wgas/tests/wfp_spec.rs`,
`tests/compat/Compare-Wfp.ps1`.

**Interfaces:**
- Produces: `pub struct FilterSpec { layer: Guid, weight: u8, action: Block|Permit, conditions: Vec<Cond> }`;
  `portal_spec(browser_appid, self_sd, dns: &[IpAddr]) -> Vec<FilterSpec>` und `guard_spec(luid, dns) -> Vec<FilterSpec>`
  als **reine Funktionen** (Gewichte 15/14/14/13/12/0 bzw. Leckschutz wie `portal_fw.cpp:510`); `PortalFw::start/stop`,
  `GuardFw::apply/remove` (dynamische Sitzung, zwei abwechselnde Sublayer, Neuaufbau nur bei geänderter Signatur,
  fail-open); `grant_service(sid, on: bool)`; `internet_probe() -> bool` (WinHTTP, wie `portal_fw.cpp:579`);
  `resolve_browser(path) -> Option<String>` (Liste + `%ProgramFiles%`-Prüfung + Edge-Rückfall).
- Ersetzt die Platzhalter aus Task 11.

- [ ] **Step 1:** Tests `portal_spec_matches_1_10` und `guard_spec_matches_1_10` (Filterlisten als Tabelle aus
  `portal_fw.cpp` übernommen: Layer, Gewicht, Bedingungen), `browser_outside_program_files_rejected`, `guard_signature_unchanged_no_rebuild`.
- [ ] **Step 2:** FAIL → implementieren → PASS.
- [ ] **Step 3:** `Compare-Wfp.ps1`: setzt mit C++-1.10 und mit Rust je Portal-Anmeldung und Leckschutz (Test-Tunnel),
  exportiert `netsh wfp show filters` und vergleicht die Filter unserer Sublayer (ohne IDs/Zeitstempel). Expected: gleich;
  nach Ende/Stopp keine Filter unserer Sublayer übrig.
- [ ] **Step 4:** Commit `wgas: WFP portal sign-in and leak guard`. **Review D (Gemini Neon).**

## Teilschritt E – Installation und Pflege

### Task 13: `install`, `uninstall`

**Files:** Create `rust/wgas/src/cli/{install,uninstall}.rs`; Modify `tests/compat/cli-admin.txt`, `Test-Service.ps1`.

**Interfaces:** Produces Befehle wie `wgas.cpp:2417-2740` (Kopieren nach `%ProgramFiles%\WgAutoSwitch`, Dienst anlegen
und umstellen inkl. Wiederherstellung 2× 60 s/86400 s, Ereignisquelle, Ordner/ACLs, Beispielkonfiguration übersetzt,
Klartext-Tunnel migrieren, Tunneldienste vorbereiten + `GrantServiceControl`, WFP-Recht, Fail-safe, Start;
`uninstall [/purge] [/nofiles]`).

- [ ] **Step 1:** `Test-Service.ps1` erweitert: `wgas install` mit Rust aus einem entpackten Ordner (wie ZIP-Übernahme),
  dann prüfen: Dienstkonfiguration (`sc.exe qc`, `qsidtype`, `qprivs`, `qfailure`) gleich wie nach C++-Install, ACLs der
  Ordner gleich (`icacls`-Vergleich), Ereignisquelle vorhanden, Tunneldienst-DACL enthält Dienst-SID; `uninstall`,
  `uninstall /purge` wie 1.10.
- [ ] **Step 2:** Implementieren bis alle Vergleiche gleich. Commit `wgas: install and uninstall`.

### Task 14: `backup`, `restore`, `export`

**Files:** Create `rust/wgas/src/crypto/{backup,zipaes,rng}.rs`, `rust/wgas/src/cli/{backup,restore,export,password}.rs`,
`rust/wgas/tests/crypto.rs`.

**Interfaces:** Consumes `wgas_core::backup::backup_parse`; Produces `backup_encrypt/decrypt` (Format `WGASBK01`,
PBKDF2-HMAC-SHA256 600000, AES-256-GCM, AAD = Magic+Iterationen), `zip_aes_build/verify` (AE-2, wie `common.cpp`),
Passwort von Konsole ohne Echo oder `/pwfile:` (Löschen nur bei eigenem Besitzer), `WriteVerifiedFile`-Ablauf.

- [ ] **Step 1:** Tests `backup_from_1_10_decrypts` (Datei mit C++-1.10 in CI erzeugt, siehe Step 3),
  `rust_backup_restores_with_1_10`, `zip_matches_1_10_with_fixed_salt` (gleiche Bytes wie `ZipAesBuild` mit festem Salz),
  plus die Fehlerfälle aus `TestBackupCrypto`/`TestZipAes`.
- [ ] **Step 2:** FAIL → implementieren → PASS.
- [ ] **Step 3:** CI: Kreuztest C++ ↔ Rust (backup mit dem einen, restore mit dem anderen, beide Richtungen); 7-Zip
  entpackt den Rust-Export. Commit `wgas: backup, restore and ZIP export`.

### Task 15: `update`

**Files:** Create `rust/wgas/src/update/{mod,log,msi}.rs`; Modify `packaging/msi/Test-Msi.ps1` (Rust-Exe als Quelle,
siehe Task 16).

**Interfaces:** Produces `wgas update <dir>` wie `wgas.cpp:3870-4112` (Prüfung installierter Pfad, genau ein Paket,
neuer als aktuell, Bereitstellen mit Admin-SDDL, Signatur + SHA-256, Dienst stoppen, `.old`-Umbenennung mit 10×300 ms,
msiexec-Befehlszeile identisch, 15 min, Erfolg 0/3010/1641 + beide Exes, Rückabwicklung, `update.log` UTF-8 mit
identischen Zeilen).

- [ ] **Step 1:** Unit-Tests `update_log_lines_match_1_10` (Zeilenformat), `rejects_older_or_two_packages`.
- [ ] **Step 2:** Implementieren → PASS. Die bestehenden Fälle 5 und 6 in `Test-Msi.ps1` (Abbruch mit gesperrter GUI,
  echtes Update mit Testschlüssel) laufen in Task 16 mit der Rust-Exe; Review Focus 4.
- [ ] **Step 3:** Commit `wgas: in-app update`. **Review E (Gemini Neon).**

## Teilschritt F – Umstellung und Abnahme

### Task 16: Rust-`wgas.exe` ausliefern

**Files:** Modify `build.cmd` (Rust-Exe nach `build\<arch>\wgas.exe`, C++-`wgas.exe`-Build entfernen, Grössenbudget für
`wgas.exe` neu setzen = gemessen + 25 %, `:nopanic` nur noch für `wgas-gui.exe`), `src/common.cpp`/`common.h` (nur von
`wgas.cpp` genutzte Funktionen entfernen), `tests/test_i18n` Quellenliste; Delete `src/wgas.cpp`, `src/portal_fw.cpp`,
`src/portal_fw.h`.

- [ ] **Step 1:** `build.cmd test`, `build.cmd`, `build.cmd x64`: grün; `test_parsers` ohne die entfernten Funktionen
  (deren Tests liegen jetzt in Rust).
- [ ] **Step 2:** CI komplett inkl. `Test-Msi.ps1` (alle 6 Fälle) und `Test-Service.ps1` mit der ausgelieferten Exe.
- [ ] **Step 3:** Commit `2.0: ship the Rust wgas.exe`.

### Task 17: Abnahme, Version, Doku

**Files:** Create `tests/compat/Test-Upgrade.ps1`, `tests/compat/releases.sha256`; Modify `.github/workflows/build.yml`,
`src/version.h` (2.0.0), `README.md`, `docs/building.md`, `docs/security.md` (Rust-Dienst), Spec-Nachtrag.

- [ ] **Step 1:** `Test-Upgrade.ps1` (x64 + ARM64): lädt die veröffentlichten MSIs 1.7.2, 1.9.2, 1.10.0 von GitHub,
  prüft sie gegen `releases.sha256` (aus den jeweiligen signierten `SHA256SUMS.txt`), installiert, legt Konfiguration
  und Test-Tunnel an, startet die alte Oberfläche, aktualisiert auf 2.0.0 per MSI und (ab 1.8) per echtem
  `wgas update` mit Testschlüssel; danach: Dienst läuft, `config.ini`/Tunnel/Fail-safe unverändert, alte Oberfläche
  liest Status.
- [ ] **Step 2:** Ausgabenvergleich gegen die 1.10.0-Exe (heruntergeladen): `Compare-Cli.ps1` mit allen Fall-Dateien;
  Pipe-Kompatibilität: 1.10-Client (`wgas.exe status/connect/pause/portal` der 1.10) gegen Rust-Dienst.
- [ ] **Step 3:** Version 2.0.0, Doku. Vollständiger Lauf: `cargo test`, clippy (alle Ziele), `build.cmd test`,
  beide Builds, CI grün (inkl. `fuzz-core` mit `pipe_request`).
- [ ] **Step 4:** Commit `2.0.0: wgas.exe in Rust`. **Schlussreview (Gemini Neon)**, Fixes, dann Merge/Release nur mit
  Zustimmung des Benutzers.

---

## Self-Review (beim Schreiben)

- Spec-Abdeckung: Ziele 2.0 → Tasks 3–15; Anti-Ziele → Global Constraints + Tasks 11/12/15; Rahmen → Task 1/16;
  Abnahme → Tasks 11, 12, 14, 17; Branch/Release → Global Constraints; 2.1.0 bewusst nicht im Plan (eigenes Design).
- Typen: `Event`/`Action`/`Timer`/`World` in Task 7 definiert, in 8–11 verwendet; `Request` in Task 10, in `Event::Request`.
- Proportion: Tasks nennen Signaturen, Tests und Vergleichsquellen; Bodies stehen in der Referenz (`wgas.cpp`).
