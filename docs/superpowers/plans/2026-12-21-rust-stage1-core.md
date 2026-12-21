# Etappe 1: `wgas-core` (Logik und Parser in Rust) – Implementierungsplan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Die Windows-unabhängige Entscheidungslogik und alle Parser von WG-AutoSwitch laufen in einem Rust-Crate,
das beide C++-Programme über eine C-Schnittstelle nutzen; Release 1.10.0, nach aussen unverändert.

**Architecture:** Cargo-Workspace `rust/` mit Crate `wgas-core` (`staticlib` + `rlib`). Datenstrukturen als
`#[repr(C)]`-Spiegel der C++-Structs (Zeichen = `wchar_t`-Breite der Plattform), Funktionen als `extern "C"`.
`src/decide.h` und die Parser in `common.cpp`/`update.cpp` werden zu dünnen Weiterleitungen; Windows-Aufrufe
(Datei lesen, Profile-API, BCrypt, HeapAlloc) und alle übersetzten Texte bleiben in C++.

**Tech Stack:** Rust stable (1.100), Targets `aarch64-pc-windows-msvc`, `x86_64-pc-windows-msvc`,
`x86_64-unknown-linux-gnu` (nur Tests); MSVC-Linker; `cargo-fuzz` (nightly, nur CI/Linux).

**Spec:** `docs/superpowers/specs/2026-12-21-rust-migration-design.md`

## Global Constraints

- Verhalten bit-genau wie 1.9.1: gleiche Entscheidungen, gleiche Fehlerfälle, gleicher `NetFingerprint`-Wert,
  gleicher Text von `WriteConfigText`. Alle bestehenden C++-Tests (`build.cmd test`, Linux-Job) bleiben grün.
- Keine Panics über die FFI-Grenze: Release-Profil `panic = "abort"`; Code verarbeitet feindliche Eingaben ohne
  Indexierungs-Panics (geprüfte Zugriffe), Tests decken Grenzlängen ab.
- Abhängigkeiten von `wgas-core`: keine (nur `core`/`std`). Dev-Abhängigkeiten nur im Fuzz-Crate (`libfuzzer-sys`).
- Release-Profil: `panic="abort"`, `lto=true`, `opt-level="s"`, `codegen-units=1`, `-C target-feature=+crt-static`.
- Grössenbudget (CI-Prüfung, Build schlägt fehl): `wgas.exe` ≤ 506'000 Byte, `wgas-gui.exe` ≤ 572'000 Byte
  (= +50 % gegenüber 1.9.1 ARM64: 337'624 / 381'656), für beide Architekturen.
- Übersetzte Texte bleiben in C++ (`T(L"…")`, `i18n_table.h`); Rust liefert Fehlercodes mit Feldern.
  (Abweichung vom Design-Abschnitt „Übersetzungen“: Umzug nach Rust erst in Etappe 2 – im Spec nachtragen.)
- `src/version.h`: 1.10.0. Code-Kommentare deutsch wie im Projekt; Rust-Bezeichner englisch.
- Jede Änderung über PR mit Review durch Gemini 4 Neon (und CodeRabbit), CI grün vor dem Merge.

## Review Focus

- **UTF-16-Sonderfälle** (einzelne Surrogates, `U+FFFD`, Zeichen ausserhalb BMP in SSID/Regelnamen): Rust darf
  nicht nach `String` konvertieren und dabei verlustbehaftet werden – alles bleibt `&[WChar]`; Test in Task 3.
- **Felder exakt an der Kapazitätsgrenze** (Tunnelname 32 Zeichen, SSID 32, DNS 255, Regelname 47, Status-Felder):
  Nullterminierung und Abschneiden wie C++ (`StrCopy`); Tests in Task 2 und 9.
- **`wchar_t` = 4 Byte auf Linux**: Layout-Abgleich läuft auch im Linux-Job; Test in Task 2.
- **Feindliche Eingaben ohne Panic** (abgeschnittene JSON, `\u`-Escapes, riesige Längen im Sicherungscontainer,
  `(hidden)` ohne Peer): Fuzz-Ziele in Task 12, Einzeltests in Task 10/11.
- **Link-Konflikte der C-Laufzeit** (statische Rust-CRT vs. `/MT` + dynamische UCRT): Linkerwarnung LNK4098 gilt
  als Fehler; geprüft in Task 1.

---

### Task 1: Workspace, Build-Anbindung, CI und Grössenprüfung

**Files:**
- Create: `rust/Cargo.toml` (Workspace), `rust/wgas-core/Cargo.toml`, `rust/wgas-core/src/lib.rs`,
  `rust/rust-toolchain.toml` (channel `stable`, components `clippy`, `rustfmt`), `rust/.cargo/config.toml`
  (`[target.'cfg(windows)'] rustflags = ["-C","target-feature=+crt-static"]`), `src/wgas_core.h`
- Modify: `build.cmd`, `.github/workflows/build.yml`, `.gitignore` (`rust/target/`)
- Test: `tests/test_decide.cpp` (Smoke-Aufruf)

**Interfaces:**
- Produces: `extern "C" fn wgas_core_abi_version() -> u32` (Wert `1`), deklariert in `src/wgas_core.h`
  (`extern "C" unsigned wgas_core_abi_version(void);`); Bibliothek `rust/target/<triple>/release/wgas_core.lib`
  (Windows) bzw. `libwgas_core.a` (Linux); Typalias in Rust `pub type WChar = u16` (windows) / `u32` (sonst).

- [ ] **Step 1:** Test in `tests/test_decide.cpp` (Anfang von `main`): `CHECK(wgas_core_abi_version() == 1u);`
- [ ] **Step 2:** `build.cmd test` → schlägt beim Linken fehl (Symbol fehlt).
- [ ] **Step 3:** Crate anlegen (`crate-type = ["staticlib","rlib"]`), Funktion implementieren. In `build.cmd`
  vor jedem `cl`: `cargo build --release --manifest-path rust\Cargo.toml -p wgas-core --target <triple>`
  (Triple aus `ARCH` bzw. `HOSTARCH`), `.lib` an beide Programme und an die Tests linken; die von
  `cargo rustc -p wgas-core --release -- --print native-static-libs` gemeldeten Systembibliotheken in eine
  Variable `RUSTLIBS` übernehmen. `/WX` auch für Linkerwarnungen (LNK4098 darf nicht auftreten).
  Nach dem Release-Build: Grössenprüfung gegen die Grenzen aus „Global Constraints“ (Abbruch mit Meldung).
- [ ] **Step 4:** `build.cmd test`, `build.cmd`, `build.cmd x64` → grün; `cargo test`, `cargo clippy -- -D warnings`
  in `rust\` grün.
- [ ] **Step 5:** CI: Rust-Installation (`rustup` mit `rust-toolchain.toml`) auf `windows-latest`, `windows-11-arm`,
  `ubuntu-latest`; Linux-Job baut `wgas-core` und linkt `test_decide` mit `-Lrust/target/release -lwgas_core -lpthread -ldl`.
- [ ] **Step 6:** Commit `build: wgas-core Rust crate linked into both programs`.

### Task 2: FFI-Typen und Layout-Abgleich

**Files:**
- Create: `rust/wgas-core/src/types.rs`, `rust/wgas-core/src/ffi.rs`
- Modify: `src/wgas_core.h`, `tests/test_decide.cpp`

**Interfaces:**
- Produces (Rust, `#[repr(C)]`, Feldreihenfolge und Typen exakt wie `src/decide.h`): `IfKind`, `Connectivity`,
  `LeakMode` (`#[repr(u8)]`), `IfInfo`, `Rule`, `Config`, `Decision`, `CaptiveEpisode`, `TunnelHealth`,
  `HealthVerdict`, `HealthAction`, `GuardInput`, `GuardWant`, `SwitchView`, `SwitchNotifier`, `SwitchReason`,
  `LocationHint`; Konstanten `K_NAME_LEN=33`, `K_SSID_LEN=33`, `K_DNS_LEN=256`, `K_RULE_LEN=48`,
  `K_ALIAS_LEN=64`, `K_MAX_TUNNELS=16`, `K_MAX_RULES=32`, `K_MAX_IFS=16`, `K_NO_TUNNEL=-1` und alle `kHealth*`/
  `kGuard*`/`kSwitch*`/`kLocation*`-Werte aus `decide.h`.
- Produces: `#[repr(C)] struct Layout { size: [u32; N], offset: [u32; M] }` und
  `extern "C" fn wgas_core_layout(out: *mut Layout)`; Reihenfolge der Einträge in `src/wgas_core.h` dokumentiert.
- Produces: `fn str_copy(dst: &mut [WChar], src: &[WChar])` (abschneiden auf `len-1`, Nullterminator) und
  `fn wstr(buf: &[WChar]) -> &[WChar]` (bis zur ersten 0).

- [ ] **Step 1:** Test `TestLayout` in `test_decide.cpp`: für jeden Typ `CHECK(l.size[i] == sizeof(T))` und für jedes
  Feld `CHECK(l.offset[j] == offsetof(T, f))`; Rust-Test `str_copy_truncates_at_capacity`
  (33er-Puffer, 40 Zeichen Quelle → 32 Zeichen + 0).
- [ ] **Step 2:** Tests laufen → FAIL (Funktion fehlt).
- [ ] **Step 3:** Typen und `wgas_core_layout` implementieren (`core::mem::size_of`, `core::mem::offset_of!`).
- [ ] **Step 4:** Windows (`build.cmd test`) und Linux-Job grün.
- [ ] **Step 5:** Commit `core: repr(C) mirrors of the decision types with layout check`.

### Task 3: Kleine Helfer und Prüfungen

**Files:** Create `rust/wgas-core/src/text.rs`, `rust/wgas-core/src/validate.rs`; Test `rust/wgas-core/tests/validate.rs`

**Interfaces:**
- Produces (je Rust-Funktion + `extern "C"`-Export `wgas_<name>` mit C-Typen, Rückgabe `bool`/`i32`/`u32`):
  `str_ieq`, `starts_with_i`, `contains_i`, `parse_mac(&[WChar]) -> Option<[u8;6]>`, `mac_eq`, `mac_is_zero`,
  `parse_uint -> Option<u32>`, `parse_seconds -> Option<u32>` (ms), `is_reserved_dos_name`,
  `is_valid_tunnel_name`, `is_valid_rule_name`, `is_valid_dns_suffix`, `parse_version -> Option<[u32;3]>`,
  `compare_version -> i32`. Semantik exakt wie die gleichnamigen Funktionen in `src/decide.h:100-297`
  (ASCII-Kleinschreibung nur für A–Z).

- [ ] **Step 1:** Alle `CHECK`s aus `tests/test_decide.cpp:214-270` (ParseMac, RuleStrongEnough ausgenommen,
  Namen und Zahlen) und `:319-333` (Versionen) 1:1 als `#[test]` übernehmen; zusätzlich
  `tunnel_name_with_lone_surrogate_is_invalid` und `ssid_compare_keeps_non_bmp` (Review Focus 1).
- [ ] **Step 2:** `cargo test` → FAIL.
- [ ] **Step 3:** Implementieren.
- [ ] **Step 4:** `cargo test` grün.
- [ ] **Step 5:** Commit `core: string helpers and validators`.

### Task 4: Regeln, Entscheidung, Fingerabdruck, Captive-Episode

**Files:** Create `rust/wgas-core/src/decide.rs`; Test `rust/wgas-core/tests/decide.rs`

**Interfaces:**
- Produces: `rule_matches(&Rule,&IfInfo)->bool`, `rule_strong_enough(&Rule)->bool`,
  `match_rule(&Config,&IfInfo)->i32`, `net_fingerprint(&[IfInfo])->u64`,
  `decide(&Config,&[IfInfo],Connectivity,state_known:bool,captive_expired:bool)->Decision`,
  `captive_update(&mut CaptiveEpisode,u64,Connectivity,u64,u64)->bool`, `captive_remaining(...)->u64`,
  `wifi_name_missing(&[IfInfo])->bool`; Exporte `wgas_rule_matches`, `wgas_match_rule`, `wgas_net_fingerprint`,
  `wgas_decide`, `wgas_captive_update`, `wgas_captive_remaining`, `wgas_wifi_name_missing`
  (Arrays als `ptr,len`). Signaturen und Semantik wie `src/decide.h:298-450` und `:703-708`.

- [ ] **Step 1:** `CHECK`s aus `tests/test_decide.cpp:19-213` und `:224-234`, `:271-318` übernehmen (Grundkonfiguration
  `FreshConfig()` als Rust-Helfer); zusätzlich `fingerprint_matches_cpp_value` mit dem fest eingetragenen Wert,
  den die C++-Version für die Test-Schnittstellen `home_lan`/`office` liefert (vorher mit `build.cmd test` ermitteln
  und als Konstante eintragen).
- [ ] **Step 2–4:** FAIL → implementieren → grün.
- [ ] **Step 5:** Commit `core: rules, decision, fingerprint, captive episode`.

### Task 5: Tunnel-Überwachung

**Files:** Create `rust/wgas-core/src/health.rs`; Test `rust/wgas-core/tests/health.rs`

**Interfaces:**
- Produces: `health_reset(&mut TunnelHealth,u64)`, `health_update(&mut TunnelHealth,now:u64,rx:u64,tx:u64,disc:u64)->HealthVerdict`,
  `health_on_dead(i32,bool)->HealthAction`, `health_backoff_ms(i32)->u64`; Exporte `wgas_health_*`.
  Semantik wie `src/decide.h:452-545` (inkl. `discSeen`/`discSinceMs`/`discLastMs`).

- [ ] **Step 1:** `CHECK`s aus `tests/test_decide.cpp:334-551` übernehmen.
- [ ] **Step 2–4:** FAIL → implementieren → grün.
- [ ] **Step 5:** Commit `core: tunnel health monitoring`.

### Task 6: Leak-Schutz, Schalt-Hinweise, Standorthinweis

**Files:** Create `rust/wgas-core/src/guard.rs`, `rust/wgas-core/src/notify.rs`; Tests `rust/wgas-core/tests/guard.rs`, `notify.rs`

**Interfaces:**
- Produces: `guard_decide(&GuardInput)->GuardWant`, `guard_begin_switch(...)->bool`,
  `switch_note_on_status(&mut SwitchNotifier,&SwitchView,u64)->bool`, `switch_note_on_timer(...)->bool`,
  `switch_note_reason(&Config, if_rule:&[[WChar;K_RULE_LEN]], target:&[WChar], ...)->SwitchReason`,
  `location_hint_update(&mut LocationHint,bool,bool,u64)->bool`; Exporte `wgas_guard_*`, `wgas_switch_note_*`,
  `wgas_location_hint_update`. Semantik wie `src/decide.h:552-757`.

- [ ] **Step 1:** `CHECK`s aus `tests/test_decide.cpp:552-756` übernehmen.
- [ ] **Step 2–4:** FAIL → implementieren → grün.
- [ ] **Step 5:** Commit `core: leak guard, switch notes, location hint`.

### Task 7: C++ nutzt die Rust-Logik

**Files:** Modify `src/decide.h`, `src/wgas_core.h`; Test: bestehende `tests/test_decide.cpp`, `tests/test_parsers.cpp`

**Interfaces:**
- Consumes: alle Exporte aus Task 3–6.
- Produces: `src/decide.h` behält Konstanten, Typen und Funktionsnamen/-signaturen unverändert; die Funktionsrümpfe
  rufen nur noch die `wgas_*`-Exporte (Arrays als Zeiger + Anzahl). Kein Aufrufer in `src/*.cpp` ändert sich.

- [ ] **Step 1:** Rümpfe ersetzen, `ZeroBytes`/`ResetConfig`/`StrLen`/`StrCopy`/`StrEq` dürfen inline bleiben.
- [ ] **Step 2:** `build.cmd test` (Windows) und Linux-Job: alle 285 Entscheidungs-Prüfungen grün, `test_decide.cpp:757`
  (Grundkonfiguration unverändert) grün.
- [ ] **Step 3:** `build.cmd` + `build.cmd x64` grün, Grössenprüfung bestanden.
- [ ] **Step 4:** Commit `decide.h forwards to wgas-core`.

### Task 8: `config.ini` auswerten und schreiben

**Files:** Create `rust/wgas-core/src/config.rs`; Modify `src/common.cpp` (`LoadConfig`, `WriteConfigText`, `SplitLine`,
`CheckKeys`, `ReadKey`, `CleanValue` entfallen in C++); Test `rust/wgas-core/tests/config.rs`, bestehend `tests/test_parsers.cpp:28-234`

**Interfaces:**
- Produces: `#[repr(C)] struct Section { name: *const WChar, name_len: usize, body: *const WChar, body_len: usize }`
  (`body` = Rückgabe von `GetPrivateProfileSectionW`: nullgetrennte Zeilen), `#[repr(C)] struct ConfigError
  { code: u32, section: [WChar;80], key: [WChar;64], number: i32 }`,
  `extern "C" fn wgas_config_parse(general:*const Section, rules:*const Section, n_rules:usize, out:*mut Config, err:*mut ConfigError) -> bool`,
  `extern "C" fn wgas_config_write(c:*const Config, out:*mut WChar, cap:usize) -> bool`.
- Fehlercodes (Konstanten in `src/wgas_core.h`, je einer pro heutiger Meldung in `common.cpp:343-472`):
  `INVALID_LINE, UNKNOWN_KEY, DUPLICATE_KEY, DEFAULT_TUNNEL, DEBOUNCE, NO_NETWORK, CAPTIVE_PORTAL, HEALTH_CHECK,
  FALLBACK_TUNNEL, LEAK_PROTECTION, TOO_MANY_TUNNELS, DUPLICATE_SECTION, UNKNOWN_SECTION, INVALID_RULE_NAME,
  TOO_MANY_RULES, RULE_TYPE, RULE_GATEWAY_MAC, RULE_BSSID, RULE_DNS_SUFFIX, RULE_SSID, RULE_TUNNEL_MISSING,
  RULE_TUNNEL_NAME, RULE_NONE_TOO_WEAK, RULE_NO_FEATURE`.
- C++: `LoadConfig` liest weiter Datei/BOM/Sektionsnamen/Sektionen mit der Profile-API, ruft `wgas_config_parse`
  und erzeugt den Text zu `code` mit denselben `T(L"…")`-Aufrufen wie heute. Die SSID-Prüfung „1–32 Byte UTF-8“
  rechnet Rust selbst (UTF-16 → UTF-8-Länge, ungültige Surrogates = Fehler).

- [ ] **Step 1:** Rust-Tests: je Fehlercode ein Fall mit Sektionstexten (Werte aus `tests/test_parsers.cpp:82-234`),
  Rundweg `parse(write(cfg)) == cfg` für die Konfiguration aus `TestConfigRoundTrip`, und
  `write_matches_cpp_text` (erwarteter Text = Ausgabe von `WriteConfigText` 1.9.1 für dieselbe Konfiguration,
  als Literal im Test).
- [ ] **Step 2–4:** FAIL → implementieren → C++ umstellen → `cargo test` und `build.cmd test` grün
  (alle Config-Tests in `test_parsers.cpp` unverändert grün).
- [ ] **Step 5:** Commit `core: config.ini parsing and writing`.

### Task 9: Status-Antwort der Pipe (`ParseStatus`)

**Files:** Create `rust/wgas-core/src/status.rs`; Modify `src/common.cpp` (`ParseStatus`), `src/wgas_core.h`;
Test `rust/wgas-core/tests/status.rs`, bestehend `tests/test_parsers.cpp:235-390`

**Interfaces:**
- Produces: `#[repr(C)]`-Spiegel von `TunInfo` und `StatusModel` (`src/common.h:300-368`, Layout-Abgleich wie Task 2
  erweitert), `extern "C" fn wgas_parse_status(rsp:*const WChar, len:usize, m:*mut StatusModel)`.
  `ParseStatus` in C++ ruft nur noch diese Funktion (der heutige In-place-Eingriff in `rsp` entfällt).

- [ ] **Step 1:** `CHECK`s aus `tests/test_parsers.cpp:235-390` als Rust-Tests; zusätzlich
  `status_fields_at_capacity_are_truncated_and_terminated` (Review Focus 2) und
  `status_reset_between_calls` (wiederverwendetes Modell).
- [ ] **Step 2–4:** FAIL → implementieren → umstellen → grün.
- [ ] **Step 5:** Commit `core: pipe status parsing`.

### Task 10: Update-Parser

**Files:** Create `rust/wgas-core/src/update.rs`; Modify `src/update.cpp` (`ParseReleaseJson`), `src/common.cpp`
(`ParseSha256Sums`, `ParseMsiPackageName`); Test `rust/wgas-core/tests/update.rs`, bestehend `tests/test_parsers.cpp` (Release/SHA256-Teile)

**Interfaces:**
- Produces: `#[repr(C)]`-Spiegel von `UpdateInfo` (`src/update.h`), `extern "C" fn wgas_parse_release_json(js:*const u8,len:usize,arch:*const WChar,u:*mut UpdateInfo)`,
  `extern "C" fn wgas_parse_sha256sums(text:*const u8,len:usize,file:*const WChar,hex_out:*mut WChar,cap:usize)->bool`,
  `extern "C" fn wgas_parse_msi_package_name(name:*const WChar,arch:*const WChar,ver:*mut u32)->bool`.
  JSON-Escapes wie heute (`\uXXXX` inkl. Surrogatpaaren, `\u0000` abgewiesen); nur Hosts, die `IsProjectUrl` heute akzeptiert.

- [ ] **Step 1:** Bestehende Fälle aus `tests/test_parsers.cpp` (Release-JSON, SHA256SUMS mit BOM/Hex-Prüfung, Paketnamen)
  übernehmen; zusätzlich `truncated_json_is_rejected_without_panic`, `json_unicode_escape_at_end_of_input`.
- [ ] **Step 2–4:** FAIL → implementieren → umstellen → grün.
- [ ] **Step 5:** Commit `core: update parsers`.

### Task 11: Sicherungscontainer und Tunnel-Schlüssel

**Files:** Create `rust/wgas-core/src/backup.rs`, `rust/wgas-core/src/tunnelkeys.rs`; Modify `src/common.cpp`
(`BackupParse`, `HideTunnelKeys`, `RestoreTunnelKeys`); Tests `rust/wgas-core/tests/backup.rs`, `tunnelkeys.rs`

**Interfaces:**
- Produces: `#[repr(C)] struct BackupEntryC { kind:u8, name:[WChar;65], offset:u32, len:u32 }` (Offset statt Zeiger),
  `extern "C" fn wgas_backup_parse(plain:*const u8,len:usize,out:*mut BackupEntryC,cap:i32,count:*mut i32)->bool`;
  `#[repr(C)]`-Spiegel von `HiddenKeys`, `extern "C" fn wgas_hide_tunnel_keys(text:*const WChar,len:usize,k:*mut HiddenKeys,out:*mut WChar,cap:usize)->usize`
  und `wgas_restore_tunnel_keys(text,len,k:*const HiddenKeys,out,cap,unknown:*mut bool)->usize`
  (Rückgabe = benötigte Länge inkl. 0; Aufruf mit `cap=0` fragt die Länge ab). Die C++-Wrapper behalten ihre
  Signaturen, holen erst die Länge, reservieren mit `HeapAlloc` und rufen erneut; `BackupParse` rechnet `offset`
  in `data`-Zeiger um.

- [ ] **Step 1:** Fälle aus den bestehenden Backup-/Schlüssel-Tests in `tests/test_parsers.cpp` übernehmen;
  zusätzlich `backup_length_overflow_rejected` (Längenfeld > Rest), `hidden_psk_without_peer_sets_unknown`.
- [ ] **Step 2–4:** FAIL → implementieren → umstellen → grün.
- [ ] **Step 5:** Commit `core: backup container and tunnel key hiding`.

### Task 12: Fuzzing, Version, Dokumentation

**Files:** Create `rust/fuzz/Cargo.toml`, `rust/fuzz/fuzz_targets/{config,status,release_json,sha256sums,backup,tunnel_keys}.rs`;
Modify `.github/workflows/build.yml`, `src/version.h`, `README.md`/`docs/` (Build-Voraussetzung Rust),
`docs/superpowers/specs/2026-12-21-rust-migration-design.md` (Übersetzungen erst Etappe 2)

- [ ] **Step 1:** Fuzz-Ziele rufen die öffentlichen Rust-Funktionen mit beliebigen Bytes (als UTF-16 bzw. UTF-8
  interpretiert); Startkorpus aus `tests/fuzz_corpus`.
- [ ] **Step 2:** CI-Job `fuzz-core` (ubuntu, nightly): je Ziel `cargo +nightly fuzz run <ziel> -- -max_total_time=60`;
  Fund = Fehlschlag. Bestehender C++-Fuzzer (`build.cmd fuzz`) bleibt und trifft jetzt Rust über die Wrapper.
- [ ] **Step 3:** `src/version.h` auf 1.10.0; README: Rust-Installation als Build-Voraussetzung; Spec-Nachtrag.
- [ ] **Step 4:** Vollständiger Lauf: `cargo test`, `cargo clippy -D warnings`, `build.cmd test`, `build.cmd`,
  `build.cmd x64`, Grössenprüfung, CI inkl. MSI-Tests grün.
- [ ] **Step 5:** Commit `1.10.0: logic and parsers in Rust (wgas-core)`; PR, Gemini-4-Neon-Review, Merge, Release.
