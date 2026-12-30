# Building from source

## Components

| File | Role |
|---|---|
| `wgas.exe` | Windows service (virtual account, event-driven) and command line; written in Rust since 2.0.0 |
| `wgas-gui.exe` | Tray icon and window (C++); runs without admin rights and asks via UAC only for keys and rules |
| `wgas-tunnel.exe` | Runs one tunnel as a Windows service (Rust); loads `tunnel.dll` |
| `tunnel.dll`, `wireguard.dll` | WireGuard: the embeddable tunnel service, built from the unmodified official source, and the official driver library |

## Build from source

Requirements: [Build Tools for Visual Studio 2026](https://visualstudio.microsoft.com/downloads/) (Visual Studio 2022 works as well) with
- workload *Desktop development with C++*
- *MSVC ARM64 build tools* (for ARM64) and *MSVC x64/x86 build tools* (for x64)
- Windows 11 SDK (10.0.22621 or newer)

and [Rust](https://rustup.rs) via `rustup` (`wgas.exe` is the Rust program `rust/wgas`; the decision logic and all parsers are in the crate `rust/wgas-core`, which is also linked statically into `wgas-gui.exe`). `rustup` installs the pinned version and targets from `rust/rust-toolchain.toml` on the first build; `build.cmd` also finds `cargo` in `%USERPROFILE%\.cargo\bin`. `wgas-core` has no dependencies besides the Rust standard library; `wgas` only uses Microsoft's `windows-sys` (declarations of the Windows API), pinned to an exact version.

No other dependencies: C++20, Rust and Win32 only, no frameworks. `build.cmd` finds the newest installed Visual Studio / Build Tools via `vswhere` and works from a plain command prompt. Building from the Visual Studio IDE also works: open the folder and use the tasks from `tasks.vs.json` (right-click the root folder).

```bat
build.cmd test      & rem unit tests (decision logic, translation table and coverage, parsers)
build.cmd test asan & rem the same tests with AddressSanitizer (x64 only) -> build\asan\
build.cmd analyze   & rem static analysis (/analyze) of the C++ sources; fails on format string errors
build.cmd fuzz      & rem fuzz the parsers for 60 s with libFuzzer + AddressSanitizer (x64 only) -> build\fuzz\
build.cmd           & rem -> build\arm64\wgas.exe and build\arm64\wgas-gui.exe
build.cmd x64       & rem x64 build
```

Release builds use `/GS /guard:cf /sdl`, `/DYNAMICBASE /NXCOMPAT` and on x64 `/CETCOMPAT`; warnings are errors. Tests, analysis and fuzzing use the same language, warning and hardening options and defines as the release (`BASEFLAGS` in `build.cmd`: among others no C++ exceptions, no RTTI, `/sdl`), so they check the code as it ships; the unit tests are also optimized (`/O1`), the AddressSanitizer tests run with `ASAN_OPTIONS=windows_hook_rtl_allocators=true` so that `HeapAlloc`/`LocalAlloc` memory is checked too. `set WGAS_SPECTRE=1` adds `/Qspectre` (opt-in until it has been verified in CI for both architectures). `build.cmd test` also checks that every `T(L"…")` text in `src\` and every `t("…")` text in `rust\wgas\src\` has an entry in `src\i18n_table.h`. The Rust code is checked with `cargo test` and `cargo clippy` (warnings are errors) in `rust\`. `rust\wgas` is built with a static C runtime, Control Flow Guard and on x64 CET compatibility; `build.cmd` checks this in the finished programs. CI also compares `wgas.exe` with the published 1.10.0, the last C++ version ([`tests/compat/`](../tests/compat)): output, exit codes, event log, firewall filters and the complete system state after install, uninstall, backup and restore. These scripts install and remove the service: never run them on a PC you use. CI also upgrades 1.7.2, 1.9.2 and 1.10.0 to the new package, installs, upgrades and uninstalls the MSI packages on x64 and ARM64 runners and runs a real `wgas update` with a test package ([`packaging/msi/Test-Msi.ps1`](../packaging/msi/Test-Msi.ps1)).

`wgas.exe` is about 700 KB, `wgas-gui.exe` about 470 KB, `wgas-tunnel.exe` about 230 KB. If `wgas-gui.exe` is still running, the linker cannot overwrite it, so choose **Exit** in the tray menu first. Optionally `set WGAS_SIGN_THUMB=<certificate thumbprint>` signs the programs.

### WireGuard components

[`packaging/wireguard/Build-Runtime.ps1`](../packaging/wireguard/Build-Runtime.ps1) builds `tunnel.dll` for x64 and ARM64 with Go and llvm-mingw and downloads `wireguard.dll`; every source is pinned with a checksum or commit in [`versions.json`](../packaging/wireguard/versions.json). It installs nothing. `build.cmd` copies the result from `build\wireguard` next to the programs; without it the programs are built but cannot run tunnels:

```powershell
packaging/wireguard/Build-Runtime.ps1 -OutDir build/wireguard -WorkDir "$env:TEMP/wgas-runtime"
```

To update WireGuard, change the tag, commit and checksums in `versions.json` (Go and llvm-mingw as in `build.bat` of the new tag). [`tests/tunnel/`](../tests/tunnel) checks tunnels with real traffic against a small WireGuard peer; these scripts install services and only run in CI.

### Static analysis

`build.cmd analyze` compiles the C++ sources with MSVC `/analyze` (no linking; output and log in `build\analyze\`). The printf-style helpers (`FormatBuf`, `FormatExact`, `Appendf` in `src/common.h`) are annotated with `_Printf_format_string_`, and `WGAS_FMTCHECK` turns `T(L"…")` into the literal itself (`src/i18n.h`), so the analyzer can compare each format string with its arguments. The step fails only on format errors (missing or extra arguments, wrong type, narrow/wide mix-up, wrong size: C6063, C6064, C6066, C6067, C6270–C6274, C6284, C6302, C6303, C6328) and on ordinary compiler errors. All other analysis warnings are only listed in the log (`/analyze:WX-`): the existing code has never been analyzed, so making them all errors would block every build until each one is reviewed. The format check uses the log rather than `/we6064` and similar, because that works the same with every MSVC version.

### Fuzzing

The Rust parsers are also fuzzed directly with `cargo-fuzz` (CI job `fuzz-core`, Linux, nightly toolchain; targets in `rust/fuzz/fuzz_targets/`, 60 s each, seeded from `tests/fuzz_corpus/`). `build.cmd` fails if the Rust panic runtime is linked into `wgas-gui.exe`: `wgas-core` must handle every input without a panic. In `rust/wgas`, clippy forbids `unwrap`, `expect`, indexing and unchecked arithmetic in the modules that handle outside input.

`build.cmd fuzz [seconds]` builds [`tests/fuzz_parsers.cpp`](../tests/fuzz_parsers.cpp) with `/fsanitize=fuzzer /fsanitize=address` and runs it (default 60 s). The first input byte selects the parser: decrypted backup container, release JSON, `SHA256SUMS.txt`, the service's status reply, hiding/restoring tunnel keys, pipe fields. Seed inputs are in `tests/fuzz_corpus/`; new inputs go to `build\fuzz\corpus\`. A crash leaves `build\fuzz\crash-*` (CI: artifact `fuzz-crashes`); reproduce it with `build\fuzz\fuzz_parsers.exe build\fuzz\crash-…`.

## Continuous integration and releases

[`.github/workflows/build.yml`](../.github/workflows/build.yml) runs the tests (also with AddressSanitizer, natively on ARM64, and the decision logic and translation tests with GCC and UndefinedBehaviorSanitizer on Linux), the static analysis and 60 s of fuzzing, builds ARM64 and x64, builds the ZIP and MSI packages and installs, repairs and uninstalls the MSI on x64 and ARM64 runners, on every push. Pushing a version tag creates a draft release with the ZIP and MSI packages, `SHA256SUMS.txt` and its signature `SHA256SUMS.txt.sig` (needs the secret `WGAS_RELEASE_SIGNING_KEY`):

```bat
git tag v1.3.1
git push origin v1.3.1
```

To release, raise the version in [`src/version.h`](../src/version.h) (the only place it is defined), commit, then push the tag `v<version>`. The workflow refuses tags that do not match `version.h`.

### Secrets

- **`WGAS_RELEASE_SIGNING_KEY`** signs `SHA256SUMS.txt`; every installed copy trusts this key for in-app updates. The job that uses it (`release`) runs in the GitHub environment `release`. Set it up once in *Settings › Environments › release*: deployment branches and tags limited to the tag pattern `v*`, *Required reviewers* = the owner, then move the secret from the repository secrets to this environment's secrets (and delete the repository secret). After that, a workflow run from any branch or pull request cannot read the key, and each release waits for the owner's approval before signing. Until the environment is configured, GitHub creates it without protection on the first tag run and the repository secret keeps working.
- **`WINGET_TOKEN`** ([`winget.yml`](../.github/workflows/winget.yml)) must be a classic personal access token with `public_repo`, because winget-releaser needs one. A classic token is valid for every public repository of its account. Create it on a separate bot account that has no rights on this repository and owns the fork of `microsoft/winget-pkgs`, not on the owner's account.

Each release ZIP contains `wgas.exe`, `wgas-gui.exe`, `wgas-tunnel.exe`, WireGuard's `tunnel.dll` and `wireguard.dll` with their licenses (`LICENSES-WireGuard.txt`), `INSTALLATION.txt` (English/German), `README.md`, `PRIVACY.md`, `CODE_SIGNING.md`, the pages in `docs/`, `config.example.ini` and the license. The MSI ([`packaging/msi/WgAutoSwitch.wxs`](../packaging/msi/WgAutoSwitch.wxs), WiX Toolset 5) installs the three programs, WireGuard's files and licenses, `INSTALLATION.txt`, `config.example.ini` and the license, without the README and the other pages. The workflow also writes the winget manifests as a build artifact (for the first submission by hand); [`.github/workflows/winget.yml`](../.github/workflows/winget.yml) submits each published release to winget once the secret `WINGET_TOKEN` is set. Once the package has been accepted in `microsoft/winget-pkgs`, the manifest steps in `build.yml` and `packaging/winget/New-WingetManifests.ps1` can be removed.

The WiX version for the tool and both extensions is set once (`WIX_VERSION` in `build.yml`); Renovate updates it within WiX 5 ([`renovate.json`](../renovate.json)). Moving to WiX 6 or newer is left to the owner because the license terms changed.

## Layout

```
src/decide.h     types and constants of the decision logic; the functions forward to rust/wgas-core
src/wgas_core.h  C interface of rust/wgas-core (declarations, shared structs, error codes)
rust/wgas-core/  Rust crate: decision logic and all parsers (config, status, update, backup, tunnel keys)
rust/fuzz/       cargo-fuzz targets for the Rust parsers (CI job fuzz-core)
src/i18n.*       language selection; src/i18n_table.h holds the German/English texts
src/common.*     paths, config read/write, network features, tunnel services, pipe client
rust/wgas/       wgas.exe: service (service/, engine/, pipe/), firewall rules (wfp/), command line (cli/),
                 backup and signature checks (crypto/), in-app update (update/)
rust/wgas-tunnel/  wgas-tunnel.exe: runs one tunnel as a service, loads tunnel.dll
tests/tunnel/    tunnels with real traffic, take-over, package tests (CI only); peer/ is the test peer (Go)
tests/compat/    comparison with the published 1.10.0 and upgrade tests (CI only)
src/gui.cpp      tray, main window, rule editor, tunnel editor (elevated mode)
src/app.ico      app icon (taskbar, Start menu, Explorer), generated by packaging/make_icon.py
tests/gui/       checks the app icon of the program and its window (CI only)
src/update.*     update check and download (WinHTTP, release signature, SHA-256)
src/release_key.h  public key for the release signature
src/version.h    version number and repository (single source for code, resources and CI)
build.cmd        reproducible build (MSVC, ARM64/x64)
packaging/       MSI (WiX), WireGuard components (wireguard/), winget manifests, signing of SHA256SUMS.txt
```

---

[← Back to the README](../README.md)
