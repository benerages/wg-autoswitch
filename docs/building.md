# Building from source

## Components

| File | Role |
|---|---|
| `wgas.exe` | Windows service (virtual account, event-driven) and command line |
| `wgas-gui.exe` | Tray icon and window; runs without admin rights and asks via UAC only for keys and rules |
| WireGuard for Windows | The official installation (ARM64 MSI) provides the driver and the tunnel services |

## Build from source

Requirements: [Build Tools for Visual Studio 2026](https://visualstudio.microsoft.com/downloads/) (Visual Studio 2022 works as well) with
- workload *Desktop development with C++*
- *MSVC ARM64 build tools* (for ARM64) and *MSVC x64/x86 build tools* (for x64)
- Windows 11 SDK (10.0.22621 or newer)

No other dependencies: C++20 and Win32 only, no frameworks. `build.cmd` finds the newest installed Visual Studio / Build Tools via `vswhere` and works from a plain command prompt. Building from the Visual Studio IDE also works: open the folder and use the tasks from `tasks.vs.json` (right-click the root folder).

```bat
build.cmd test      & rem unit tests (decision logic, translation table and coverage, parsers)
build.cmd test asan & rem the same tests with AddressSanitizer (x64 only) -> build\asan\
build.cmd           & rem -> build\arm64\wgas.exe and build\arm64\wgas-gui.exe
build.cmd x64       & rem x64 build
```

Release builds use `/GS /guard:cf /sdl`, `/DYNAMICBASE /NXCOMPAT` and on x64 `/CETCOMPAT`; warnings are errors. `set WGAS_SPECTRE=1` adds `/Qspectre` (opt-in until it has been verified in CI for both architectures). `build.cmd test` also checks that every `T(L"…")` text in `src\` has an entry in `src\i18n_table.h`. CI also installs, upgrades and uninstalls the MSI packages on x64 and ARM64 runners and runs a real `wgas update` with a test package ([`packaging/msi/Test-Msi.ps1`](../packaging/msi/Test-Msi.ps1)).

Each binary is about 320–370 KB. If `wgas-gui.exe` is still running, the linker cannot overwrite it, so choose **Exit** in the tray menu first. Optionally `set WGAS_SIGN_THUMB=<certificate thumbprint>` signs both binaries.

## Continuous integration and releases

[`.github/workflows/build.yml`](../.github/workflows/build.yml) runs the tests (also with AddressSanitizer), builds ARM64 and x64, builds the ZIP and MSI packages and installs, repairs and uninstalls the x64 MSI on the runner, on every push. Pushing a version tag creates a draft release with the ZIP and MSI packages, `SHA256SUMS.txt` and its signature `SHA256SUMS.txt.sig` (needs the secret `WGAS_RELEASE_SIGNING_KEY`):

```bat
git tag v1.3.1
git push origin v1.3.1
```

To release, raise the version in [`src/version.h`](../src/version.h) (the only place it is defined), commit, then push the tag `v<version>`. The workflow refuses tags that do not match `version.h`.

Each release ZIP contains `wgas.exe`, `wgas-gui.exe`, `INSTALLATION.txt` (English/German), `README.md`, `PRIVACY.md`, `CODE_SIGNING.md`, the pages in `docs/`, `config.example.ini` and the license. The MSI ([`packaging/msi/WgAutoSwitch.wxs`](../packaging/msi/WgAutoSwitch.wxs), WiX Toolset 5) installs the two programs, `INSTALLATION.txt`, `config.example.ini` and the license, without the README and the other pages. The workflow also writes the winget manifests as a build artifact; [`.github/workflows/winget.yml`](../.github/workflows/winget.yml) submits each published release to winget once the secret `WINGET_TOKEN` is set.

## Layout

```
src/decide.h     decision logic (no Windows headers; unit tests in tests/)
src/i18n.*       language selection; src/i18n_table.h holds the German/English texts
src/common.*     paths, config read/write, network features, tunnel services, pipe client
src/wgas.cpp     service (event loop, pipe server) and command line
src/portal_fw.*  firewall rules for portal sign-in (Windows Filtering Platform, service only)
src/gui.cpp      tray, main window, rule editor, tunnel editor (elevated mode)
src/update.*     update check and download (WinHTTP, release signature, SHA-256)
src/release_key.h  public key for the release signature
src/version.h    version number and repository (single source for code, resources and CI)
build.cmd        reproducible build (MSVC, ARM64/x64)
packaging/       MSI (WiX), winget manifests, signing of SHA256SUMS.txt
```

---

[← Back to the README](../README.md)
