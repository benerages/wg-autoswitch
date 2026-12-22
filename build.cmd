@echo off
rem build.cmd - baut WG-AutoSwitch (wgas.exe = Dienst/CLI in Rust, wgas-gui.exe = Oberflaeche in C++)
rem   build.cmd         Release fuer ARM64  -> build\arm64\wgas.exe + wgas-gui.exe
rem   build.cmd x64     Release fuer x64    -> build\x64\wgas.exe
rem   build.cmd test    Unit-Tests (Entscheidungslogik, Uebersetzungen, Parser) bauen und ausfuehren
rem   build.cmd test asan  dieselben Tests mit AddressSanitizer (nur auf x64-Rechnern) -> build\asan\
rem   build.cmd analyze  statische Analyse (/analyze) aller Quellen; Formatfehler brechen ab -> build\analyze\
rem   build.cmd fuzz [s]  Fuzz-Test der Parser mit libFuzzer + AddressSanitizer, s Sekunden (Standard 60;
rem                      nur auf x64-Rechnern) -> build\fuzz\
rem Optional: set WGAS_SIGN_THUMB=<SHA1-Fingerabdruck> signiert mit einem Zertifikat aus dem Speicher.
rem Optional: set WGAS_NOWX=1 macht Warnungen nicht zu Fehlern (die von /sdl gemeldeten bleiben Fehler).
rem Optional: set WGAS_SPECTRE=1 baut zusaetzlich mit /Qspectre (Spectre-Variante-1-Schutz; siehe README).
rem Nur CI (Test des In-App-Updates): set WGAS_TEST_KEY_DIR=<ordner mit release_key_test.h> baut mit einem
rem   Wegwerf-Release-Schluessel statt des echten (src\release_key.h) nach build\test-arm64 bzw. build\test-x64.
rem   Solche Programme nehmen mit dem Wegwerfschluessel signierte Updates an: nie ausliefern.
setlocal EnableExtensions
cd /d "%~dp0"

set "HOSTARCH=x64"
rem Systembibliotheken fuer common.cpp - auch fuer die Tests, damit beide Listen nicht auseinanderlaufen.
set "SYSLIBS=iphlpapi.lib wlanapi.lib advapi32.lib user32.lib crypt32.lib bcrypt.lib shlwapi.lib"
rem Rust-Bibliothek wgas-core (rust\): Systembibliotheken laut "cargo rustc -- --print native-static-libs".
set "RUSTLIBS=kernel32.lib ntdll.lib userenv.lib ws2_32.lib dbghelp.lib synchronization.lib"
if /i "%PROCESSOR_ARCHITECTURE%"=="ARM64" set "HOSTARCH=arm64"
set "HOSTTRIPLE=x86_64-pc-windows-msvc"
if /i "%HOSTARCH%"=="arm64" set "HOSTTRIPLE=aarch64-pc-windows-msvc"
rem Groessenbudget: wgas.exe (Rust) gemessen 643072 + 25 %%, wgas-gui.exe +50 %% gegenueber 1.9.1 (siehe docs\superpowers\specs\2026-12-21-rust-migration-design.md)
set "MAXWGAS=804000"
set "MAXGUI=572000"

rem --- Gemeinsame Compileroptionen fuer Release, Tests, Analyse und Fuzzing: Sprache, Warnungen, Haertung und
rem Defines sind ueberall gleich, damit die Tests den Code so pruefen, wie er ausgeliefert wird (z. B. ohne
rem C++-Ausnahmen und RTTI). Nur Optimierung, Laufzeitbibliothek und Sanitizer unterscheiden sich je Ziel.
rem Haertung: /GS /sdl (zusaetzliche Sicherheitspruefungen und -warnungen als Fehler),
rem _MSVC_STL_HARDENING=1 (wirkt nur, falls je STL-Header genutzt werden).
set "BASEFLAGS=/nologo /std:c++20 /utf-8 /W4 /permissive- /GS /sdl /EHs-c- /GR- /Zc:inline"
set "BASEFLAGS=%BASEFLAGS% /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0A00 /DWINVER=0x0A00 /DNTDDI_VERSION=0x0A00000C /D_MSVC_STL_HARDENING=1"
if not defined WGAS_NOWX set "BASEFLAGS=%BASEFLAGS% /WX"

if /i "%~1"=="test" goto :test
if /i "%~1"=="analyze" goto :analyze
if /i "%~1"=="fuzz" goto :fuzz
if /i "%~1"=="hardening" goto :hardeningcmd
set "ARCH=arm64"
if /i "%~1"=="x64" set "ARCH=x64"

call :vsenv %ARCH% || exit /b 1
set "TRIPLE=aarch64-pc-windows-msvc"
if /i "%ARCH%"=="x64" set "TRIPLE=x86_64-pc-windows-msvc"
call :rustlib %TRIPLE% static || goto :fail

set "OUT=build\%ARCH%"
if defined WGAS_TEST_KEY_DIR (
  if not exist "%WGAS_TEST_KEY_DIR%\release_key_test.h" (
    echo WGAS_TEST_KEY_DIR: release_key_test.h fehlt in "%WGAS_TEST_KEY_DIR%".
    exit /b 1
  )
  set "OUT=build\test-%ARCH%"
)
if not exist "%OUT%" mkdir "%OUT%"

rem --- Meldungstabelle und Ressourcen
pushd "%OUT%"
mc -U ..\..\src\wgas_msg.mc || goto :fail_pop
rc /nologo /i . /i ..\..\src /fo wgas.res ..\..\src\wgas.rc || goto :fail_pop
rc /nologo /i ..\..\src /fo gui.res ..\..\src\gui.rc || goto :fail_pop
rc /nologo /i ..\..\src /fo tunnel.res ..\..\src\tunnel.rc || goto :fail_pop
popd

rem --- Compiler/Linker gemaess Projektvorgaben (BASEFLAGS siehe oben)
rem /MT + /NODEFAULTLIB:libucrt.lib ucrt.lib = statische vcruntime, dynamische UCRT (Teil von Windows 11)
rem Zusaetzliche Haertung nur im Release: /guard:cf, /CETCOMPAT auf x64.
set "CFLAGS=%BASEFLAGS% /O1 /GL /guard:cf /MT"
rem /Qspectre nur auf Wunsch: braucht keine Spectre-Bibliotheken, ist fuer ARM64 aber noch nicht in CI erprobt.
if defined WGAS_SPECTRE set "CFLAGS=%CFLAGS% /Qspectre"
if defined WGAS_TEST_KEY_DIR set "CFLAGS=%CFLAGS% /DWGAS_TEST_RELEASE_KEY /I "%WGAS_TEST_KEY_DIR%""
set "LFLAGS=/LTCG /OPT:REF /OPT:ICF /DYNAMICBASE /NXCOMPAT /guard:cf /MANIFEST:EMBED"
rem Linkerwarnungen sind Fehler (z. B. LNK4098: Rust und C++ mit verschiedener C-Laufzeit).
if not defined WGAS_NOWX set "LFLAGS=%LFLAGS% /WX"
set "LIBS=/NODEFAULTLIB:libucrt.lib ucrt.lib %SYSLIBS% %RUSTLIB% %RUSTLIBS%"
if /i "%ARCH%"=="x64" set "LFLAGS=%LFLAGS% /CETCOMPAT"

rem Oberflaeche
set "GUI_SRCS=src\gui.cpp src\gui_theme.cpp src\gui_editor.cpp src\gui_eventlog.cpp src\gui_flyout.cpp src\update.cpp src\common.cpp src\i18n.cpp"
cl %CFLAGS% /I %OUT% /Fo%OUT%\ /Fe%OUT%\wgas-gui.exe %GUI_SRCS% %OUT%\gui.res /link %LFLAGS% /SUBSYSTEM:WINDOWS %LIBS% gdi32.lib comctl32.lib comdlg32.lib shell32.lib winhttp.lib dwmapi.lib shcore.lib uxtheme.lib || goto :fail

rem Dienst + CLI (Rust): rust\wgas -> build\<arch>\wgas.exe
call :rustexe %TRIPLE% "%OUT%" wgas || goto :fail
rem Tunneldienst (Rust): rust\wgas-tunnel -> build\<arch>\wgas-tunnel.exe, dazu die WireGuard-DLLs
call :rustexe %TRIPLE% "%OUT%" wgas-tunnel || goto :fail
call :runtime || goto :fail

if defined WGAS_SIGN_THUMB (
  signtool sign /fd SHA256 /sha1 %WGAS_SIGN_THUMB% /tr http://timestamp.digicert.com /td SHA256 %OUT%\wgas.exe %OUT%\wgas-gui.exe %OUT%\wgas-tunnel.exe || goto :fail
)

echo.
for %%F in ("%OUT%\wgas.exe" "%OUT%\wgas-gui.exe" "%OUT%\wgas-tunnel.exe") do echo OK: %%~fF - %%~zF Bytes
call :hardening "%OUT%\wgas.exe" static || goto :fail
call :hardening "%OUT%\wgas-gui.exe" || goto :fail
call :hardening "%OUT%\wgas-tunnel.exe" static nocet || goto :fail
call :sizecheck "%OUT%\wgas.exe" %MAXWGAS% || goto :fail
call :sizecheck "%OUT%\wgas-gui.exe" %MAXGUI% || goto :fail
rem Nur die Oberflaeche: wgas.exe nutzt die Rust-Standardbibliothek, deren eigene Pruefungen den Text enthalten. Dort
rem sichern die clippy-Verbote (unwrap, Indexierung, ...) in rust\wgas gegen Panics.
call :nopanic "%OUT%\wgas-gui.exe" || goto :fail
exit /b 0

rem --- Haertung im fertigen Programm pruefen (dumpbin): Control Flow Guard, ASLR, NX, auf x64 CET-Kompatibilitaet,
rem keine vcruntime-DLL (statisch). %2 = static: auch die UCRT statisch (Rust mit +crt-static), keine api-ms-win-crt-DLL.
rem %3 = nocet: ohne CET (wgas-tunnel.exe laedt Go-Code, der seine Stapel selbst wechselt).
rem --- Einzelpruefung von Hand oder im Test: build.cmd hardening <exe> [static] [nocet]
:hardeningcmd
set "ARCH=%HOSTARCH%"
call :vsenv %ARCH% || exit /b 1
call :hardening "%~2" %~3 %~4
exit /b %ERRORLEVEL%

:hardening
set "HDR=%TEMP%\wgas-hdr-%RANDOM%.txt"
dumpbin /nologo /headers /dependents "%~1" > "%HDR%" || (del "%HDR%" 2>nul & exit /b 1)
set "HOK=1"
findstr /c:"Control Flow Guard" "%HDR%" >nul || (echo %~1: ohne Control Flow Guard& set "HOK=")
findstr /c:"Dynamic base" "%HDR%" >nul || (echo %~1: ohne ASLR ^(Dynamic base^)& set "HOK=")
findstr /c:"NX compatible" "%HDR%" >nul || (echo %~1: ohne NX& set "HOK=")
if /i "%ARCH%"=="x64" if /i not "%~3"=="nocet" (
  findstr /i /c:"CET compatible" "%HDR%" >nul || (echo %~1: ohne CET-Kompatibilitaet& set "HOK=")
)
findstr /i /c:"vcruntime" "%HDR%" >nul && (echo %~1: haengt von einer vcruntime-DLL ab& set "HOK=")
if /i "%~2"=="static" (
  findstr /i /c:"api-ms-win-crt" "%HDR%" >nul && (echo %~1: haengt von der UCRT-DLL ab& set "HOK=")
  findstr /i /c:"ucrtbase" "%HDR%" >nul && (echo %~1: haengt von ucrtbase.dll ab& set "HOK=")
)
del "%HDR%" 2>nul
if not defined HOK exit /b 1
exit /b 0

rem --- Rust-Programm %3 (wgas, wgas-tunnel) bauen: %1 = Ziel-Triple, %2 = Ausgabeordner (enthaelt die .res). Gleiche Haertung wie
rem die C++-Programme: statische C-Laufzeit, Control Flow Guard, auf x64 CET; Ressourcen aus src\wgas.rc.
:rustexe
set "RUSTFLAGS=-C target-feature=+crt-static -C control-flow-guard"
if /i "%~1"=="x86_64-pc-windows-msvc" if /i not "%~3"=="wgas-tunnel" set "RUSTFLAGS=%RUSTFLAGS% -C link-arg=/CETCOMPAT"
set "WGAS_RES=%CD%\%~2\wgas.res"
set "WGAS_TUNNEL_RES=%CD%\%~2\tunnel.res"
set "WGAS_REQUIRE_RES=1"
set "CARGO_TARGET_DIR=target\static"
pushd rust || exit /b 1
cargo build --release --locked -p %~3 --target %~1
set "RUSTRC=%ERRORLEVEL%"
popd
set "RUSTFLAGS="
set "WGAS_RES="
set "WGAS_TUNNEL_RES="
set "WGAS_REQUIRE_RES="
set "CARGO_TARGET_DIR="
if not "%RUSTRC%"=="0" exit /b 1
copy /y "rust\target\static\%~1\release\%~3.exe" "%~2\%~3.exe" >nul || exit /b 1
exit /b 0

rem --- WireGuard-DLLs und Lizenzen neben die Programme legen. WGAS_RUNTIME_DIR = Ausgabe von
rem packaging\wireguard\Build-Runtime.ps1 (Standard: build\wireguard). Ohne sie nur ein Hinweis - ausser mit
rem WGAS_REQUIRE_RUNTIME=1 (CI).
:runtime
set "RT=%WGAS_RUNTIME_DIR%"
if not defined RT set "RT=build\wireguard"
if not exist "%RT%\%ARCH%\tunnel.dll" (
  if "%WGAS_REQUIRE_RUNTIME%"=="1" (
    echo WireGuard-DLLs fehlen in "%RT%\%ARCH%".
    exit /b 1
  )
  echo Hinweis: ohne WireGuard-DLLs gebaut ^(packaging\wireguard\Build-Runtime.ps1^).
  exit /b 0
)
copy /y "%RT%\%ARCH%\tunnel.dll" "%OUT%\tunnel.dll" >nul || exit /b 1
copy /y "%RT%\%ARCH%\wireguard.dll" "%OUT%\wireguard.dll" >nul || exit /b 1
copy /y "%RT%\LICENSES-WireGuard.txt" "%OUT%\LICENSES-WireGuard.txt" >nul || exit /b 1
exit /b 0

rem --- Kein Rust-Panic im Programm: Jeder erreichbare Panic (Indexierung, unwrap, Ueberlauf-Pruefung) bindet die
rem Panic-Laufzeit samt Text "panicked at" ein; ein Panic wuerde den Dienst beenden (panic = "abort"). wgas-core
rem muss feindliche Eingaben ohne Panic verarbeiten (get statt [i], split_at_checked, try_from statt as, ...).
:nopanic
findstr /m /c:"panicked at" "%~1" >nul && (
  echo %~nx1 enthaelt die Rust-Panic-Laufzeit: Ein Code-Pfad in rust\wgas-core kann einen Panic ausloesen.
  echo Suche: dumpbin -relocations rust\target\static\^<Ziel^>\release\wgas_core.lib ^| findstr panic
  exit /b 1
)
exit /b 0

:sizecheck
if not exist "%~1" (
  echo %~1 fehlt.
  exit /b 1
)
if %~z1 GTR %~2 (
  echo %~nx1 ist %~z1 Bytes gross, erlaubt sind hoechstens %~2 Bytes ^(Groessenbudget, siehe build.cmd^).
  exit /b 1
)
exit /b 0

rem --- Rust-Bibliothek wgas-core bauen: %1 = Ziel-Triple, %2 = static (C-Laufzeit statisch wie /MT, Release
rem und Tests) oder dynamic (wie /MD: AddressSanitizer, Fuzzing). Ergebnis: RUSTLIB = Pfad der .lib.
rem Jede Variante hat ihren eigenen Zielordner, damit sich die Builds nicht gegenseitig verdraengen.
:rustlib
where cargo >nul 2>nul || if exist "%USERPROFILE%\.cargo\bin\cargo.exe" set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
where cargo >nul 2>nul || (
  echo cargo nicht gefunden. Bitte Rust installieren: https://rustup.rs ^(Version siehe rust\rust-toolchain.toml^).
  exit /b 1
)
rem Control Flow Guard wie /guard:cf der C++-Programme (die Tests linken ohne /guard:cf - dort wirkungslos, aber harmlos).
if /i "%~2"=="static" (set "RUSTFLAGS=-C target-feature=+crt-static -C control-flow-guard") else (set "RUSTFLAGS=-C target-feature=-crt-static")
set "CARGO_TARGET_DIR=target\%~2"
pushd rust || exit /b 1
cargo build --release --locked -p wgas-core --target %~1
set "RUSTRC=%ERRORLEVEL%"
popd
set "RUSTFLAGS="
set "CARGO_TARGET_DIR="
if not "%RUSTRC%"=="0" exit /b 1
set "RUSTLIB=rust\target\%~2\%~1\release\wgas_core.lib"
exit /b 0

:test
if /i "%~2"=="asan" if /i not "%HOSTARCH%"=="x64" (
  echo AddressSanitizer-Tests laufen nur auf x64-Rechnern.
  exit /b 1
)
call :vsenv %HOSTARCH% || exit /b 1
set "TOUT=build"
rem Release-Optionen (BASEFLAGS) plus /O1 wie im Release: manche Fehler (z. B. undefiniertes Verhalten,
rem das der Optimierer ausnutzt) zeigen sich erst optimiert. Laufzeit /MT ist die Voreinstellung von cl.
set "TFLAGS=%BASEFLAGS% /O1"
set "TLINK=/NOLOGO"
if not defined WGAS_NOWX set "TLINK=%TLINK% /WX"
set "RUSTCRT=static"
if /i "%~2"=="asan" set "RUSTCRT=dynamic"
call :rustlib %HOSTTRIPLE% %RUSTCRT% || goto :fail
set "TRUST=%RUSTLIB% %RUSTLIBS%"
if /i not "%~2"=="asan" goto :test_build
rem AddressSanitizer (MSVC: nur x64/x86). Laufzeit-DLL clang_rt.asan_dynamic-x86_64.dll liegt neben cl.exe;
rem der Ordner wird ausdruecklich vorn in PATH gesetzt, damit die Tests sie sicher finden.
if /i not "%HOSTARCH%"=="x64" (
  echo AddressSanitizer-Tests laufen nur auf x64-Rechnern.
  exit /b 1
)
set "TOUT=build\asan"
set "TFLAGS=%BASEFLAGS% /fsanitize=address /Zi /Od /MD /Fdbuild\asan\"
set "TLINK=%TLINK% /INCREMENTAL:NO"
set "PATH=%VCToolsInstallDir%bin\Hostx64\x64;%PATH%"
rem HeapAlloc/LocalAlloc (fast der ganze Speicher des Projekts) ueberwacht ASan nur mit dieser Option;
rem ohne sie saehe es nur malloc/new. Die uebrigen Optionen bleiben auf der Voreinstellung.
set "ASAN_OPTIONS=windows_hook_rtl_allocators=true"
:test_build
if not exist "%TOUT%" mkdir "%TOUT%"
rem Alle Quelldateien fuer die Pruefung, ob jeder T(L"...")-Schluessel in src\i18n_table.h steht
set "I18N_SRCS="
for %%F in (src\*.cpp src\*.h) do call :addsrc "%%F"
rem Rust-Quellen rekursiv (Unterordner wie cli\, store\); for /r liefert volle Pfade, :addsrc kuerzt sie
for /r rust\wgas\src %%F in (*.rs) do call :addsrc "%%F"
cl %TFLAGS% /Fo%TOUT%\ /Fe%TOUT%\test_decide.exe tests\test_decide.cpp /link %TLINK% %TRUST% || goto :fail
cl %TFLAGS% /Fo%TOUT%\ /Fe%TOUT%\test_i18n.exe tests\test_i18n.cpp /link %TLINK% || goto :fail
cl %TFLAGS% /Fo%TOUT%\ /Fe%TOUT%\test_parsers.exe tests\test_parsers.cpp src\common.cpp src\update.cpp src\i18n.cpp /link %TLINK% %SYSLIBS% winhttp.lib shell32.lib ole32.lib %TRUST% || goto :fail
%TOUT%\test_decide.exe || goto :fail
%TOUT%\test_i18n.exe --expect-missing 9 tests\fixtures\i18n_rust_lexer.rs || goto :fail
%TOUT%\test_i18n.exe %I18N_SRCS% || goto :fail
%TOUT%\test_parsers.exe || goto :fail
call :zipinterop || goto :fail
exit /b 0

rem --- Gegenprobe des Tunnel-Exports (ZIP mit AES-256) mit 7-Zip: test_parsers schreibt build\zip-interop\tunnels.zip
rem und die erwarteten Inhalte. Ohne 7-Zip nur ein Hinweis - ausser mit WGAS_REQUIRE_7Z (CI).
:zipinterop
set "SEVENZIP=%ProgramFiles%\7-Zip\7z.exe"
if not exist "%SEVENZIP%" (
  if defined WGAS_REQUIRE_7Z (
    echo 7-Zip fehlt ^(%SEVENZIP%^), Gegenprobe des ZIP-Exports nicht moeglich.
    exit /b 1
  )
  echo Hinweis: 7-Zip nicht installiert - Gegenprobe des ZIP-Exports uebersprungen.
  exit /b 0
)
if exist build\zip-interop\out rmdir /s /q build\zip-interop\out
"%SEVENZIP%" x "-pWG-AutoSwitch test 9" -obuild\zip-interop\out build\zip-interop\tunnels.zip >nul || (
  echo 7-Zip konnte den ZIP-Export nicht entpacken.
  exit /b 1
)
fc /b build\zip-interop\out\wg-home.conf build\zip-interop\expected-wg-home.conf >nul || exit /b 1
fc /b build\zip-interop\out\wg-office.conf build\zip-interop\expected-wg-office.conf >nul || exit /b 1
fc /b build\zip-interop\out\wg-big.conf build\zip-interop\expected-wg-big.conf >nul || exit /b 1
"%SEVENZIP%" t -pfalsch build\zip-interop\tunnels.zip >nul 2>nul && (
  echo 7-Zip hat den ZIP-Export mit falschem Passwort angenommen.
  exit /b 1
)
echo OK: ZIP-Export mit 7-Zip entpackt, Inhalte identisch, falsches Passwort abgewiesen.
exit /b 0

:addsrc
set "SRCFILE=%~1"
rem Pfad relativ zum Projektordner: mit vollen Pfaden wird die Befehlszeile zu lang (hoechstens 8191 Zeichen)
call set "SRCFILE=%%SRCFILE:%CD%\=%%"
set "I18N_SRCS=%I18N_SRCS% "%SRCFILE%""
exit /b 0

rem --- Statische Analyse (MSVC /analyze) aller C++-Quellen (Oberflaeche), nur uebersetzen (/c).
rem WGAS_FMTCHECK macht T(L"...") zum Literal (src\i18n.h), damit /analyze die Formatzeichen von FormatBuf,
rem Out, Log usw. (_Printf_format_string_) mit den Argumenten vergleicht; i18n.cpp (Definition von T)
rem wird ohne uebersetzt. /analyze:WX-: Analysewarnungen bleiben Warnungen (stehen im Protokoll);
rem Abbruch nur bei Formatfehlern (Liste unten) und bei normalen Compilerfehlern bzw. -warnungen (/WX).
:analyze
call :vsenv %HOSTARCH% || exit /b 1
set "AOUT=build\analyze"
if not exist "%AOUT%" mkdir "%AOUT%"
set "AFLAGS=%BASEFLAGS% /c /analyze /analyze:WX- /analyze:external- /external:anglebrackets /external:W0 /I %AOUT% /Fo%AOUT%\"
set "ALOG=%AOUT%\analyze.log"
type nul > "%ALOG%"
cl %AFLAGS% /DWGAS_FMTCHECK src\common.cpp src\update.cpp src\gui.cpp src\gui_theme.cpp src\gui_editor.cpp src\gui_eventlog.cpp src\gui_flyout.cpp >> "%ALOG%" 2>&1
set "ARC1=%ERRORLEVEL%"
cl %AFLAGS% src\i18n.cpp >> "%ALOG%" 2>&1
set "ARC2=%ERRORLEVEL%"
type "%ALOG%"
rem Formatfehler: fehlende/ueberzaehlige Argumente (C6063 C6064 C6270 C6271), falscher Typ (C6066 C6067
rem C6272 C6273 C6274 C6284), schmal/breit vertauscht (C6302 C6303), falsche Groesse (C6328).
findstr /l /c:"C6063:" /c:"C6064:" /c:"C6066:" /c:"C6067:" /c:"C6270:" /c:"C6271:" /c:"C6272:" /c:"C6273:" /c:"C6274:" /c:"C6284:" /c:"C6302:" /c:"C6303:" /c:"C6328:" "%ALOG%" > "%AOUT%\format.log"
if not errorlevel 1 (
  echo.
  echo Formatzeichen passen nicht zu den Argumenten:
  type "%AOUT%\format.log"
  goto :fail
)
if not "%ARC1%"=="0" goto :fail
if not "%ARC2%"=="0" goto :fail
echo.
echo OK: keine Formatfehler, Protokoll in %ALOG%
exit /b 0

rem --- Fuzz-Test der Parser (tests\fuzz_parsers.cpp) mit libFuzzer und AddressSanitizer (MSVC: nur x64).
rem Neue Eingaben landen in build\fuzz\corpus, die Startbeispiele in tests\fuzz_corpus bleiben unveraendert;
rem ein Absturz hinterlaesst build\fuzz\crash-* (mit "build\fuzz\fuzz_parsers.exe <datei>" nachstellen).
:fuzz
if /i not "%HOSTARCH%"=="x64" (
  echo Fuzz-Tests laufen nur auf x64-Rechnern.
  exit /b 1
)
call :vsenv x64 || exit /b 1
call :rustlib x86_64-pc-windows-msvc dynamic || goto :fail
set "FUZZWX="
if not defined WGAS_NOWX set "FUZZWX=/WX"
set "FOUT=build\fuzz"
if not exist "%FOUT%\corpus" mkdir "%FOUT%\corpus"
set "FUZZSECS=60"
if not "%~2"=="" set "FUZZSECS=%~2"
set "PATH=%VCToolsInstallDir%bin\Hostx64\x64;%PATH%"
cl %BASEFLAGS% /fsanitize=address /fsanitize=fuzzer /Zi /Od /MD /Fd%FOUT%\ /Fo%FOUT%\ /Fe%FOUT%\fuzz_parsers.exe tests\fuzz_parsers.cpp src\common.cpp src\update.cpp src\i18n.cpp /link /NOLOGO /INCREMENTAL:NO %FUZZWX% %SYSLIBS% winhttp.lib shell32.lib ole32.lib %RUSTLIB% %RUSTLIBS% || goto :fail
set "ASAN_OPTIONS=windows_hook_rtl_allocators=true"
%FOUT%\fuzz_parsers.exe -max_total_time=%FUZZSECS% -timeout=10 -artifact_prefix=%FOUT%\ %FOUT%\corpus tests\fuzz_corpus || goto :fail
exit /b 0

rem --- Visual-Studio-Umgebung laden, falls cl.exe nicht schon fuer das Ziel bereit ist
:vsenv
if /i "%VSCMD_ARG_TGT_ARCH%"=="%~1" exit /b 0
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (
  echo vswhere.exe nicht gefunden. Bitte "Build Tools fuer Visual Studio 2026" installieren:
  echo   Workload "Desktopentwicklung mit C++" inkl. "MSVC ARM64-Buildtools" und Windows 11 SDK.
  exit /b 1
)
set "VSDIR="
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -property installationPath`) do set "VSDIR=%%i"
if not defined VSDIR (
  echo Keine Visual-Studio-Installation gefunden.
  exit /b 1
)
set "VCARG=%HOSTARCH%_%~1"
if /i "%HOSTARCH%"=="%~1" set "VCARG=%~1"
call "%VSDIR%\VC\Auxiliary\Build\vcvarsall.bat" %VCARG% >nul || (
  echo vcvarsall.bat %VCARG% fehlgeschlagen - sind die Buildtools fuer %~1 installiert?
  exit /b 1
)
exit /b 0

:fail_pop
popd
:fail
echo.
echo BUILD FEHLGESCHLAGEN
exit /b 1
