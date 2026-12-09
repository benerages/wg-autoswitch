# Test-Msi.ps1 - Ende-zu-Ende-Test des MSI-Pakets auf einem Windows-Rechner (CI: x64- und ARM64-Runner).
#
#   pwsh packaging/msi/Test-Msi.ps1 -Arch x64|arm64 -DistDir dist -UpgradeMsi test-msi/upgrade-x64.msi
#        -TestPkgDir test-msi/inapp-x64 [-LogDir msi-logs] [-Version 1.8.0]
#
# Braucht Administratorrechte und veraendert das System (Dienst, %ProgramFiles%\WgAutoSwitch): nur auf
# Wegwerf-Rechnern wie den GitHub-Runnern ausfuehren. Ablauf:
#   1. Neuinstallation, Reparatur, Deinstallation (Release-Paket aus -DistDir)
#   2. Uebernahme einer Installation aus dem ZIP (wgas install), dann Deinstallation
#   3. Upgrade von Hand bei laufender Oberflaeche (-UpgradeMsi: dieselben Programme, Version+1)
#   4. Update wie "wgas update" nachgestellt: Dienst aus, Programme in *.old umbenannt, msiexec mit
#      MSIRESTARTMANAGERCONTROL=Disable WGAS_INAPP_UPDATE=1
#   5. Echtes "wgas update" mit dem Testpaket aus -TestPkgDir: base.msi (Version V) und update\ mit
#      wg-autoswitch-<V+1>-windows-<arch>.msi, SHA256SUMS.txt und SHA256SUMS.txt.sig. Die Programme darin
#      sind mit einem Wegwerf-Release-Schluessel gebaut (build.cmd, WGAS_TEST_KEY_DIR), mit dem auch die
#      Pruefsummen signiert sind - der echte Signaturweg, nur mit anderem Schluessel.
# -Version ist die Paketversion V des Release-Pakets (Standard: aus src/version.h).
# Laeuft mit PowerShell 7 und Windows PowerShell 5.1.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [ValidateSet('x64', 'arm64')] [string] $Arch,
    [string] $DistDir = 'dist',
    [Parameter(Mandatory = $true)] [string] $UpgradeMsi,
    [Parameter(Mandatory = $true)] [string] $TestPkgDir,
    [string] $LogDir = 'msi-logs',
    [string] $Version = ''
)

$ErrorActionPreference = 'Stop'

if (-not $Version) {
    $hdr = Get-Content -Raw (Join-Path $PSScriptRoot '..\..\src\version.h')
    $Version = ([regex]::Match($hdr, '#define\s+WGAS_VERSION_STR\s+"([0-9]+\.[0-9]+\.[0-9]+)"')).Groups[1].Value
    if (-not $Version) { throw 'WGAS_VERSION_STR in src/version.h nicht gefunden' }
}
$v = [version]$Version
$nextVersion = "$($v.Major).$($v.Minor).$($v.Build + 1)"

function Get-One([string] $pattern) {
    $items = @(Get-ChildItem $pattern)
    if ($items.Count -ne 1) { throw "Erwartet genau eine Datei fuer $pattern, gefunden: $($items.Count)" }
    return $items[0].FullName
}

New-Item -ItemType Directory -Force $LogDir | Out-Null
$LogDir = (Resolve-Path $LogDir).Path
$msi = Get-One (Join-Path $DistDir "*-windows-$Arch.msi")
$zip = Get-One (Join-Path $DistDir "*-windows-$Arch.zip")
$upd = (Resolve-Path $UpgradeMsi).Path
$testBase = (Resolve-Path (Join-Path $TestPkgDir 'base.msi')).Path
$testUpdDir = (Resolve-Path (Join-Path $TestPkgDir 'update')).Path
$testUpd = Get-One (Join-Path $testUpdDir "wg-autoswitch-$nextVersion-windows-$Arch.msi")
$prog = "$env:ProgramFiles\WgAutoSwitch"
"Architektur: $Arch (Betriebssystem: $env:PROCESSOR_ARCHITECTURE / $env:PROCESSOR_ARCHITEW6432), Version $Version -> $nextVersion"
"Paket: $msi"

function Invoke-Msi([string] $op, [string] $log, [string] $pkg = $msi, [string] $props = '') {
    $p = Start-Process msiexec.exe -ArgumentList "$op `"$pkg`" /qn /norestart $props /l*v `"$LogDir\$log`"" -PassThru
    $null = $p.Handle
    if (-not $p.WaitForExit(300000)) {
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        throw "msiexec $($op) haengt seit 5 Minuten (siehe $log)"
    }
    if ($p.ExitCode -ne 0) { throw "msiexec $($op) - Exitcode $($p.ExitCode) (siehe $log)" }
}
function Start-Gui {
    $g = Start-Process "$prog\wgas-gui.exe" -ArgumentList '--tray' -PassThru
    Start-Sleep -Seconds 3
    if ($g.HasExited) { throw 'Oberflaeche nicht gestartet' }
    return $g
}
function Stop-Gui { Get-Process wgas-gui -ErrorAction SilentlyContinue | Stop-Process -Force }
function Get-InstalledVersion {
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    $e = @(Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq 'WG-AutoSwitch' })
    if ($e.Count -ne 1) { throw "Erwartet genau einen Uninstall-Eintrag WG-AutoSwitch, gefunden: $($e.Count)" }
    return [string]$e[0].DisplayVersion
}
function Assert-Installed([string] $expectVersion = '') {
    $svc = Get-Service WgAutoSwitch
    if ($svc.Status -ne 'Running') { throw "Dienst laeuft nicht: $($svc.Status)" }
    foreach ($f in 'wgas.exe', 'wgas-gui.exe') { if (-not (Test-Path "$prog\$f")) { throw "$f fehlt" } }
    $lnk = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\WG-AutoSwitch.lnk"
    if (-not (Test-Path $lnk)) { throw 'Startmenue-Verknuepfung fehlt' }
    & "$prog\wgas.exe" --silent version
    if ($LASTEXITCODE -ne 0) { throw 'wgas version fehlgeschlagen' }
    if ($expectVersion) {
        $iv = Get-InstalledVersion
        if ($iv -ne $expectVersion) { throw "Installierte Version $iv, erwartet $expectVersion" }
    }
}
function Assert-Removed {
    if (Get-Service WgAutoSwitch -ErrorAction SilentlyContinue) { throw 'Dienst ist noch registriert' }
    if (Test-Path "$prog\wgas.exe") { throw 'wgas.exe ist noch vorhanden' }
    if (-not (Test-Path "$env:ProgramData\WgAutoSwitch\config.ini")) { throw 'config.ini wurde geloescht' }
}

'Neuinstallation'; Invoke-Msi '/i' 'msi-install.log'; Assert-Installed $Version
'Reparatur';       Invoke-Msi '/fa' 'msi-repair.log'; Assert-Installed $Version
'Deinstallation';  Invoke-Msi '/x' 'msi-uninstall.log'; Assert-Removed

'ZIP-Installation uebernehmen'
$tmpRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$zipDir = Join-Path $tmpRoot "wgas-zip-$Arch"
if (Test-Path $zipDir) { Remove-Item -Recurse -Force $zipDir }
Expand-Archive -Path $zip -DestinationPath $zipDir
& "$zipDir\wgas.exe" --silent install
if ($LASTEXITCODE -ne 0) { throw "wgas install: Exitcode $LASTEXITCODE" }
Invoke-Msi '/i' 'msi-takeover.log'; Assert-Installed $Version
Invoke-Msi '/x' 'msi-uninstall2.log'; Assert-Removed

'Upgrade von Hand bei laufender Oberflaeche'
Invoke-Msi '/i' 'msi-install3.log'; Assert-Installed $Version
$null = Start-Gui
Invoke-Msi '/i' 'msi-upgrade.log' $upd; Assert-Installed $nextVersion
Stop-Gui
Invoke-Msi '/x' 'msi-uninstall3.log' $upd; Assert-Removed

'Update aus der Oberflaeche nachgestellt (wie wgas update: Dienst aus, Programme in *.old umbenannt)'
Invoke-Msi '/i' 'msi-install4.log'; Assert-Installed $Version
$gui = Start-Gui
Stop-Service WgAutoSwitch
Rename-Item "$prog\wgas.exe" 'wgas.exe.old'
Rename-Item "$prog\wgas-gui.exe" 'wgas-gui.exe.old'
Invoke-Msi '/i' 'msi-inapp.log' $upd 'MSIRESTARTMANAGERCONTROL=Disable WGAS_INAPP_UPDATE=1'
Assert-Installed $nextVersion
if ($gui.HasExited) { throw 'Das Update hat die laufende Oberflaeche beendet' }
Stop-Gui
Invoke-Msi '/x' 'msi-uninstall4.log' $upd; Assert-Removed

'Echtes Update: wgas update mit signiertem Testpaket (Wegwerfschluessel), Oberflaeche laeuft'
Invoke-Msi '/i' 'msi-e2e-install.log' $testBase; Assert-Installed $Version
$gui = Start-Gui
$out = & "$prog\wgas.exe" --silent update $testUpdDir
$rc = $LASTEXITCODE
$out
# Protokoll des msiexec-Laufs aus "wgas update" (liegt im Datenordner) fuer die Log-Artefakte sichern.
Copy-Item "$env:ProgramData\WgAutoSwitch\update-msi.log" "$LogDir\msi-e2e-update.log" -ErrorAction SilentlyContinue
if ($rc -ne 0) { throw "wgas update: Exitcode $rc" }
Assert-Installed $nextVersion
if ($gui.HasExited) { throw 'wgas update hat die laufende Oberflaeche beendet' }
Stop-Gui
Invoke-Msi '/x' 'msi-e2e-uninstall.log' $testUpd; Assert-Removed

'OK'
