# Test-Package.ps1 - MSI-Paket mit eigenen Tunneln (nur CI, x64 mit und ARM64 ohne WireGuard-App): Updates bei laufendem
# Tunnel ohne Neustart von Windows, abgebrochenes und echtes "wgas update", Deinstallation, Neuinstallation.
#   -DistDir: Release-Pakete; -TestMsiDir: Testpakete des Schritts "Build test packages"; -Peer: peer.exe
param(
    [Parameter(Mandatory)] [ValidateSet('x64', 'arm64')] [string] $Arch,
    [string] $DistDir = 'dist',
    [string] $TestMsiDir = 'test-msi',
    [Parameter(Mandatory)] [string] $Peer,
    [string] $LogDir = 'msi-logs'
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')
if (Get-Service WgAutoSwitch -ErrorAction SilentlyContinue) { throw 'Dienst WgAutoSwitch ist schon installiert.' }

$Peer = (Resolve-Path $Peer).Path
$base = (Get-Item "$DistDir\*-windows-$Arch.msi").FullName
$hostMsi = (Resolve-Path "$TestMsiDir\tunnel-$Arch\host.msi").Path
$wgMsi = (Resolve-Path "$TestMsiDir\tunnel-$Arch\wireguard.msi").Path
$inapp = (Resolve-Path "$TestMsiDir\inapp-$Arch").Path
$prog = Join-Path $env:ProgramFiles 'WgAutoSwitch'
$wgas = "$prog\wgas.exe"
$data = Split-Path $tunDir
$work = Join-Path $env:RUNNER_TEMP 'wgas-package'
New-Item -ItemType Directory -Force $work, $LogDir | Out-Null
$LogDir = (Resolve-Path $LogDir).Path

# Exitcode 3010 (Neustart noetig) ist hier ein Fehler
function Invoke-Msi([string] $what, [string] $op, [string] $pkg) {
    $log = "$LogDir\tunnel-$($what -replace '\W+', '-').log"
    $p = Start-Process msiexec.exe -ArgumentList "$op `"$pkg`" /qn /norestart /l*v `"$log`"" -PassThru
    $null = $p.Handle
    if (-not $p.WaitForExit(300000)) { Stop-Process -Id $p.Id -Force; throw "msiexec haengt: $what" }
    Check "MSI: $what" ($p.ExitCode -eq 0) "Exitcode $($p.ExitCode)"
}
function Run([string] $what, [string[]] $argv) {
    $out = & $wgas --silent @argv 2>&1 | Out-String
    Check $what ($LASTEXITCODE -eq 0) "Exitcode ${LASTEXITCODE}: $out"
}
function Tunnel { Get-CimInstance Win32_Service -Filter "Name='WgAutoSwitchTunnel`$wgas-ci-a'" }
function Runs { (Tunnel).State -eq 'Running' -and (Wait-Until { Test-Traffic $a.Address }) }
function Get-Folder([string] $path) { if ($path -match '\\runtime\\([^\\]+)\\') { $Matches[1] } }
# Laufzeitordner: laut Dienst, und der des laufenden Prozesses
function Configured { Get-Folder (Tunnel).PathName }
function Actual { Get-Folder (Get-Process -Id (Tunnel).ProcessId).Path }
function Folders { @(Get-ChildItem "$prog\runtime" -Directory -Force | ForEach-Object Name) }

try {
    $a = New-TestTunnel $Peer 'wgas-ci-a' 11
    Set-Content -Encoding ascii "$work\wgas-ci-a.conf" $a.Conf
    [IO.File]::WriteAllText("$work\t.ini", "[general]`r`ndefault_tunnel = wgas-ci-a`r`ndebounce_ms = 500`r`n", [Text.Encoding]::Unicode)
    $foreign = $null
    if (Test-Path "$env:ProgramFiles\WireGuard\wireguard.exe") {
        # Tunnel des Benutzers in der WireGuard-App: bleibt in allen Faellen unberuehrt
        Set-Content -Encoding ascii "$work\wgas-ci-f.conf" ($a.Conf -replace '10\.215\.11\.', '10.215.20.')
        Start-Process "$env:ProgramFiles\WireGuard\wireguard.exe" -ArgumentList '/installtunnelservice', "`"$work\wgas-ci-f.conf`"" -Wait
        $foreign = { (Get-CimInstance Win32_Service -Filter "Name='WireGuardTunnel`$wgas-ci-f'").PathName }
        $foreignPath = & $foreign
    }

    # --- Installation
    Invoke-Msi 'Installation' '/i' $base
    Run 'import' @('import', "$work\wgas-ci-a.conf")
    Run 'setconfig' @('setconfig', "$work\t.ini", '/force')
    Check 'Tunnel laeuft, Verkehr fliesst' ((Wait-Until { (Tunnel).State -eq 'Running' } 30) -and (Runs))

    # --- Update, WireGuard gleich: der Tunnel laeuft ohne Unterbrechung weiter
    $before = Tunnel
    $folder = Configured
    Invoke-Msi 'Update mit gleichem WireGuard' '/i' $hostMsi
    Check 'Tunnel nicht unterbrochen' ((Tunnel).ProcessId -eq $before.ProcessId -and (Runs)) "$((Tunnel).ProcessId) statt $($before.ProcessId)"
    $next = Configured
    Check 'naechster Start aus dem neuen Ordner, alter noch da' ($next -and $next -ne $folder -and (Actual) -eq $folder) "$folder -> $next, laeuft aus $(Actual)"
    Run 'disconnect' @('disconnect')
    Run 'auto' @('auto')
    Check 'laeuft aus dem neuen Ordner' ((Wait-Until { (Tunnel).State -eq 'Running' }) -and (Actual) -eq $next -and (Runs))

    # --- Update mit neuem WireGuard: der Tunnel wechselt sofort
    $before = Tunnel
    Invoke-Msi 'Update mit neuem WireGuard' '/i' $wgMsi
    Check 'Tunnel laeuft mit dem neuen WireGuard' ((Wait-Until { (Tunnel).State -eq 'Running' }) -and (Tunnel).ProcessId -ne $before.ProcessId -and (Configured) -ne $next -and (Actual) -eq (Configured) -and (Runs))
    Check 'alte Laufzeitordner entfernt' ((Folders).Count -eq 1 -and (Folders)[0] -eq (Configured)) "$(Folders)"

    # --- Deinstallation und Neuinstallation
    Invoke-Msi 'Deinstallation' '/x' $wgMsi
    Check 'Dienste und Programme weg, Tunneldatei da' (-not (Get-Service 'WgAutoSwitch*' -ErrorAction SilentlyContinue) -and -not (Test-Path $prog) -and (Test-Path "$tunDir\wgas-ci-a.conf.dpapi"))
    Invoke-Msi 'Neuinstallation' '/i' "$inapp\base.msi"
    Check 'Tunnel wieder eingerichtet, Verkehr fliesst' ((Wait-Until { (Tunnel).State -eq 'Running' } 30) -and (Runs))

    # --- "wgas update": abgebrochen (Oberflaeche gesperrt), dann erfolgreich
    $before = Tunnel
    $lock = [IO.File]::Open("$prog\wgas-gui.exe", 'Open', 'Read', 'Read')
    try { $out = & $wgas --silent update "$inapp\update" 2>&1 | Out-String; $rc = $LASTEXITCODE } finally { $lock.Dispose() }
    Check 'Update bei gesperrter Datei abgebrochen' ($rc -ne 0) $out
    Check 'Tunnel und Dienst laufen wie zuvor' ((Tunnel).ProcessId -eq $before.ProcessId -and (Tunnel).PathName -eq $before.PathName -and (Get-Service WgAutoSwitch).Status -eq 'Running' -and (Runs))
    $out = & $wgas --silent update "$inapp\update" 2>&1 | Out-String
    Check 'wgas update' ($LASTEXITCODE -eq 0) $out
    Check 'Tunnel laeuft weiter' ((Tunnel).ProcessId -eq $before.ProcessId -and (Runs))
    if ($foreign) { Check 'Tunnel des Benutzers in der App unveraendert' ($foreignPath -and (& $foreign) -eq $foreignPath) }

    Copy-Item $wgas "$work\wgas.exe" -Force
    Invoke-Msi 'Deinstallation nach wgas update' '/x' (Get-Item "$inapp\update\*.msi").FullName
    # Installation aus dem ZIP mit anderer tunnel.dll: das Paket muss sie ersetzen, obwohl sie keine Versionsangabe hat
    $zip = "$work\zip"
    Expand-Archive (Get-Item "$DistDir\*-windows-$Arch.zip").FullName $zip -Force
    $want = (Get-FileHash "$zip\tunnel.dll").Hash
    $s = [IO.File]::Open("$zip\tunnel.dll", 'Append'); $s.WriteByte(0); $s.Dispose()
    & "$zip\wgas.exe" --silent install
    Check 'Installation aus dem ZIP' ($LASTEXITCODE -eq 0 -and (Get-FileHash "$prog\tunnel.dll").Hash -ne $want)
    Invoke-Msi 'MSI ueber ZIP-Installation' '/i' $base
    Check 'tunnel.dll ersetzt, Tunnel laeuft' ((Get-FileHash "$prog\tunnel.dll").Hash -eq $want -and (Wait-Until { (Tunnel).State -eq 'Running' } 30) -and (Runs))
    Invoke-Msi 'Deinstallation danach' '/x' $base

    & "$work\wgas.exe" --silent uninstall /purge
    Check 'alles entfernt' ($LASTEXITCODE -eq 0 -and -not (Test-Path $data) -and -not (Get-Service 'WgAutoSwitch*' -ErrorAction SilentlyContinue))
} catch {
    $script:failed++
    Write-Host "FEHLER  Abbruch: $_ $($_.ScriptStackTrace)"
} finally {
    if ($foreign) { Start-Process "$env:ProgramFiles\WireGuard\wireguard.exe" -ArgumentList '/uninstalltunnelservice', 'wgas-ci-f' -Wait }
    Remove-Item $prog -Recurse -Force -ErrorAction SilentlyContinue   # *.old des Updates
    if ($script:failed) {
        Get-ChildItem $data -Filter update*.log -ErrorAction SilentlyContinue | Copy-Item -Destination $LogDir
    }
}
Complete-Test
