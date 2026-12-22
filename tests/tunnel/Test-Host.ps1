# Test-Host.ps1 - Beweis fuer 2.1: wgas-tunnel.exe betreibt einen Tunnel als Dienst unter eigenem Namen
# (WgAutoSwitchTunnel$...), ohne WireGuard-App, und es fliesst echter Verkehr. Nur CI (x64 und ARM64).
#   -BinDir: Ordner mit wgas-tunnel.exe, tunnel.dll, wireguard.dll; -Peer: peer.exe (tests/tunnel/peer)
param(
    [Parameter(Mandatory)] [string] $BinDir,
    [Parameter(Mandatory)] [string] $Peer
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')
if (Test-Path "$env:ProgramFiles\WireGuard\wireguard.exe") { throw 'Dieser Test muss vor der Installation der WireGuard-App laufen.' }
$Peer = (Resolve-Path $Peer).Path

$name = 'wgas-ci-t'
$service = "WgAutoSwitchTunnel`$$name"
$prog = Join-Path $env:ProgramFiles 'WgAutoSwitch-ci'
New-Item -ItemType Directory -Force $prog, $tunDir | Out-Null
Copy-Item "$BinDir\wgas-tunnel.exe", "$BinDir\tunnel.dll", "$BinDir\wireguard.dll" $prog -Force
$hostExe = "$prog\wgas-tunnel.exe"
$file = "$tunDir\$name.conf.dpapi"

try {
    # --- Aufrufe von Hand. Zuerst mit den geerbten Rechten: jeder Benutzer darf in den Ordner schreiben
    [IO.File]::WriteAllBytes($file, [byte[]](1, 2, 3))
    $p = Start-Process $hostExe -ArgumentList '/service', "`"$file`"" -PassThru -Wait -WindowStyle Hidden
    Check 'unsicherer Tunnelordner abgewiesen' ($p.ExitCode -eq 5) "Exitcode $($p.ExitCode)"
    Remove-Item $file
    Set-SecureData
    [IO.File]::WriteAllBytes($file, [byte[]](1, 2, 3))
    $alone = Join-Path $env:RUNNER_TEMP 'host-allein'
    $fake = Join-Path $env:RUNNER_TEMP 'host-attrappe'
    New-Item -ItemType Directory -Force $alone, $fake | Out-Null
    Copy-Item $hostExe $alone
    Copy-Item "$env:SystemRoot\System32\version.dll" "$fake\tunnel.dll"
    $path = $env:PATH
    $env:PATH = "$fake;$path"
    $p = Start-Process "$alone\wgas-tunnel.exe" -ArgumentList '/service', "`"$file`"" -WorkingDirectory $fake -PassThru -Wait -WindowStyle Hidden
    $env:PATH = $path
    Check 'tunnel.dll aus Arbeitsordner und PATH wird nicht geladen' ($p.ExitCode -eq 126) "Exitcode $($p.ExitCode)"
    $p = Start-Process $hostExe -ArgumentList '/service', "`"$env:SystemRoot\win.ini`"" -PassThru -Wait -WindowStyle Hidden
    Check 'fremde Datei abgewiesen' ($p.ExitCode -eq 87) "Exitcode $($p.ExitCode)"

    # --- Dienst unter eigenem Namen; die Gegenstelle laeuft auf demselben Rechner
    # eigene Adresse im Netz des Rechners (verbindet nur, sendet nichts)
    $udp = [Net.Sockets.UdpClient]::new('192.0.2.1', 9)
    $local = $udp.Client.LocalEndPoint.Address.ToString()
    $udp.Dispose()
    $works = $null
    foreach ($endpoint in '127.0.0.1', $local) {
        $nr = if ($endpoint -eq '127.0.0.1') { 1 } else { 2 }
        $t = New-TestTunnel $Peer $name $nr $endpoint
        [IO.File]::WriteAllBytes($file, [Wgas.Dpapi]::Protect($name, [Text.Encoding]::UTF8.GetBytes($t.Conf)))
        if (-not (Get-Service $service -ErrorAction SilentlyContinue)) {
            New-Service -Name $service -DisplayName "WG-AutoSwitch tunnel: $name" -BinaryPathName "`"$hostExe`" /service `"$file`"" -StartupType Manual -DependsOn 'Nsi', 'TcpIp' | Out-Null
            & sc.exe sidtype $service unrestricted | Out-Null
        }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        Start-Service $service
        Check "Dienst laeuft unter eigenem Namen (Endpunkt $endpoint, $($sw.ElapsedMilliseconds) ms)" ((Get-Service $service).Status -eq 'Running')
        $adapter = Get-NetAdapter -Name $name -IncludeHidden -ErrorAction SilentlyContinue
        Check 'Adapter heisst wie der Tunnel' ($null -ne $adapter -and $adapter.Status -eq 'Up') "$($adapter.Status)"
        $ok = Wait-Until { Test-Traffic $t.Address } 20
        Write-Host "        Verkehr ueber ${endpoint}: $ok"
        if ($ok) { $works = $endpoint }
        Stop-Service $service
        Check 'Dienst angehalten, Adapter weg' ((Get-Service $service).Status -eq 'Stopped' -and (Wait-Until { -not (Get-NetAdapter -Name $name -IncludeHidden -ErrorAction SilentlyContinue) }))
        if ($ok) { Check 'ohne Tunnel keine Antwort' (-not (Test-Traffic $t.Address 2)) }
        else { Get-Content $t.Log -Tail 15 | ForEach-Object { Write-Host "        $_" } }
    }
    Check 'echter Verkehr durch den Tunnel' ($null -ne $works) 'weder ueber 127.0.0.1 noch ueber die Adresse des Rechners'
    Check 'kein Dienst WireGuardTunnel$ entstanden' (-not (Get-Service 'WireGuardTunnel$*' -ErrorAction SilentlyContinue))

    # --- Treiber neu: dreimal starten und stoppen
    $bad = 0
    foreach ($i in 1..3) { Start-Service $service; if ((Get-Service $service).Status -ne 'Running') { $bad++ }; Stop-Service $service }
    Check 'drei Neustarts' ($bad -eq 0) "$bad fehlgeschlagen"
} catch {
    $script:failed++
    Write-Host "FEHLER  Abbruch: $_ $($_.ScriptStackTrace)"
} finally {
    if ($script:failed) {
        Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager' } -MaxEvents 8 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "SCM: $($_.Message)" }
    }
    Stop-Service $service -ErrorAction SilentlyContinue
    & sc.exe delete $service | Out-Null
    Remove-Item $prog, (Split-Path $tunDir) -Recurse -Force -ErrorAction SilentlyContinue
}
Complete-Test
