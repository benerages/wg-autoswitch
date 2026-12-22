# Test-Takeover.ps1 - Tunnel, die 2.0.0 ueber die WireGuard-App angelegt hat, mit "wgas install" uebernehmen (nur CI, x64):
# ohne Verkehr am Tunnel vorbei, auch nach einem harten Abbruch, und danach ohne WireGuard-App lauffaehig.
# Muss als letzter Test laufen: Er deinstalliert die WireGuard-App.
#   -Old, -OldMsi: wgas.exe und Paket 2.0.0; -NewMsi: das neue Paket; -BinDir: Ordner mit der neuen wgas.exe und den mitgelieferten Dateien; -Peer: peer.exe
param(
    [Parameter(Mandatory)] [string] $Old,
    [Parameter(Mandatory)] [string] $BinDir,
    [Parameter(Mandatory)] [string] $OldMsi,
    [Parameter(Mandatory)] [string] $NewMsi,
    [Parameter(Mandatory)] [string] $Peer
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')
$wireguard = "$env:ProgramFiles\WireGuard\wireguard.exe"
if (-not (Test-Path $wireguard)) { throw 'Dieser Test braucht die WireGuard-App.' }
if (Get-Service WgAutoSwitch -ErrorAction SilentlyContinue) { throw 'Dienst WgAutoSwitch ist schon installiert.' }

$Peer = (Resolve-Path $Peer).Path
$Old = (Resolve-Path $Old).Path
$new = (Resolve-Path "$BinDir\wgas.exe").Path
$work = Join-Path $env:RUNNER_TEMP 'wgas-takeover'
New-Item -ItemType Directory -Force $work | Out-Null

function Run([string] $what, [string] $exe, [string[]] $argv) {
    $out = & $exe --silent @argv 2>&1 | Out-String
    Check $what ($LASTEXITCODE -eq 0) "Exitcode ${LASTEXITCODE}: $out"
    $out
}
function State([string] $service) { "$((Get-Service $service -ErrorAction SilentlyContinue).Status)" }
function Own([string] $name) { State "WgAutoSwitchTunnel`$$name" }
function App([string] $name) { State "WireGuardTunnel`$$name" }
function Test-Reachable([string] $ip) {
    $t = [Net.Sockets.TcpClient]::new()
    try { $t.ConnectAsync($ip, 443).Wait(4000) -and $t.Connected } catch { $false } finally { $t.Dispose() }
}

# Ausgangslage: 2.0.0 mit Dienst, Tunnel a laeuft, b steht; beide ueber die WireGuard-App
function Set-OldState([string] $leak) {
    $ini = "[general]`r`ndefault_tunnel = wgas-ci-a`r`ndebounce_ms = 500`r`nleak_protection = $leak`r`n`r`n[network.ci]`r`ndns_suffix = wgas-ci.invalid`r`ntunnel = wgas-ci-b`r`n"
    [IO.File]::WriteAllText("$work\t.ini", $ini, [Text.Encoding]::Unicode)
    $null = Run '2.0.0: import' $Old @('import', "$work\wgas-ci-a.conf", "$work\wgas-ci-b.conf")
    $null = Run '2.0.0: setconfig' $Old @('setconfig', "$work\t.ini", '/force')
    $null = Run '2.0.0: install' $Old @('install')
    Check '2.0.0: Tunnel a laeuft ueber die WireGuard-App' ((Wait-Until { (App 'wgas-ci-a') -eq 'Running' } 60) -and (Wait-Until { Test-Traffic $a.Address }) -and -not (Own 'wgas-ci-a'))
}

# Schreiben in unseren Registry-Schluessel verbieten bzw. wieder erlauben: so scheitert "wgas install" erst nach der
# Umstellung der Tunnel (Fail-safe nicht speicherbar), auch als SYSTEM im MSI
function Set-RegistryLock([bool] $on) {
    $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\WgAutoSwitch', 'ReadWriteSubTree', 'ChangePermissions, ReadPermissions')
    $acl = $k.GetAccessControl('Access')
    foreach ($sid in 'S-1-5-32-544', 'S-1-5-18') {
        $rule = [Security.AccessControl.RegistryAccessRule]::new([Security.Principal.SecurityIdentifier]$sid, 'SetValue', 'Deny')
        if ($on) { $acl.AddAccessRule($rule) } else { $null = $acl.RemoveAccessRule($rule) }
    }
    $k.SetAccessControl($acl)
    $k.Dispose()
}
function Test-OldTunnels {
    (Wait-Until { (App 'wgas-ci-a') -eq 'Running' }) -and (App 'wgas-ci-b') -eq 'Stopped' -and -not (Own 'wgas-ci-a') -and -not (Own 'wgas-ci-b') -and (Wait-Until { Test-Traffic $a.Address })
}

# Versucht laufend eine Verbindung am Tunnel vorbei und haelt fest, ob davor und danach ein Tunneldienst lief
$probe = @'
param($ip, $log, $stop)
$svc = 'WireGuardTunnel$wgas-ci-a', 'WgAutoSwitchTunnel$wgas-ci-a'
function Up { [bool](Get-Service $svc -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running') }
while (-not (Test-Path $stop)) {
    $before = Up
    $t = [Net.Sockets.TcpClient]::new()
    try { $ok = $t.ConnectAsync($ip, 443).Wait(300) -and $t.Connected } catch { $ok = $false }
    $t.Dispose()
    Add-Content $log "$(Get-Date -Format 'HH:mm:ss.fff') $before $(Up) $ok"
    Start-Sleep -Milliseconds 50
}
'@

try {
    $a = New-TestTunnel $Peer 'wgas-ci-a' 11
    $b = New-TestTunnel $Peer 'wgas-ci-b' 12
    $f = New-TestTunnel $Peer 'wgas-ci-f' 13
    foreach ($t in $a, $b, $f) { Set-Content -Encoding ascii "$work\$($t.Name).conf" $t.Conf }
    Set-Content "$work\probe.ps1" $probe
    $outside = ([Net.Dns]::GetHostAddresses('github.com') | Where-Object AddressFamily -eq 'InterNetwork' | Select-Object -First 1).ToString()
    # Tunnel des Benutzers in der WireGuard-App: bleibt unberuehrt
    Start-Process $wireguard -ArgumentList '/installtunnelservice', "`"$work\wgas-ci-f.conf`"" -Wait
    $null = Wait-Until { (App 'wgas-ci-f') -eq 'Running' }

    # --- Uebernahme bei laufendem Tunnel
    Set-OldState 'switching'
    $foreign = (& sc.exe qc 'WireGuardTunnel$wgas-ci-f') -join "`n"
    $files = (Get-ChildItem $tunDir -Filter *.dpapi | Get-FileHash).Hash -join ','
    $p = Start-Process pwsh -ArgumentList '-NoProfile', '-File', "$work\probe.ps1", $outside, "$work\probe.log", "$work\stop" -PassThru -WindowStyle Hidden
    Check 'Messung laeuft, Ziel vorher erreichbar' (Wait-Until { (Get-Content "$work\probe.log" -ErrorAction SilentlyContinue) -match 'True True True' })
    $out = Run 'install uebernimmt die Tunnel' $new @('install')
    $null = Wait-Until { (Own 'wgas-ci-a') -eq 'Running' }
    Start-Sleep 1
    Set-Content "$work\stop" ''
    $null = $p.WaitForExit(10000)
    $log = Get-Content "$work\probe.log"
    $gap = @($log -match ' False False ')
    $leaks = @($gap -match 'True$')
    Check 'waehrend der Umstellung kein Verkehr am Tunnel vorbei' ($gap.Count -gt 0 -and $leaks.Count -eq 0) "$($gap.Count) Messungen ohne Tunnel, davon durchgekommen: $($leaks -join ' | ')"
    Write-Host "        $($gap.Count) Messungen ohne laufenden Tunnel"
    Check 'a und b haben eigene Dienste, die der App sind weg' ((Own 'wgas-ci-a') -eq 'Running' -and (Own 'wgas-ci-b') -eq 'Stopped' -and -not (App 'wgas-ci-a') -and -not (App 'wgas-ci-b')) $out
    Check 'Verkehr durch a' (Wait-Until { Test-Traffic $a.Address })
    Check 'Tunneldateien unveraendert' (((Get-ChildItem $tunDir -Filter *.dpapi | Get-FileHash).Hash -join ',') -eq $files)
    Check 'Tunnel des Benutzers in der App unveraendert' (((& sc.exe qc 'WireGuardTunnel$wgas-ci-f') -join "`n").Replace('AUTO_START', 'DEMAND_START').Replace(' 2 ', ' 3 ') -eq $foreign.Replace('AUTO_START', 'DEMAND_START').Replace(' 2 ', ' 3 '))
    Check 'Sperre wieder weg' (Wait-Until { Test-Reachable $outside })
    $out = Run 'install noch einmal' $new @('install')
    Check 'nichts mehr umzustellen' ($out -notmatch 'WireGuard app|WARN') $out
    $null = Run 'uninstall /purge' $new @('uninstall', '/purge')

    # --- install scheitert nach der Umstellung (Fail-safe nicht speicherbar): zurueck, denn 2.0.0 kennt nur Dienste der App
    Set-OldState 'switching'
    Set-RegistryLock $true
    $out = & $new --silent install 2>&1 | Out-String
    Check 'install scheitert' ($LASTEXITCODE -eq 1) $out
    Set-RegistryLock $false
    Check 'Tunnel laufen wieder ueber die App' (Test-OldTunnels) $out
    Check 'keine Laufzeitkopie uebrig' (-not (Get-ChildItem "$env:ProgramFiles\WgAutoSwitch\runtime" -ErrorAction SilentlyContinue))
    $null = Run 'uninstall /purge' $new @('uninstall', '/purge')

    # --- dasselbe im MSI: Windows Installer stellt 2.0.0 wieder her, und sie bedient ihre Tunnel wieder
    $prog = "$env:ProgramFiles\WgAutoSwitch"
    $p = Start-Process msiexec.exe -ArgumentList '/i', "`"$OldMsi`"", '/qn', '/norestart' -PassThru -Wait
    Check 'MSI 2.0.0 installiert' ($p.ExitCode -eq 0)
    Set-OldState 'switching'
    Set-RegistryLock $true
    $p = Start-Process msiexec.exe -ArgumentList '/i', "`"$NewMsi`"", '/qn', '/norestart', '/l*v', "`"$work\rollback.log`"" -PassThru -Wait
    Set-RegistryLock $false
    Check 'MSI scheitert und verlangt keinen Neustart' ($p.ExitCode -eq 1603) "Exitcode $($p.ExitCode)"
    Check 'Programme der alten Version zurueck' ((Test-Path "$prog\wgas.exe") -and (Test-Path "$prog\wgas-gui.exe")) "$(Get-ChildItem $prog -ErrorAction SilentlyContinue)"
    $v = & "$prog\wgas.exe" --silent version | Out-String
    Check '2.0.0 ist wieder da' ($v -match '\b2\.0\.0\b') $v
    Check 'Tunnel laufen wieder ueber die App (MSI)' (Test-OldTunnels)
    Check 'Dienst laeuft wieder' (Wait-Until { (State 'WgAutoSwitch') -eq 'Running' } 30) (State 'WgAutoSwitch')
    Start-Service WgAutoSwitch -ErrorAction SilentlyContinue
    $null = Run '2.0.0 schaltet ihre Tunnel' "$prog\wgas.exe" @('connect', 'wgas-ci-b')
    Check 'b laeuft ueber die App' ((App 'wgas-ci-b') -eq 'Running' -and (Wait-Until { Test-Traffic $b.Address }))
    $p = Start-Process msiexec.exe -ArgumentList '/x', "`"$OldMsi`"", '/qn', '/norestart' -PassThru -Wait
    $null = Run 'uninstall /purge danach' $new @('uninstall', '/purge')

    # --- hart beendet, waehrend der alte Tunnel schon steht; strenger Leckschutz
    Set-OldState 'strict'
    $p = Start-Process $new -ArgumentList '--silent', 'install' -PassThru -WindowStyle Hidden
    $end = (Get-Date).AddSeconds(60)
    while ((App 'wgas-ci-a') -eq 'Running' -and (Get-Date) -lt $end) { }
    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    Write-Host "        Stand nach dem Abbruch: App '$(App 'wgas-ci-a')', eigener '$(Own 'wgas-ci-a')', Dienst '$(State 'WgAutoSwitch')'"
    Check 'Abbruch: Tunnel noch da' ((App 'wgas-ci-a') -or (Own 'wgas-ci-a'))
    if ((State 'WgAutoSwitch') -eq 'Stopped') { Check 'Abbruch: Netz frei' (Wait-Until { Test-Reachable $outside }) }
    $out = Run 'install danach' $new @('install')
    Check 'Uebernahme beendet' ((Wait-Until { (Own 'wgas-ci-a') -eq 'Running' }) -and (Own 'wgas-ci-b') -eq 'Stopped' -and -not (App 'wgas-ci-a') -and -not (App 'wgas-ci-b')) $out
    Check 'Verkehr durch a, streng gesperrt daneben' ((Wait-Until { Test-Traffic $a.Address }) -and -not (Test-Reachable $outside))

    # --- gleichnamiger Tunnel, den der Benutzer in der App anlegt: der eigene gilt, der andere wird nur angehalten
    New-Item -ItemType Directory -Force "$work\app" | Out-Null
    Set-Content -Encoding ascii "$work\app\wgas-ci-b.conf" ($f.Conf -replace '10\.215\.13\.', '10.215.21.')
    Start-Process $wireguard -ArgumentList '/installtunnelservice', "`"$work\app\wgas-ci-b.conf`"" -Wait
    $null = Wait-Until { (App 'wgas-ci-b') -eq 'Running' }
    $out = Run 'install mit gleichnamigem App-Tunnel' $new @('install')
    $qc = (& sc.exe qc 'WireGuardTunnel$wgas-ci-b') -join ' '
    Check 'App-Tunnel bleibt mit seiner Datei' ($qc.Contains("$work\app\wgas-ci-b.conf")) $qc
    $null = Run 'connect b' $new @('connect', 'wgas-ci-b')
    Check 'eigener Tunnel laeuft, der der App steht' ((Own 'wgas-ci-b') -eq 'Running' -and (App 'wgas-ci-b') -eq 'Stopped' -and (Wait-Until { Test-Traffic $b.Address }))
    $null = Run 'connect a' $new @('connect', 'wgas-ci-a')

    # --- WireGuard-App deinstallieren: die eigenen Tunnel laufen weiter
    $app = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object { $_.DisplayName -eq 'WireGuard' } | Select-Object -First 1
    $p = Start-Process msiexec.exe -ArgumentList '/x', $app.PSChildName, '/qn', '/norestart' -PassThru -Wait
    Check 'WireGuard-App deinstalliert' ($p.ExitCode -in 0, 3010 -and -not (Test-Path $wireguard)) "Exitcode $($p.ExitCode)"
    Check 'Tunnel laeuft weiter, Verkehr fliesst' ((Own 'wgas-ci-a') -eq 'Running' -and (Wait-Until { Test-Traffic $a.Address }))
    $null = Run 'connect b' $new @('connect', 'wgas-ci-b')
    Check 'Verkehr durch b' (Wait-Until { Test-Traffic $b.Address })
} catch {
    $script:failed++
    Write-Host "FEHLER  Abbruch: $_ $($_.ScriptStackTrace)"
} finally {
    Set-Content "$work\stop" ''
    if ($script:failed) {
        if (Test-Path "$work\rollback.log") { New-Item -ItemType Directory -Force msi-logs | Out-Null; Copy-Item "$work\rollback.log" msi-logs }
        Get-WinEvent -LogName Application -FilterXPath "*[System[Provider[@Name='WgAutoSwitch']]]" -MaxEvents 40 -ErrorAction SilentlyContinue | Sort-Object TimeCreated |
            ForEach-Object { Write-Host "$($_.TimeCreated.ToString('HH:mm:ss.fff')) $($_.Properties[0].Value)" }
    }
    $null = & $new --silent uninstall /purge
}
Complete-Test
