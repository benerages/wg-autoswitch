# Test-Own.ps1 - WG-AutoSwitch ohne WireGuard-App (nur CI, x64 und ARM64): importieren, installieren, schalten mit echtem
# Verkehr, entfernen, sichern, wiederherstellen (auch abgebrochen), exportieren, deinstallieren.
#   -BinDir: Ordner mit wgas.exe und den mitgelieferten Dateien; -Peer: peer.exe (tests/tunnel/peer)
param(
    [Parameter(Mandatory)] [string] $BinDir,
    [Parameter(Mandatory)] [string] $Peer
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')
if (Test-Path "$env:ProgramFiles\WireGuard\wireguard.exe") { throw 'Dieser Test muss vor der Installation der WireGuard-App laufen.' }
if (Get-Service WgAutoSwitch -ErrorAction SilentlyContinue) { throw 'Dienst WgAutoSwitch ist schon installiert.' }

$Peer = (Resolve-Path $Peer).Path
$wgas = (Resolve-Path "$BinDir\wgas.exe").Path
$prog = Join-Path $env:ProgramFiles 'WgAutoSwitch'
$data = Split-Path $tunDir
$work = Join-Path $env:RUNNER_TEMP 'wgas-own'
New-Item -ItemType Directory -Force $work | Out-Null

function Wgas([string[]] $argv, [string] $exe = $wgas) {
    $out = & $exe --silent @argv 2>&1 | Out-String
    [pscustomobject]@{ Code = $LASTEXITCODE; Out = $out }
}
function Run([string] $what, [int] $code, [string[]] $argv) {
    $r = Wgas $argv
    Check $what ($r.Code -eq $code) "Exitcode $($r.Code): $($r.Out)"
    $r
}
function Service([string] $name) { Get-Service "WgAutoSwitchTunnel`$$name" -ErrorAction SilentlyContinue }
function State([string] $name) { "$((Service $name).Status)" }
# Nur vorhandene Ordner: fuer einen fehlenden sucht Get-ChildItem -Recurse minutenlang im Ordner darueber
function Get-Rest([string] $dir) { if (Test-Path $dir) { (Get-ChildItem $dir -Recurse -Force).FullName -join ', ' } }
function PwFile([string] $text) {
    [IO.File]::WriteAllText("$work\pw.txt", $text)
    & icacls.exe "$work\pw.txt" /setowner $env:USERNAME /q | Out-Null
    "/pwfile:$work\pw.txt"
}
# Anfrage an den Dienst wie von der Oberflaeche
function Send-Request([string] $text) {
    $pipe = [IO.Pipes.NamedPipeClientStream]::new('.', 'WgAutoSwitch', 'InOut', 'None', 'Identification')
    try {
        $pipe.Connect(10000)
        $pipe.ReadMode = 'Message'
        $q = [Text.Encoding]::Unicode.GetBytes($text)
        $pipe.Write($q, 0, $q.Length)
        $buf = [byte[]]::new(65536)
        [Text.Encoding]::Unicode.GetString($buf, 0, $pipe.Read($buf, 0, $buf.Length))
    } finally { $pipe.Dispose() }
}
function Test-Reachable([string] $ip) {
    $t = [Net.Sockets.TcpClient]::new()
    try { $t.ConnectAsync($ip, 443).Wait(4000) -and $t.Connected } catch { $false } finally { $t.Dispose() }
}
# Eintraege aus "netsh wfp show <what>" (Filter, Ereignisse)
function Get-Wfp([string] $what, [string] $xpath) {
    $file = "$work\wfp-$what.xml"
    Remove-Item $file -ErrorAction SilentlyContinue
    [string[]] $more = if ($what -eq 'filters') { 'verbose=on' }
    $out = & netsh.exe wfp show $what "file=$file" @more
    if (-not (Test-Path $file)) { throw "netsh wfp show ${what}: $out" }
    $x = [xml]::new()
    $x.Load($file)
    $x.SelectNodes($xpath)
}
# Programm eines Eintrags; netsh schreibt den Pfad mit Punkten zwischen den Zeichen
function Get-AppName($node) { ($node.SelectNodes('.//asString') | ForEach-Object { $_.InnerText -replace '\.' }) -join ' ' }

try {
    $a = New-TestTunnel $Peer 'wgas-ci-a' 11
    $b = New-TestTunnel $Peer 'wgas-ci-b' 12
    # ersetzt spaeter a, mit anderer Gegenstelle (a: den Standardtunnel schaltet der Dienst nach jeder Aenderung wieder ein)
    $a2 = New-TestTunnel $Peer 'wgas-ci-a2' 13
    New-Item -ItemType Directory -Force "$work\neu" | Out-Null
    Set-Content -Encoding ascii "$work\wgas-ci-a.conf" $a.Conf
    Set-Content -Encoding ascii "$work\wgas-ci-b.conf" $b.Conf
    Set-Content -Encoding ascii "$work\neu\wgas-ci-a.conf" $a2.Conf
    [IO.File]::WriteAllText("$work\own.ini", "[general]`r`ndefault_tunnel = wgas-ci-a`r`ndebounce_ms = 500`r`n`r`n[network.ci]`r`ndns_suffix = wgas-ci.invalid`r`ntunnel = wgas-ci-b`r`n", [Text.Encoding]::Unicode)

    [IO.File]::WriteAllText("$work\strict.ini", [IO.File]::ReadAllText("$work\own.ini").Replace('debounce_ms = 500', "debounce_ms = 500`r`nleak_protection = strict"), [Text.Encoding]::Unicode)

    # --- importieren und installieren
    $null = Run 'import ohne WireGuard-App' 0 @('import', "$work\wgas-ci-a.conf", "$work\wgas-ci-b.conf")
    Check 'neue Tunnel sind angehalten' ((State 'wgas-ci-a') -eq 'Stopped' -and (State 'wgas-ci-b') -eq 'Stopped')
    $null = Run 'setconfig' 0 @('setconfig', "$work\own.ini", '/force')
    $null = Run 'install' 0 @('install')
    $qc = (& sc.exe qc 'WgAutoSwitchTunnel$wgas-ci-a') -join "`n"
    Check 'Dienst: SYSTEM, von Hand, Nsi und TcpIp, eigene Laufzeitkopie' ($qc -match 'LocalSystem' -and $qc -match 'DEMAND_START' -and $qc -match 'Nsi' -and $qc -match 'TcpIp' -and
        $qc -match [regex]::Escape("`"$prog\runtime\") -and $qc -match [regex]::Escape("wgas-tunnel.exe`" /service `"$tunDir\wgas-ci-a.conf.dpapi`"")) $qc
    Check 'Dienst: SID-Typ unrestricted' (((& sc.exe qsidtype 'WgAutoSwitchTunnel$wgas-ci-a') -join ' ') -match 'UNRESTRICTED')
    $sid = [Security.Principal.NTAccount]::new('NT SERVICE\WgAutoSwitch').Translate([Security.Principal.SecurityIdentifier]).Value
    Check 'Dienst: WG-AutoSwitch darf starten und stoppen' (((& sc.exe sdshow 'WgAutoSwitchTunnel$wgas-ci-a') -join '').Contains($sid))
    $acl = (Get-Acl "$prog\runtime").Access | Where-Object { $_.FileSystemRights -match 'Write|Modify|FullControl' }
    Check 'Laufzeitordner: nur Administratoren und SYSTEM schreiben' (-not ($acl | Where-Object { $_.IdentityReference -notmatch 'SYSTEM$|Administrators$' })) "$($acl.IdentityReference)"

    # --- schalten mit echtem Verkehr
    Check 'Standardtunnel laeuft, Verkehr fliesst' ((Wait-Until { (State 'wgas-ci-a') -eq 'Running' } 60) -and (Wait-Until { Test-Traffic $a.Address }))
    $null = Run 'connect b' 0 @('connect', 'wgas-ci-b')
    Check 'nur b laeuft, Verkehr nur durch b' ((State 'wgas-ci-b') -eq 'Running' -and (State 'wgas-ci-a') -eq 'Stopped' -and (Wait-Until { Test-Traffic $b.Address }) -and -not (Test-Traffic $a.Address 2))
    $null = Run 'disconnect' 0 @('disconnect')
    Check 'kein Tunnel laeuft' ((State 'wgas-ci-a') -eq 'Stopped' -and (State 'wgas-ci-b') -eq 'Stopped' -and -not (Test-Traffic $b.Address 2))
    $r = Run 'status' 0 @('status')
    Check 'status nennt beide Tunnel' ($r.Out.Contains('wgas-ci-a') -and $r.Out.Contains('wgas-ci-b')) $r.Out

    # Oberflaeche ohne WireGuard-App, zur Sichtpruefung (x64)
    if (Test-Path "$BinDir\wgas-gui.exe") { & (Join-Path $PSScriptRoot 'Save-Screens.ps1') -Gui (Resolve-Path "$BinDir\wgas-gui.exe").Path -OutDir 'screens' }

    # --- strenger Leckschutz mit eigenem Tunnel. Der Waechter gibt das Netz frei, falls das Skript haengt.
    $watchdog = Start-Process pwsh -ArgumentList '-NoProfile', '-Command', "Start-Sleep 150; & '$wgas' --silent uninstall /purge" -PassThru -WindowStyle Hidden
    try {
        $outside = ([Net.Dns]::GetHostAddresses('github.com') | Where-Object AddressFamily -eq 'InterNetwork' | Select-Object -First 1).ToString()
        Check 'Ziel vorher erreichbar' (Test-Reachable $outside)
        # Tunnel ins Leere: sein Verbindungsaufbau verlaesst den Rechner (Gegenstellen auf demselben Rechner sind immer frei)
        Set-Content -Encoding ascii "$work\wgas-ci-x.conf" ($a.Conf -replace 'Endpoint = \S+', 'Endpoint = 192.0.2.1:51820' -replace '10\.215\.11\.', '10.215.19.')
        $null = Run 'import x' 0 @('import', "$work\wgas-ci-x.conf")
        $null = Run 'setconfig streng' 0 @('setconfig', "$work\strict.ini")
        $null = Run 'connect a (streng)' 0 @('connect', 'wgas-ci-a')
        Check 'Sperre aktiv, Verkehr nur durch den Tunnel' ((Wait-Until { Test-Traffic $a.Address }) -and -not (Test-Reachable $outside))
        $filters = Get-Wfp 'filters' '//filters/item' | Where-Object { $_.InnerText -match 'WG-AutoSwitch leak' -and (Get-AppName $_) -match 'wgas-tunnelexe' }
        Check 'wgas-tunnel.exe nur als SYSTEM freigegeben' (@($filters).Count -eq 4 -and -not ($filters | Where-Object { $_.InnerXml -notmatch 'FWPM_CONDITION_ALE_USER_ID' })) "$(@($filters).Count) Filter"
        $null = Run 'connect x (streng)' 0 @('connect', 'wgas-ci-x')
        $null = Test-Traffic '10.215.19.1' 6
        $null = Test-Reachable $outside
        $drops = @(Get-Wfp 'netevents' '//netEvents/item' | Where-Object { $_.type -match 'CLASSIFY_DROP' })
        Check 'Gegenprobe: gesperrte Verbindung ist verzeichnet' (@($drops | Where-Object { (Get-AppName $_) -match 'pwshexe' }).Count -gt 0) "$($drops.Count) Eintraege"
        $own = @($drops | Where-Object { (Get-AppName $_) -match 'wgas-tunnelexe' -or $_.InnerXml -match '192\.0\.2\.1<' })
        Check 'Verbindungsaufbau des Tunnels nicht gesperrt' ($own.Count -eq 0) "$($own | Select-Object -First 2 | ForEach-Object OuterXml)"
        $null = Run 'connect a' 0 @('connect', 'wgas-ci-a')
        $null = Run 'setconfig ohne Leckschutz' 0 @('setconfig', "$work\own.ini")
        Check 'Ziel wieder erreichbar' (Wait-Until { Test-Reachable $outside })
        $null = Run 'remove x' 0 @('remove', 'wgas-ci-x')

        # Portal-Anmeldung: Tunnel aus, nur der Browser im Netz, danach Tunnel wieder an. Sie endet von selbst, sobald die
        # Probe des Dienstes (alle 5 s) das Internet erreicht: deshalb sofort messen.
        Check 'Standardtunnel laeuft vor der Portal-Anmeldung' (Wait-Until { (State 'wgas-ci-a') -eq 'Running' })
        $rsp = Send-Request "portal`tstart"
        $during = "$(State 'wgas-ci-a') $(Test-Reachable $outside)"
        $filters = @(Get-Wfp 'filters' '//filters/item' | Where-Object { $_.InnerText -match 'WG-AutoSwitch portal' -and (Get-AppName $_) -match 'wgas-tunnelexe' })
        $null = Send-Request "portal`tstop"
        Check 'Portal-Anmeldung: Tunnel aus, andere Programme gesperrt' ($rsp.StartsWith("OK`t") -and $during -eq 'Stopped False') "$rsp | $during"
        Check 'Portal-Anmeldung: wgas-tunnel.exe nur als SYSTEM freigegeben' ($filters.Count -eq 4 -and -not ($filters | Where-Object { $_.InnerXml -notmatch 'FWPM_CONDITION_ALE_USER_ID' })) "$($filters.Count) Filter"
        Check 'danach Tunnel an, Netz frei' ((Wait-Until { (State 'wgas-ci-a') -eq 'Running' }) -and (Wait-Until { Test-Traffic $a.Address }) -and (Wait-Until { Test-Reachable $outside }))
    } finally {
        Stop-Process -Id $watchdog.Id -Force -ErrorAction SilentlyContinue
    }

    # --- sichern, ersetzen, wiederherstellen
    $null = Run 'backup' 0 @('backup', "$work\s.wgasbackup", (PwFile 'Sicherung 1'))
    $null = Wgas @('auto')
    Check 'Standardtunnel laeuft wieder' (Wait-Until { (State 'wgas-ci-a') -eq 'Running' })
    $null = Run 'import ersetzt laufenden Tunnel' 0 @('import', "$work\neu\wgas-ci-a.conf")
    Check 'ersetzter Tunnel laeuft weiter, neue Gegenstelle antwortet' ((State 'wgas-ci-a') -eq 'Running' -and (Wait-Until { Test-Traffic $a2.Address }) -and -not (Test-Traffic $a.Address 2))
    # Neuer Tunnel startet nicht (ungueltige Adresse): der bisherige laeuft weiter
    New-Item -ItemType Directory -Force "$work\defekt" | Out-Null
    Set-Content -Encoding ascii "$work\defekt\wgas-ci-a.conf" ($a2.Conf -replace 'Address = \S+', 'Address = 999.1.1.1/32')
    $r = Run 'import eines Tunnels, der nicht startet' 1 @('import', "$work\defekt\wgas-ci-a.conf")
    Check 'danach laeuft der bisherige' ((State 'wgas-ci-a') -eq 'Running' -and (Wait-Until { Test-Traffic $a2.Address })) $r.Out
    # abgebrochen, nachdem a schon ersetzt ist: config.ini laesst sich nicht sichern
    Remove-Item "$data\config.ini.bak" -Force -ErrorAction SilentlyContinue
    $null = New-Item -ItemType SymbolicLink "$data\config.ini.bak" -Target "$work\own.ini"
    $r = Run 'restore scheitert an config.ini' 1 @('restore', "$work\s.wgasbackup", (PwFile 'Sicherung 1'))
    Remove-Item "$data\config.ini.bak" -Force
    Check 'danach wieder der vorige Tunnel, laufend' ((State 'wgas-ci-a') -eq 'Running' -and (Wait-Until { Test-Traffic $a2.Address })) $r.Out
    Check 'keine Reste im Tunnelordner' (-not (Get-ChildItem $tunDir -File | Where-Object Name -notmatch '^(wgas-ci-[ab]\.conf\.dpapi|log\.bin)$')) "$((Get-ChildItem $tunDir -File).Name)"
    $null = Run 'restore' 0 @('restore', "$work\s.wgasbackup", (PwFile 'Sicherung 1'))
    Check 'restore bringt a zurueck' ((Wait-Until { (State 'wgas-ci-a') -eq 'Running' }) -and (Wait-Until { Test-Traffic $a.Address }))
    $null = Run 'export' 0 @('export', "$work\t.zip", (PwFile 'Export Test 1'))

    # --- entfernen
    $null = Run 'remove: Tunnel in Verwendung bleibt' 1 @('remove', 'wgas-ci-b')
    Copy-Item "$work\neu\wgas-ci-a.conf" "$work\wgas-ci-c.conf"
    $null = Run 'import c' 0 @('import', "$work\wgas-ci-c.conf")
    $null = Run 'remove c' 0 @('remove', 'wgas-ci-c')
    Check 'c ist weg, Dienst und Datei' (-not (Service 'wgas-ci-c') -and -not (Test-Path "$tunDir\wgas-ci-c.conf.dpapi"))

    # --- deinstallieren: Dienste und Laufzeit weg, Tunneldateien bleiben; danach alles
    $null = Run 'uninstall' 0 @('uninstall')
    Check 'uninstall entfernt Dienste und Programme, behaelt Tunneldateien' (-not (Get-Service 'WgAutoSwitchTunnel$*' -ErrorAction SilentlyContinue) -and -not (Test-Path $prog) -and (Test-Path "$tunDir\wgas-ci-a.conf.dpapi")) (Get-Rest $prog)
    $r = Run 'install nach uninstall' 0 @('install')
    Check 'gespeicherte Tunnel sind wieder eingerichtet' ((Service 'wgas-ci-b') -and (Wait-Until { (State 'wgas-ci-a') -eq 'Running' }) -and (Wait-Until { Test-Traffic $a.Address })) $r.Out
    $null = Run 'uninstall /purge' 0 @('uninstall', '/purge')
    Check 'uninstall /purge entfernt alles' (-not (Test-Path $data)) (Get-Rest $data)
} catch {
    $script:failed++
    Write-Host "FEHLER  Abbruch: $_ $($_.ScriptStackTrace)"
} finally {
    if ($script:failed) {
        Get-WinEvent -LogName Application -FilterXPath "*[System[Provider[@Name='WgAutoSwitch']]]" -MaxEvents 40 -ErrorAction SilentlyContinue | Sort-Object TimeCreated |
            ForEach-Object { Write-Host "$($_.TimeCreated.ToString('HH:mm:ss.fff')) $($_.Properties[0].Value)" }
    }
    $null = Wgas @('uninstall', '/purge')
}
Complete-Test
