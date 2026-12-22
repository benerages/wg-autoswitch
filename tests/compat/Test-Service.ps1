# Test-Service.ps1 - Rust-wgas.exe als echter Dienst (nur CI): Die C++-Version richtet Dienst, Rechte und zwei
# Test-Tunnel ein, danach laeuft derselbe Dienst mit der Rust-Programmdatei. Bedient wird er mit dem C++- und dem
# Rust-Client ueber die Pipe; geprueft werden die Tunneldienste von WireGuard selbst.
# Braucht Adminrechte und die WireGuard-App. Installiert und entfernt den Dienst WgAutoSwitch: nie auf einem
# Arbeitsrechner ausfuehren.
param(
    [Parameter(Mandatory)] [string] $Cpp,
    [Parameter(Mandatory)] [string] $Rust
)
$ErrorActionPreference = 'Stop'

if ($env:GITHUB_ACTIONS -ne 'true') { throw 'Nur in GitHub Actions: installiert und entfernt den Dienst WgAutoSwitch.' }
if (Get-Service -Name WgAutoSwitch -ErrorAction SilentlyContinue) { throw 'Dienst WgAutoSwitch ist schon installiert.' }

$Cpp = (Resolve-Path $Cpp).Path
$Rust = (Resolve-Path $Rust).Path
$progDir = Join-Path $env:ProgramFiles 'WgAutoSwitch'
$svcExe = Join-Path $progDir 'wgas.exe'
$wgDir = Join-Path $env:ProgramFiles 'WireGuard'
$a = 'wgas-ci-a'
$b = 'wgas-ci-b'
$script:failed = 0
$began = Get-Date

function Check([string] $what, [bool] $ok, [string] $detail = '') {
    if ($ok) { Write-Host "ok      $what" }
    else { $script:failed++; Write-Host "FEHLER  $what  $detail" }
}

# Ruft einen Client auf; die Ausgabe ist englisch oder deutsch, geprueft werden Exitcode und sprachneutrale Teile.
function Wgas([string] $exe, [string[]] $argv) {
    $out = & $exe --silent @argv 2>&1 | Out-String
    [pscustomobject]@{ Code = $LASTEXITCODE; Out = $out }
}

# Tunneldienst zum Namen: der eigene von WG-AutoSwitch (ab 2.1), sonst der der WireGuard-App
function Get-TunnelService([string] $name) {
    Get-Service -Name "WgAutoSwitchTunnel`$$name", "WireGuardTunnel`$$name" -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -First 1
}
function Tunnel([string] $name) { "$((Get-TunnelService $name).Status)" }
# Alles entfernen, was beide Versionen angelegt haben (1.10.0 kennt die eigenen Tunneldienste nicht)
function Remove-Everything { Wgas $Rust @('uninstall', '/purge') }

function Wait-Until([scriptblock] $cond, [int] $seconds = 20) {
    $end = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $end) {
        if (& $cond) { return $true }
        Start-Sleep -Milliseconds 250
    }
    [bool](& $cond)
}

# Rohe Statusantwort des Dienstes (Zeilen, Tab-getrennt). CallNamedPipe wie die echten Clients (TransactNamedPipe):
# Anfrage und Lesen in einem Schritt. Der Dienst trennt gleich nach der Antwort und verwirft dabei Ungelesenes -
# getrenntes Schreiben und Lesen verloere sie gelegentlich.
Add-Type -Namespace Wgas -Name Pipe -MemberDefinition @'
[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern bool CallNamedPipe(string name, byte[] req, int reqLen, byte[] rsp, int rspLen, out int got, int timeoutMs);
'@
function Raw-Request([string] $text) {
    $q = [Text.Encoding]::Unicode.GetBytes($text)
    $buf = [byte[]]::new(65536)
    $n = 0
    if (-not [Wgas.Pipe]::CallNamedPipe('\\.\pipe\WgAutoSwitch', $q, $q.Length, $buf, $buf.Length, [ref]$n, 10000)) {
        throw "Anfrage '$text': Fehler $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
    }
    [Text.Encoding]::Unicode.GetString($buf, 0, $n)
}
function Raw-Status { Raw-Request 'status' }
function Field([string] $text, [string] $key, [int] $index) {
    $line = $text -split "`n" | Where-Object { $_.StartsWith("$key`t") } | Select-Object -First 1
    if ($line) { ($line -split "`t")[$index] }
}

# Eintraege des Dienstes seit Testbeginn (aelteste zuerst). Nicht mit Get-WinEvent: das laedt wgas.exe fuer die
# Meldungstexte und haelt sie offen - uninstall koennte sie dann erst beim Neustart loeschen.
function Events {
    $q = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new('Application', 'LogName',
        "*[System[Provider[@Name='WgAutoSwitch'] and TimeCreated[@SystemTime>='$($began.ToUniversalTime().ToString('o'))']]]")
    $reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($q)
    try {
        while ($e = $reader.ReadEvent()) {
            [pscustomobject]@{ Time = $e.TimeCreated; Level = $e.Level; Text = "$($e.Properties[0].Value)" }
            $e.Dispose()
        }
    } finally { $reader.Dispose() }
}

. (Join-Path $PSScriptRoot 'Compare-Wfp.ps1')
. (Join-Path $PSScriptRoot 'Compare-Install.ps1')
. (Join-Path $PSScriptRoot 'Compare-Backup.ps1')

try {
    # --- Einrichten mit der C++-Referenz
    $dir = Join-Path $env:RUNNER_TEMP 'wgas-service'
    New-Item -ItemType Directory -Force $dir | Out-Null
    $peer = & "$wgDir\wg.exe" genkey | & "$wgDir\wg.exe" pubkey
    foreach ($t in @(@($a, 1), @($b, 2))) {
        # Endpunkt aus dem Dokumentationsnetz, nur ein privates Testnetz im Tunnel: der Runner behaelt sein Netz.
        $key = & "$wgDir\wg.exe" genkey
        @('[Interface]', "PrivateKey = $key", "Address = 10.213.$($t[1]).2/32", '', '[Peer]', "PublicKey = $peer",
            'Endpoint = 192.0.2.1:51820', "AllowedIPs = 10.213.$($t[1]).0/24") | Set-Content -Encoding ascii "$dir\$($t[0]).conf"
    }
    # Beispielkonfiguration frueherer Schritte ersetzen: Standardtunnel a, kein Tunnel noetig ausser a und b
    $ini = "[general]`r`ndefault_tunnel = $a`r`ndebounce_ms = 500`r`n`r`n[network.ci]`r`ndns_suffix = wgas-ci.invalid`r`ntunnel = $b`r`n"
    [IO.File]::WriteAllText("$dir\ci.ini", $ini, [Text.Encoding]::Unicode)
    $strict = $ini.Replace('debounce_ms = 500', "debounce_ms = 500`r`nleak_protection = strict")
    [IO.File]::WriteAllText("$dir\strict.ini", $strict, [Text.Encoding]::Unicode)
    # Adresse ausserhalb des Tunnels, vorab aufgeloest
    $outside = ([Net.Dns]::GetHostAddresses('github.com') | Where-Object AddressFamily -eq 'InterNetwork' | Select-Object -First 1).ToString()
    $null = Wgas $Cpp @('import', "$dir\$a.conf", "$dir\$b.conf")
    $r = Wgas $Cpp @('setconfig', "$dir\ci.ini", '/force')
    Check 'Konfiguration (C++)' ($r.Code -eq 0) $r.Out
    $r = Wgas $Cpp @('install')
    Check 'Dienst installiert (C++)' ($r.Code -eq 0) $r.Out
    Check 'C++-Dienst schaltet den Standardtunnel ein' (Wait-Until { (Tunnel $a) -eq 'Running' })
    # 1.10.0 kann die eben importierten Tunnel nicht sofort schalten (1052): erst vergleichen, wenn sich nichts mehr bewegt
    $settled = { (Tunnel $a) -eq 'Running' -and (Tunnel $b) -eq 'Stopped' -and (Field (Raw-Status) 'GUARD' 1) -eq '0' }
    $null = Wait-Until $settled 45
    $cppStatus = Raw-Status
    $cppFw = Invoke-FirewallCheck 'C++' "$dir\strict.ini" "$dir\ci.ini" $outside

    # --- Umstellen auf die Rust-Programmdatei: gleicher Pfad, gleiches Konto, gleiche Rechte
    Stop-Service WgAutoSwitch
    # der eben beendete Dienstprozess gibt die Datei manchmal erst nach einem Moment frei
    if (-not (Wait-Until { try { Copy-Item $Rust $svcExe -Force; $true } catch { $false } })) { throw "$svcExe bleibt gesperrt" }
    # Ab hier zaehlen Fehler im Protokoll: 1.10.0 kann einen eben gestarteten Tunnel nicht anhalten (Fehler 1052/1061)
    $rustSince = Get-Date
    Start-Service WgAutoSwitch
    (Get-Service WgAutoSwitch).WaitForStatus('Running', '00:00:30')
    $svcPid = (Get-CimInstance Win32_Service -Filter "Name='WgAutoSwitch'").ProcessId
    $running = (Get-Process -Id $svcPid).Path
    Check 'Dienstprozess ist die Rust-Programmdatei' ($running -eq $svcExe -and (Get-FileHash $running).Hash -eq (Get-FileHash $Rust).Hash)
    Check 'Konto bleibt NT SERVICE\WgAutoSwitch' ((Get-CimInstance Win32_Service -Filter "Name='WgAutoSwitch'").StartName -eq 'NT SERVICE\WgAutoSwitch')
    Check 'Standardtunnel laeuft nach dem Start' (Wait-Until { (Tunnel $a) -eq 'Running' })

    # Gleicher Zustand -> gleicher Statusblock (ohne Zaehler und Version)
    $norm = { param($t) ($t -split "`n" | Where-Object { $_ -and $_ -notmatch '^(SEQ|VER|HEALTH)\t' } |
        ForEach-Object { if ($_ -match '^TUN\t') { ($_ -split "`t")[0..2] -join "`t" } else { $_ } }) -join "`n" }
    $null = Wait-Until $settled
    $rustStatus = Raw-Status
    $same = (& $norm $cppStatus) -ceq (& $norm $rustStatus)
    Check 'Statusblock wie C++' $same "`n--- C++:`n$cppStatus`n--- Rust:`n$rustStatus"

    # --- Firewall: dieselben Filter, dieselbe Wirkung
    $rustFw = Invoke-FirewallCheck 'Rust' "$dir\strict.ini" "$dir\ci.ini" $outside
    Compare-Filters 'Filter des Leckschutzes' $cppFw.Guard $rustFw.Guard 20
    Compare-Filters 'Filter der Portal-Anmeldung' $cppFw.Portal $rustFw.Portal 20
    Check 'gleicher Browser gewaehlt' ($cppFw.Browser -eq $rustFw.Browser) "$($cppFw.Browser) / $($rustFw.Browser)"

    # --- Schalten mit beiden Clients
    foreach ($c in @(@('C++-Client', $Cpp), @('Rust-Client', $Rust))) {
        $n, $exe = $c
        $r = Wgas $exe @('status')
        Check "${n}: status" ($r.Code -eq 0 -and $r.Out.Contains($a) -and $r.Out.Contains($b)) $r.Out
        $r = Wgas $exe @('connect', $b)
        Check "${n}: connect b" ($r.Code -eq 0 -and (Tunnel $b) -eq 'Running' -and (Tunnel $a) -eq 'Stopped') "$($r.Out) a=$(Tunnel $a) b=$(Tunnel $b)"
        $r = Wgas $exe @('connect', $a)
        Check "${n}: connect a" ($r.Code -eq 0 -and (Tunnel $a) -eq 'Running' -and (Tunnel $b) -eq 'Stopped') "$($r.Out) a=$(Tunnel $a) b=$(Tunnel $b)"
        $r = Wgas $exe @('connect', 'gibt-es-nicht')
        Check "${n}: unbekannter Tunnel abgelehnt" ($r.Code -eq 1) $r.Out
        $r = Wgas $exe @('disconnect')
        Check "${n}: disconnect" ($r.Code -eq 0 -and (Tunnel $a) -eq 'Stopped' -and (Tunnel $b) -eq 'Stopped') $r.Out
        Check "${n}: Modus manuell" ((Field (Raw-Status) 'SVC' 1) -eq 'manual')
        $r = Wgas $exe @('pause', '1')
        Check "${n}: pause" ($r.Code -eq 0 -and (Field (Raw-Status) 'SVC' 1) -eq 'paused') $r.Out
        $r = Wgas $exe @('pause', '1441')
        Check "${n}: pause ausserhalb des Bereichs" ($r.Code -eq 1) $r.Out
        $r = Wgas $exe @('resume')
        Check "${n}: resume schaltet den Standardtunnel" ($r.Code -eq 0 -and (Tunnel $a) -eq 'Running') $r.Out
        $null = Wgas $exe @('disconnect')
        $r = Wgas $exe @('auto')
        Check "${n}: auto" ($r.Code -eq 0 -and (Tunnel $a) -eq 'Running' -and (Field (Raw-Status) 'SVC' 1) -eq 'auto') $r.Out
        $r = Wgas $exe @('reload')
        Check "${n}: reload" ($r.Code -eq 0) $r.Out
    }

    # Pause laeuft von selbst ab (absoluter Zeitgeber)
    $null = Wgas $Rust @('disconnect')
    $null = Wgas $Rust @('pause', '1')
    Check 'Pause endet nach 1 Minute, Automatik schaltet' (Wait-Until { (Field (Raw-Status) 'SVC' 1) -eq 'auto' -and (Tunnel $a) -eq 'Running' } 80)

    # Zustandssignal: genau eines der beiden Ereignisse ist gesetzt, passend zum Zaehler
    $seq = [uint64](Field (Raw-Status) 'SEQ' 1)
    $ev = foreach ($s in '', '1') { [Threading.EventWaitHandleAcl]::OpenExisting("Global\WgAutoSwitchState$s", 'Synchronize') }
    $set = @($ev | ForEach-Object { $_.WaitOne(0) })
    Check 'Zustandssignal passt zum Zaehler' ($set[$seq % 2] -and -not $set[($seq + 1) % 2]) "seq=$seq gesetzt=$($set -join ',')"

    # Netzereignis: neue Adresse -> Entprellung -> neue Bewertung ohne Wechsel. Nur auf der Loopback-Schnittstelle:
    # eine feste Adresse auf der Netzwerkkarte schaltet dort DHCP ab, und der Runner verliert seine Verbindung.
    $before = [uint64](Field (Raw-Status) 'SEQ' 1)
    $null = New-NetIPAddress -InterfaceIndex 1 -IPAddress 127.0.0.9 -PrefixLength 32 -PolicyStore ActiveStore
    Check 'Netzereignis loest eine Bewertung aus' (Wait-Until { [uint64](Field (Raw-Status) 'SEQ' 1) -gt $before })
    Remove-NetIPAddress -IPAddress 127.0.0.9 -Confirm:$false

    # Viele Verbindungen nacheinander: der Server bleibt bedienbar
    $bad = 0
    foreach ($i in 1..100) { try { if (-not (Raw-Status).StartsWith("V`t2")) { $bad++ } } catch { $bad++ } }
    Check '100 Statusabfragen' ($bad -eq 0) "$bad fehlerhaft"
    # Client verbindet und schweigt: nach 5 s ist die Pipe wieder frei
    $mute = [System.IO.Pipes.NamedPipeClientStream]::new('.', 'WgAutoSwitch', 'InOut')
    $mute.Connect(5000)
    Check 'stummer Client blockiert die Pipe nicht' (Wait-Until { try { (Raw-Status).StartsWith("V`t2") } catch { $false } } 15)
    $mute.Dispose()

    # --- Stopp waehrend eines Schaltvorgangs
    $job = Start-Process -FilePath $Rust -ArgumentList '--silent', 'connect', $b -PassThru -NoNewWindow
    Start-Sleep -Milliseconds 100
    $sw = [Diagnostics.Stopwatch]::StartNew()
    Stop-Service WgAutoSwitch
    Check 'Stopp waehrend connect unter 60 s' ((Get-Service WgAutoSwitch).Status -eq 'Stopped' -and $sw.Elapsed.TotalSeconds -lt 60) "$($sw.Elapsed)"
    $null = $job.WaitForExit(95000)
    Check 'kein Tunneldienst haengt' (Wait-Until { (Tunnel $a) -in 'Running', 'Stopped' -and (Tunnel $b) -in 'Running', 'Stopped' })
    Check 'Dienst endete ohne Fehler' ((Get-CimInstance Win32_Service -Filter "Name='WgAutoSwitch'").ExitCode -eq 0)
    foreach ($i in 1..3) { Start-Service WgAutoSwitch; Stop-Service WgAutoSwitch }
    Start-Service WgAutoSwitch
    Check 'Neustarts: Dienst und Pipe wieder da' (Wait-Until { try { (Raw-Status).StartsWith("V`t2") } catch { $false } })
    Check 'Neustart: genau der Standardtunnel laeuft' (Wait-Until { (Tunnel $a) -eq 'Running' -and (Tunnel $b) -eq 'Stopped' }) "a=$(Tunnel $a) b=$(Tunnel $b)"

    $leak = @(Events | Where-Object { $_.Time -ge $rustSince -and $_.Level -eq 3 -and $_.Text -match 'Leak protection|Datenlecks' })
    Check 'Sperre nie ausgefallen' ($leak.Count -eq 0) (($leak | ForEach-Object { $_.Text }) -join ' | ')
    Check 'keine Filter uebrig' ((Get-OurFilters (@($PortalLayer) + $GuardLayers)).Count -eq 0)

    # Harter Abbruch waehrend Sperre und Portal-Anmeldung: die dynamischen Sitzungen nehmen alle Filter mit.
    # Der SCM startet den Dienst erst nach 60 s neu; vorher ist er hier wieder gestartet bzw. unten entfernt.
    $watchdog = Start-Watchdog
    try {
        $kill = { Stop-Process -Id (Get-CimInstance Win32_Service -Filter "Name='WgAutoSwitch'").ProcessId -Force }
        $gone = { (Get-OurFilters (@($PortalLayer) + $GuardLayers)).Count -eq 0 }
        $null = Wgas $Rust @('setconfig', "$dir\strict.ini")
        $locked = Wait-Until { (Get-OurFilters $GuardLayers).Count -gt 0 }
        & $kill
        Check 'Absturz waehrend der Sperre: Filter weg, Netz wieder da' ($locked -and (Wait-Until $gone) -and (Wait-Until { Test-Reachable $outside 443 }))
        Start-Service WgAutoSwitch
        $null = Wait-Until { try { (Raw-Status).StartsWith("V`t2") } catch { $false } }
        [IO.File]::AppendAllText($HostsFile, "`r`n192.0.2.1 www.msftconnecttest.com`r`n")
        Clear-DnsClientCache
        $rsp = Raw-Request "portal`tstart"
        $locked = (Get-OurFilters $PortalLayer).Count -gt 0
        & $kill
        Check 'Absturz waehrend der Portal-Anmeldung: Filter weg, Netz wieder da' ($locked -and (Wait-Until $gone) -and (Wait-Until { Test-Reachable $outside 443 })) $rsp
    } finally {
        Stop-Watchdog $watchdog
    }

    # Protokoll: keine Fehler
    $errors = @(Events | Where-Object { $_.Time -ge $rustSince -and $_.Level -eq 2 })
    Check 'keine Fehler im Ereignisprotokoll' ($errors.Count -eq 0) (($errors | ForEach-Object { $_.Text }) -join ' | ')

    # --- install/uninstall: gleicher Ablauf mit beiden Versionen, von einem leeren Rechner aus
    $r = Remove-Everything
    Check 'Rechner leer' ($r.Code -eq 0 -and -not (Test-Path $dataDir) -and -not (Test-Path $progDir)) $r.Out
    $cppRun = Invoke-InstallRun 'C++' $Cpp "$dir\ci.ini"
    $rustRun = Invoke-InstallRun 'Rust' $Rust "$dir\ci.ini"
    Compare-InstallRuns $cppRun $rustRun

    # --- backup, export, restore: ueber Kreuz mit beiden Versionen
    Compare-BackupRuns
} catch {
    $script:failed++
    Write-Host "FEHLER  Abbruch: $_ $($_.ScriptStackTrace)"
} finally {
    Write-Host '--- Ereignisprotokoll'
    Events | ForEach-Object { Write-Host "$($_.Time.ToString('HH:mm:ss.fff')) $(@{ 2 = 'Fehler'; 3 = 'Warnung'; 4 = 'Info' }[[int]$_.Level]): $($_.Text)" }
    # Aufraeumen: spaetere Schritte erwarten einen Rechner ohne WG-AutoSwitch
    Remove-NetIPAddress -IPAddress 127.0.0.9 -Confirm:$false -ErrorAction SilentlyContinue
    Stop-Service WgAutoSwitch -ErrorAction SilentlyContinue
    $r = Remove-Everything
    if ($r.Code -ne 0) { $script:failed++; Write-Host "FEHLER  uninstall /purge: $($r.Out)" }
    # Eine liegengebliebene Rust-Datei gleicher Version ersetzte das MSI im naechsten Schritt nicht
    Check 'Programmdatei, Daten und Dienst entfernt' (-not (Test-Path $svcExe) -and -not (Test-Path $dataDir) -and -not (Get-Service WgAutoSwitch -ErrorAction SilentlyContinue))
}
if ($script:failed) { throw "$($script:failed) Pruefungen fehlgeschlagen" }
Write-Host 'Alle Pruefungen ok'
# Sonst gaebe pwsh den Exitcode des letzten Programms weiter (uninstall der Referenz beim Aufraeumen, siehe oben)
exit 0
