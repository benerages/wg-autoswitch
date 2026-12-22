# Compare-Wfp.ps1 - Funktionen fuer Test-Service.ps1 (per Punkt-Aufruf eingebunden, nie allein ausfuehren): Leckschutz
# (streng) und Portal-Anmeldung des laufenden Dienstes einschalten, die gesetzten WFP-Filter auslesen und die Wirkung
# pruefen. C++- und Rust-Dienst muessen dieselben Filter setzen.
# Waehrend der Sperre hat der Runner einige Sekunden kein Netz; der Waechter entfernt den Dienst, falls das Skript
# haengt (sonst bliebe der Runner offline).

# Unterschichten aus src/portal_fw.cpp; der Leckschutz wechselt zwischen zweien
$PortalLayer = '{6f1c2b7e-3d4a-4b8e-9a51-2c77e0135da4}'
$GuardLayers = '{2b7d4e91-8c3f-4a62-b15e-7d9034c8a201}', '{2b7d4e91-8c3f-4a62-b15e-7d9034c8a202}'

# Entfernt den Dienst und stellt die hosts-Datei wieder her, falls das Skript waehrend der Sperre haengt.
$HostsFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$HostsCopy = Join-Path $env:RUNNER_TEMP 'hosts.original'
function Start-Watchdog {
    Copy-Item $HostsFile $HostsCopy -Force
    $cmd = "Start-Sleep 150; Copy-Item '$HostsCopy' '$HostsFile' -Force; & '$Cpp' --silent uninstall /purge"
    Start-Process pwsh -ArgumentList '-NoProfile', '-Command', $cmd -PassThru -WindowStyle Hidden
}
function Stop-Watchdog($process) {
    # zuerst der Waechter: scheitert das Aufraeumen danach, entfernt er nicht mitten im naechsten Schritt den Dienst
    Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
    if (-not (Wait-Until { try { Copy-Item $HostsCopy $HostsFile -Force; $true } catch { $false } })) {
        Write-Host 'WARNUNG: hosts-Datei nicht wiederhergestellt'
    }
    Clear-DnsClientCache -ErrorAction SilentlyContinue
}

# Filter der Unterschichten, je einer als Text: Schicht, Gewicht, Aktion, Bedingungen. Ohne Schluessel, IDs und das von
# Windows errechnete Gewicht. Die LUID des Tunnel-Adapters aendert sich mit jedem Adapter: nur die richtige wird
# ersetzt, eine falsche fiele im Vergleich auf.
function Get-OurFilters([string[]] $layers) {
    $file = Join-Path $env:RUNNER_TEMP 'wfp-filters.xml'
    Remove-Item $file -ErrorAction SilentlyContinue
    $null = & netsh.exe wfp show filters "file=$file" verbose=on
    if (-not (Test-Path $file)) { throw 'netsh wfp show filters lieferte keine Datei' }
    $luid = "$((Get-NetAdapter -Name $a -IncludeHidden -ErrorAction SilentlyContinue).NetLuid)"
    $x = [xml]::new()
    $x.Load($file)
    $out = foreach ($f in $x.SelectNodes('//filters/item')) {
        if ("$($f.subLayerKey)".ToLowerInvariant() -notin $layers) { continue }
        $c = foreach ($i in $f.SelectNodes('filterCondition/item')) {
            $v = $i.conditionValue.InnerXml
            if ($luid -and "$($i.fieldKey)" -eq 'FWPM_CONDITION_IP_LOCAL_INTERFACE') { $v = $v.Replace($luid, 'LUID') }
            "$($i.fieldKey) $($i.matchType) $v"
        }
        "$($f.layerKey) $($f.weight.InnerXml) $($f.action.type) | $($c -join ' & ')"
    }
    , @($out | Sort-Object -CaseSensitive)
}

function Test-Reachable([string] $ip, [int] $port) {
    $t = [Net.Sockets.TcpClient]::new()
    try { $t.ConnectAsync($ip, $port).Wait(4000) -and $t.Connected } catch { $false } finally { $t.Dispose() }
}

function Test-Loopback {
    $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $l.Start()
    try { Test-Reachable '127.0.0.1' $l.LocalEndpoint.Port } finally { $l.Stop() }
}

# Schaltet beide Filtersaetze des laufenden Dienstes und liefert sie. $label: Name in den Pruefungen.
function Invoke-FirewallCheck([string] $label, [string] $strictIni, [string] $normalIni, [string] $outside) {
    $watchdog = Start-Watchdog
    $res = @{ Guard = @(); Portal = @() }
    try {
        # 1.10.0 kann einen eben gestarteten Tunnel nicht schalten (1052); solange sperrt der Dienst bis zu 30 s
        Check "${label}: Ziel vorher erreichbar" (Wait-Until { Test-Reachable $outside 443 } 45)

        # --- Leckschutz streng: nur der Tunnel darf ins Netz. Erst trennen: So entsteht die Sperre ohne Tunnel und wird
        # nach dessen Start in der zweiten Unterschicht neu aufgebaut.
        $null = Wgas $Cpp @('disconnect')
        $null = Wgas $Cpp @('setconfig', $strictIni)
        Check "${label}: Sperre aktiv" (Wait-Until { (Field (Raw-Request 'status') 'GUARD' 1) -eq '1' -and (Tunnel $a) -eq 'Running' })
        $res.Guard = Get-OurFilters $GuardLayers
        $second = (Get-OurFilters $GuardLayers[1]).Count
        $blocked = -not (Test-Reachable $outside 443)
        $loop = Test-Loopback
        $null = Wgas $Cpp @('setconfig', $normalIni)
        Check "${label}: Sperre blockiert Verkehr am Tunnel vorbei" $blocked
        Check "${label}: Loopback bleibt offen" $loop
        Check "${label}: Neuaufbau in der zweiten Unterschicht, Tunnel-Adapter freigegeben" ($second -eq $res.Guard.Count -and ($res.Guard -match 'LUID').Count -eq 4) "$second von $($res.Guard.Count)"
        Check "${label}: Sperre wieder weg" (Wait-Until { (Get-OurFilters $GuardLayers).Count -eq 0 })
        Check "${label}: Ziel wieder erreichbar" (Wait-Until { Test-Reachable $outside 443 })

        # --- Portal-Anmeldung. Die Internet-Probe des Dienstes geht zunaechst ins Leere, sonst endete sie sofort.
        [IO.File]::AppendAllText($HostsFile, "`r`n192.0.2.1 www.msftconnecttest.com`r`n")
        Clear-DnsClientCache
        $rsp = Raw-Request "portal`tstart"
        $res.Portal = Get-OurFilters $PortalLayer
        $blocked = -not (Test-Reachable $outside 443)
        $status = Raw-Request 'status'
        $stop = Raw-Request "portal`tstop"
        $res.Browser = $rsp
        Check "${label}: Portal-Anmeldung gestartet" ($rsp -match '^OK\t.+\\msedge\.exe$') $rsp
        Check "${label}: nur der Browser kommt ins Netz" $blocked
        Check "${label}: Restzeit im Status, Tunnel aus" ([int](Field $status 'PLOGIN' 1) -gt 200 -and -not (Field $status 'TARGET' 1)) $status
        Check "${label}: Portal-Anmeldung abgebrochen" ($stop -eq 'OK' -and (Field (Raw-Request 'status') 'PLEND' 2) -eq '3') $stop
        Check "${label}: Portal-Filter weg, Tunnel wieder an" ((Get-OurFilters $PortalLayer).Count -eq 0 -and (Tunnel $a) -eq 'Running')

        # Internet erreichbar: die Probe des Dienstes kommt durch die eigenen Filter und beendet die Anmeldung
        Copy-Item $HostsCopy $HostsFile -Force
        Clear-DnsClientCache
        # diesmal mit dem gewuenschten Browser des Benutzers (Chrome ist auf dem Runner installiert)
        $chrome = Join-Path $env:ProgramFiles 'Google\Chrome\Application\chrome.exe'
        $rsp = Raw-Request "portal`tstart`t$chrome"
        Check "${label}: gewuenschter Browser uebernommen" ($rsp -eq "OK`t$chrome") $rsp
        Check "${label}: Portal-Anmeldung endet bei Internet von selbst" (Wait-Until { (Field (Raw-Request 'status') 'PLEND' 2) -eq '1' } 40)
        Check "${label}: danach Tunnel an, keine Filter uebrig" ((Wait-Until { (Tunnel $a) -eq 'Running' }) -and (Get-OurFilters (@($PortalLayer) + $GuardLayers)).Count -eq 0)
    } finally {
        Stop-Watchdog $watchdog
    }
    $res
}

function Compare-Filters([string] $what, [string[]] $cpp, [string[]] $rust, [int] $min) {
    $diff = @(Compare-Object -CaseSensitive $cpp $rust)
    $ok = $cpp.Count -ge $min -and $diff.Count -eq 0
    Check "$what wie C++ ($($cpp.Count) Filter)" $ok "C++ $($cpp.Count), Rust $($rust.Count)"
    if (-not $ok) { $diff | Select-Object -First 20 | ForEach-Object { Write-Host "  $($_.SideIndicator) $($_.InputObject)" } }
}
