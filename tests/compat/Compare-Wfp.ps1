# Compare-Wfp.ps1 - Funktionen fuer Test-Service.ps1 (per Punkt-Aufruf eingebunden, nie allein ausfuehren): Leckschutz
# (streng) und Portal-Anmeldung des laufenden Dienstes einschalten, die gesetzten WFP-Filter auslesen und die Wirkung
# pruefen. C++- und Rust-Dienst muessen dieselben Filter setzen.
# Waehrend der Sperre hat der Runner einige Sekunden kein Netz; der Waechter entfernt den Dienst, falls das Skript
# haengt (sonst bliebe der Runner offline).

# Unterschichten aus src/portal_fw.cpp; der Leckschutz wechselt zwischen zweien
$PortalLayer = '{6f1c2b7e-3d4a-4b8e-9a51-2c77e0135da4}'
$GuardLayers = '{2b7d4e91-8c3f-4a62-b15e-7d9034c8a201}', '{2b7d4e91-8c3f-4a62-b15e-7d9034c8a202}'

# Filter der Unterschichten, je einer als Text: Schicht, Gewicht, Aktion, Bedingungen. Ohne Schluessel, IDs und das von
# Windows errechnete Gewicht; die LUID des Tunnel-Adapters aendert sich mit jedem Adapter und wird ersetzt.
function Get-OurFilters([string[]] $layers) {
    $file = Join-Path $env:RUNNER_TEMP 'wfp-filters.xml'
    Remove-Item $file -ErrorAction SilentlyContinue
    $null = & netsh.exe wfp show filters "file=$file" verbose=on
    if (-not (Test-Path $file)) { throw 'netsh wfp show filters lieferte keine Datei' }
    $x = [xml]::new()
    $x.Load($file)
    $out = foreach ($f in $x.SelectNodes('//filters/item')) {
        if ("$($f.subLayerKey)".ToLowerInvariant() -notin $layers) { continue }
        $c = foreach ($i in $f.SelectNodes('filterCondition/item')) {
            $v = $i.conditionValue.InnerXml
            if ("$($i.fieldKey)" -eq 'FWPM_CONDITION_IP_LOCAL_INTERFACE') { $v = $v -replace '\d{6,}', 'LUID' }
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
    $hosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    $hostsBytes = [IO.File]::ReadAllBytes($hosts)
    $guard = "Start-Sleep 150; & '$Cpp' --silent uninstall /purge"
    $watchdog = Start-Process pwsh -ArgumentList '-NoProfile', '-Command', $guard -PassThru -WindowStyle Hidden
    $res = @{ Guard = @(); Portal = @() }
    try {
        Check "${label}: Ziel vorher erreichbar" (Test-Reachable $outside 443)

        # --- Leckschutz streng: nur der Tunnel darf ins Netz
        $null = Wgas $Cpp @('setconfig', $strictIni)
        Check "${label}: Sperre aktiv" (Wait-Until { (Field (Raw-Request 'status') 'GUARD' 1) -eq '1' -and (Tunnel $a) -eq 'Running' })
        $res.Guard = Get-OurFilters $GuardLayers
        $blocked = -not (Test-Reachable $outside 443)
        $loop = Test-Loopback
        $null = Wgas $Cpp @('setconfig', $normalIni)
        Check "${label}: Sperre blockiert Verkehr am Tunnel vorbei" $blocked
        Check "${label}: Loopback bleibt offen" $loop
        Check "${label}: Sperre wieder weg" (Wait-Until { (Get-OurFilters $GuardLayers).Count -eq 0 })
        Check "${label}: Ziel wieder erreichbar" (Wait-Until { Test-Reachable $outside 443 })

        # --- Portal-Anmeldung. Die Internet-Probe des Dienstes geht zunaechst ins Leere, sonst endete sie sofort.
        [IO.File]::AppendAllText($hosts, "`r`n192.0.2.1 www.msftconnecttest.com`r`n")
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
        [IO.File]::WriteAllBytes($hosts, $hostsBytes)
        Clear-DnsClientCache
        $null = Raw-Request "portal`tstart"
        Check "${label}: Portal-Anmeldung endet bei Internet von selbst" (Wait-Until { (Field (Raw-Request 'status') 'PLEND' 2) -eq '1' } 40)
        Check "${label}: danach Tunnel an, keine Filter uebrig" ((Wait-Until { (Tunnel $a) -eq 'Running' }) -and (Get-OurFilters (@($PortalLayer) + $GuardLayers)).Count -eq 0)
    } finally {
        [IO.File]::WriteAllBytes($hosts, $hostsBytes)
        Clear-DnsClientCache
        Stop-Process -Id $watchdog.Id -Force -ErrorAction SilentlyContinue
    }
    $res
}

function Compare-Filters([string] $what, [string[]] $cpp, [string[]] $rust, [int] $min) {
    $diff = @(Compare-Object -CaseSensitive $cpp $rust)
    $ok = $cpp.Count -ge $min -and $diff.Count -eq 0
    Check "$what wie C++ ($($cpp.Count) Filter)" $ok "C++ $($cpp.Count), Rust $($rust.Count)"
    if (-not $ok) { $diff | Select-Object -First 20 | ForEach-Object { Write-Host "  $($_.SideIndicator) $($_.InputObject)" } }
}
