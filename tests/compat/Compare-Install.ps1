# Compare-Install.ps1 - Funktionen fuer Test-Service.ps1 (per Punkt-Aufruf eingebunden, nie allein ausfuehren):
# spielt denselben Ablauf aus install/uninstall einmal mit der C++- und einmal mit der Rust-Version durch und haelt nach
# jedem Schritt Ausgabe, Exitcode und Systemzustand fest. Beide Protokolle muessen gleich sein.

$dataDir = Join-Path $env:ProgramData 'WgAutoSwitch'
$tunDir = Join-Path $dataDir 'tunnels'
$cfgFile = Join-Path $dataDir 'config.ini'
$evtKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\WgAutoSwitch'

# Rechte der Filter-Engine und der vier Schichten (portal_fw.cpp: PortalFwGrantService) als SDDL
Add-Type -Namespace Wgas -Name Fw -MemberDefinition @'
[DllImport("fwpuclnt.dll")] public static extern uint FwpmEngineOpen0(IntPtr server, uint auth, IntPtr id, IntPtr session, out IntPtr h);
[DllImport("fwpuclnt.dll")] public static extern uint FwpmEngineClose0(IntPtr h);
[DllImport("fwpuclnt.dll")] public static extern void FwpmFreeMemory0(ref IntPtr p);
[DllImport("fwpuclnt.dll")] public static extern uint FwpmEngineGetSecurityInfo0(IntPtr h, uint info, out IntPtr o, out IntPtr g, out IntPtr d, out IntPtr s, out IntPtr sd);
[DllImport("fwpuclnt.dll")] public static extern uint FwpmLayerGetSecurityInfoByKey0(IntPtr h, ref Guid key, uint info, out IntPtr o, out IntPtr g, out IntPtr d, out IntPtr s, out IntPtr sd);
[DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern bool ConvertSecurityDescriptorToStringSecurityDescriptor(IntPtr sd, uint rev, uint info, out IntPtr text, IntPtr len);
[DllImport("kernel32.dll")] public static extern IntPtr LocalFree(IntPtr p);
public static string Sddl(string layer) {
    IntPtr h, o, g, d, s, sd, text;
    uint e = FwpmEngineOpen0(IntPtr.Zero, 10, IntPtr.Zero, IntPtr.Zero, out h);
    if (e != 0) throw new System.ComponentModel.Win32Exception((int)e);
    try {
        if (layer == "") e = FwpmEngineGetSecurityInfo0(h, 4, out o, out g, out d, out s, out sd);
        else { Guid k = new Guid(layer); e = FwpmLayerGetSecurityInfoByKey0(h, ref k, 4, out o, out g, out d, out s, out sd); }
        if (e != 0) throw new System.ComponentModel.Win32Exception((int)e);
        try {
            if (!ConvertSecurityDescriptorToStringSecurityDescriptor(sd, 1, 4, out text, IntPtr.Zero))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            string r = Marshal.PtrToStringUni(text);
            LocalFree(text);
            return r;
        } finally { FwpmFreeMemory0(ref sd); }
    } finally { FwpmEngineClose0(h); }
}
'@
# FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4/V6
$fwLayers = '', 'c38d57d1-05a7-4c33-904f-7fbceee60e82', '4a72393b-319f-44bc-84c3-ba54dcb3b6b4',
    'e1cd9fe7-f4b5-4273-96c0-592e487b8650', 'a3b42c97-9f04-4672-b87e-cee9c483257f'

# Mit 2.1 mitgeliefert, in 1.10.0 nicht vorhanden
$wgFiles = 'wgas-tunnel.exe', 'tunnel.dll', 'wireguard.dll', 'LICENSES-WireGuard.txt'

# Bekannte Unterschiede ab 2.1 angleichen: eigene Tunneldienste (Name, Programm, Anzeigename), mitgelieferte Dateien,
# Protokoll von WireGuard im Tunnelordner. install stellt in 2.1 alle Tunnel auf eigene Dienste um (auch wgas-ci-d,
# das bis dahin keinen hatte); sie gehen schon bei uninstall /nofiles mit. restore vor install legt fuer die Laufzeitkopie den Programmordner an.
function ConvertTo-Common([string[]] $lines, [string] $step) {
    $lines = $lines -replace 'WgAutoSwitchTunnel\$', 'WireGuardTunnel$'
    $lines = $lines -replace 'BINARY_PATH_NAME\s+: "[^"]+" /(?:tunnelservice|service) "?([^"]+?)"? / ', 'KONFIGURATION $1 / ' -replace 'DISPLAY_NAME\s+: (WireGuard Tunnel: |WG-AutoSwitch tunnel: )', 'ANZEIGE '
    $lines = $lines -notmatch "\\log\.bin \||^Programm ($(($wgFiles | ForEach-Object { [regex]::Escape($_) }) -join '|')) "
    $lines = $lines -notmatch 'Tunnel\$wgas-ci-d |^Tunnel .+ (no longer needs the WireGuard app|was set up again)\.'
    if ($step -in 'uninstall /nofiles', 'uninstall /purge') { $lines = $lines -notmatch 'Tunnel\$wgas-ci-|^Tunnel .+ removed' }
    if ($step -like 'restore*' -and $step -ne 'restore mit laufendem Dienst') { $lines = $lines -notmatch "^Rechte $([regex]::Escape($progDir)) \|" }
    $lines
}

function Get-Sddl([string] $path) {
    # Get-Acl zeigt ohne Sonderrechte Besitzer, Gruppe und DACL
    if (Test-Path -LiteralPath $path) { (Get-Acl -LiteralPath $path).Sddl } else { 'fehlt' }
}

# Alles, was install/uninstall am System aendert, als Textzeilen. $source: Ordner, aus dem installiert wurde.
function Get-SetupState([string] $source) {
    # Der Dienst schaltet noch: erst festhalten, wenn sich 3 s lang nichts mehr bewegt
    $seen = @{ State = ''; Since = Get-Date }
    $null = Wait-Until {
        $now = (Get-Service 'WgAutoSwitch', 'WireGuardTunnel$*', 'WgAutoSwitchTunnel$*' -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name)=$($_.Status)" }) -join ' '
        if ($now -ne $seen.State) { $seen.State = $now; $seen.Since = Get-Date }
        -not $now -or ($now -notmatch 'Pending' -and ((Get-Date) - $seen.Since).TotalSeconds -ge 3)
    }
    foreach ($q in 'qc', 'qdescription', 'qsidtype', 'qprivs', 'qfailure', 'qfailureflag', 'sdshow') {
        "sc $q | $((& sc.exe $q WgAutoSwitch | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) -join ' / ')"
    }
    "Dienst $((Get-Service WgAutoSwitch -ErrorAction SilentlyContinue).Status)"
    foreach ($s in Get-Service 'WireGuardTunnel$*', 'WgAutoSwitchTunnel$*' -ErrorAction SilentlyContinue | Sort-Object { ($_.Name -split '\$')[1] }) {
        "Tunnelstatus $($s.Name) $($s.Status)"
        "$($s.Name) | $((& sc.exe qc $s.Name | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) -join ' / ')"
        "$($s.Name) sdshow | $((& sc.exe sdshow $s.Name) -join '')"
    }
    foreach ($p in $progDir, $dataDir, $tunDir, $cfgFile) { "Rechte $p | $(Get-Sddl $p)" }
    foreach ($f in Get-ChildItem $dataDir -Recurse -Force -ErrorAction SilentlyContinue | Sort-Object FullName) { "$($f.FullName) | $(Get-Sddl $f.FullName)" }
    foreach ($f in Get-ChildItem $progDir -File -Force -ErrorAction SilentlyContinue | Sort-Object Name) {
        $src = Join-Path $source $f.Name
        "Programm $($f.Name) wie Quelle: $((Test-Path $src) -and (Get-FileHash $src).Hash -eq (Get-FileHash $f.FullName).Hash) | $(Get-Sddl $f.FullName)"
    }
    if (Test-Path $cfgFile) { "config.ini $((Get-FileHash $cfgFile).Hash)" }
    if (Test-Path $evtKey) {
        $k = Get-Item $evtKey
        foreach ($v in $k.GetValueNames() | Sort-Object) { "Ereignisquelle $v $($k.GetValueKind($v)) $($k.GetValue($v, $null, 'DoNotExpandEnvironmentNames'))" }
    } else { 'keine Ereignisquelle' }
    $k = Get-Item 'HKLM:\SOFTWARE\WgAutoSwitch' -ErrorAction SilentlyContinue
    if ($k) { "Registry $(($k.GetValueNames() | Sort-Object | ForEach-Object { "$_=$($k.GetValue($_))" }) -join ', ')" } else { 'keine Registry' }
    "Autostart $((Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -ErrorAction SilentlyContinue).WgAutoSwitchGui)"
    foreach ($l in $fwLayers) { "Firewall-Rechte '$l' $([Wgas.Fw]::Sddl($l))" }
}

# Ein Durchgang mit $exe. Liefert Protokoll (Schritt -> Zeilen); Voraussetzung und Ende: nichts installiert.
function Invoke-InstallRun([string] $label, [string] $exe, [string] $ini) {
    $zip = Join-Path $env:RUNNER_TEMP 'wgas-zip'   # gleicher Ordner fuer beide: gleiche Pfade in den Ausgaben
    Remove-Item $zip -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory $zip | Out-Null
    Copy-Item $exe "$zip\wgas.exe"
    Copy-Item (Join-Path (Split-Path $Cpp) 'wgas-gui.exe') $zip
    if ($label -eq 'Rust') { foreach ($f in $wgFiles) { Copy-Item (Join-Path (Split-Path $exe) $f) $zip } }
    $new = "$zip\wgas.exe"
    $log = [ordered]@{}
    $step = {
        param([string] $name, [int] $code, [string[]] $argv, [string] $run = $new)
        $r = Wgas $run $argv
        Check "${label}: $name" ($r.Code -eq $code) "Exitcode $($r.Code): $($r.Out)"
        $log[$name] = @("Exitcode $($r.Code)") + ($r.Out -split "`r?`n") + @(Get-SetupState $zip)
    }

    # Leerer Rechner: Beispielkonfiguration, Dienst laeuft, Hinweise fuer die naechsten Schritte
    & $step 'install auf leerem Rechner' 0 @('install')
    if ($label -eq 'Rust') {
        $want = Get-Sddl $svcExe
        $bad = @($wgFiles | Where-Object { -not (Test-Path "$progDir\$_") -or (Get-FileHash "$progDir\$_").Hash -ne (Get-FileHash "$zip\$_").Hash -or (Get-Sddl "$progDir\$_") -ne $want })
        Check "$($label): WireGuard-Bestandteile kopiert, Rechte wie wgas.exe" ($bad.Count -eq 0) ($bad -join ', ')
    }
    & $step 'uninstall behaelt Daten' 0 @('uninstall')

    # Altbestand: c = Klartext mit Dienst (<= 1.5.2), d = nur Klartextdatei, e = verschluesselt und Klartext
    $null = Wgas $Cpp @('import', "$dir\$a.conf")
    $null = Wgas $Cpp @('setconfig', $ini, '/force')
    foreach ($t in 'wgas-ci-c', 'wgas-ci-d', 'wgas-ci-e', $a) { Copy-Item "$dir\$b.conf" "$tunDir\$t.conf" }
    Start-Process "$wgDir\wireguard.exe" -ArgumentList '/installtunnelservice', "`"$tunDir\wgas-ci-c.conf`"" -Wait
    [IO.File]::WriteAllBytes("$tunDir\wgas-ci-e.conf.dpapi", [byte[]](1, 2, 3))
    [IO.File]::WriteAllBytes("$tunDir\kein Tunnel!.conf", [byte[]](1, 2, 3))
    $null = Wait-Until { (Tunnel 'wgas-ci-c') -eq 'Running' }
    & $step 'install mit Altbestand' 0 @('install')
    Check "${label}: Standardtunnel laeuft" (Wait-Until { (Tunnel $a) -eq 'Running' })
    $sid = [Security.Principal.NTAccount]::new('NT SERVICE\WgAutoSwitch').Translate([Security.Principal.SecurityIdentifier]).Value
    Check "${label}: Dienst darf Tunnel schalten" ("$(& sc.exe sdshow (Get-TunnelService 'wgas-ci-c').Name)".Contains($sid))
    Check "${label}: Klartext umgestellt" (-not (Test-Path "$tunDir\wgas-ci-c.conf") -and -not (Test-Path "$tunDir\wgas-ci-d.conf") -and (Test-Path "$tunDir\wgas-ci-e.conf"))
    $rsp = Raw-Request "portal`tstart"
    $null = Raw-Request "portal`tstop"
    Check "${label}: Firewall-Rechte reichen fuer die Portal-Anmeldung" ($rsp.StartsWith("OK`t")) $rsp

    # Aktualisierung bei laufendem Dienst, auch aus der installierten Datei (MSI) und mit /nolock (update)
    & $step 'install ueber laufenden Dienst' 0 @('install')
    & $step 'install aus Programme' 0 @('install', '/nolock') $svcExe

    # config.ini, die jeder aendern darf: nicht uebernehmen, Rechte nicht "heilen"
    & icacls.exe $cfgFile /grant '*S-1-5-32-545:(M)' | Out-Null
    & $step 'install mit unsicherer config.ini' 0 @('install')
    # ungueltige config.ini
    Remove-Item $cfgFile
    [IO.File]::WriteAllText($cfgFile, "[general]`r`nunsinn`r`n", [Text.Encoding]::Unicode)
    & $step 'install mit ungueltiger config.ini' 0 @('install')

    # wie das MSI: aus der installierten Datei, Programmdateien bleiben
    New-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name WgAutoSwitchGui -Value 'x' -Force | Out-Null
    & $step 'uninstall /nofiles' 0 @('uninstall', '/nofiles') $svcExe
    # Fremdes im Tunnelordner und Reste von Updates: /purge raeumt alles weg
    New-Item -ItemType Directory -Force "$tunDir\edit", "$dataDir\update" | Out-Null
    foreach ($f in "$tunDir\edit\x.conf", "$tunDir\notiz.txt", "$dataDir\update\paket.msi", "$dataDir\update.log", "$dataDir\update-msi.log") { Set-Content $f 'x' }
    & $step 'uninstall /purge' 0 @('uninstall', '/purge')
    Check "${label}: nichts bleibt zurueck" (-not (Test-Path $dataDir) -and -not (Test-Path $progDir) -and -not (Get-Service 'WireGuardTunnel$*', 'WgAutoSwitchTunnel$*' -ErrorAction SilentlyContinue))
    & $step 'uninstall ohne Installation' 0 @('uninstall')
    # Fremder Ordner an unserem Platz (Vorab-Anlage durch einen Benutzer): install bricht ab
    New-Item -ItemType Directory $dataDir | Out-Null
    & icacls.exe $dataDir /setowner '*S-1-5-32-545' | Out-Null
    & $step 'install in fremden Datenordner' 1 @('install')
    if ($label -eq 'Rust') {
        # Nur Rust: 1.10 raeumt auch einen fremden Ordner auf
        Set-Content "$dataDir\config.ini" 'fremd'
        $r = Wgas $new @('uninstall', '/purge')
        Check "${label}: uninstall /purge laesst fremden Ordner stehen" ($r.Code -eq 1 -and (Test-Path "$dataDir\config.ini")) $r.Out
        # Dienst wie nach dem abgebrochenen install wieder anlegen: gleicher Stand wie im C++-Durchgang
        $null = Wgas $new @('install')
    }
    Remove-Item $dataDir -Recurse -Force
    # leerer Ordner statt keinem: 1.10 meldet ohne Datenordner faelschlich einen Fehler, Rust nicht (deploy_parts.rs)
    New-Item -ItemType Directory $dataDir | Out-Null
    & $step 'uninstall /purge nach Abbruch' 0 @('uninstall', '/purge')
    $log
}

# Bekannte Abweichung: 1.10 kann einen gerade gestarteten Tunnel nicht anhalten (Warnung 1052, er laeuft weiter), Rust
# wartet den Start ab (scm.rs: stop_tunnel). Verglichen wird ohne diese Zeilen; Rust darf die Warnung nie zeigen.
function Compare-InstallRuns($cpp, $rust) {
    $title = '^(WG-AutoSwitch )[0-9]+.[0-9]+.[0-9]+$'   # Kopfzeile des Hilfetexts: jede Version nennt sich selbst
    Check 'beide Versionen: gleiche Schritte' ((@($cpp.Keys) -join '|') -ceq (@($rust.Keys) -join '|'))
    foreach ($name in $cpp.Keys) {
        $known = @($rust[$name] -match '\b1052\b')
        Check "${name}: Rust haelt gestartete Tunnel an" ($known.Count -eq 0) ($known -join ' | ')
        $diff = @(Compare-Object -CaseSensitive -SyncWindow 0 @((ConvertTo-Common $cpp[$name] $name) -replace $title, '$1<Version>' -notmatch '\b1052\b|^Tunnelstatus ') @((ConvertTo-Common $rust[$name] $name) -replace $title, '$1<Version>' -notmatch '^Tunnelstatus '))
        Check "$name wie C++ ($($cpp[$name].Count) Zeilen)" ($cpp[$name].Count -gt 15 -and $diff.Count -eq 0)
        $diff | Select-Object -First 12 | ForEach-Object { Write-Host "  $($_.SideIndicator) $($_.InputObject)" }
    }
}
