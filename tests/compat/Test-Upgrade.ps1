# Test-Upgrade.ps1 - Upgrade von veroeffentlichten Versionen auf das eben gebaute Paket (nur CI). Je Version: altes MSI
# installieren, mit dem alten Programm Tunnel und Regeln einrichten, alte Oberflaeche starten, aktualisieren
#   msi    von Hand mit dem neuen MSI-Paket
#   inapp  wie "wgas update" der alten Version: Dienst aus, Programme in *.old umbenannt, msiexec mit
#          MSIRESTARTMANAGERCONTROL=Disable WGAS_INAPP_UPDATE=1 (den Signaturweg prueft Test-Msi.ps1 mit einem
#          Wegwerfschluessel; die alten Programme nehmen nur den echten Release-Schluessel an)
# und pruefen: Dienst laeuft, config.ini, Tunnel und Fail-safe unveraendert, der alte Client bedient den neuen Dienst.
# Ohne WireGuard-App (ARM64-Runner) ohne Tunnel. Veraendert das System: nie auf einem Arbeitsrechner ausfuehren.
param(
    [Parameter(Mandatory)] [ValidateSet('x64', 'arm64')] [string] $Arch,
    [string] $DistDir = 'dist',
    [string] $LogDir = 'msi-logs',
    [string[]] $Versions = @('1.7.2', '1.9.2', '1.10.0', '2.0.0', '2.1.0', '2.2.0')
)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'Nur in GitHub Actions: installiert und entfernt WG-AutoSwitch.' }
if (Get-Service WgAutoSwitch -ErrorAction SilentlyContinue) { throw 'Dienst WgAutoSwitch ist schon installiert.' }

$prog = "$env:ProgramFiles\WgAutoSwitch"
$data = "$env:ProgramData\WgAutoSwitch"
$wg = "$env:ProgramFiles\WireGuard\wg.exe"
$hasWg = Test-Path $wg
$tmp = Join-Path $env:RUNNER_TEMP 'wgas-upgrade'
New-Item -ItemType Directory -Force $tmp, $LogDir | Out-Null
$LogDir = (Resolve-Path $LogDir).Path
$new = @(Get-ChildItem (Join-Path $DistDir "*-windows-$Arch.msi"))
if ($new.Count -ne 1) { throw "Erwartet genau ein Paket fuer $Arch, gefunden: $($new.Count)" }
$new = $new[0].FullName
$newVersion = [regex]::Match((Get-Content -Raw (Join-Path $PSScriptRoot '../../src/version.h')), 'WGAS_VERSION_STR\s+"([0-9.]+)"').Groups[1].Value
# alles vorab laden: der Dienst sperrt beim Umschalten kurz das Netz
$old = @{}
foreach ($v in $Versions) { $old[$v] = & (Join-Path $PSScriptRoot 'Get-Release.ps1') -Version $v -Arch $Arch -Kind msi -OutDir $tmp }

function Assert([bool] $ok, [string] $what, [string] $detail = '') {
    if (-not $ok) { throw "FEHLER  $what  $detail" }
    Write-Host "ok      $what"
}
function Wait-Until([scriptblock] $cond, [int] $seconds = 30) {
    $end = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $end) {
        if (& $cond) { return $true }
        Start-Sleep -Milliseconds 250
    }
    [bool](& $cond)
}
function Invoke-Msi([string] $op, [string] $pkg, [string] $log, [string] $props = '') {
    $p = Start-Process msiexec.exe -ArgumentList "$op `"$pkg`" /qn /norestart $props /l*v `"$LogDir\$log`"" -PassThru
    $null = $p.Handle
    if (-not $p.WaitForExit(300000)) { Stop-Process -Id $p.Id -Force; throw "msiexec $op haengt (siehe $log)" }
    if ($p.ExitCode -ne 0) { throw "msiexec $op - Exitcode $($p.ExitCode) (siehe $log)" }
}
function Wgas([string] $exe, [string[]] $argv) {
    $out = & $exe --silent @argv 2>&1 | Out-String
    [pscustomobject]@{ Code = $LASTEXITCODE; Out = $out }
}
function Get-Tunnels([string] $name) { Get-Service "WgAutoSwitchTunnel`$$name", "WireGuardTunnel`$$name" -ErrorAction SilentlyContinue }
function Tunnel([string] $name) { "$((Get-Tunnels $name | Select-Object -First 1).Status)" }
function Stop-Gui { Get-Process wgas-gui -ErrorAction SilentlyContinue | Stop-Process -Force }
# Was ein Upgrade nie veraendern darf. Tunneldienste: das neue Paket stellt sie auf eigene um, Name und Startart bleiben.
function Get-UserData {
    $tun = Get-ChildItem "$data\tunnels" -File -Filter *.conf* -ErrorAction SilentlyContinue | Sort-Object Name | ForEach-Object { "$($_.Name) $((Get-FileHash $_.FullName).Hash)" }
    $svc = Get-Tunnels '*' | ForEach-Object { "Tunnel $(($_.Name -split '\$')[1]) $($_.StartType)" } | Sort-Object
    $reg = Get-ItemProperty 'HKLM:\SOFTWARE\WgAutoSwitch' -ErrorAction SilentlyContinue
    @("config.ini $((Get-FileHash "$data\config.ini").Hash)") + $tun + $svc + "Fail-safe $($reg.FailsafeTunnel)"
}

$a = 'wgas-up-a'
$b = 'wgas-up-b'
$ini = "$tmp\up.ini"
[IO.File]::WriteAllText($ini, "[general]`r`ndefault_tunnel = $a`r`n`r`n[network.ci]`r`ndns_suffix = wgas-ci.invalid`r`ntunnel = $b`r`n", [Text.Encoding]::Unicode)
if ($hasWg) {
    $peer = & $wg genkey | & $wg pubkey
    foreach ($t in @(@($a, 1), @($b, 2))) {
        @('[Interface]', "PrivateKey = $(& $wg genkey)", "Address = 10.214.$($t[1]).2/32", '', '[Peer]', "PublicKey = $peer",
            'Endpoint = 192.0.2.1:51820', "AllowedIPs = 10.214.$($t[1]).0/24") | Set-Content -Encoding ascii "$tmp\$($t[0]).conf"
    }
} else { Write-Host 'Hinweis: WireGuard nicht installiert, Upgrade ohne Tunnel' }

try {
foreach ($v in $Versions) {
    foreach ($way in 'msi', 'inapp') {
        $id = "$v $way"
        Write-Host "--- $id -> $newVersion"
        Invoke-Msi '/i' $old[$v] "up-$v-$way-old.log"
        $exe = "$prog\wgas.exe"
        Assert ((Wgas $exe @('version')).Out.Contains($v)) "${id}: alte Version installiert"
        if ($hasWg) {
            $r = Wgas $exe @('import', "$tmp\$a.conf", "$tmp\$b.conf")
            Assert ($r.Code -eq 0) "${id}: Tunnel mit der alten Version importiert" $r.Out
        }
        $r = Wgas $exe @('setconfig', $ini)
        Assert ($r.Code -eq 0) "${id}: Regeln mit der alten Version uebernommen" $r.Out
        if ($hasWg) { Assert (Wait-Until { (Tunnel $a) -eq 'Running' } 60) "${id}: alter Dienst schaltet" }
        $client = "$tmp\alt-$v.exe"
        Copy-Item $exe $client -Force
        $before = Get-UserData
        $gui = Start-Process "$prog\wgas-gui.exe" -ArgumentList '--tray' -PassThru
        Start-Sleep -Seconds 3
        Assert (-not $gui.HasExited) "${id}: alte Oberflaeche laeuft"

        if ($way -eq 'msi') {
            Invoke-Msi '/i' $new "up-$v-$way-new.log"
        } else {
            Stop-Service WgAutoSwitch
            foreach ($f in 'wgas.exe', 'wgas-gui.exe') { Rename-Item "$prog\$f" "$f.old" }
            Invoke-Msi '/i' $new "up-$v-$way-new.log" 'MSIRESTARTMANAGERCONTROL=Disable WGAS_INAPP_UPDATE=1'
            Start-Sleep -Seconds 5
            Assert (-not $gui.HasExited) "${id}: alte Oberflaeche laeuft mit dem neuen Dienst weiter"
        }
        $r = Wgas $exe @('version')
        Assert ($r.Out.Contains($newVersion)) "${id}: neue Version installiert" $r.Out
        $s = Get-CimInstance Win32_Service -Filter "Name='WgAutoSwitch'"
        Assert ($s.State -eq 'Running' -and $s.StartName -eq 'NT SERVICE\WgAutoSwitch' -and (Get-Process -Id $s.ProcessId).Path -eq $exe) "${id}: neuer Dienst laeuft unter demselben Konto"
        $diff = @(Compare-Object $before (Get-UserData))
        Assert ($diff.Count -eq 0) "${id}: config.ini, Tunnel und Fail-safe unveraendert" (($diff | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" }) -join ' | ')
        $r = Wgas $exe @('check')
        Assert ($r.Code -eq 0) "${id}: neue Version findet die Konfiguration gueltig" $r.Out
        # alter Client am neuen Dienst; die Zeile "Automatik" gibt es nur mit Antwort des Dienstes, nicht beim Ausweichen auf config.ini
        $r = Wgas $client @('status')
        Assert ($r.Code -eq 0 -and $r.Out.Contains($a) -and $r.Out -match 'Automati[ko]') "${id}: alter Client liest den Status vom Dienst" $r.Out
        $r = Wgas $client @('pause', '1')
        Assert ($r.Code -eq 0) "${id}: alter Client: pause" $r.Out
        $r = Wgas $client @('resume')
        Assert ($r.Code -eq 0) "${id}: alter Client: resume" $r.Out
        if ($hasWg) {
            Assert (-not (Get-Service 'WireGuardTunnel$wgas-up-*' -ErrorAction SilentlyContinue)) "${id}: Tunnel laufen ohne die WireGuard-App"
            Assert (Wait-Until { (Tunnel $a) -eq 'Running' } 60) "${id}: neuer Dienst schaltet den Standardtunnel"
            $r = Wgas $client @('connect', $b)
            Assert ($r.Code -eq 0 -and (Tunnel $b) -eq 'Running' -and (Tunnel $a) -eq 'Stopped') "${id}: alter Client: connect" $r.Out
        }

        Stop-Gui
        Copy-Item $exe "$tmp\neu.exe" -Force
        Invoke-Msi '/x' $new "up-$v-$way-remove.log"
        $r = Wgas "$tmp\neu.exe" @('uninstall', '/purge')
        Assert ($r.Code -eq 0 -and -not (Test-Path $data) -and -not (Get-Tunnels 'wgas-up-*')) "${id}: alles entfernt" $r.Out
        Remove-Item $prog -Recurse -Force -ErrorAction SilentlyContinue   # *.old des nachgestellten Updates
    }
}
} catch {
    # Rechner leer hinterlassen: die folgenden Tests laufen trotzdem
    Write-Host "FEHLER  $_"
    Stop-Gui
    if (Test-Path "$prog\wgas.exe") { Copy-Item "$prog\wgas.exe" "$tmp\weg.exe" -Force }
    foreach ($m in @($new) + $old.Values) { Start-Process msiexec.exe -ArgumentList '/x', "`"$m`"", '/qn', '/norestart' -Wait }
    if (Test-Path "$tmp\weg.exe") { $null = Wgas "$tmp\weg.exe" @('uninstall', '/purge') }
    Remove-Item $prog -Recurse -Force -ErrorAction SilentlyContinue
    throw
}
Write-Host 'Alle Upgrades ok'
exit 0
