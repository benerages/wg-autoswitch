# Common.ps1 - gemeinsame Funktionen der Tunnel-Tests (per Punkt-Aufruf eingebunden). Nur in GitHub Actions: legt Dienste an
# und schreibt nach %ProgramData%\WgAutoSwitch.
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'Nur in GitHub Actions: legt Tunneldienste an.' }

$script:failed = 0
$script:peers = @()
$tunDir = Join-Path $env:ProgramData 'WgAutoSwitch\tunnels'

function Check([string] $what, [bool] $ok, [string] $detail = '') {
    if ($ok) { Write-Host "ok      $what" }
    else { $script:failed++; Write-Host "FEHLER  $what  $detail" }
}
function Wait-Until([scriptblock] $cond, [int] $seconds = 20) {
    $end = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $end) {
        if (& $cond) { return $true }
        Start-Sleep -Milliseconds 250
    }
    [bool](& $cond)
}

# DPAPI wie WireGuard und wgas: Maschinenschluessel, Beschreibung = Tunnelname
Add-Type -Namespace Wgas -Name Dpapi -MemberDefinition @'
[StructLayout(LayoutKind.Sequential)] struct Blob { public int cb; public IntPtr pb; }
[DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
static extern bool CryptProtectData(ref Blob i, string descr, IntPtr e, IntPtr r, IntPtr p, int flags, ref Blob o);
[DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
public static byte[] Protect(string name, byte[] plain) {
    Blob i = new Blob(), o = new Blob();
    i.cb = plain.Length; i.pb = Marshal.AllocHGlobal(plain.Length);
    Marshal.Copy(plain, 0, i.pb, plain.Length);
    try {
        if (!CryptProtectData(ref i, name, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 5, ref o))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        byte[] r = new byte[o.cb]; Marshal.Copy(o.pb, r, 0, o.cb); LocalFree(o.pb); return r;
    } finally { Marshal.FreeHGlobal(i.pb); }
}
'@

# Test-Tunnel <name> mit eigener Gegenstelle im Netz 10.215.<nr>.0/24: Gegenstelle .1, Tunnel .2. Liefert Konfiguration
# (Text) und Adresse der Gegenstelle. $endpoint: Adresse, unter der der Tunnel die Gegenstelle erreicht.
function New-TestTunnel([string] $peer, [string] $name, [int] $nr, [string] $endpoint = '127.0.0.1') {
    $serverKey = @(& $peer genkey)
    $clientKey = @(& $peer genkey)
    $port = 51900 + $nr
    $log = Join-Path $env:RUNNER_TEMP "peer-$name"
    $p = Start-Process $peer -ArgumentList 'serve', $port, $serverKey[0], $clientKey[1], "10.215.$nr.1", "10.215.$nr.2/32" `
        -PassThru -WindowStyle Hidden -RedirectStandardOutput "$log.out" -RedirectStandardError "$log.err"
    $script:peers += $p
    if (-not (Wait-Until { (Get-Content "$log.out" -ErrorAction SilentlyContinue) -contains 'bereit' })) { throw "Gegenstelle startet nicht: $(Get-Content -Raw "$log.err")" }
    $conf = "[Interface]`r`nPrivateKey = $($clientKey[0])`r`nAddress = 10.215.$nr.2/32`r`n`r`n[Peer]`r`nPublicKey = $($serverKey[1])`r`nEndpoint = ${endpoint}:$port`r`nAllowedIPs = 10.215.$nr.0/24`r`n"
    [pscustomobject]@{ Name = $name; Conf = $conf; Address = "10.215.$nr.1"; Log = "$log.err" }
}

# Datenordner wie von wgas angelegt: Besitzer und Schreibrechte nur Administratoren und SYSTEM
function Set-SecureData {
    New-Item -ItemType Directory -Force $tunDir | Out-Null
    foreach ($d in (Split-Path $tunDir), $tunDir) {
        & icacls.exe $d /setowner '*S-1-5-32-544' /q | Out-Null
        & icacls.exe $d /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /q | Out-Null
    }
}

# Antwortet die Gegenstelle durch den Tunnel?
function Test-Traffic([string] $address, [int] $timeout = 3) {
    try { (Invoke-WebRequest "http://$address/" -TimeoutSec $timeout -NoProxy).Content -eq 'wgas-peer' } catch { $false }
}

function Stop-Peers { foreach ($p in $script:peers) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }

function Complete-Test {
    Stop-Peers
    if ($script:failed) { throw "$($script:failed) Pruefungen fehlgeschlagen" }
    Write-Host 'Alle Pruefungen ok'
    exit 0
}
