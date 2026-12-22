# Compare-Cli.ps1 - vergleicht zwei wgas.exe (C++-Referenz und Rust) Befehl fuer Befehl.
# Jede nicht leere Zeile der Falldatei ist ein Aufruf (Argumente durch Leerzeichen getrennt, "<keine>" = ohne
# Argumente, "#" = Kommentar, "!" am Anfang = nur mit der C++-Referenz ausfuehren, z. B. zur Vorbereitung).
# Beide Programme laufen mit --silent (Ausgabe in der ANSI-Codepage nach stdout, kein Fenster, keine Tastenabfrage);
# verglichen werden Ausgabe und Exitcode, mit Adminrechten auch die Texte der dabei geschriebenen
# Ereignisprotokoll-Eintraege (Quelle WgAutoSwitch, Einfuegetext %1). Die Versionsnummern gelten als gleich.
# Rueckgabe: Anzahl Abweichungen als Exitcode.
param(
    [Parameter(Mandatory)] [string] $Cpp,
    [Parameter(Mandatory)] [string] $Rust,
    [Parameter(Mandatory)] [string[]] $Cases
)
$ErrorActionPreference = 'Stop'

function Invoke-Wgas([string] $exe, [string[]] $argv) {
    $psi = [System.Diagnostics.ProcessStartInfo]::new($exe)
    $psi.ArgumentList.Add('--silent')
    foreach ($a in $argv) { $psi.ArgumentList.Add($a) }
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $ms = [System.IO.MemoryStream]::new()
    $p.StandardOutput.BaseStream.CopyTo($ms)
    $errText = $p.StandardError.ReadToEnd()
    if (-not $p.WaitForExit(60000)) { $p.Kill(); throw "${exe} ${argv}: Zeitlimit" }
    [pscustomobject]@{ Code = $p.ExitCode; Out = $ms.ToArray(); Err = $errText }
}

# Die Faelle schicken Befehle (disconnect, pause, portal ...) an einen laufenden Dienst und spielen Konfigurationen
# ein (setconfig ersetzt config.ini): nur auf Rechnern ohne installierten WG-AutoSwitch-Dienst (CI), nie gegen eine
# echte Installation - auch nicht, wenn sie gerade gestoppt ist.
$svc = Get-Service -Name WgAutoSwitch -ErrorAction SilentlyContinue
if ($svc) {
    Write-Host "Abbruch: Dienst WgAutoSwitch ist installiert (Status $($svc.Status)) - Vergleich nur ohne Installation."
    exit 100
}

$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

# Hoechste RecordId im Anwendungsprotokoll (0 = leer). RecordIds steigen streng, anders als die auf Sekunden
# gerundeten Zeitstempel - damit trennen sich die Eintraege der beiden Programme ohne Wartezeit.
function Get-LastRecordId {
    if (-not $elevated) { return 0 }
    $e = try { Get-WinEvent -LogName Application -MaxEvents 1 -ErrorAction Stop } catch { $null }
    if ($e) { [long]$e.RecordId } else { 0 }
}

# Einfuegetexte der Eintraege der Quelle WgAutoSwitch mit from < RecordId <= to (aelteste zuerst). Nicht ueber
# ProviderName filtern: ist die Quelle nicht registriert, bricht Get-WinEvent mit "The parameter is incorrect" ab.
function Get-AuditTexts([long] $from, [long] $to) {
    if (-not $elevated -or $to -le $from) { return @() }
    $xpath = "*[System[EventRecordID > $from and EventRecordID <= $to]]"
    $ev = try { Get-WinEvent -LogName Application -FilterXPath $xpath -ErrorAction Stop } catch { @() }
    @($ev | Where-Object { $_.ProviderName -eq 'WgAutoSwitch' } | Sort-Object RecordId |
        ForEach-Object { $_.Properties[0].Value })
}

# Ausgabe als Text mit einem Zeichen je Byte (verlustfrei), eigene Versionsnummer durch "<Version>" ersetzt
$latin = [System.Text.Encoding]::Latin1
function Get-Version([string] $exe) {
    $m = [regex]::Match($latin.GetString((Invoke-Wgas $exe @('version')).Out), '\d+\.\d+\.\d+')
    if (-not $m.Success) { throw "${exe}: keine Versionsnummer" }
    $m.Value
}
$verA = Get-Version $Cpp
$verB = Get-Version $Rust
Write-Host "Referenz $verA, geprueft $verB"

$diffs = 0
$count = 0
foreach ($file in $Cases) {
    foreach ($line in Get-Content -LiteralPath $file -Encoding utf8) {
        $l = $line.Trim()
        if (-not $l -or $l.StartsWith('#')) { continue }
        if ($l.StartsWith('!')) {
            $null = Invoke-Wgas $Cpp @($l.Substring(1).Trim() -split '\s+')
            continue
        }
        $argv = if ($l -eq '<keine>') { @() } else { @($l -split '\s+') }
        $r0 = Get-LastRecordId
        $a = Invoke-Wgas $Cpp $argv
        $r1 = Get-LastRecordId
        $b = Invoke-Wgas $Rust $argv
        $r2 = Get-LastRecordId
        $logA = @(Get-AuditTexts $r0 $r1)
        $logB = @(Get-AuditTexts $r1 $r2)
        $count++
        $same = $a.Code -eq $b.Code -and $latin.GetString($a.Out).Replace($verA, '<Version>') -ceq $latin.GetString($b.Out).Replace($verB, '<Version>') -and
                (($logA -join "`n") -ceq ($logB -join "`n"))
        if (-not $same) {
            $diffs++
            $enc = [System.Text.Encoding]::Default
            Write-Host "ABWEICHUNG: wgas $l"
            Write-Host "  C++  (Exit $($a.Code)): $($enc.GetString($a.Out).Replace("`r", '\r').Replace("`n", '\n'))"
            Write-Host "  Rust (Exit $($b.Code)): $($enc.GetString($b.Out).Replace("`r", '\r').Replace("`n", '\n'))"
            if ($logA.Count -or $logB.Count) {
                Write-Host "  Protokoll C++ : $($logA -join ' | ')"
                Write-Host "  Protokoll Rust: $($logB -join ' | ')"
            }
        }
    }
}
Write-Host "$count Faelle, $diffs Abweichungen"
exit $diffs
