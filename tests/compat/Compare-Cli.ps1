# Compare-Cli.ps1 - vergleicht zwei wgas.exe (C++-Referenz und Rust) Befehl fuer Befehl.
# Jede nicht leere Zeile der Falldatei ist ein Aufruf (Argumente durch Leerzeichen getrennt, "<keine>" = ohne
# Argumente, "#" = Kommentar, "!" am Anfang = nur mit der C++-Referenz ausfuehren, z. B. zur Vorbereitung).
# Beide Programme laufen mit --silent (Ausgabe in der ANSI-Codepage nach stdout, kein Fenster, keine Tastenabfrage);
# verglichen werden Ausgabe und Exitcode, mit Adminrechten auch die Texte der dabei geschriebenen
# Ereignisprotokoll-Eintraege (Quelle WgAutoSwitch, Einfuegetext %1). Rueckgabe: Anzahl Abweichungen als Exitcode.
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
# ein: nur auf Rechnern ohne laufenden WG-AutoSwitch-Dienst (CI), nie gegen eine echte Installation.
$svc = Get-Service -Name WgAutoSwitch -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne 'Stopped') {
    Write-Host "Abbruch: Dienst WgAutoSwitch laeuft (Status $($svc.Status)) - Vergleich nur ohne laufenden Dienst."
    exit 100
}

$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

# Einfuegetexte der Eintraege der Quelle WgAutoSwitch im Zeitfenster [from, to) (aelteste zuerst).
function Get-AuditTexts([datetime] $from, [datetime] $to) {
    if (-not $elevated) { return @() }
    # Nicht ueber ProviderName filtern: ist die Quelle nicht registriert (Dienst nie installiert), bricht
    # Get-WinEvent mit "The parameter is incorrect" ab. Keine Eintraege im Fenster ist ebenfalls ein Fehler.
    $ev = try {
        Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = $from } -ErrorAction Stop
    } catch { @() }
    @($ev | Where-Object { $_.ProviderName -eq 'WgAutoSwitch' -and $_.TimeCreated -lt $to } | Sort-Object RecordId |
        ForEach-Object { $_.Properties[0].Value })
}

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
        # Zeitstempel des Protokolls haben Sekundengenauigkeit: Abstand halten, damit sich die Fenster nicht mischen
        $t0 = Get-Date
        $a = Invoke-Wgas $Cpp $argv
        if ($elevated) { Start-Sleep -Milliseconds 1100 }
        $t1 = Get-Date
        $b = Invoke-Wgas $Rust $argv
        if ($elevated) { Start-Sleep -Milliseconds 1100 }
        $t2 = Get-Date
        $logA = @(Get-AuditTexts $t0 $t1)
        $logB = @(Get-AuditTexts $t1 $t2)
        $count++
        $same = $a.Code -eq $b.Code -and [System.Linq.Enumerable]::SequenceEqual([byte[]]$a.Out, [byte[]]$b.Out) -and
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
