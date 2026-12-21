# Compare-Cli.ps1 - vergleicht zwei wgas.exe (C++-Referenz und Rust) Befehl fuer Befehl.
# Jede nicht leere Zeile der Falldatei ist ein Aufruf (Argumente durch Leerzeichen getrennt, "<keine>" = ohne
# Argumente, "#" = Kommentar). Beide Programme laufen mit --silent (Ausgabe in der ANSI-Codepage nach stdout, kein
# Fenster, keine Tastenabfrage); verglichen werden Ausgabe und Exitcode. Rueckgabe: Anzahl Abweichungen als Exitcode.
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

$diffs = 0
$count = 0
foreach ($file in $Cases) {
    foreach ($line in Get-Content -LiteralPath $file -Encoding utf8) {
        $l = $line.Trim()
        if (-not $l -or $l.StartsWith('#')) { continue }
        $argv = if ($l -eq '<keine>') { @() } else { @($l -split '\s+') }
        $a = Invoke-Wgas $Cpp $argv
        $b = Invoke-Wgas $Rust $argv
        $count++
        $same = $a.Code -eq $b.Code -and [System.Linq.Enumerable]::SequenceEqual([byte[]]$a.Out, [byte[]]$b.Out)
        if (-not $same) {
            $diffs++
            $enc = [System.Text.Encoding]::Default
            Write-Host "ABWEICHUNG: wgas $l"
            Write-Host "  C++  (Exit $($a.Code)): $($enc.GetString($a.Out).Replace("`r", '\r').Replace("`n", '\n'))"
            Write-Host "  Rust (Exit $($b.Code)): $($enc.GetString($b.Out).Replace("`r", '\r').Replace("`n", '\n'))"
        }
    }
}
Write-Host "$count Faelle, $diffs Abweichungen"
exit $diffs
