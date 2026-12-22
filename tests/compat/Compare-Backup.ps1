# Compare-Backup.ps1 - Funktionen fuer Test-Service.ps1 (per Punkt-Aufruf eingebunden, nie allein ausfuehren): backup,
# export und restore mit beiden Versionen, ueber Kreuz: Rust spielt die Sicherung der C++-Version ein und umgekehrt.
# Verglichen werden je Schritt Ausgabe, Exitcode und Systemzustand (Get-SetupState aus Compare-Install.ps1).

$work = Join-Path $env:RUNNER_TEMP 'wgas-backup'   # gleicher Ordner fuer beide: gleiche Pfade in den Ausgaben
$bak = "$work\sicherung.wgasbackup"
$zip = "$work\tunnel.zip"
$zipPw = 'WG-AutoSwitch CI 1'

# Passwortdatei neu anlegen; Ergebnis: das Argument dazu. $owner: Benutzer (wie von der Oberflaeche angelegt) oder
# Administratoren (Standard fuer erhoehte Prozesse) - nur eigene Dateien darf wgas loeschen.
function New-PwFile([string] $text, [string] $owner = $env:USERNAME) {
    [IO.File]::WriteAllText("$work\pw.txt", $text, [Text.UTF8Encoding]::new($false))
    & icacls.exe "$work\pw.txt" /setowner $owner | Out-Null
    "/pwfile:$work\pw.txt"
}

function Invoke-Step($run, [string] $name, [int] $code, [string[]] $argv) {
    $r = Wgas $run.Exe $argv
    Check "$($run.Label): $name" ($r.Code -eq $code) "Exitcode $($r.Code): $($r.Out)"
    $files = (Get-ChildItem $work -File | Sort-Object Name).Name -join ', '
    $out = $r.Out -replace '\.\d+\.tmp', '.PID.tmp' -split "`r?`n"
    $run.Log[$name] = @("Exitcode $($r.Code)") + $out + @("Dateien: $files") + @(Get-SetupState $work)
}

# Export mit 7-Zip entpacken und mit den erwarteten Tunneldateien vergleichen
function Test-Export([string] $label, [hashtable] $expected) {
    Remove-Item "$work\out" -Recurse -Force -ErrorAction SilentlyContinue
    & "$env:ProgramFiles\7-Zip\7z.exe" x "-p$zipPw" "-o$work\out" $zip | Out-Null
    $ok = $LASTEXITCODE -eq 0 -and (Get-ChildItem "$work\out").Count -eq $expected.Count
    foreach ($n in $expected.Keys) {
        $ok = $ok -and (Test-Path "$work\out\$n.conf") -and (Get-FileHash "$work\out\$n.conf").Hash -eq (Get-FileHash $expected[$n]).Hash
    }
    Check "${label}: Export mit 7-Zip entpackt, Inhalte gleich" $ok
    Remove-Item "$work\out", $zip -Recurse -Force -ErrorAction SilentlyContinue
}

function Reset-Machine {
    $r = Remove-Everything
    if ($r.Code -ne 0) { throw "Rechner nicht leer: $($r.Out)" }
    Get-ChildItem $work -File -ErrorAction SilentlyContinue | Remove-Item -Force
    New-Item -ItemType Directory -Force $work | Out-Null
}

# Teil 1: sichern und exportieren. Liefert den Inhalt der Sicherungsdatei.
function Invoke-SaveRun($run) {
    Reset-Machine
    Invoke-Step $run 'backup ohne config.ini' 1 @('backup', $bak, (New-PwFile 'Sicherung 1'))
    Invoke-Step $run 'export ohne Tunnel' 1 @('export', $zip, (New-PwFile $zipPw))
    $null = Wgas $Cpp @('import', "$dir\$a.conf", "$dir\$b.conf")
    $null = Wgas $Cpp @('setconfig', "$dir\ci.ini", '/force')
    # Altbestand im Klartext gehoert in die Sicherung, Reste eines Vorgangs nicht
    Copy-Item "$dir\$b.conf" "$tunDir\wgas-ci-c.conf"
    Copy-Item "$dir\$b.conf" "$tunDir\wgas-ci-d.conf.dpapi.tmp"

    Invoke-Step $run 'backup' 0 @('backup', $bak, (New-PwFile "Sicherung Ü1`r`n"))
    Invoke-Step $run 'backup ersetzt vorhandene Datei' 0 @('backup', $bak, (New-PwFile 'Sicherung Ü1'))
    Invoke-Step $run 'backup Passwortdatei gehoert Administratoren' 0 @('backup', "$work\zweite.wgasbackup", (New-PwFile 'Sicherung 1' '*S-1-5-32-544'))
    Remove-Item "$work\pw.txt", "$work\zweite.wgasbackup"
    Invoke-Step $run 'backup kurzes Passwort' 1 @('backup', $bak, (New-PwFile '1234567'))
    Invoke-Step $run 'backup ohne Passwort' 1 @('backup', $bak)
    Invoke-Step $run 'backup leere Passwortdatei' 1 @('backup', $bak, (New-PwFile ''))
    Invoke-Step $run 'backup fehlende Passwortdatei' 1 @('backup', $bak, "/pwfile:$work\fehlt.txt")
    Invoke-Step $run 'backup falsche Option' 2 @('backup', $bak, '/pw:x')
    Invoke-Step $run 'backup leerer Pfad der Option' 2 @('backup', $bak, '/pwfile:')
    Invoke-Step $run 'backup in fehlenden Ordner' 1 @('backup', "$work\fehlt\x.wgasbackup", (New-PwFile 'Sicherung 1'))

    Invoke-Step $run 'export' 0 @('export', $zip, (New-PwFile $zipPw))
    Test-Export $run.Label @{ $a = "$dir\$a.conf"; $b = "$dir\$b.conf"; 'wgas-ci-c' = "$dir\$b.conf" }
    Invoke-Step $run 'export mit Umlaut' 1 @('export', $zip, (New-PwFile 'Passwort Ü1'))

    # Tunnel aus der WireGuard-App: nicht gespeichert, aber genannt
    New-Item -ItemType Directory -Force "$work\extern" | Out-Null
    Copy-Item "$dir\$b.conf" "$work\extern\wgas-ci-x.conf"
    Start-Process "$wgDir\wireguard.exe" -ArgumentList '/installtunnelservice', "`"$work\extern\wgas-ci-x.conf`"" -Wait
    $null = Wait-Until { (Tunnel 'wgas-ci-x') -eq 'Running' }
    Invoke-Step $run 'backup mit fremdem Tunnel' 0 @('backup', "$work\zweite.wgasbackup", (New-PwFile 'Sicherung 1'))
    Invoke-Step $run 'export mit fremdem Tunnel' 0 @('export', $zip, (New-PwFile $zipPw))
    Start-Process "$wgDir\wireguard.exe" -ArgumentList '/uninstalltunnelservice', 'wgas-ci-x' -Wait
    $null = Wait-Until { -not (Tunnel 'wgas-ci-x') }

    # unlesbarer Tunnel: keine halbe Sicherung
    [IO.File]::WriteAllBytes("$tunDir\wgas-ci-e.conf.dpapi", [byte[]](1, 2, 3))
    Invoke-Step $run 'backup mit defektem Tunnel' 1 @('backup', "$work\dritte.wgasbackup", (New-PwFile 'Sicherung 1'))
    Invoke-Step $run 'export mit defektem Tunnel' 1 @('export', "$work\dritte.zip", (New-PwFile $zipPw))
    , [IO.File]::ReadAllBytes($bak)
}

# Teil 2: Sicherung der jeweils anderen Version einspielen
function Invoke-RestoreRun($run, [byte[]] $backup) {
    Reset-Machine
    [IO.File]::WriteAllBytes($bak, $backup)
    $pw = 'Sicherung Ü1'
    $all = @{ $a = "$dir\$a.conf"; $b = "$dir\$b.conf"; 'wgas-ci-c' = "$dir\$b.conf" }
    $n = $run.Label

    # nichts davon aendert etwas
    Invoke-Step $run 'restore falsches Passwort' 1 @('restore', $bak, (New-PwFile 'Sicherung U1'))
    Invoke-Step $run 'restore fehlende Datei' 1 @('restore', "$work\fehlt.wgasbackup", (New-PwFile $pw))
    $broken = [byte[]] $backup.Clone()
    $broken[60] = $broken[60] -bxor 1
    [IO.File]::WriteAllBytes("$work\defekt.wgasbackup", $broken)
    Invoke-Step $run 'restore veraenderte Datei' 1 @('restore', "$work\defekt.wgasbackup", (New-PwFile $pw))
    [IO.File]::WriteAllText("$work\defekt.wgasbackup", 'keine Sicherung, aber lang genug fuer den Kopf und den Pruefwert der Datei')
    Invoke-Step $run 'restore keine Sicherung' 1 @('restore', "$work\defekt.wgasbackup", (New-PwFile $pw))
    [IO.File]::WriteAllBytes("$work\defekt.wgasbackup", [byte[]]::new(0))
    Invoke-Step $run 'restore leere Datei' 1 @('restore', "$work\defekt.wgasbackup", (New-PwFile $pw))

    Invoke-Step $run 'restore auf leerem Rechner' 0 @('restore', $bak, (New-PwFile $pw))
    if ($n -eq 'Rust') {
        $on = @($run.Log['restore auf leerem Rechner'] -match '^Tunnelstatus ' -notmatch ' Stopped$')
        Check "${n}: neue Tunnel sind angehalten" ($on.Count -eq 0) ($on -join ', ')
    }
    $null = Wgas $run.Exe @('export', $zip, (New-PwFile $zipPw))
    Test-Export "$n nach restore" $all
    # laufender, unveraenderter Tunnel wird nicht unterbrochen
    $svc = (Get-TunnelService $a).Name
    Start-Service $svc
    $before = (Get-CimInstance Win32_Service -Filter "Name='$svc'").ProcessId
    Invoke-Step $run 'restore unveraendert' 0 @('restore', $bak, (New-PwFile $pw))
    Check "${n}: laufender Tunnel nicht unterbrochen" ($before -and $before -eq (Get-CimInstance Win32_Service -Filter "Name='$svc'").ProcessId)

    # b anders: ersetzt
    $edit = { $null = New-Item -ItemType Directory -Force "$work\anders"; Copy-Item "$dir\$a.conf" "$work\anders\$b.conf"; $null = Wgas $run.Exe @('import', "$work\anders\$b.conf") }
    & $edit
    Invoke-Step $run 'restore ersetzt geaenderten Tunnel' 0 @('restore', $bak, (New-PwFile $pw))
    # Fehler nach dem Ersetzen: alles zurueck. Nur Rust - 1.10 kann den eben gestarteten Tunnel nicht anhalten und damit
    # nicht zuruecksetzen (siehe Compare-InstallRuns).
    if ($n -eq 'Rust') {
        & $edit
        Remove-Item "$cfgFile.bak" -Force -ErrorAction SilentlyContinue
        $null = New-Item -ItemType SymbolicLink "$cfgFile.bak" -Target "$dir\ci.ini"
        $r = Wgas $run.Exe @('restore', $bak, (New-PwFile $pw))
        Remove-Item "$cfgFile.bak" -Force
        Check "${n}: restore scheitert an config.ini" ($r.Code -eq 1 -and $r.Out -notmatch '1052') "$($r.Code) $($r.Out)"
        Check "${n}: keine Reste im Tunnelordner" (-not (Get-ChildItem $tunDir -Filter "$b*" | Where-Object Name -ne "$b.conf.dpapi")) $r.Out
        $null = Wgas $run.Exe @('export', $zip, (New-PwFile $zipPw))
        Test-Export "$n nach Ruecksetzen" @{ $a = "$dir\$a.conf"; $b = "$dir\$a.conf"; 'wgas-ci-c' = "$dir\$b.conf" }
        # wieder derselbe Stand wie im C++-Durchgang (Tunnel b, config.ini.bak)
        $r = Wgas $run.Exe @('restore', $bak, (New-PwFile $pw))
        Check "${n}: restore nach dem Ruecksetzen" ($r.Code -eq 0) $r.Out
    }
    # liegengebliebene Sicherung eines Tunnels: nie ueberschreiben
    Set-Content "$tunDir\$b.conf.dpapi.bak" 'einzige Kopie'
    Invoke-Step $run 'restore mit liegengebliebener .bak' 1 @('restore', $bak, (New-PwFile $pw))
    Remove-Item "$tunDir\$b.conf.dpapi.bak"

    # mit laufendem Dienst: er uebernimmt die Regeln
    $null = Wgas $run.Exe @('install')
    Invoke-Step $run 'restore mit laufendem Dienst' 0 @('restore', $bak, (New-PwFile $pw))
    Check "${n}: Dienst schaltet den Standardtunnel" (Wait-Until { (Tunnel $a) -eq 'Running' })
}

function Compare-BackupRuns {
    $c = @{ Label = 'C++'; Exe = $Cpp; Log = [ordered]@{} }
    $r = @{ Label = 'Rust'; Exe = $Rust; Log = [ordered]@{} }
    $fromCpp = Invoke-SaveRun $c
    $fromRust = Invoke-SaveRun $r
    Check 'Sicherungen beider Versionen gleich gross' ($fromCpp.Length -gt 500 -and $fromCpp.Length -eq $fromRust.Length) "$($fromCpp.Length) / $($fromRust.Length)"
    Invoke-RestoreRun $c $fromRust
    Invoke-RestoreRun $r $fromCpp
    Compare-InstallRuns $c.Log $r.Log
    Reset-Machine
}
