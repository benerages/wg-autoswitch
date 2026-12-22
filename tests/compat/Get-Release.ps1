# Get-Release.ps1 - laedt eine veroeffentlichte Datei von WG-AutoSwitch als Referenz fuer die Vergleichstests und
# prueft sie gegen die fest eingetragene Pruefsumme in releases.sha256. Ausgabe: voller Pfad; -Expand: Ordner mit dem
# entpackten ZIP. 1.10.0 ist die letzte Version mit wgas.exe in C++.
param(
    [Parameter(Mandatory)] [string] $Version,
    [Parameter(Mandatory)] [ValidateSet('x64', 'arm64')] [string] $Arch,
    [Parameter(Mandatory)] [ValidateSet('zip', 'msi')] [string] $Kind,
    [Parameter(Mandatory)] [string] $OutDir,
    [switch] $Expand
)
$ErrorActionPreference = 'Stop'

$name = "wg-autoswitch-$Version-windows-$Arch.$Kind"
$line = @(Get-Content (Join-Path $PSScriptRoot 'releases.sha256') | Where-Object { $_ -match "^[0-9a-f]{64}  $([regex]::Escape($name))$" })
if ($line.Count -ne 1) { throw "$name steht nicht genau einmal in releases.sha256" }
$want = $line[0].Substring(0, 64)

New-Item -ItemType Directory -Force $OutDir | Out-Null
$file = Join-Path (Resolve-Path $OutDir).Path $name
Invoke-WebRequest "https://github.com/benerages/wg-autoswitch/releases/download/v$Version/$name" -OutFile $file -MaximumRetryCount 3 -RetryIntervalSec 5
$have = (Get-FileHash $file -Algorithm SHA256).Hash.ToLower()
if ($have -ne $want) { Remove-Item $file; throw "Pruefsumme von $name passt nicht: $have, erwartet $want" }
if (-not $Expand) { return $file }
$dir = Join-Path (Split-Path $file) "wgas-$Version-$Arch"
Expand-Archive -Path $file -DestinationPath $dir -Force
$dir
