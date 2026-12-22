# Check-Versions.ps1 - vergleicht die fest eingetragenen WireGuard-Versionen (versions.json) mit den veroeffentlichten.
#   -Tags: Antwort von api.github.com/repos/WireGuard/wireguard-windows/tags (JSON); -NtIndex: Verzeichnisseite
#   download.wireguard.com/wireguard-nt/ (HTML). Ausgabe: je neuer Version ein Objekt (Name, Version, Pinned, Url).
# Unlesbare Antworten sind ein Fehler, nie "alles aktuell": sonst bliebe ein veraltetes WireGuard unbemerkt.
param(
    [string] $Json = (Join-Path $PSScriptRoot 'versions.json'),
    [Parameter(Mandatory)] [string] $Tags,
    [Parameter(Mandatory)] [string] $NtIndex
)
$ErrorActionPreference = 'Stop'

$pins = Get-Content -Raw $Json | ConvertFrom-Json
$sources = @(
    @{
        Name = 'wireguard-windows'; Pinned = $pins.wireguardWindows.tag -replace '^v'
        Found = @((Get-Content -Raw $Tags | ConvertFrom-Json).name | Where-Object { $_ -match '^v\d+(\.\d+)+$' } | ForEach-Object { $_ -replace '^v' })
        Url = { "https://github.com/WireGuard/wireguard-windows/releases/tag/v$($args[0])" }
    }
    @{
        Name = 'wireguard-nt'; Pinned = $pins.wireguardNt.version
        Found = @([regex]::Matches((Get-Content -Raw $NtIndex), 'wireguard-nt-(\d+(?:\.\d+)+)\.zip') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
        Url = { "https://download.wireguard.com/wireguard-nt/wireguard-nt-$($args[0]).zip" }
    }
)
foreach ($s in $sources) {
    if ($s.Pinned -notmatch '^\d+(\.\d+)+$') { throw "$($s.Name): keine Version in $Json" }
    # Die benutzte Version muss dabei sein: sonst ist es nicht die erwartete Liste
    if ($s.Found -notcontains $s.Pinned) { throw "$($s.Name): Antwort unlesbar, $($s.Pinned) kommt darin nicht vor" }
    $s.Found | Where-Object { [version] $_ -gt [version] $s.Pinned } | Sort-Object { [version] $_ } | ForEach-Object {
        [pscustomobject]@{ Name = $s.Name; Version = $_; Pinned = $s.Pinned; Url = & $s.Url $_ }
    }
}
