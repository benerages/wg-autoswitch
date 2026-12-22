# Test-CheckVersions.ps1 - Tests fuer Check-Versions.ps1 mit gespeicherten Antworten, ohne Netz. Darf ueberall laufen.
$ErrorActionPreference = 'Stop'
$tmp = Join-Path ([IO.Path]::GetTempPath()) "wgas-versions-$PID"
New-Item -ItemType Directory -Force $tmp | Out-Null
$failed = 0
function Case([string] $what, [string] $tags, [string] $nt, [string] $want) {
    Set-Content "$tmp/pins.json" '{"wireguardWindows":{"tag":"v1.1.1"},"wireguardNt":{"version":"1.1"}}'
    Set-Content "$tmp/tags.json" $tags
    Set-Content "$tmp/nt.html" $nt
    try {
        $r = & (Join-Path $PSScriptRoot 'Check-Versions.ps1') -Json "$tmp/pins.json" -Tags "$tmp/tags.json" -NtIndex "$tmp/nt.html"
        $have = ($r | ForEach-Object { "$($_.Name) $($_.Version)" }) -join ', '
    } catch { $have = 'Fehler' }
    if ($have -ceq $want) { Write-Host "ok      $what" } else { $script:failed++; Write-Host "FEHLER  ${what}: '$have' statt '$want'" }
}
$tags = '[{"name":"v1.1.1"},{"name":"v1.1"},{"name":"v0.6.1"}]'
$nt = '<a href="wireguard-nt-0.10.1.zip">x</a> <a href="wireguard-nt-1.1.zip">wireguard-nt-1.1.zip</a>'
try {
    Case 'alles aktuell' $tags $nt ''
    Case 'neues wireguard-windows' '[{"name":"v1.1.10"},{"name":"v1.1.2"},{"name":"v1.1.1"}]' $nt 'wireguard-windows 1.1.2, wireguard-windows 1.1.10'
    Case 'neues wireguard-nt' $tags "$nt wireguard-nt-1.2.zip" 'wireguard-nt 1.2'
    Case 'beides neu' '[{"name":"v1.2"},{"name":"v1.1.1"}]' "$nt wireguard-nt-2.0.zip" 'wireguard-windows 1.2, wireguard-nt 2.0'
    Case 'andere Tags stoeren nicht' '[{"name":"v1.1.1"},{"name":"nightly"},{"name":"v2-rc1"}]' $nt ''
    Case 'leere Tagliste' '[]' $nt 'Fehler'
    Case 'Fehlermeldung statt Tagliste' '{"message":"API rate limit exceeded"}' $nt 'Fehler'
    Case 'kein JSON' '<html>' $nt 'Fehler'
    Case 'leere Verzeichnisseite' $tags '' 'Fehler'
    Case 'Seite ohne die benutzte Version' $tags 'wireguard-nt-9.zip' 'Fehler'
} finally { Remove-Item $tmp -Recurse -Force }
if ($failed) { throw "$failed Faelle fehlgeschlagen" }
exit 0
