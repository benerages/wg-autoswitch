# Build-Runtime.ps1 - WireGuard-Bestandteile, die WG-AutoSwitch mitliefert, aus festen Quellen (versions.json):
#   tunnel.dll     aus dem Quelltext von wireguard-windows gebaut (embeddable-dll-service, MIT), ohne eigene Aenderung
#   wireguard.dll  unveraendert aus dem offiziellen Paket von wireguard-nt (signiert von WireGuard LLC)
#   LICENSES-WireGuard.txt  Lizenzen aller Teile, die darin stecken (auch Go und seine Module)
# Ergebnis: <OutDir>\{x64,arm64}\{tunnel.dll,wireguard.dll} und <OutDir>\LICENSES-WireGuard.txt. Alles wird vor der Ausgabe
# geprueft. Laeuft mit PowerShell 7 auf jedem Windows-Rechner mit git; installiert nichts (Werkzeuge liegen unter -WorkDir).
#Requires -Version 7
param(
    [Parameter(Mandatory)] [string] $OutDir,
    [Parameter(Mandatory)] [string] $WorkDir
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$v = Get-Content -Raw (Join-Path $PSScriptRoot 'versions.json') | ConvertFrom-Json
New-Item -ItemType Directory -Force $OutDir, $WorkDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path
$WorkDir = (Resolve-Path $WorkDir).Path

function Invoke-Tool([string] $what, [scriptblock] $run) {
    & $run
    if ($LASTEXITCODE -ne 0) { throw "$what fehlgeschlagen ($LASTEXITCODE)" }
}

# Laedt ein ZIP, vergleicht die Pruefsumme und entpackt es nach <WorkDir>\<name>.
function Get-Archive([string] $name, $source) {
    $dir = Join-Path $WorkDir $name
    $zip = "$dir.zip"
    Invoke-WebRequest $source.url -OutFile $zip -MaximumRetryCount 3 -RetryIntervalSec 5
    $have = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
    if ($have -ne $source.sha256) { Remove-Item $zip; throw "Pruefsumme von $($source.url) passt nicht: $have, erwartet $($source.sha256)" }
    if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
    New-Item -ItemType Directory $dir | Out-Null
    Invoke-Tool "Entpacken von $name" { & "$env:SystemRoot\System32\tar.exe" -xf $zip -C $dir }
    Remove-Item $zip
    $dir
}

# Maschinentyp einer PE-Datei: 0x8664 = x64, 0xAA64 = ARM64
function Get-Machine([string] $file) {
    $b = [IO.File]::ReadAllBytes($file)
    [BitConverter]::ToUInt16($b, [BitConverter]::ToInt32($b, 0x3C) + 4)
}

$nt = Join-Path (Get-Archive 'nt' $v.wireguardNt) 'wireguard-nt'
$go = Join-Path (Get-Archive 'go' $v.go) 'go'
$mingw = (Get-ChildItem (Get-Archive 'mingw' $v.llvmMingw) -Directory | Select-Object -First 1).FullName

$src = Join-Path $WorkDir 'src'
if (Test-Path $src) { Remove-Item -Recurse -Force $src }
Invoke-Tool 'git clone' { git -c advice.detachedHead=false clone --quiet --no-checkout --depth 1 --branch $v.wireguardWindows.tag $v.wireguardWindows.repository $src }
$commit = git -C $src rev-parse HEAD
if ($commit -ne $v.wireguardWindows.commit) { throw "Tag $($v.wireguardWindows.tag) zeigt auf $commit, erwartet $($v.wireguardWindows.commit)" }
Invoke-Tool 'git checkout' { git -C $src checkout --quiet $commit }

# Schalter wie embeddable-dll-service/build.bat; GOTOOLCHAIN=local: nie ein anderes Go nachladen
$saved = @{}
$vars = @{
    GOOS = 'windows'; CGO_ENABLED = '1'; GOTOOLCHAIN = 'local'; GOWORK = 'off'; GOENV = 'off'; CGO_LDFLAGS = ''; GOFLAGS = '-mod=readonly'; GOROOT = $go
    GOPATH = (Join-Path $WorkDir 'gopath'); GOCACHE = (Join-Path $WorkDir 'gocache')
    CGO_CFLAGS = '-O3 -Wall -Wno-unused-function -Wno-switch -std=gnu11 -DWINVER=0x0A00'
    PATH = "$go\bin;$mingw\bin;$env:PATH"; GOARCH = ''; CC = ''
}
foreach ($k in $vars.Keys) { $saved[$k] = [Environment]::GetEnvironmentVariable($k); Set-Item "Env:$k" $vars[$k] }
try {
    $modules = @()
    foreach ($a in @(@{ Out = 'x64'; Go = 'amd64'; Cc = 'x86_64'; Machine = 0x8664 }, @{ Out = 'arm64'; Go = 'arm64'; Cc = 'aarch64'; Machine = 0xAA64 })) {
        $dir = Join-Path $OutDir $a.Out
        New-Item -ItemType Directory -Force $dir | Out-Null
        $dll = Join-Path $dir 'tunnel.dll'
        $env:GOARCH = $a.Go
        $env:CC = "$($a.Cc)-w64-mingw32-gcc"
        Push-Location (Join-Path $src 'embeddable-dll-service')
        try { Invoke-Tool "go build $($a.Out)" { go build -buildmode c-shared '-ldflags=-w -s' -trimpath -o $dll } } finally { Pop-Location }
        Remove-Item (Join-Path $dir 'tunnel.h') -ErrorAction SilentlyContinue
        Copy-Item (Join-Path $nt "bin\$($a.Go)\wireguard.dll") $dir -Force

        # Pruefungen: Architektur, Einsprungpunkt, Signatur von WireGuard LLC
        foreach ($f in 'tunnel.dll', 'wireguard.dll') {
            $m = Get-Machine (Join-Path $dir $f)
            if ($m -ne $a.Machine) { throw "$($a.Out)\$f hat den Maschinentyp 0x$($m.ToString('X'))" }
        }
        $exports = & "$mingw\bin\llvm-readobj.exe" --coff-exports $dll | Out-String
        if ($exports -notmatch 'Name: WireGuardTunnelService\r?\n') { throw "$($a.Out)\tunnel.dll exportiert WireGuardTunnelService nicht" }
        $sig = Get-AuthenticodeSignature (Join-Path $dir 'wireguard.dll')
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'WireGuard LLC') {
            throw "$($a.Out)\wireguard.dll: Signatur $($sig.Status), $($sig.SignerCertificate.Subject)"
        }
        # eingebaute Module: "dep <pfad> <version>"; eine Zeile "=> <pfad> <version>" danach ersetzt das vorige
        $lines = @(go version -m $dll)
        if ($LASTEXITCODE -ne 0) { throw "go version -m fehlgeschlagen ($LASTEXITCODE)" }
        $found = [Collections.Generic.List[object]]::new()
        foreach ($l in $lines) {
            if ($l -notmatch '^\t(dep|=>)\t(\S+)\t(\S+)') { continue }
            if ($Matches[1] -eq '=>') { $found.RemoveAt($found.Count - 1) }
            $found.Add([pscustomobject]@{ Path = $Matches[2]; Version = $Matches[3] })
        }
        if ($found.Count -eq 0) { throw "$($a.Out)\tunnel.dll: keine Module gefunden" }
        $modules += $found
        Write-Host ('{0}: tunnel.dll {1:N0} Bytes, wireguard.dll {2:N0} Bytes' -f $a.Out, (Get-Item $dll).Length, (Get-Item (Join-Path $dir 'wireguard.dll')).Length)
    }

    # Lizenzen: fehlt eine, bricht der Build ab
    $text = [Text.StringBuilder]::new()
    $add = {
        param([string] $title, [string] $file)
        if (-not (Test-Path $file)) { throw "Lizenztext fehlt: $title ($file)" }
        $null = $text.AppendLine(('=' * 78)).AppendLine($title).AppendLine(('=' * 78)).AppendLine().AppendLine((Get-Content -Raw $file).Trim()).AppendLine()
    }
    $null = $text.AppendLine('WG-AutoSwitch includes the following components for its WireGuard tunnels.').AppendLine('WireGuard is a registered trademark of Jason A. Donenfeld. WG-AutoSwitch is not').AppendLine('affiliated with the WireGuard project.').AppendLine()
    & $add "wireguard.dll: wireguard-nt $($v.wireguardNt.version), unmodified, https://download.wireguard.com/wireguard-nt/" (Join-Path $nt 'LICENSE.txt')
    & $add "tunnel.dll: wireguard-windows $($v.wireguardWindows.tag), https://git.zx2c4.com/wireguard-windows/" (Join-Path $src 'COPYING')
    & $add "tunnel.dll: Go standard library and runtime, https://go.dev/" (Join-Path $go 'LICENSE')
    & $add "tunnel.dll: LLVM compiler-rt (llvm-mingw), https://github.com/mstorsjo/llvm-mingw" (Join-Path $mingw 'LICENSE.TXT')
    & $add "tunnel.dll: MinGW-w64 runtime, https://www.mingw-w64.org/" (Join-Path $PSScriptRoot 'COPYING.MinGW-w64-runtime.txt')
    foreach ($m in $modules | Sort-Object Path, Version -Unique) {
        # Gross geschriebene Buchstaben stehen im Modul-Cache als "!x"
        $rel = [regex]::Replace("$($m.Path)@$($m.Version)", '[A-Z]', { param($c) '!' + $c.Value.ToLower() })
        $md = Join-Path (Join-Path $env:GOPATH 'pkg\mod') $rel
        $lic = Get-ChildItem $md -File -ErrorAction SilentlyContinue | Where-Object Name -match '^(LICENSE|COPYING)' | Select-Object -First 1
        & $add "tunnel.dll: $($m.Path) $($m.Version)" $(if ($lic) { $lic.FullName } else { "$md\LICENSE" })
    }
    [IO.File]::WriteAllText((Join-Path $OutDir 'LICENSES-WireGuard.txt'), ($text.ToString() -replace "`r?`n", "`r`n"), [Text.UTF8Encoding]::new($false))
    Write-Host "Lizenzen: Go und $(@($modules | Sort-Object Path, Version -Unique).Count) Module"
} finally {
    foreach ($k in $saved.Keys) { if ($null -eq $saved[$k]) { Remove-Item "Env:$k" -ErrorAction SilentlyContinue } else { Set-Item "Env:$k" $saved[$k] } }
}
