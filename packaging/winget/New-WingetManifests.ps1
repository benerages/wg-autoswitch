# Erzeugt die winget-Manifeste (Version, Beschreibung, Installer) fuer ein Release.
#
#   pwsh packaging/winget/New-WingetManifests.ps1 -Version 1.7.0 -DistDir dist -OutDir winget
#
# Liest SHA-256 und ProductCode direkt aus den MSI-Paketen in -DistDir (nur unter Windows, ueber die
# COM-Schnittstelle des Windows Installers). Ergebnis: <OutDir>/manifests/b/benerages/WgAutoSwitch/<Version>/,
# also genau der Pfad, unter dem die Dateien in microsoft/winget-pkgs liegen.
param(
    [Parameter(Mandatory)] [string] $Version,
    [Parameter(Mandatory)] [string] $DistDir,
    [Parameter(Mandatory)] [string] $OutDir,
    [string] $ReleaseDate = (Get-Date -Format 'yyyy-MM-dd')
)
$ErrorActionPreference = 'Stop'
$id = 'benerages.WgAutoSwitch'
$repo = 'https://github.com/benerages/wg-autoswitch'
$upgradeCode = '{FEBE0393-7E5F-42F5-8D1D-844FC6AE184D}'   # packaging/msi/WgAutoSwitch.wxs
$schema = '1.12.0'

function Get-MsiProperty([string] $Path, [string] $Name) {
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $db = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, @((Resolve-Path $Path).Path, 0))
    $view = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @("SELECT Value FROM Property WHERE Property = '$Name'"))
    $view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null) | Out-Null
    $rec = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
    $value = $rec.GetType().InvokeMember('StringData', 'GetProperty', $null, $rec, 1)
    $view.GetType().InvokeMember('Close', 'InvokeMethod', $null, $view, $null) | Out-Null
    [System.Runtime.InteropServices.Marshal]::ReleaseComObject($view) | Out-Null
    [System.Runtime.InteropServices.Marshal]::ReleaseComObject($db) | Out-Null
    return $value
}

$dir = Join-Path $OutDir "manifests/b/benerages/WgAutoSwitch/$Version"
New-Item -ItemType Directory -Force $dir | Out-Null

$installers = foreach ($arch in 'x64', 'arm64') {
    $file = "wg-autoswitch-$Version-windows-$arch.msi"
    $path = Join-Path $DistDir $file
    if (-not (Test-Path $path)) { throw "$path fehlt" }
    $sha = (Get-FileHash $path -Algorithm SHA256).Hash.ToUpper()
    $productCode = Get-MsiProperty $path 'ProductCode'
    $msiVersion = Get-MsiProperty $path 'ProductVersion'
    if ($msiVersion -ne $Version) { throw "$file hat ProductVersion $msiVersion statt $Version" }
@"
- Architecture: $arch
  InstallerUrl: $repo/releases/download/v$Version/$file
  InstallerSha256: $sha
  ProductCode: '$productCode'
  AppsAndFeaturesEntries:
  - UpgradeCode: '$upgradeCode'
"@
}

$utf8 = New-Object System.Text.UTF8Encoding $false
[IO.File]::WriteAllText((Join-Path $dir "$id.yaml"), @"
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.version.$schema.schema.json

PackageIdentifier: $id
PackageVersion: $Version
DefaultLocale: en-US
ManifestType: version
ManifestVersion: $schema
"@ + "`n", $utf8)

[IO.File]::WriteAllText((Join-Path $dir "$id.installer.yaml"), @"
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.installer.$schema.schema.json

PackageIdentifier: $id
PackageVersion: $Version
MinimumOSVersion: 10.0.22000.0
InstallerType: wix
Scope: machine
InstallModes:
- interactive
- silent
- silentWithProgress
UpgradeBehavior: install
Dependencies:
  PackageDependencies:
  - PackageIdentifier: WireGuard.WireGuard
ReleaseDate: $ReleaseDate
Installers:
$($installers -join "`n")
ManifestType: installer
ManifestVersion: $schema
"@ + "`n", $utf8)

[IO.File]::WriteAllText((Join-Path $dir "$id.locale.en-US.yaml"), @"
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.defaultLocale.$schema.schema.json

PackageIdentifier: $id
PackageVersion: $Version
PackageLocale: en-US
Publisher: benerages
PublisherUrl: https://github.com/benerages
PublisherSupportUrl: $repo/issues
PrivacyUrl: $repo/blob/master/PRIVACY.md
PackageName: WG-AutoSwitch
PackageUrl: $repo
License: MIT
LicenseUrl: $repo/blob/master/LICENSE.txt
Copyright: Copyright (c) 2026 benerages
ShortDescription: Turns WireGuard tunnels on or off automatically depending on the network you are connected to.
Description: |-
  WG-AutoSwitch runs as a small Windows service next to the official WireGuard for Windows client.
  It switches your tunnels off on trusted networks (for example at home) and on everywhere else,
  with a tray app for rules, tunnels and a captive-portal sign-in mode for hotel and train Wi-Fi.
  WireGuard is a registered trademark of Jason A. Donenfeld; this project is not affiliated with it.
Moniker: wg-autoswitch
Tags:
- autoswitch
- network
- tray
- tunnel
- vpn
- wireguard
ReleaseNotesUrl: $repo/releases/tag/v$Version
ManifestType: defaultLocale
ManifestVersion: $schema
"@ + "`n", $utf8)

Get-ChildItem $dir | ForEach-Object { "== $($_.Name)"; Get-Content $_.FullName }
