# Test-Icon.ps1 - Symbol der Oberflaeche: in der EXE (Explorer, Startmenue, angeheftet) und am Fenster (Taskleiste,
# Alt+Tab). Fehlt eines davon, zeigt Windows dort sein Standardsymbol. Startet die Oberflaeche; nur CI.
param([Parameter(Mandatory)] [string] $BinDir, [string[]] $FilesOnly = @())
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'Nur in GitHub Actions.' }
Add-Type -Namespace Wgas -Name Icon -MemberDefinition @'
[DllImport("shell32.dll", CharSet = CharSet.Unicode)]
public static extern uint ExtractIconExW(string file, int index, IntPtr large, IntPtr small, uint count);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindowW(string cls, IntPtr title);
[DllImport("user32.dll")] public static extern IntPtr SendMessageW(IntPtr h, uint m, IntPtr w, IntPtr l);
[DllImport("user32.dll")] public static extern IntPtr GetClassLongPtrW(IntPtr h, int index);
'@

foreach ($dir in @($BinDir) + $FilesOnly) {   # FilesOnly: andere Architektur, hier nicht startbar
    $exe = (Resolve-Path "$dir/wgas-gui.exe").Path
    if ([Wgas.Icon]::ExtractIconExW($exe, -1, [IntPtr]::Zero, [IntPtr]::Zero, 0) -eq 0) { throw "$exe enthaelt kein Symbol" }
}

# Hinweis zum Datenschutz (erster Start) waere ein eigenes Fenster davor
New-Item 'HKCU:\Software\WgAutoSwitch' -Force | Out-Null
New-ItemProperty 'HKCU:\Software\WgAutoSwitch' -Name PrivacyNoticeShown -Value 1 -PropertyType DWord -Force | Out-Null
$p = Start-Process (Resolve-Path "$BinDir/wgas-gui.exe").Path -PassThru
try {
    $h = [IntPtr]::Zero
    for ($i = 0; $i -lt 100 -and $h -eq [IntPtr]::Zero; $i++) {
        Start-Sleep -Milliseconds 200
        $h = [Wgas.Icon]::FindWindowW('WgAutoSwitchGui', [IntPtr]::Zero)
    }
    if ($h -eq [IntPtr]::Zero) { throw 'kein Hauptfenster' }
    # Wie die Taskleiste: grosses Symbol des Fensters (WM_GETICON, ICON_BIG), sonst das der Klasse (GCLP_HICON)
    $icon = [Wgas.Icon]::SendMessageW($h, 0x7F, [IntPtr] 1, [IntPtr]::Zero)
    if ($icon -eq [IntPtr]::Zero) { $icon = [Wgas.Icon]::GetClassLongPtrW($h, -14) }
    if ($icon -eq [IntPtr]::Zero) { throw 'Fenster ohne grosses Symbol: die Taskleiste zeigt das Standardsymbol von Windows' }
} finally { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
Write-Host 'OK: Symbol in der EXE und am Fenster'
