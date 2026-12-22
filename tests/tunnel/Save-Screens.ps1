# Save-Screens.ps1 - Bildschirmfotos aller Seiten der Oberflaeche zur Sichtpruefung (nur CI, Artefakt "screens"). Kein
# Test: Scheitert etwas, gibt es nur eine Warnung.
param([Parameter(Mandatory)] [string] $Gui, [Parameter(Mandatory)] [string] $OutDir)
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'Nur in GitHub Actions.' }
try {
    $ErrorActionPreference = 'Stop'
    New-Item -ItemType Directory -Force $OutDir | Out-Null
    Add-Type -AssemblyName System.Drawing.Common -ErrorAction SilentlyContinue
    Add-Type -Namespace Wgas -Name Win -MemberDefinition @'
public struct Rect { public int L, T, R, B; }
[DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out Rect r);
[DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint flags);
[DllImport("user32.dll")] public static extern IntPtr SendMessageW(IntPtr h, uint m, IntPtr w, IntPtr l);
'@
    # Hinweis zum Datenschutz (erster Start) waere ein eigenes Fenster davor
    New-Item 'HKCU:\Software\WgAutoSwitch' -Force | Out-Null
    New-ItemProperty 'HKCU:\Software\WgAutoSwitch' -Name PrivacyNoticeShown -Value 1 -PropertyType DWord -Force | Out-Null
    $p = Start-Process $Gui -PassThru
    Start-Sleep 5
    $p.Refresh()
    $h = $p.MainWindowHandle
    if ($h -eq [IntPtr]::Zero) { throw 'kein Hauptfenster' }
    $i = 0
    foreach ($page in 'tunnel', 'regeln', 'verhalten', 'protokoll') {
        $null = [Wgas.Win]::SendMessageW($h, 0x111, [IntPtr](500 + $i), [IntPtr]::Zero)   # WM_COMMAND, IDC_NAV_TUN + i
        Start-Sleep 2
        $r = New-Object Wgas.Win+Rect
        $null = [Wgas.Win]::GetWindowRect($h, [ref] $r)
        $bmp = [Drawing.Bitmap]::new($r.R - $r.L, $r.B - $r.T)
        $g = [Drawing.Graphics]::FromImage($bmp)
        $dc = $g.GetHdc()
        $null = [Wgas.Win]::PrintWindow($h, $dc, 2)
        $g.ReleaseHdc($dc)
        $bmp.Save("$OutDir\$i-$page.png")
        $g.Dispose(); $bmp.Dispose()
        $i++
    }
} catch { Write-Host "WARNUNG: keine Bildschirmfotos: $_" }
finally { if ($p) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }
