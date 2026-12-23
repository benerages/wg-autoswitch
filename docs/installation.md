# Installing, updating and uninstalling

WireGuard is included; you do not need the [WireGuard app](https://www.wireguard.com/install/). See [WG-AutoSwitch and the WireGuard app](#wg-autoswitch-and-the-wireguard-app) if you use it.

## Install

**With winget:**

```powershell
winget install benerages.WgAutoSwitch
```

> The winget package is waiting for review by Microsoft. Until it is listed, use the installer below.

**With the installer**

1. Download the installer for your device from the [latest release](https://github.com/benerages/wg-autoswitch/releases/latest):
   - `wg-autoswitch-<version>-windows-arm64.msi` for Surface and other Snapdragon devices
   - `wg-autoswitch-<version>-windows-x64.msi` for Intel and AMD devices
2. Run it. The installer is not code-signed, so Windows SmartScreen shows *Windows protected your PC*: click **More info › Run anyway** (see [Release signing](security.md#release-signing)). Setup asks once for administrator rights, installs to `%ProgramFiles%\WgAutoSwitch\`, sets up the service (it starts with Windows, before sign-in), adds *WG-AutoSwitch* to the Start menu and starts the tray app.

**Then**

1. In the window (tray flyout › *Manage rules and tunnels*), page **Tunnels**: choose **Import** › **From file …** (a `.conf` file, e.g. from the OPNsense *Peer generator*) or **Import** › **From clipboard**.
2. At home: tray flyout › **Save as trusted** (or page **Rules** › **From current network**), then **Apply**.

**Without installer (ZIP):** the `…-windows-<arch>.zip` packages contain the same programs. Unzip, start `wgas-gui.exe` and click **Install service …**; this copies all programs to `%ProgramFiles%\WgAutoSwitch\`. Each package contains `INSTALLATION.txt` with all steps in English and German.

**Smart App Control:** on PCs where Smart App Control is switched on (Windows 11, *Windows Security › App & browser control*), Windows blocks programs that are not code-signed, and WG-AutoSwitch cannot run there.

## Update

- Tray menu › **Install update …**: downloads the installer for your device, checks its signature and checksum (see [Release signing](security.md#release-signing)) and installs it after one UAC prompt. While it installs, the tray icon says so; afterwards the tray app restarts by itself and a notification shows the new version. If the update stops partway, it tries to put the old version back and start the service again. If the installer itself takes unusually long, the update says so and leaves it running; wait for it to finish before checking. From the moment the package is copied into the protected folder, every step with its error code is written to `%ProgramData%\WgAutoSwitch\update.log` (an administrator PowerShell can read it); the installer's own log is `update-msi.log` in the same folder. Failures before that point (for example a package for the wrong device) only appear in the error message, so check that the log's first line has the time of your attempt. If any line in the log contains "fehlgeschlagen" (failed, in any case), or the tray shows the service as stopped afterwards, install the current version by hand with the installer; it keeps tunnels and rules.
- Or `winget upgrade benerages.WgAutoSwitch`, or run the new installer.

Configuration, rules and tunnels in `%ProgramData%\WgAutoSwitch` are kept. A running tunnel keeps running during an update; only if the update contains a new version of WireGuard does the tunnel restart once, which takes a few seconds.

**Coming from 2.0.x or older:** these versions used the WireGuard app. The update moves the tunnels that WG-AutoSwitch created to its own services; a running tunnel is interrupted for a few seconds, and traffic past it stays blocked meanwhile (unless leak protection is off). If a tunnel cannot be moved, it keeps working through the WireGuard app and the next update tries again. Windows may ask once whether the tunnel's network is public or private, because the tunnel has a new network adapter. Afterwards you can uninstall the WireGuard app if you do not need it for anything else.

**Coming from 1.6.x or older:** these versions only accept updates signed by the SignPath Foundation, which never happened, so their *Install update …* cannot install 1.7.0 or newer. Install the current version once by hand with the installer (or winget); it takes over the existing installation, including tunnels and rules. Later updates then work from the tray menu.

## Uninstall

*Settings › Apps › Installed apps › WG-AutoSwitch › Uninstall* (or `winget uninstall benerages.WgAutoSwitch`). This removes the services (including the tunnels' own), the programs and WireGuard's driver, and keeps your tunnels and rules in `%ProgramData%\WgAutoSwitch`. To delete those as well, run this first in an elevated PowerShell, then uninstall:

```powershell
& "$env:ProgramFiles\WgAutoSwitch\wgas.exe" uninstall /purge /nofiles
```

Installed from the ZIP without the installer: `& "$env:ProgramFiles\WgAutoSwitch\wgas.exe" uninstall` (add `/purge` to delete tunnels and rules). After reinstalling, stored tunnels are set up again automatically. If the WireGuard app is installed, it and the driver stay.

The uninstaller also removes the *Start with Windows* entry of the tray app, but only for the user who runs the uninstall (each user's entry is stored in their own profile). Other users who had turned it on keep an entry that points to the deleted program; Windows then shows it as an unknown app in *Settings › Apps › Startup* and starts nothing. They can turn it off there (or in Task Manager › Startup apps).

## WG-AutoSwitch and the WireGuard app

Both can be installed side by side.

- Tunnels you add in WG-AutoSwitch belong to WG-AutoSwitch. They do not appear in the WireGuard app and keep working when it is uninstalled.
- Tunnels you add in the WireGuard app stay there. WG-AutoSwitch shows them, can use them in rules and switches them, but never changes or removes them.
- At most one tunnel runs at a time, whichever of the two it belongs to. If both have a tunnel with the same name, WG-AutoSwitch uses its own; `wgas status` points this out.
- WireGuard inside WG-AutoSwitch is updated by updates of WG-AutoSwitch, not by the WireGuard app.

---

[← Back to the README](../README.md)
