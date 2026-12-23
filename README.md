<p align="center">
  <img src="docs/images/logo.svg" alt="WG-AutoSwitch logo" width="72" height="80" />
</p>

<h1 align="center">WG-AutoSwitch</h1>

<p align="center">
  <strong>Automatic WireGuard tunnel switching for Windows 11.</strong><br />
  Tunnel off on networks you trust, on everywhere else, with no clicks.
</p>

<p align="center">
  <a href="https://github.com/benerages/wg-autoswitch/releases/latest">
    <img src="https://img.shields.io/github/v/release/benerages/wg-autoswitch?style=for-the-badge&label=Download&labelColor=221f1d&color=4a90d9" alt="Download the latest release" />
  </a>
  <a href="https://github.com/benerages/wg-autoswitch/releases">
    <img src="https://img.shields.io/github/downloads/benerages/wg-autoswitch/total?style=for-the-badge&label=Downloads&labelColor=221f1d&color=5ec8a4&logo=github&logoColor=ffffff" alt="Total downloads" />
  </a>
  <a href="https://buymeacoffee.com/benerages">
    <img src="https://img.shields.io/badge/Buy%20Me%20a%20Coffee-ffdc00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=141212" alt="Buy Me a Coffee" />
  </a>
</p>

<p align="center">
  <a href="#download-and-install">Install</a> ·
  <a href="#features">Features</a> ·
  <a href="#decision-rules">Decision rules</a> ·
  <a href="#security">Security</a> ·
  <a href="#documentation">Documentation</a>
</p>

<p align="center">
  <img src="docs/images/hero.png" width="860" alt="WG-AutoSwitch: the rules page of the window and the tray flyout showing a protected connection" />
</p>

---

WG-AutoSwitch switches [WireGuard](https://www.wireguard.com/) tunnels on Windows, with WireGuard built in. It watches which network you are connected to and switches your tunnel by itself: no tunnel at home, tunnel on in the hotel, on the train, on a phone hotspot or at the office.

Windows 11 on **ARM64** (Snapdragon, Surface) and **x64** · installer about 3 MB · English and German · MIT license

- **Rules instead of clicks.** An ordered list of networks decides: trusted networks get no tunnel, everything else gets your default tunnel. *Save as trusted* creates a rule from the current network in one click.
- **Not fooled by a Wi-Fi name.** A network counts as trusted only by its gateway MAC plus a second property; a Wi-Fi name alone can be spoofed by anyone. Trusted networks are recognised, not authenticated, so someone who copies all of these can still turn the tunnel off ([details](docs/security.md)).
- **Leak protection while switching.** On a network that needs a tunnel, everything but the tunnel and basic network setup (DHCP, DNS) is blocked until the tunnel is up. By default the block is lifted after 30 seconds with a warning, and traffic is then unprotected; *Strict* mode has no time limit.
- **Tunnels that stay alive.** A tunnel that stops answering is restarted, and a fallback tunnel can take over.
- **Quiet on the battery.** The service sleeps until Windows reports a network change. No polling while idle, no telemetry, no listening ports.
- **Least privilege.** The service runs as a virtual account that may only start, stop and query the tunnel services. The tray app runs without admin rights.

## Download and install

WireGuard is included; you do not need the WireGuard app. If you use it, keep it: WG-AutoSwitch also switches tunnels you added there.

**With winget:**

```powershell
winget install benerages.WgAutoSwitch
```

> The winget package is waiting for review by Microsoft. Until it is listed, use the installer below.

**With the installer**

1. Download the installer for your device from the [latest release](https://github.com/benerages/wg-autoswitch/releases/latest):
   - `wg-autoswitch-<version>-windows-arm64.msi` for Surface and other Snapdragon devices
   - `wg-autoswitch-<version>-windows-x64.msi` for Intel and AMD devices
2. Run it. The installer is not code-signed, so Windows SmartScreen shows *Windows protected your PC*: click **More info › Run anyway** (see [Release signing](#release-signing)).

**First steps**

1. Open the window (tray flyout › *Manage rules and tunnels*), page **Tunnels**: choose **Import** › **From file …** (a `.conf` file, e.g. from the OPNsense *Peer generator*) or **Import** › **From clipboard**.
2. At home: tray flyout › **Save as trusted** (or page **Rules** › **From current network**), then **Apply**.

That is all. From now on the tunnel follows the network.

Updating, uninstalling, the ZIP package without installer and Smart App Control are covered in [Installing, updating and uninstalling](docs/installation.md).

## Screenshots

The names of networks and tunnels, the DNS suffix and the gateway MAC in the screenshots are examples. The app also has a light design; it follows Windows or can be fixed in the tray menu under *Appearance*.

**Rules** – checked from top to bottom, the first match wins. *All other networks* sets the default tunnel for unknown networks.

<img src="docs/images/window-rules.png" alt="Rules page: default tunnel for all other networks, rule list with the rule that matches now, form with network type, gateway MAC and DNS suffix" />

**Tunnels** – all tunnels with their status and what they are used for. Import a `.conf` file or paste one from the clipboard.

<img src="docs/images/window-tunnels.png" alt="Tunnels page: three tunnels with the rules that use them, buttons to export them as a ZIP file and to import from a file or the clipboard" />

**Behaviour** – captive portals, the wait time after a network change, tunnel monitoring with a fallback tunnel, leak protection, and backup and restore.

<img src="docs/images/window-behaviour.png" alt="Behaviour page: options for captive portals, wait time, tunnel monitoring, fallback tunnel and leak protection, and the backup buttons" />

**Log** – what the service did and why, grouped by day; filter by tunnel changes or by errors and warnings.

<img src="docs/images/window-log.png" alt="Log page: entries grouped by day with filters for tunnel changes and errors" />

**Tray flyout** – left-click the tray icon: one status card that says why the tunnel is on or off, with exactly one button that helps in that situation (sign in to a portal, choose a Wi-Fi network, import a tunnel, start the service, try again …), then the current network, your tunnels and pause.

<p>
  <img src="docs/images/flyout-trusted.png" width="300" alt="Tray flyout on a trusted network: no tunnel needed, with the button Connect anyway" />
  &nbsp;&nbsp;
  <img src="docs/images/flyout-protected.png" width="300" alt="Tray flyout on another network: protected by a tunnel, with traffic counters and the button Disconnect" />
</p>

## Features

**Automatic switching**
- Ordered rule list (first match wins) and a default tunnel for every unknown network
- Rules match on network type, Wi-Fi name (SSID), access point (BSSID), gateway MAC and DNS suffix
- A wait time after network changes (2.5 s by default), so roaming or docking does not toggle the tunnel
- Switching by hand holds until the next real network change; pause the automation for 15 minutes, 1 hour or 8 hours
- Fail-safe: if the state is unclear or the configuration is invalid, the default tunnel goes on

**Protection**
- **Leak protection:** on networks that need a tunnel, everything is blocked until the tunnel is up, except the tunnel itself and what the network needs to work (DHCP, DNS to the network's DNS servers or, while the network has not announced one, to any address, IPv6 neighbour discovery). The default mode lifts the block after at most 30 seconds and warns that traffic is unprotected; *Strict* mode keeps it with no time limit
- **Dead tunnel detection:** a tunnel that sends but receives nothing for 30 seconds is restarted; after two restarts an optional fallback tunnel takes over
- **Portal sign-in** for hotel and train Wi-Fi: for at most 5 minutes only the browser gets onto the network, in a private window, then the tunnel comes back by itself

**Tunnels**
- Import from a file or the clipboard, built-in editor that never shows your keys
- Private keys are stored DPAPI-encrypted, the same way WireGuard for Windows stores its own
- **Backup and restore** of rules, settings and tunnels in one password-protected file (AES-256-GCM), for a new PC or a fresh Windows

**Tray and window**
- Tray flyout that says in one sentence why the tunnel is on or off, or what went wrong and when the next attempt follows, with the one button that helps
- Window laid out like Windows 11 Settings: *Tunnels*, *Rules*, *Behaviour* and *Log* (grouped by day, with filters)
- Light and dark design, English and German, both following Windows or set by hand
- Notifications when the tunnel changes, with the reason (can be turned off)

**Updates**
- Daily update check and **Install update …** in the tray menu; only packages with a valid release signature are installed
- Also through `winget upgrade`

Every feature with its exact limits and timings: [Features in detail](docs/features.md).

Intentionally not included: AmneziaWG and proxy mode, which would need a separate WireGuard implementation.

## Decision rules

| Situation | Result |
|---|---|
| Network matches a rule with *no tunnel* | no tunnel |
| Network matches a rule with tunnel X | tunnel X |
| Unknown network, phone hotspot, mobile broadband | default tunnel |
| No network | no tunnel (saves battery), unless *keep tunnel on without network* is set |
| Ethernet and Wi-Fi at the same time | no tunnel only if **all** networks say *no tunnel*; on conflicting rules, default tunnel |
| State unclear, configuration invalid or file permissions unsafe | fail-safe: default tunnel on |
| Captive portal (hotel, train) | tunnel stays on and the tray app suggests *Sign in to portal*. With the option *Wait for captive portal*: tunnel off for all programs until Windows reports internet access, for at most 5 minutes |
| Tunnel fails to start | retries after 30 s, 2 min and 10 min |
| Tunnel running but dead | restart, up to two times; then the fallback tunnel |

A **trusted network** (no tunnel) needs the gateway MAC **plus** a DNS suffix, SSID or BSSID. The complete table, including leak protection, is in [Features in detail](docs/features.md#decision-rules).

## Security

- The service runs as the virtual account `NT SERVICE\WgAutoSwitch` with only two privileges (`SeChangeNotifyPrivilege` and `SeCreateGlobalPrivilege`). On the WireGuard tunnel services it may only start, stop and query status.
- The tray app runs without admin rights. Rules, tunnels and keys can only be changed by Administrators, after a UAC prompt.
- Tunnel keys are stored DPAPI-encrypted in a folder only SYSTEM and Administrators can read.
- No listening ports and no telemetry. The only network access is the daily update check ([PRIVACY.md](PRIVACY.md)) and a connectivity check during portal sign-in.
- The firewall rules for leak protection and portal sign-in belong to the service's session: if the service stops or crashes, they disappear at once.

The full description, including the backup format and the leak protection rule set: [Security](docs/security.md).

### Release signing

The programs and installers are **not** Authenticode-signed, which is why SmartScreen warns when you run a downloaded installer and why Smart App Control blocks it. Updates are protected by the project's own signature: every release carries a signed checksum list, and the in-app update installs a package only if that signature is valid. See [Security › Release signing](docs/security.md#release-signing) and [CODE_SIGNING.md](CODE_SIGNING.md).

## Known limitations

- **SSID/BSSID on Windows 11 24H2+** may only be readable with location services enabled. Without them a Wi-Fi network is treated as unknown (fail-safe): rules based on gateway MAC plus DNS suffix keep working, rules that need the SSID or BSSID do not apply. The app shows a hint with a button to the location settings.
- **Handshake time** is not shown: WireGuard exposes it to Administrators only. The window shows the adapter's traffic counters instead.
- On PCs with **Smart App Control** switched on, Windows blocks programs that are not code-signed, and WG-AutoSwitch cannot run there.

## Documentation

| Page | Content |
|---|---|
| [Installing, updating and uninstalling](docs/installation.md) | installer, ZIP package, updates, uninstall, the WireGuard app |
| [Features in detail](docs/features.md) | every feature with limits and timings, decision rules, energy use |
| [Captive portals](docs/captive-portals.md) | what portal sign-in allows and blocks, and its limits |
| [Command line](docs/command-line.md) | all `wgas` commands, configuration file, event log |
| [Security](docs/security.md) | service account, pipe, key storage, backup format, leak protection, release signing |
| [Building from source](docs/building.md) | build, tests, continuous integration, releases, source layout |
| [PRIVACY.md](PRIVACY.md) | what the update check sends |
| [CODE_SIGNING.md](CODE_SIGNING.md) | how releases are signed and how to verify them |

## Build from source

Rust (service, command line, decision logic and parsers) and C++20 (tray app), Win32 only, no frameworks and no other dependencies. With the Visual Studio Build Tools and [Rust](https://rustup.rs) installed:

```bat
build.cmd test      & rem unit tests
build.cmd           & rem ARM64 build -> build\arm64\
build.cmd x64       & rem x64 build   -> build\x64\
```

Requirements, sanitizer builds, CI and the release process: [Building from source](docs/building.md).

## Credits

- Inspired by [WG Tunnel](https://github.com/wgtunnel/desktop), also for the colour palette.
- **Written with Claude.** The code, build script and documentation were created together with [Claude](https://claude.ai) (Anthropic), then built and tested on a real Surface (ARM64).

## License and trademarks

MIT License, see [LICENSE.txt](LICENSE.txt).

The packages contain unmodified WireGuard components: `tunnel.dll`, built from the official [wireguard-windows](https://git.zx2c4.com/wireguard-windows/) source, and the official `wireguard.dll`. Their licenses are in `LICENSES-WireGuard.txt` in the program folder.

WireGuard is a registered trademark of Jason A. Donenfeld. WG-AutoSwitch is not affiliated with the WireGuard project.
