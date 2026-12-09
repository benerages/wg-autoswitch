<h1 align="center">WG-AutoSwitch</h1>

<p align="center">
  <strong>Automatic WireGuard tunnel switching for Windows 11.</strong><br />
  Tunnel off in trusted networks, on everywhere else, with no clicks.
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

---

A small native companion for **WireGuard for Windows** that turns your tunnel on and off automatically depending on the network you are connected to. Built for Windows 11 on ARM64 (Snapdragon, Surface), and runs just as well on x64. Inspired by [WG Tunnel](https://github.com/wgtunnel/desktop).

Typical use: at home (trusted network) no tunnel; anywhere else (hotel, train, phone hotspot, office) the tunnel comes up by itself.

> **Written with Claude.** The code, build script and documentation were created together with [Claude](https://claude.ai) (Anthropic), then built and tested on a real Surface (ARM64).

| File | Role |
|---|---|
| `wgas.exe` | Windows service (virtual account, event-driven) and command line |
| `wgas-gui.exe` | Tray icon and window; runs without admin rights and asks via UAC only for keys and rules |
| WireGuard for Windows | The official installation (ARM64 MSI) provides the driver and the tunnel services |

The user interface, command line and event log messages are available in **English and German**. The language follows Windows (German Windows → German, everything else → English) and can be changed in the tray menu under *Language*. The service writes its event log in the system language.

## Screenshots

Names of networks and tunnels, the DNS suffix and the gateway MAC are blurred.

**Tray flyout** – left-click the tray icon. One status card with exactly one main action, the current network, your tunnels (click to connect or disconnect), pause, and the way into the full window. Light and dark follow Windows or can be fixed in the tray menu under *Appearance*.

| Light | Dark |
|---|---|
| <img src="docs/images/flyout-light.png" width="300" alt="Tray flyout, light: protected, current Wi-Fi with matching rule, three tunnels, pause buttons"> | <img src="docs/images/flyout-dark.png" width="300" alt="Tray flyout, dark: same content in the dark design"> |

**Rules** – checked from top to bottom, the first match wins. Edit a rule directly in the form; every input is checked immediately, and *Apply* hands the configuration to the service after one UAC prompt; the bar with *Discard* / *Apply* only appears when there are changes. *All other networks* sets the default tunnel for unknown networks.

<img src="docs/images/window-rules-light.png" alt="Rules page, light: default tunnel for all other networks, rule list with the rule that matches now, form with network type, gateway MAC and DNS suffix">

<img src="docs/images/window-rules-dark.png" alt="Rules page, dark">

**Tunnels** – all tunnels with status, traffic and what they are used for (default tunnel, rules). Import a `.conf` file or paste from the clipboard; keys are stored DPAPI-encrypted in the protected service folder.

<img src="docs/images/window-tunnels-light.png" alt="Tunnels page, light: one tunnel connected, two disconnected, buttons to connect, disconnect, import and edit">

<img src="docs/images/window-tunnels-dark.png" alt="Tunnels page, dark">

## Download and install

You need [WireGuard for Windows](https://www.wireguard.com/install/). Do **not** add tunnels in the WireGuard app itself; WG-AutoSwitch manages them.

**With winget** (installs WireGuard for Windows as well if it is missing):

```powershell
winget install benerages.WgAutoSwitch
```

> The winget package is waiting for review by Microsoft. Until it is listed, use the installer below.

**With the installer**

1. Install [WireGuard for Windows](https://www.wireguard.com/install/) (the ARM64 MSI on ARM devices).
2. Download the installer for your device from the [latest release](https://github.com/benerages/wg-autoswitch/releases/latest):
   - `wg-autoswitch-<version>-windows-arm64.msi` for Surface and other Snapdragon devices
   - `wg-autoswitch-<version>-windows-x64.msi` for Intel and AMD devices
3. Run it. The installer is not code-signed, so Windows SmartScreen shows *Windows protected your PC*: click **More info › Run anyway** (see [Release signing](#release-signing)). Setup asks once for administrator rights, installs to `%ProgramFiles%\WgAutoSwitch\`, sets up the service (it starts with Windows, before sign-in), adds *WG-AutoSwitch* to the Start menu and starts the tray app.

**Then**

1. In the window (tray flyout › *Manage rules and tunnels*), page **Tunnels**: choose **Import** (a `.conf` file, e.g. from the OPNsense *Peer generator*) or **From clipboard**.
2. At home: tray flyout › **Save as trusted** (or page **Rules** › **From current network**), then **Apply**.

**Without installer (ZIP):** the `…-windows-<arch>.zip` packages contain the same programs. Unzip, start `wgas-gui.exe` and click **Install service …**; this copies both programs to `%ProgramFiles%\WgAutoSwitch\`. Each package contains `INSTALLATION.txt` with all steps in English and German.

**Smart App Control:** on PCs where Smart App Control is switched on (Windows 11, *Windows Security › App & browser control*), Windows blocks programs that are not code-signed, and WG-AutoSwitch cannot run there.

### Update

- Tray menu › **Install update …**: downloads the installer for your device, checks its signature and checksum (see [Release signing](#release-signing)) and installs it after one UAC prompt. While it installs, the tray icon says so; afterwards the tray app restarts by itself and a notification shows the new version.
- Or `winget upgrade benerages.WgAutoSwitch`, or run the new installer.

Configuration, rules and tunnels in `%ProgramData%\WgAutoSwitch` are kept.

**Coming from 1.6.x or older:** these versions only accept updates signed by the SignPath Foundation, which never happened, so their *Install update …* cannot install 1.7.0 or newer. Install the current version once by hand with the installer (or winget); it takes over the existing installation, including tunnels and rules. Later updates then work from the tray menu.

### Uninstall

*Settings › Apps › Installed apps › WG-AutoSwitch › Uninstall* (or `winget uninstall benerages.WgAutoSwitch`). This removes the service and the programs and keeps your tunnels and rules in `%ProgramData%\WgAutoSwitch`. To delete those as well, run this first in an elevated PowerShell, then uninstall:

```powershell
& "$env:ProgramFiles\WgAutoSwitch\wgas.exe" uninstall /purge /nofiles
```

Installed from the ZIP without the installer: `& "$env:ProgramFiles\WgAutoSwitch\wgas.exe" uninstall` (add `/purge` to delete tunnels and rules). WireGuard for Windows itself stays installed either way.

### Reinstalling WireGuard

Uninstalling WireGuard removes its tunnel services. Your keys and rules are kept in `%ProgramData%\WgAutoSwitch` (tunnels as DPAPI-encrypted `<name>.conf.dpapi`). After reinstalling WireGuard, restore all tunnels from an elevated PowerShell:

```powershell
$wgas = "$env:ProgramFiles\WgAutoSwitch\wgas.exe"
Get-ChildItem "$env:ProgramData\WgAutoSwitch\tunnels\*.conf.dpapi" | ForEach-Object { & $wgas import $_.FullName }
```

Updating WireGuard needs no action.

## Features

**Tunnels**
- List of all tunnels with status and bytes received/sent
- Connect/disconnect by button, double-click or tray menu
- Import from file (e.g. the OPNsense *Peer generator*) or from the clipboard; built-in editor; remove
- The editor never shows keys: `PrivateKey` and each peer's `PresharedKey` appear as `(hidden)` and are kept when you save. To change a key, replace `(hidden)` with the new one.
- Private keys are stored only in `%ProgramData%\WgAutoSwitch\tunnels` (SYSTEM and Administrators), encrypted with DPAPI in machine scope as `<name>.conf.dpapi`, the same format WireGuard for Windows uses for its own tunnels. Plaintext `.conf` files from version 1.5.2 and older are converted when you update. After a clipboard import the clipboard is cleared, and after a file import the editor offers to securely delete the source file.

**Automatic switching**
- Page *Behaviour* shows the detected properties of the current network: type, SSID, BSSID, gateway MAC, DNS suffix, matching rule and connectivity
- Window laid out like Windows 11 Settings: status tile and navigation on the left, pages *Tunnels*, *Rules*, *Behaviour* and *Log*
- Light or dark design: follows Windows (*Settings › Personalisation › Colours › app mode*) or fixed via tray menu › *Appearance*; switched live; colour palette inspired by WG Tunnel
- Page *Log* lists the service's latest 100 state changes (tunnel on/off and why, captive portal, errors) from the Windows event log, with the full text of the selected entry; read only while the page is open and only when there are new entries
- Rules are edited directly in the window (list + form, no dialog); every input is checked immediately. *From current network* (or *Save as trusted* in the flyout) creates a rule with one click; empty fields mean “any”. Changes take effect with *Apply*; *Discard* reverts them.
- Page *Tunnels*: one row per tunnel with what it is used for and its traffic; click a row for *Connect*/*Disconnect*, *Edit* and *Remove*. A notice bar appears only when something needs attention (service missing, automation paused or switched by hand).
- Ordered rule list (first match wins) and a default tunnel for unknown networks
- **Sign in to portal** (hotel and train Wi-Fi): from the tray flyout, the tray menu or `wgas portal`. For at most 5 minutes the tunnel is off and a Windows Filtering Platform rule set lets only the browser onto the network: your default browser if it is a known browser installed for all users, otherwise Microsoft Edge. It opens the login page in a private window. The mode ends by itself as soon as the internet is reachable, after 5 minutes or when the network changes, or with *End portal sign-in* / `wgas portal stop`; then the tunnel comes back on and the filters are removed (they are also removed automatically if the service stops). See [Captive portals](#captive-portals).
- Options: keep tunnel on without network, wait for captive portal login (off by default; holds the tunnel off for all programs for at most 5 minutes), wait time after a network change (debounce, default 2.5 s, so roaming or docking does not toggle the tunnel)
- Manual switching holds until the next real network change. Roaming between access points of the same Wi-Fi does not count as a change.
- **Dead tunnel detection** (on by default, *Behaviour* › *Monitor tunnel and restart it if it fails*): while the service has a tunnel running, it reads the tunnel adapter's traffic counters every 10 seconds. If nothing has been received for 30 seconds although at least 512 bytes were sent in that time, the tunnel is considered dead and restarted (the first 15 seconds after a start are ignored; an idle tunnel that sends nothing is never dead). If it is still dead after two restarts, the service switches to the optional **fallback tunnel** (`fallback_tunnel`) until the next network change, manual action, pause or portal sign-in; without a fallback, or when the fallback itself fails, it keeps restarting after 1 min, 5 min and then every 15 min. Every step is logged; the tray app shows a notification (restarted, switched to fallback, still dead, responding again). A tunnel you connected by hand is restarted but never replaced by the fallback.
- **Leak protection** (*Behaviour* › *Leak protection*, `leak_protection`): on networks that need a tunnel, a Windows Filtering Platform rule set blocks all traffic except the tunnel itself and the infrastructure it needs (see [Security](#security)). *While switching* (default, recommended): from the first network event until the tunnel is up, so programs cannot reach the open network in the seconds the tunnel needs to start; if the tunnel is still not up after 30 seconds, the block is lifted, logged, and the tray app warns that traffic is unprotected. *Strict*: always on such networks, also while the tunnel runs and when it fails, with no time limit (only the tunnel may carry traffic). *Off*: no block. Pause, *Disconnect* and portal sign-in always lift it; trusted networks are never blocked.
- Pause for 15 minutes, 1 hour or 8 hours
- **Switch notifications** (on by default, tray menu › *Notify when the tunnel changes*): when the automation switches the tunnel, the tray app shows a notification with the reason, e.g. *Tunnel wg-home on – office*, *Tunnel wg-home on – unknown network*, *Tunnel off – home-lan (trusted network)* or *Tunnel off – no network*. Only automatic switches are announced: nothing when you switch by hand, pause or resume, during portal sign-in or the captive-portal wait, when the tray app starts or reconnects to the service, or when the fallback tunnel takes over (that has its own notification). At most one notification every 10 seconds, showing only the final state; a switch that ends up back where it started shows nothing.
- **Location hint**: if a connected Wi-Fi network reports neither name (SSID) nor access point (BSSID) for 10 seconds, page *Behaviour* and the flyout's network card say that Windows location access is probably off and Wi-Fi rules therefore do not apply, with a button that opens *Settings › Privacy & security › Location*.

**Backup and restore**
- Page *Behaviour* › *Backup*: **Back up …** saves rules, settings and all tunnels (with their private keys) to one password-protected `.wgasbackup` file; **Restore …** replaces rules and settings with those from the backup and merges its tunnels: new ones are added, a tunnel with the same name is overwritten, all other tunnels are kept. Also on the command line: `wgas backup` / `wgas restore`.
- Use it to move to a new PC or after reinstalling Windows: the DPAPI-encrypted tunnel files only work on the PC that wrote them, the backup works anywhere.
- The password must have at least 8 characters and is asked twice when backing up. Before restoring, the window asks for confirmation; restore checks the configuration and every tunnel in the backup before it changes anything, and a tunnel whose content is unchanged is not reinstalled (a running tunnel is not interrupted). The previous `config.ini` is kept as `config.ini.bak`. See [Security](#security) for the encryption.

**Updates**
- The tray app checks GitHub once a day for a newer release and shows a notification (can be turned off in the tray menu; see [PRIVACY.md](PRIVACY.md)).
- **Install update …** downloads `SHA256SUMS.txt` and its signature, checks the signature with the release key built into the app, then downloads the installer (MSI) for your architecture (ARM64 or x64) and checks its SHA-256 checksum against the signed list. After one UAC prompt, the elevated `wgas update` copies everything into a folder only administrators can write to, checks signature, checksum and version there again, refuses downgrades and installs the MSI silently. If installing fails, the previous version is restored. Releases without a valid signature are never installed automatically; for those the release page opens instead.
- The version is shown in the window title, under **About WG-AutoSwitch …** in the tray menu, and with `wgas version`.

**Tray**
- Shield icon (own drawing; colours inspired by WG Tunnel): blue with check mark = tunnel up, grey = no tunnel (trusted network), orange = paused/manual/captive portal/portal sign-in, red with cross = service not reachable (lighter shades on a dark taskbar)
- Left click opens a small flyout above the taskbar: status card that says in one sentence why the tunnel is on or off, with exactly one main action (*Switch tunnel off* is only an outline, so the most prominent button never drops protection), current network with *View rule* or *Save as trusted*, tunnels (click to connect or disconnect), pause for 15 min / 1 h / 8 h and *Manage rules and tunnels* for the full window. It closes when it loses focus or on Esc and is fully keyboard accessible.
- Right-click menu: pick a tunnel, disconnect, resume or pause automation, language, appearance (automatic/light/dark), switch notifications, updates, about, open, start at sign-in, exit
- Starts at sign-in by default (can be turned off in the tray menu)

Intentionally not included: AmneziaWG and proxy mode, which would need a separate WireGuard implementation. A network cannot be trusted by type or Wi-Fi name alone (see *Decision rules*).

## Decision rules

| Situation | Result |
|---|---|
| Network matches a rule with *no tunnel* | no tunnel |
| Network matches a rule with tunnel X | tunnel X |
| Unknown network, phone hotspot, mobile broadband | default tunnel |
| No network | no tunnel (saves battery), unless *keep tunnel on without network* is set |
| Ethernet and Wi-Fi at the same time | no tunnel only if **all** networks say *no tunnel*; on conflicting rules, default tunnel |
| State unclear, configuration invalid or file permissions unsafe | fail-safe: default tunnel on |
| Captive portal (hotel, train) | tunnel stays on and the tray app suggests *Sign in to portal* (only the browser gets network access, at most 5 minutes). Optional *Wait for captive portal*: tunnel off for all programs until Windows reports internet access, for at most 5 minutes |
| Tunnel fails to start | one event log entry, retries after 30 s, 2 min and 10 min |
| Tunnel running but dead (nothing received for 30 s while data is sent) | restart, up to two times; then the fallback tunnel until the next network change, or without one further restarts after 1 min, 5 min, then every 15 min |
| Network needs a tunnel that is not running yet (leak protection *While switching*) | everything except the tunnel and its infrastructure is blocked from the first network event until the tunnel is up, at most 30 s; then the block is lifted with a warning (not again on that network until it changes or the tunnel came up) |
| Network needs a tunnel (leak protection *Strict*) | only the tunnel may carry traffic, as long as the network needs a tunnel, also when the tunnel fails; no time limit |
| Paused, disconnected by hand, portal sign-in, trusted network or no network | no leak protection block |

A **trusted network** (no tunnel) needs the gateway MAC **plus** a DNS suffix, SSID or BSSID. A Wi-Fi name alone can be spoofed by anyone.

## Captive portals

Hotel and train Wi-Fi often show a login page first. Windows reports this as *limited connectivity (captive portal)*; the tunnel stays on and the tray app suggests **Sign in to portal**.

While portal sign-in is active (at most 5 minutes):

- The WireGuard tunnel is off. A dynamic Windows Filtering Platform rule set blocks all network traffic except:
  - the browser: your default browser if it is Edge, Chrome, Brave, Vivaldi, Firefox, LibreWolf or Waterfox installed for all users under `Program Files`, otherwise Microsoft Edge. A browser installed only for your account (for example under `AppData`) is not used, because any program could put a file with that name there,
  - DHCP, DNS to the DNS servers of the current network, IPv6 neighbour and router discovery, loopback,
  - the WireGuard service (so the tunnel can come back at once),
  - the WG-AutoSwitch service's connectivity check (`http://www.msftconnecttest.com/connecttest.txt`, every 5 seconds).
- It ends as soon as the check succeeds, after 5 minutes, when you move to another network, or with *End portal sign-in* / `wgas portal stop`. The tunnel is started first, then the filters are removed. The filters belong to the service's session, so they also disappear if the service stops or crashes.
- Honest limits: every window of that browser, including your normal profile and its extensions, can reach the network during those minutes. DNS lookups of other programs reach the hotspot's DNS server (their connections stay blocked).
- Fallback without a suitable browser (not even Edge): switch the tunnel off (*Switch tunnel off* / *Disconnect*), log in with any browser, then choose *Back to automation*. Until then all programs use the open network without the tunnel.

The option *Wait for captive portal* (off by default) is the older, coarser alternative: it keeps the tunnel off for **all** programs while Windows reports a captive portal, for at most 5 minutes per network.

## Command line

| Command | Purpose |
|---|---|
| `wgas install` / `uninstall [/purge]` | install or remove the service (admin); `/purge` also deletes tunnels and configuration |
| `wgas import <a.conf> [...]` / `remove <tunnel>` | manage tunnels (admin); the file name becomes the tunnel name |
| `wgas status` | state, networks and target tunnel |
| `wgas check` / `reload` | validate or apply `config.ini` (admin) |
| `wgas connect <tunnel>` / `disconnect` / `auto` | switch manually, or hand control back to the automation |
| `wgas pause <min>` / `resume` | pause or resume the automation |
| `wgas portal` / `portal stop` | start portal sign-in (only the browser gets network access for at most 5 minutes; it opens in a private window) or end it early |
| `wgas backup <file> [/pwfile:<path>]` | save rules, settings and all tunnels to an encrypted `.wgasbackup` file (admin); asks for the password twice (at least 8 characters) |
| `wgas restore <file> [/pwfile:<path>]` | restore a backup (admin): replaces rules and settings, adds tunnels and overwrites those with the same name, keeps all others, then reloads the service |
| `wgas version` | show the version |

Configuration file: `%ProgramData%\WgAutoSwitch\config.ini` (normally edited through the GUI; see `config.example.ini`).
Without `/pwfile`, `backup` and `restore` ask for the password on the console without echo. `/pwfile:<path>` reads it from a UTF-8 file instead (one line; a final line break is ignored); `wgas` overwrites and deletes that file right after reading it if it belongs to your account, otherwise it warns and leaves it alone.
Event log: *Windows Logs › Application*, source `WgAutoSwitch`. Only state changes and errors are logged.

## Release signing

The programs and installers are **not** Authenticode-signed: the SignPath Foundation did not accept the project, and a paid certificate is not planned. That is why SmartScreen warns when you run a downloaded installer, and why Smart App Control blocks it.

Updates are protected differently: for every release, the build signs `SHA256SUMS.txt` with the project's own ECDSA P-256 key (`SHA256SUMS.txt.sig`). The matching public key is built into the app ([`src/release_key.h`](src/release_key.h), also as [`packaging/release-signing-key.pub.pem`](packaging/release-signing-key.pub.pem)); the private key exists only as a GitHub Actions secret. The in-app update installs a package only if that signature is valid and the package's checksum is in the signed list. See [CODE_SIGNING.md](CODE_SIGNING.md).

## Security

- The service runs as the virtual account `NT SERVICE\WgAutoSwitch` with only `SeChangeNotifyPrivilege` and `SeCreateGlobalPrivilege` (for the state signal to the GUI). On the WireGuard tunnel services it may only start, stop and query status, granted by service ACL.
- Named pipe `\\.\pipe\WgAutoSwitch`: local only, network logons denied; accessible to SYSTEM, Administrators and interactively signed-in users. It accepts only status, connect, disconnect and pause. Configuration and keys can only be changed by Administrators.
- The GUI checks that the pipe server really is the service (process ID) and connects at identification level only.
- No listening ports, no telemetry. The only network access is the update check described in [PRIVACY.md](PRIVACY.md) and, during portal sign-in only, the connectivity check to `www.msftconnecttest.com`; updates are installed only after confirmation and only if their checksum list carries a valid release signature.
- `config.ini` is owned by Administrators; the service can only read it. If the file permissions are unsafe, the fail-safe applies.
- Tunnel keys are stored DPAPI-encrypted (machine scope) as `<name>.conf.dpapi`, like WireGuard for Windows does; plaintext exists only briefly while a tunnel is imported or edited. A copy of the tunnel files alone (e.g. a file backup) does not reveal the keys. Administrators of this PC, or anyone with a full copy of the unencrypted system disk, can still decrypt them, so use BitLocker as well.
- Backups (`.wgasbackup`, *Behaviour* › *Backup* or `wgas backup`) contain `config.ini` and **the tunnels' private keys in plaintext form inside the encryption**, so they are protected **only by the password**, not by DPAPI or by this PC. Format: the 8-byte header `WGASBK01`, the PBKDF2 iteration count, a random 16-byte salt and a random 12-byte nonce, then the ciphertext and a 16-byte tag. The key is derived with PBKDF2-HMAC-SHA256 (600,000 iterations) from the UTF-8 password; the contents are encrypted with AES-256-GCM (Windows CNG), with header and iteration count as authenticated data. A wrong password or any change to the file is detected and nothing is restored. Anyone with the file can try passwords offline, so use a long password that you do not use elsewhere and store the file like a password vault. Backup and restore run as administrator (one UAC prompt); the tray app hands the password to `wgas.exe` in a file inside a new folder under `%TEMP%` that only your account (plus SYSTEM and Administrators) can open; `wgas.exe` reads it through a single handle (no links), overwrites and deletes it at once, and the tray app removes the folder afterwards in every case, also after a cancelled UAC prompt. Password buffers are zeroed after use; the backup is written to a temporary file next to the target, read back and decrypted for verification, and only then renamed over the target.
- Kill switch: use `AllowedIPs = 0.0.0.0/0, ::/0` in the `.conf`. WireGuard for Windows then blocks untunneled traffic while the tunnel is up.
- Leak protection (`leak_protection`, default *while switching*): on networks whose decision is a tunnel, the service adds a Windows Filtering Platform rule set (own sublayer, ALE connect and accept, IPv4 and IPv6) that blocks everything except: loopback; DHCP (v4 and v6); DNS (port 53) to the DNS servers of the current network, or to any address while the network has not announced one yet; IPv6 neighbour and router discovery; `wireguard.exe` (handshake and data to the endpoint, so the tunnel can start); outgoing connections of `wgas.exe`; and, once the tunnel is running, all traffic on that tunnel's network adapter. DNS lookups of other programs can therefore still reach the network's DNS server while blocked (their connections stay blocked). *While switching* blocks only until the tunnel is up and at most 30 seconds, then lifts the block and warns. *Strict* blocks everything but the tunnel for as long as the network needs a tunnel, including when the tunnel fails or is stopped outside WG-AutoSwitch: without a working tunnel there is no network on such networks until you pause, disconnect or start portal sign-in. The filters live in a dynamic WFP session of the service: if the service stops or crashes they disappear at once (fail-open), and if they cannot be set, the service logs it and switches without them rather than holding up the tunnel. Portal sign-in and leak protection are never active at the same time; the portal rules take over.

## Energy

The service sleeps in a single wait call without a timeout. It is only woken by Windows notifications (interface, address and connectivity changes, resume from standby), by requests from the GUI, or by one-shot timers armed after such an event. While idle there is no polling and there are no timers. The one exception is dead tunnel detection: only while a tunnel the service started is running (not while paused, during portal sign-in, or with no tunnel), a one-shot timer reads the adapter's two traffic counters every 10 seconds (500 ms tolerance so Windows can batch wake-ups); with `health_check = off` there is no such timer at all. Leak protection adds no periodic work: on each network event it does one quick check (the same network query the decision uses) before the debounce wait, and its 30-second limit is a one-shot timer armed only while a switch is in progress. The process runs with EcoQoS and background priority. With the window hidden, the GUI waits only for the service's state signal (a switch notification adds one one-shot timer of at most 10 seconds after a tunnel change); the 2-second refresh of the traffic counters runs only while the window is visible.

## Known limitations

- **SSID/BSSID on Windows 11 24H2+** may only be readable with location services enabled. If missing, the Wi-Fi network is treated as unknown (fail-safe); rules based on gateway MAC plus DNS suffix keep working, rules that need the SSID or BSSID do not apply. The app shows a hint with a button to the location settings (*Settings › Privacy & security › Location*: turn on *Location services*, and *Let desktop apps access your location*) when a connected Wi-Fi network reports neither SSID nor BSSID for 10 seconds; the hint cannot tell whether location access is the actual cause (a driver that hides them looks the same).
- **Handshake time** is not shown: the official WireGuard installation exposes it to Administrators only. The GUI shows the adapter's traffic counters instead.
- Requires the official WireGuard for Windows installation (driver and tunnel services).

## Build from source

Requirements: [Build Tools for Visual Studio 2026](https://visualstudio.microsoft.com/downloads/) (Visual Studio 2022 works as well) with
- workload *Desktop development with C++*
- *MSVC ARM64 build tools* (for ARM64) and *MSVC x64/x86 build tools* (for x64)
- Windows 11 SDK (10.0.22621 or newer)

No other dependencies: C++20 and Win32 only, no frameworks. `build.cmd` finds the newest installed Visual Studio / Build Tools via `vswhere` and works from a plain command prompt. Building from the Visual Studio IDE also works: open the folder and use the tasks from `tasks.vs.json` (right-click the root folder).

```bat
build.cmd test      & rem unit tests (decision logic, translation table and coverage, parsers)
build.cmd test asan & rem the same tests with AddressSanitizer (x64 only) -> build\asan\
build.cmd           & rem -> build\arm64\wgas.exe and build\arm64\wgas-gui.exe
build.cmd x64       & rem x64 build
```

Release builds use `/GS /guard:cf /sdl`, `/DYNAMICBASE /NXCOMPAT` and on x64 `/CETCOMPAT`; warnings are errors. `set WGAS_SPECTRE=1` adds `/Qspectre` (opt-in until it has been verified in CI for both architectures). `build.cmd test` also checks that every `T(L"…")` text in `src\` has an entry in `src\i18n_table.h`. CI also installs, upgrades and uninstalls the MSI packages on x64 and ARM64 runners and runs a real `wgas update` with a test package ([`packaging/msi/Test-Msi.ps1`](packaging/msi/Test-Msi.ps1)).

Each binary is about 140–160 KB. If `wgas-gui.exe` is still running, the linker cannot overwrite it, so choose **Exit** in the tray menu first. Optionally `set WGAS_SIGN_THUMB=<certificate thumbprint>` signs both binaries.

### Continuous integration and releases

[`.github/workflows/build.yml`](.github/workflows/build.yml) runs the tests (also with AddressSanitizer), builds ARM64 and x64, builds the ZIP and MSI packages and installs, repairs and uninstalls the x64 MSI on the runner, on every push. Pushing a version tag creates a draft release with the ZIP and MSI packages, `SHA256SUMS.txt` and its signature `SHA256SUMS.txt.sig` (needs the secret `WGAS_RELEASE_SIGNING_KEY`):

```bat
git tag v1.3.1
git push origin v1.3.1
```

To release, raise the version in [`src/version.h`](src/version.h) (the only place it is defined), commit, then push the tag `v<version>`. The workflow refuses tags that do not match `version.h`.

Each release ZIP contains `wgas.exe`, `wgas-gui.exe`, `INSTALLATION.txt` (English/German), `README.md`, `config.example.ini` and the license. The MSI ([`packaging/msi/WgAutoSwitch.wxs`](packaging/msi/WgAutoSwitch.wxs), WiX Toolset 5) installs the same files. The workflow also writes the winget manifests as a build artifact; [`.github/workflows/winget.yml`](.github/workflows/winget.yml) submits each published release to winget once the secret `WINGET_TOKEN` is set.

## Layout

```
src/decide.h     decision logic (no Windows headers; unit tests in tests/)
src/i18n.*       language selection; src/i18n_table.h holds the German/English texts
src/common.*     paths, config read/write, network features, tunnel services, pipe client
src/wgas.cpp     service (event loop, pipe server) and command line
src/portal_fw.*  firewall rules for portal sign-in (Windows Filtering Platform, service only)
src/gui.cpp      tray, main window, rule editor, tunnel editor (elevated mode)
src/update.*     update check and download (WinHTTP, release signature, SHA-256)
src/release_key.h  public key for the release signature
src/version.h    version number and repository (single source for code, resources and CI)
build.cmd        reproducible build (MSVC, ARM64/x64)
packaging/       MSI (WiX), winget manifests, signing of SHA256SUMS.txt
```

## License and trademarks

MIT License, see [LICENSE.txt](LICENSE.txt).

WireGuard is a registered trademark of Jason A. Donenfeld. WG-AutoSwitch is not affiliated with the WireGuard project.
