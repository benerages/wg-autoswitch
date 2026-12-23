# Features in detail

Everything WG-AutoSwitch does, with the exact limits and timings. For a short overview see the [README](../README.md#features).

## Tunnels

- List of all tunnels with status and bytes received/sent
- Connect/disconnect by button, double-click or tray menu
- Import from file (e.g. the OPNsense *Peer generator*) or from the clipboard; built-in editor; remove
- The editor never shows keys: `PrivateKey` and each peer's `PresharedKey` appear as `(hidden)` and are kept when you save. To change a key, replace `(hidden)` with the new one.
- Private keys are stored only in `%ProgramData%\WgAutoSwitch\tunnels` (SYSTEM and Administrators), encrypted with DPAPI in machine scope as `<name>.conf.dpapi`, the same format WireGuard for Windows uses for its own tunnels. Plaintext `.conf` files from version 1.5.2 and older are converted when you update. After a clipboard import the clipboard is cleared, and after a file import the editor offers to securely delete the source file.

## Automatic switching

- Page *Behaviour* shows the detected properties of the current network: type, SSID, BSSID, gateway MAC, DNS suffix, matching rule and connectivity
- Window laid out like Windows 11 Settings: status tile and navigation on the left, pages *Tunnels*, *Rules*, *Behaviour* and *Log*
- Light or dark design: follows Windows (*Settings › Personalisation › Colours › app mode*) or fixed via tray menu › *Appearance*; switched live; colour palette inspired by WG Tunnel
- Page *Log* lists the service's latest 100 state changes (tunnel on/off and why, captive portal, errors, admin actions such as import or restore) from the Windows event log, grouped by day, with filters for *Tunnel changes* and *Errors and warnings*. Enter or a double-click shows a single entry, Ctrl+C copies it. The log is read only while the page is open and only when there are new entries.
- Rules are edited directly in the window (list + form, no dialog); every input is checked immediately. *From current network* (or *Save as trusted* in the flyout) creates a rule with one click; empty fields mean “any”. Changes take effect with *Apply*; *Discard* reverts them.
- Page *Tunnels*: the tunnel that is up has its own card on top with the reason and its traffic; every other tunnel has *Connect* right in its row, with labels for the default and the fallback tunnel. *Edit* and *Remove* are under *…* (or right-click). Keyboard: Enter connects, the menu key opens *…*. A notice bar appears only when something needs attention (service missing or stopped, tunnel does not start, automation paused or switched by hand).
- Ordered rule list (first match wins) and a default tunnel for unknown networks
- **Sign in to portal** (hotel and train Wi-Fi): from the tray flyout, the tray menu or `wgas portal`. For at most 5 minutes the tunnel is off and a Windows Filtering Platform rule set lets only the browser onto the network: your default browser if it is a known browser installed for all users, otherwise Microsoft Edge. It opens the login page in a private window. The mode ends by itself as soon as the internet is reachable, after 5 minutes or when the network changes, or with *End portal sign-in* / `wgas portal stop`; then the tunnel comes back on and the filters are removed (they are also removed automatically if the service stops). See [Captive portals](captive-portals.md).
- Options: keep tunnel on without network, wait for captive portal login (off by default; holds the tunnel off for all programs for at most 5 minutes), wait time after a network change (debounce, default 2.5 s, so roaming or docking does not toggle the tunnel)
- Manual switching holds until the next real network change. Roaming between access points of the same Wi-Fi does not count as a change.
- **Dead tunnel detection** (on by default, *Behaviour* › *Monitor tunnel and restart it if it fails*): while the service has a tunnel running, it reads the tunnel adapter's traffic counters every 10 seconds. If nothing has been received for 30 seconds although at least 512 bytes were sent in that time, the tunnel is considered dead and restarted (the first 15 seconds after a start are ignored; an idle tunnel that sends nothing is never dead). A tunnel that never completes a handshake (for example because the network blocks the WireGuard UDP port, or a portal sign-in is pending) sends nothing in WireGuard's counters but drops the waiting packets instead, so at least 8 dropped outgoing packets count as sent once the first drop is 15 seconds old (a healthy tunnel that briefly overflows while renewing its handshake is not affected); the log and the notification then say that the server cannot be reached and suggest a blocked port or a portal sign-in. Before that verdict the service checks the network right then: with no network connection there is no verdict and measuring starts over. A restart scheduled after a waiting period is skipped if the tunnel has received data again or was stopped outside WG-AutoSwitch. If it is still dead after two restarts, the service switches to the optional **fallback tunnel** (`fallback_tunnel`) until the next network change, manual action, pause or portal sign-in; without a fallback, or when the fallback itself fails, it keeps restarting after 1 min, 5 min and then every 15 min. Every step is logged; the tray app shows a notification (restarted, server unreachable, switched to fallback, still dead, responding again). A tunnel you connected by hand is restarted but never replaced by the fallback.
- **Leak protection** (*Behaviour* › *Leak protection*, `leak_protection`): on networks that need a tunnel, a Windows Filtering Platform rule set blocks all traffic except the tunnel itself and the infrastructure it needs (see [Security](security.md#security)). *While switching* (default, recommended): from the first network event until the tunnel is up, so programs cannot reach the open network in the seconds the tunnel needs to start; if the tunnel is still not up after 30 seconds, the block is lifted, logged, and the tray app warns that traffic is unprotected. *Strict*: always on such networks, also while the tunnel runs and when it fails, with no time limit (only the tunnel may carry traffic). *Off*: no block. Pause, *Disconnect* and portal sign-in always lift it; trusted networks are never blocked.
- Pause for 15 minutes, 1 hour or 8 hours
- **Switch notifications** (on by default, tray menu › *Notify when the tunnel changes*): when the automation switches the tunnel, the tray app shows a notification with the reason, e.g. *Tunnel wg-home on – office*, *Tunnel wg-home on – unknown network*, *Tunnel off – home-lan (trusted network)* or *Tunnel off – no network*. Only automatic switches are announced: nothing when you switch by hand, pause or resume, during portal sign-in or the captive-portal wait, when the tray app starts or reconnects to the service, or when the fallback tunnel takes over (that has its own notification). At most one notification every 10 seconds, showing only the final state; a switch that ends up back where it started shows nothing.
- **Location hint**: if a connected Wi-Fi network reports neither name (SSID) nor access point (BSSID) for 10 seconds, page *Behaviour* and the flyout's network card say that Windows location access is probably off and Wi-Fi rules therefore do not apply, with a button that opens *Settings › Privacy & security › Location*.

## Backup and restore

- Page *Behaviour* › *Backup*: **Back up …** saves rules, settings and all tunnels stored by WG-AutoSwitch (with their private keys) to one password-protected `.wgasbackup` file; tunnels created only in the WireGuard app are not included, and the backup names them in a warning (import them into WG-AutoSwitch to include them); **Restore …** replaces rules and settings with those from the backup and merges its tunnels: new ones are added, a tunnel with the same name is overwritten, all other tunnels are kept. Also on the command line: `wgas backup` / `wgas restore`.
- Use it to move to a new PC or after reinstalling Windows: the DPAPI-encrypted tunnel files only work on the PC that wrote them, the backup works anywhere.
- The password must have at least 8 characters and is asked twice when backing up. Before restoring, the window asks for confirmation; restore checks the configuration and every tunnel in the backup before it changes anything, and a tunnel whose content is unchanged is not reinstalled (a running tunnel is not interrupted). If a tunnel or the configuration cannot be restored, the tunnels already restored are reset to their previous state, so nothing is half done. After restoring, a warning names tunnels the rules use that exist neither on this PC nor in the backup. The previous `config.ini` is kept as `config.ini.bak`. See [Security](security.md#security) for the encryption.

## Export tunnels as ZIP

- Page *Tunnels* › *…*: **Export as ZIP …** writes every tunnel stored by WG-AutoSwitch as a plain `<name>.conf` file into one ZIP archive protected with a password (AES-256, WinZip AE-2 format). Open it with 7-Zip, WinRAR or Keka, or import the files into the WireGuard app on another device; Windows Explorer cannot extract AES-encrypted ZIP files. Also on the command line: `wgas export`.
- The archive contains the private keys of your tunnels and is protected only by the password: at least 8 characters, asked twice, printable ASCII only (ZIP programs encode other characters differently). File names stay visible in the archive; the contents do not. After writing, the archive is read back and checked before the export is reported as done.
- Unlike a backup, the export holds only tunnels, no rules or settings, and cannot be restored with **Restore …**.

## Updates

- The tray app checks GitHub once a day for a newer release and shows a notification (can be turned off in the tray menu; see [PRIVACY.md](../PRIVACY.md)).
- **Install update …** downloads `SHA256SUMS.txt` and its signature, checks the signature with the release key built into the app, then downloads the installer (MSI) for your architecture (ARM64 or x64) and checks its SHA-256 checksum against the signed list. After one UAC prompt, the elevated `wgas update` copies everything into a folder only administrators can write to, checks signature, checksum and version there again, refuses downgrades and installs the MSI silently. If installing fails, the previous version is restored. Releases without a valid signature are never installed automatically; for those the release page opens instead.
- The version is shown in the window title, under **About WG-AutoSwitch …** in the tray menu, and with `wgas version`.

## Tray

- Shield icon (own drawing; colours inspired by WG Tunnel): blue with check mark = tunnel up, grey = no tunnel (trusted network), orange = paused/manual/captive portal/portal sign-in, red with cross = service not reachable (lighter shades on a dark taskbar)
- Left click opens a small flyout above the taskbar: status card that says in one sentence why the tunnel is on or off, with exactly one button that helps (*Disconnect* is only an outline, so the most prominent button never drops protection), current network with *View rule* or *Save as trusted*, tunnels (click to connect or disconnect), pause for 15 min / 1 h / 8 h and *Manage rules and tunnels* for the full window. It closes when it loses focus or on Esc and is fully keyboard accessible.
- If something is missing or fails, the card says so: *Sign-in required* (portal), *No network*, *No tunnel yet*, *Service not running* (with *Start service*, which asks for administrator rights) or *Internet blocked* (leak protection is active because the tunnel does not start: with the cause, the time until the next attempt and *Try again now*)
- Right-click menu: pick a tunnel, disconnect, resume or pause automation, language, appearance (automatic/light/dark), switch notifications, updates, about, open, start at sign-in, exit
- Starts at sign-in by default (can be turned off in the tray menu)

## Not included

Intentionally not included: AmneziaWG and proxy mode, which would need a separate WireGuard implementation. A network cannot be trusted by type or Wi-Fi name alone (see [Decision rules](#decision-rules)).

## Languages

The user interface, command line and event log messages are available in **English and German**. The language follows Windows (German Windows → German, everything else → English) and can be changed in the tray menu under *Language*. The service writes its event log in the system language.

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

A **trusted network** (no tunnel) needs the gateway MAC **plus** a DNS suffix, SSID or BSSID. A Wi-Fi name alone can be spoofed by anyone. These properties identify a network but do not authenticate it: someone who copies all of them can make their network look trusted (see [Security](security.md)).

## Energy

The service sleeps in a single wait call without a timeout. It is only woken by Windows notifications (interface, address and connectivity changes, resume from standby), by requests from the GUI, or by one-shot timers armed after such an event. While idle there is no polling and there are no timers. The one exception is dead tunnel detection: only while a tunnel the service started is running (not while paused, during portal sign-in, or with no tunnel), a one-shot timer reads the adapter's traffic counters every 10 seconds (500 ms tolerance so Windows can batch wake-ups); with `health_check = off` there is no such timer at all. Leak protection adds no periodic work: on each network event it does one quick check before the debounce wait (the same network query the decision uses, but the gateway MAC is taken only from the neighbour cache, without an ARP request; it is skipped when the block is already set for that network or the tunnel already runs), and its 30-second limit is a one-shot timer armed only while a switch is in progress. The process runs with EcoQoS (efficiency mode) at normal priority, so switching and leak protection are not delayed when the PC is busy. With the window hidden, the GUI waits only for the service's state signal (a switch notification adds one one-shot timer of at most 10 seconds after a tunnel change); the 2-second refresh of the traffic counters runs only while the window is visible.

## Known limitations

- **SSID/BSSID on Windows 11 24H2+** may only be readable with location services enabled. If missing, the Wi-Fi network is treated as unknown (fail-safe); rules based on gateway MAC plus DNS suffix keep working, rules that need the SSID or BSSID do not apply. The app shows a hint with a button to the location settings (*Settings › Privacy & security › Location*: turn on *Location services*, and *Let desktop apps access your location*) when a connected Wi-Fi network reports neither SSID nor BSSID for 10 seconds; the hint cannot tell whether location access is the actual cause (a driver that hides them looks the same).
- **Handshake time** is not shown: WireGuard exposes it to Administrators only. The GUI shows the adapter's traffic counters instead.

---

[← Back to the README](../README.md)
