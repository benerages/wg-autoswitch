# Privacy policy

WG-AutoSwitch has no telemetry and sends no usage or network data anywhere.

## What stays on your computer

To choose the right tunnel, the service reads local network features (network type, gateway MAC address, DNS suffix, Wi-Fi name and access point). They are evaluated locally, written to the Windows event log only when the tunnel state changes, and never transmitted.

Your tunnel configurations (including the private keys) are stored only on this computer, in `%ProgramData%\WgAutoSwitch\tunnels` (accessible to SYSTEM and Administrators), encrypted with Windows DPAPI in machine scope as `<name>.conf.dpapi`. Plaintext `.conf` files from version 1.5.2 and older are converted to this format on update and the plaintext copy is overwritten and deleted. WG-AutoSwitch never transmits keys or configurations.

## Update check (network access of WG-AutoSwitch itself; see also portal sign-in below)

- **What:** the tray app (`wgas-gui.exe`) asks GitHub for the latest release of this project: `https://api.github.com/repos/benerages/wg-autoswitch/releases/latest`.
- **When:** about one minute after the tray app starts, then at most once every 20 hours, and whenever you choose **Check for updates**.
- **What is transmitted:** only what any HTTPS request contains – your IP address and the user agent `WG-AutoSwitch/<version>`. No identifiers, no network names, no configuration.
- **Who receives it:** GitHub, Inc. ([GitHub Privacy Statement](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement)).
- **Downloads:** an update is only downloaded after you confirm it. The installer comes from this project's GitHub releases; the signature of `SHA256SUMS.txt` (project release key, see [CODE_SIGNING.md](CODE_SIGNING.md)) and the installer's SHA-256 checksum are verified before installation.
- **Turn it off:** tray menu › **Check for updates automatically** (uncheck). Manual checks still work.

## Portal sign-in (only while you use it)

When you choose **Sign in to portal** (or run `wgas portal`), the service checks every 5 seconds, for at most 5 minutes, whether the internet is reachable: a plain HTTP request to `http://www.msftconnecttest.com/connecttest.txt`, the same test Windows itself uses. It contains no identifiers, no network names and no configuration; the receiver (Microsoft) sees your public IP address. Redirects are not followed. During these minutes only the browser used for sign-in (your default browser if installed for all users, otherwise Microsoft Edge), DHCP, DNS to the current network's DNS servers, IPv6 neighbour discovery, the WireGuard service and this check may use the network. What you enter on the hotspot's login page in that browser goes to the hotspot operator, as with any browser login. DNS lookups of other programs reach the hotspot's DNS server during this time (their connections stay blocked).

## WireGuard

The VPN connections themselves are made by the bundled, unmodified [WireGuard](https://www.wireguard.com/) (or by the WireGuard app, for tunnels you created there) to the servers in your tunnel configuration. WG-AutoSwitch only starts and stops these tunnels. The bundled WireGuard has no update check or other network access of its own.
