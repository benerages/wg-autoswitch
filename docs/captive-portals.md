# Captive portals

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

---

[← Back to the README](../README.md)
