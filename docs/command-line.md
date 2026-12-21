# Command line

`wgas.exe` is both the service and the command-line tool. Commands marked *(admin)* need an elevated prompt.

| Command | Purpose |
|---|---|
| `wgas install` / `uninstall [/purge] [/nofiles]` | install or remove the service (admin); `/purge` also deletes tunnels and configuration, `/nofiles` leaves the program files in place (for the installer) |
| `wgas import <a.conf> [...]` / `remove <tunnel> [/force]` | manage tunnels (admin); the file name becomes the tunnel name. `remove` refuses a tunnel that `config.ini` still uses; if `config.ini` cannot be read, it refuses unless you add `/force` |
| `wgas status` | state, networks and target tunnel |
| `wgas check` / `reload` | validate or apply `config.ini` (admin) |
| `wgas connect <tunnel>` / `disconnect` / `auto` | switch manually, or hand control back to the automation |
| `wgas pause <min>` / `resume` | pause or resume the automation |
| `wgas portal` / `portal stop` | start portal sign-in (only the browser gets network access for at most 5 minutes; it opens in a private window) or end it early |
| `wgas backup <file> [/pwfile:<path>]` | save rules, settings and all tunnels stored by WG-AutoSwitch to an encrypted `.wgasbackup` file (admin); asks for the password twice (at least 8 characters). Tunnels it cannot include (created in the WireGuard app, or missing) are named in a warning |
| `wgas restore <file> [/pwfile:<path>]` | restore a backup (admin): replaces rules and settings, adds tunnels and overwrites those with the same name, keeps all others, then reloads the service. All or nothing: if a tunnel or `config.ini` fails, the tunnels already restored are reset to their previous state |
| `wgas export <file.zip> [/pwfile:<path>]` | export all tunnels stored by WG-AutoSwitch as `<name>.conf` files into a ZIP archive encrypted with AES-256 (WinZip AE-2, opens in 7-Zip, WinRAR, Keka; not in Windows Explorer) (admin); asks for the password twice (at least 8 characters, printable ASCII only) |
| `wgas version` | show the version |

Configuration file: `%ProgramData%\WgAutoSwitch\config.ini` (normally edited through the GUI; see `config.example.ini`).
Without `/pwfile`, `backup`, `restore` and `export` ask for the password on the console without echo. `/pwfile:<path>` reads it from a UTF-8 file instead (one line; a final line break is ignored); `wgas` overwrites and deletes that file right after reading it if it belongs to your account, otherwise it warns and leaves it alone.
Event log: *Windows Logs › Application*, source `WgAutoSwitch`. Logged are state changes, errors and the admin actions `install`, `import`, `remove`, `setconfig`, `backup`, `restore` and `export` (with arguments, result and the Windows account that ran them).

---

[← Back to the README](../README.md)
