# Command line

`wgas.exe` is both the service and the command-line tool. Commands marked *(admin)* need an elevated prompt.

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

---

[← Back to the README](../README.md)
