# Release signing

**Status:** the programs (`wgas.exe`, `wgas-gui.exe`, `wgas-tunnel.exe`) and installers (`.msi`) are **not** Authenticode-signed. The project's application to the SignPath Foundation was not accepted, and a paid code-signing certificate is not planned. Windows SmartScreen therefore warns when a downloaded installer is run (*More info › Run anyway*), and Smart App Control blocks it.

## What is signed instead

Every release contains `SHA256SUMS.txt` (SHA-256 of each ZIP and MSI) and `SHA256SUMS.txt.sig`, an ECDSA P-256 / SHA-256 signature over that file (64 bytes, `r || s`).

- Public key: [`packaging/release-signing-key.pub.pem`](packaging/release-signing-key.pub.pem), built into the app as [`src/release_key.h`](src/release_key.h).
- Private key: stored only as the GitHub Actions secret `WGAS_RELEASE_SIGNING_KEY` (and in the maintainer's offline backup). It is never committed.
- The in-app update (tray menu › *Install update …*) checks the signature before it downloads the installer, checks the installer's SHA-256 against the signed list, and the elevated `wgas update` repeats both checks in a folder only administrators can write to before it runs `msiexec`. Packages for another architecture, older or equal versions and releases without a valid signature are refused.

## How releases are built

- Every release is built from this repository by the GitHub Actions workflow [`.github/workflows/build.yml`](.github/workflows/build.yml) on GitHub-hosted runners. Nothing built locally is published.
- The signature is created in the `release` job for version tags (`v*`) only, by [`packaging/sign_sums.py`](packaging/sign_sums.py). The script checks that the signing key matches the published public key and the key built into the app, and verifies the signature before it is uploaded.
- Each release is first created as a draft and published by hand.
- CI tests the real update path end to end on x64 and ARM64 runners ([`packaging/msi/Test-Msi.ps1`](packaging/msi/Test-Msi.ps1)): it builds separate test programs with a throwaway key generated for that run (`build.cmd` with `WGAS_TEST_KEY_DIR`, output in `build\test-<arch>`), signs a test package with it and runs `wgas update`. Those test programs and packages are kept apart from the release files (workflow artifact `test-packages`, never in `dist/`), and the throwaway private key is deleted after use. The real key is not involved.
- WireGuard is bundled: `tunnel.dll` is built in the same workflow from the unmodified wireguard-windows source at a pinned commit (not Authenticode-signed); `wireguard.dll` is the official file, signed by WireGuard LLC, with a pinned checksum. See [`packaging/wireguard/`](packaging/wireguard).

## Key rotation

A new key is added to `src/release_key.h` next to the old one and shipped in at least one release signed with the old key; only then is the secret replaced and, later, the old key removed. Installations that skip that release have to install the next version by hand once.

## Team roles

| Role | Members |
|---|---|
| Committers and reviewers | [benerages](https://github.com/benerages) |
| Approvers | [benerages](https://github.com/benerages) |

All members use multi-factor authentication for GitHub.

## Privacy

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it, with one disclosed exception: a daily check for new releases on GitHub, which can be turned off in the tray menu. See [PRIVACY.md](PRIVACY.md).
