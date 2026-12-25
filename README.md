# Chapar for Windows and Ubuntu

A free VPN app for Iranians abroad: open Iranian websites that don't work from outside Iran, or use Tor. Sign in with a Gmail account, choose **Iran** or **Tor**, click the button.

**Download:** [chapar.deepimpact.tech](https://chapar.deepimpact.tech/download), or the [latest release](https://github.com/ali8765-sketch/chapar-desktop/releases/latest) here on GitHub. For Android phones: [Chapar for Android](https://github.com/ali8765-sketch/IP_IR).

- Windows 10 and 11 (64-bit), Ubuntu 22.04, 24.04 and 26.04 (64-bit), in English.
- One phone and one computer can be connected at the same time with the same account. No data limit and no speed limit for now.
- In Iran mode every site sees an Iranian address; sites blocked in Iran, such as YouTube, Instagram and Telegram, do not open there. Tor mode is slower and some sites block it.
- All traffic goes through the tunnel. If the tunnel stops unexpectedly, the network stays blocked until you reconnect or click **Unblock**.
- To find our server, the app asks public DNS servers (1.1.1.1, 8.8.8.8, 9.9.9.9) without encryption, so your network can see that you use Chapar. While connected, everything goes through the tunnel, except the app's own encrypted calls to our server.
- No ads and no trackers. The app keeps the sign-in token and the chosen mode on your computer. When it starts, it asks GitHub for the latest version number.
- Closing the window does not disconnect.
- Before you remove the app, sign out in Settings: the saved sign-in is in your own user folder, and removing the app does not delete it.
- One VPN connection for the whole computer: everybody who is logged on at this computer can switch it on and off.
- Settings → **Send a message** reaches us directly. Your nickname, the app version and your system go with it.

**Rules:** do not use Chapar for hacking, attacks, spam or anything illegal. Accounts that break this rule are blocked permanently; the app asks you to agree before the first connection. See the [terms](https://chapar.deepimpact.tech/terms) and the [privacy policy](https://chapar.deepimpact.tech/privacy).

Licence: GPL-3.0-or-later (see `LICENSE`), without any warranty. It is a new program that uses open-source components; their licences are listed in the installed package.

## How it works

Two programs: the window runs as you, and a small helper service does the part that needs administrator rights.

| Path | What it does |
|---|---|
| `cmd/chapar` | The window (Wails, plain HTML/CSS/JS in `frontend/`, no network access from the page). |
| `internal/ui` | What the window can do: sign in, connect, disconnect, check the internet, sign out, delete the account. |
| `cmd/chapar-helper` | The helper: a systemd service on Ubuntu, a Windows service on Windows. |
| `internal/helper` | The helper's API: `connect`, `disconnect`, `status`. Ubuntu: a Unix socket; the caller must be root or the user with an active session at this computer (asked from systemd-logind). Windows: a named pipe for the logged-on user, never over the network; the window checks that the pipe belongs to our service before it sends anything. |
| `internal/killswitch` | Ubuntu: an nftables table. Windows: Windows Filtering Platform filters. Both survive a crash of the helper and are found again by the next one. |
| `internal/engine`, `internal/profile` | The tunnel: configuration, strict checks of what the backend sends, IPv4 only, DNS through the tunnel. |
| `internal/auth`, `internal/api`, `internal/session` | Google sign-in in the system browser (loopback, PKCE), the backend client (HTTPS only), the stored session. |
| `internal/winsvc` | Installs and runs the Windows service. |
| `cmd/chaparctl` | The same from a terminal (Ubuntu): `signin`, `connect -mode iran\|tor`, `disconnect`, `status`, `signout`. |
| `packaging` | The `.deb`, the Windows setup (NSIS) and the build scripts. |

## Build

Needs Docker only. Server names and the Google client are not in the source: copy `build.env.example` to `build.env` and fill it in.

```
packaging/build.sh 0.1.0          # dist/: the .deb, the Windows setup, SHA256SUMS
```

## Test

```
docker run --rm -v "$PWD:/src" chapar-desktop-builder:1 go test -race -tags with_utls ./internal/...
```

The Windows system tests (`CHAPAR_SYSTEM_TEST=1`) change the firewall for a few seconds and need administrator rights; GitHub Actions runs them on every push, together with an install, crash, update and uninstall of the setup program.

## Release

Push a tag such as `v0.1.0`. GitHub Actions tests, builds and prepares a **draft** release; publish it on the Releases page. `packaging/release.sh 0.1.0` does all of this from the private project and asks before publishing. The five values of `build.env.example` (except `CHAPAR_REPO`) must be repository secrets.
