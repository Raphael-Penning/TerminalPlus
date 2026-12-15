# TerminalPlus

A cross-platform SSH client and terminal written in **Rust** ([Tauri 2](https://tauri.app)), with a lightweight web UI based on [xterm.js](https://xtermjs.org). Runs on macOS, Windows and Linux. The UI is German.

![TerminalPlus](build/icon-1024.png)

## Features

- **Hosts & groups** – nested groups that pass defaults (user, port, key, jump host, startup command) down to their hosts, tags, search, grid/list view, import from `~/.ssh/config`
- **Quick connect** – type `user@host:port`
- **SSH** (pure Rust via [russh](https://github.com/warp-tech/russh)) – password, private keys (incl. passphrase), SSH agent, keyboard-interactive (OTP), agent forwarding, chained jump hosts, SOCKS5/HTTP proxy, keep-alive, environment variables, startup snippet, auto-reconnect
- **Host key verification** – prompts for unknown keys and warns loudly when a key changed; known-hosts manager with import from `~/.ssh/known_hosts` (`@revoked` entries are never trusted)
- **Terminal** – tabs, split panes (up to 16 sessions to different servers side by side, grid layout), broadcast input to all panes, search, six built-in color schemes, local shell (PTY / ConPTY on Windows)
- **SFTP** – dual-pane browser (local ⟷ remote), drag & drop between panes, recursive transfers with progress, rename, delete (local files go to the trash), chmod, edit text files in place (binary/non-UTF-8 files are refused instead of corrupted)
- **Port forwarding** – local (`-L`), remote (`-R`) and dynamic SOCKS5 (`-D`) tunnels, optional autostart
- **Snippets** – reusable commands with `{{placeholders}}`, run in the active terminal or on several hosts at once
- **Keychain** – generate Ed25519 / ECDSA / RSA keys, import keys, install a public key on a host, reusable identities
- **Shared vaults** – share hosts, keys, identities, snippets and forwards with a team through an encrypted `.tpvault` file in any synced folder (no server). KeePass-style key slots: password (+ optional key file), any number of YubiKeys (HMAC-SHA1 challenge-response), certificate files and PIV smartcards, each optionally combined with its own password; key renewal to lock out removed members (Argon2id + XChaCha20-Poly1305), master password never stored, per-entry auto-merge when several devices edit at once, auto-lock on quit, on OS screen lock and after a configurable idle time
- **Auto-update** – checks the latest GitHub release at start and every 6 hours and installs it on request without admin rights (macOS app, Windows setup and portable exe, Linux AppImage); every update is signature-checked. MSI, .deb and .rpm installs get a download link instead
- **Secrets stay safe** – passwords, passphrases and private keys are encrypted with AES-256-GCM; the master key lives in the OS credential store (macOS Keychain, Windows Credential Manager, Linux Secret Service). Secrets are never sent to the UI.

## Install

Download the latest build from [Releases](../../releases):

| Platform | File |
|---|---|
| Windows | `*_x64-setup.exe` (installer), `*_x64_en-US.msi`, or `*_x64_portable.exe` (no install, needs the WebView2 runtime that ships with Windows 10/11) |
| macOS | `*_universal.dmg` (Apple Silicon and Intel) |
| Linux | `*.AppImage`, `*.deb` or `*.rpm` |

The builds are not code-signed:

- **macOS:** right-click the app → *Open*, or run `xattr -cr /Applications/TerminalPlus.app`.
- **Windows:** SmartScreen → *More info* → *Run anyway*.
- **Linux:** a Secret Service provider (GNOME Keyring, KWallet) is required to store secrets.

## Keyboard shortcuts

On macOS shortcuts use ⌘ (e.g. ⌘T new terminal, ⌘D split, ⌘K quick connect, ⇧⌘P command palette).
On Windows/Linux app shortcuts use **Ctrl+Shift** (Ctrl+Shift+T, Ctrl+Shift+D, Ctrl+Shift+C/V for copy/paste …) so that Ctrl+C, Ctrl+D etc. still reach the shell.

## Build from source

Requirements: [Rust](https://rustup.rs) (stable), Node.js 20+, and the [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) for your OS (on Linux additionally `libdbus-1-dev`).

```bash
npm ci
npm run dev      # run in development mode
npm run build    # create installers in src-tauri/target/release/bundle
```

Tests:

```bash
cargo test --manifest-path src-tauri/Cargo.toml
```

## Project layout

```
frontend/       UI (plain JS + xterm.js, no bundler); js/tp-bridge.js maps the UI API onto Tauri IPC
src-tauri/src/  Rust backend
  ssh.rs        connection setup, host keys, auth, jump hosts, proxies
  sessions.rs   local PTY and SSH shell sessions
  sftp.rs       SFTP operations and transfers
  forwards.rs   -L / -R / SOCKS5 tunnels
  keys.rs       key generation/import
  store.rs      JSON store, secrets.rs AES-GCM + OS keyring
```

## License

[MIT](LICENSE) © 2026 Raphael Penning
