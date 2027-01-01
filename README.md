<p align="center">
  <img src="tether/targets/brand/assets/128x128.png" width="72" height="72" alt="Tether logo">
</p>

<h1 align="center">Tether</h1>

<p align="center">
  <a href="README.md">English</a> ·
  <a href="README.zh-CN.md">简体中文</a> ·
  <a href="README.ja.md">日本語</a> ·
  <a href="README.ko.md">한국어</a> ·
  <a href="README.es.md">Español</a> ·
  <a href="README.fr.md">Français</a> ·
  <a href="README.pt-BR.md">Português brasileiro</a> ·
  <a href="README.ru.md">Русский</a> ·
  <a href="README.ar.md">العربية</a>
</p>

<p align="center">
  <strong>Agentless SSH development environment for AI coding agents</strong><br>
  Keep your source code on your machine, drive remote Linux hosts over port <code>:22</code> only, and ship from Desktop, Web, or mobile.
</p>

---

**Tether** (`hydev.tether`) is an independent, proprietary derivative built on top of **[Paseo](https://github.com/getpaseo/paseo)** (Apache License, Version 2.0). It preserves full wire and end-to-end encrypted relay compatibility with unmodified mobile apps while adding agentless SSH orchestration, bastion MFA authentication, optional `/dev/fuse` local-backed workspaces, and dual Desktop/Standalone Web delivery.

## Exclusive Capabilities

### 1. Agentless SSH (`:22` Only, Zero Target Footprint)

- **No Node.js or daemon install on remote hosts**: Only SSH port `:22` is required, with zero `"paseo"` strings left in remote binaries, cache directories, environment variables, or process arguments.
- **Bastion & JumpServer MFA support**: Handles composite bastion targets, PuTTY `.ppk` v2/v3 (Argon2id) private keys, OpenSSH PEM keys, and RFC 6238 TOTP MFA (`otpauth://` and offline `otpauth-migration://` decode with a pre-TCP anti-replay dispenser).
- **Login-shell CLI discovery & live terminal hooks**: Probes installed remote CLIs (`claude`, `codex`, `agy`, `bun`, etc.) via the login shell `PATH` and streams terminal agent hook events in real time through `rtmuxd` Unix-socket push (`0x3c HookEventPush`).

### 2. Optional Linux `/dev/fuse` Local-Backed VFS & Live 3-Way Migration

- **Local source of truth**: Keep authoritative repository files on your local machine while remote coding agents run builds, tests, and shells over SSH.
- **Three-mode sync routing**: Configure rules visually in the capsule chip editor (`:sync`, `:server`, `:hide`) with built-in presets (`core`, `bun-node`, `rust`, `go`, `env-logs`, optional `python`/`c-zig`/`jvm-gradle`) and automatic Git-tracked yield protection.
- **Encrypted CAS cache & RMA1 live migration**: Backed by an `XXH3_128 + AEGIS-128L` content-addressed block cache and `RMA1` Zstd LDM three-phase live directory migration (`LocalBase <-> RemoteOverlay <-> ExternalTarget`) with verification and automatic rollback.
- **Session-lineage isolation**: Anchors access with `(pid, starttime)` LCA session lineage to block cross-SSH-session FUSE snooping even under rootless `sshd`, and falls back gracefully to remote-disk execution when `/dev/fuse` is unavailable.

### 3. Dual-Target Delivery — Desktop & Standalone Single-Exe Web Mode

- **Desktop app (`Tether`, `hydev.tether`)**: Native Electron packaging with isolated runtime resources, deep-link rewriting (`tether://`), and inert upstream auto-updater hooks.
- **Standalone Web mode (`tether`)**: Single self-contained executable serving the branded Web UI (`tether-i18n-patch.<hash>.js` injected at build time across all 9 locales without mutating `packages/app/**`).
- **Clean Web automation model**: Standalone mode sets `TETHER_DISABLE_BUILTIN_BROWSER_TOOLS=1` to lock off Electron-only `<webview>` browser tools in favor of external CDP / Playwright browser automation.

### 4. Side-by-Side Coexistence & 100% Mobile Compatibility

- **Isolated local state**: Uses `~/.tether`, daemon port `:6777` (`~/.tether-dev` and `:6778` in dev), and the `tether://` URL scheme so it runs cleanly side-by-side with official Paseo (`:6767`).
- **Unmodified mobile apps**: Retains 100% protocol and end-to-end encrypted relay compatibility with official App Store and Google Play mobile clients.

## Quick Start

### Standalone Web Mode

```bash
# Start Tether standalone daemon and open the Web UI (--no-open for headless)
tether
tether --no-open --listen 127.0.0.1:6777

# Isolated development mode (~/.tether-dev, :6778)
TETHER_DEV=1 tether --no-open
```

### Desktop App

Launch the **Tether** Desktop application (`hydev.tether`). It automatically seeds `~/.tether/config.json` on first run, starts the managed daemon on `127.0.0.1:6777`, and loads the built-in SSH Remote Hosts plugin (`ssh-remote-hosts`) across all 9 UI locales.

### Verify Dual-SSH FUSE Session Isolation

```bash
cd tether
bun run probe:dual-fuse -- --target user@bastion:22 --key /path/to/key.ppk --tofu
```

## Guides & Documentation

- [Tether Exclusive Features Guide (English)](tether/docs/guides/tether-exclusive-features.md)
- [Tether 独家功能使用指南（简体中文）](tether/docs/guides/tether-exclusive-features.zh-CN.md)
- [Repository & Upstream Merge Guide](tether/docs/项目规范与主线合并手册.md)

## Acknowledgments, Copyright & License

### Upstream Acknowledgments

Tether is built with gratitude on upstream **[Paseo](https://github.com/getpaseo/paseo)** created by **Mohamed Boudra** and contributors. Unmodified upstream Paseo components remain licensed under the Apache License, Version 2.0 — see the root [LICENSE](LICENSE) file.

### Copyright & Proprietary License

**Copyright (c) 2026-present He Yang (贺旸, @wildfire / HY-Dev). All Rights Reserved.**

Pursuant to the final paragraph of Section 4 of the Apache License, Version 2.0, Tether as a derivative work as a whole, all modifications made by He Yang (贺旸, @wildfire / HY-Dev), and all original code under `tether/` are governed by the **Free-to-Use and Evaluation Proprietary License** — see [tether/LICENSE](tether/LICENSE) and [NOTICE](NOTICE):

- **Permitted**: Download, install, and execute official, unmodified Tether releases free of charge solely for personal development and evaluation.
- **Prohibited**: Reverse engineering, decompiling, disassembling (except where permitted by mandatory law), removing or altering notices, redistributing, modifying proprietary portions, or offering Tether as a commercial SaaS or managed hosting service without prior written permission.

### Trademarks & Issue Reporting

"Paseo" is a trademark of its respective owner (Mohamed Boudra / Paseo). Tether is an independent project and is not affiliated with, sponsored by, or endorsed by the upstream Paseo project. Please direct all Tether feedback, bugs, and questions exclusively to **[Tether on CNB](https://cnb.cool/HY-Dev/tether)** — do not file Tether issues on the upstream Paseo repository.
