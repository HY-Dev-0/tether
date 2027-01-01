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
  <strong>Command AI coding agents on your computer and remote SSH servers from desktop, browser, and mobile</strong><br>
  Connect over standard SSH with zero background software installed on the server and use Claude Code, Codex, Antigravity, and more;<br>
  Keep your source code on local disk while checking progress, approving actions, and handing off work from anywhere.
</p>

---

## What Is Tether?

Three everyday frustrations inspired Tether:

- Stepping away from your desk and losing the ability to check on a running coding agent or approve its next step.
- Working on remote Linux servers behind corporate bastions where installing Node.js or background services is unwanted or restricted.
- Wanting to keep source code and private keys on your own disk while borrowing remote CPU and GPU power for heavy builds and tests.

**Tether** (`hydev.tether`) is built on open-source **[Paseo](https://github.com/getpaseo/paseo)** (Apache License, Version 2.0). It preserves the desktop, Web, and mobile experience you already expect while adding direct SSH host orchestration and optional local-to-remote directory mapping.

Run and coordinate **`Claude Code`**, **`Codex`**, **`Antigravity`**, plus **`GitHub Copilot`**, **`Cursor`**, **`OpenCode`**, **`Kimi Code`**, and roughly 50 native and ACP coding agents from one place.

## Core Capabilities in 3 Scenarios

### 1. Zero Server-Side Setup — Connect Over Standard SSH

- **Standard SSH port `22`**: No Node.js or persistent background service to install on remote hosts, and zero upstream brand footprint left behind on the server.
- **Bastions and flexible auth**: Supports enterprise bastion / JumpServer composite targets (`user@asset@bastion:22`), PuTTY `.ppk` (v2/v3 Argon2id) and OpenSSH PEM keys, passwords, and TOTP MFA (`otpauth://` and offline `otpauth-migration://`).
- **Encrypted local vault & backups**: Secrets stay encrypted locally with Argon2id + AES-256-GCM `.enc.json` backup export and restore.
- **Automatic CLI discovery**: Detects coding-agent tools already installed on the remote login shell so you can start immediately after connecting.

### 2. Keep Source Code on Local Disk, Offload Heavy Builds to the Server (Optional)

- **Optional `/dev/fuse` mapping**: Mount your local project directory onto Linux servers that support `/dev/fuse`, with automatic fallback to standard remote-directory mode when unavailable.
- **Visual 3-box sync rules**:
  - **`:sync`**: Two-way sync between local disk and server (default).
  - **`:server`**: Server-only build and cache directories with built-in Node/Bun, Rust, Go, Python, C/Zig, and JVM presets.
  - **`:hide`**: Local-private rules that keep secrets hidden from the server even when tracked by Git.
- **Lossless live directory migration**: Move directories between local disk and remote disk with integrity checks and automatic rollback on failure.
- **Per-session mount isolation**: Isolates mounts per SSH session even on shared-UID or rootless `sshd` setups.

### 3. Desktop App + Single-File Web Binary, 100% Mobile App Compatible

- **Two ready-to-run builds**: Native Desktop apps for Windows x64, macOS Apple Silicon (`arm64`), and Linux x64, plus a standalone single-file executable serving a built-in 9-locale Web UI.
- **Direct mobile pairing**: Scan a QR code to pair with the official Paseo iOS / Android mobile apps over an end-to-end encrypted relay.
- **Clean side-by-side coexistence**: Uses an isolated `~/.tether` home, `127.0.0.1:6777` port (`~/.tether-dev` and `127.0.0.1:6778` in dev), and `tether://` deep links alongside official Paseo (`:6767`).

## Get Started in 1 Minute

Download the latest build for your platform from **[GitHub Releases](https://github.com/HY-Dev-0/tether/releases)**:

- **Option 1: Desktop client (recommended)**
  Install and launch **Tether** (`hydev.tether`). First launch creates an isolated config, starts the built-in service, and lets you add servers under **Settings → SSH Remote Hosts**.
- **Option 2: Single-file CLI / Web binary**

  ```bash
  # Launch and open the Web UI automatically
  ./tether-linux-x64

  # Headless mode bound to loopback
  ./tether-linux-x64 --no-open --listen 127.0.0.1:6777
  ```

## Advanced Guides

- [Tether Exclusive Features Guide (English)](tether/guides/tether-exclusive-features.md)
- [Tether 独家功能使用指南（简体中文）](tether/guides/tether-exclusive-features.zh-CN.md)

## Acknowledgments, Copyright & License

### Upstream Acknowledgments

Tether is built with gratitude on open-source **[Paseo](https://github.com/getpaseo/paseo)** created by **Mohamed Boudra** and contributors. Unmodified upstream Paseo components remain under the Apache License, Version 2.0 — see root [LICENSE](LICENSE).

### Copyright & Proprietary License

**Copyright (c) 2026-present He Yang (贺旸, @wildfire / HY-Dev). All Rights Reserved.**

Tether as a derivative work, all original code under `tether/`, and all modifications by He Yang (贺旸, @wildfire / HY-Dev) are governed by the Free-to-Use and Evaluation Proprietary License — see [tether/LICENSE](tether/LICENSE) and [NOTICE](NOTICE):

- **Permitted**: Download, install, and run official unmodified Tether releases for personal development and evaluation.
- **Prohibited**: Reverse engineering, decompiling, or disassembling (except where permitted by mandatory law), removing notices, redistributing or modifying proprietary portions, or offering commercial SaaS or managed hosting without prior written permission.

### Trademarks & Feedback

"Paseo" is a trademark of Mohamed Boudra / Paseo. Tether is an independent project and is not affiliated with, sponsored by, or endorsed by upstream Paseo. Please submit all Tether issues and feedback exclusively to **[GitHub Issues](https://github.com/HY-Dev-0/tether/issues)** — never to the upstream Paseo repository.
