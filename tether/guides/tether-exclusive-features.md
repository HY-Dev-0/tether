# Tether Exclusive Features Guide

[← Back to Tether README](../../README.md) · English · [简体中文](tether-exclusive-features.zh-CN.md)

This guide covers the four advanced workflows unique to **Tether** (`hydev.tether`): JumpServer / bastion `.ppk` and TOTP MFA setup, three-box sync rules and lossless directory migration, standalone single-file Web mode with external browser automation, and dual-SSH mount isolation verification.

If you run into any issue, please report it on **[GitHub Issues](https://github.com/HY-Dev-0/tether/issues)**.

## 1. JumpServer / Bastion `.ppk` & TOTP MFA Setup

Open **Settings → SSH Remote Hosts** in Tether Desktop or Web, then click **Add Host**:

1. **Composite bastion target (`target`)**: Enter the SSH target format required by your bastion (for example, `user@asset@bastion.example.com:22` or `user@host:port`).
2. **Pinned host key fingerprint (optional)**: Provide a `SHA256:...` fingerprint so Tether rejects unexpected host key changes automatically.
3. **Private key (`.ppk` v2/v3 or OpenSSH PEM)**: Paste PuTTY `.ppk` v2/v3 keys (including Argon2id-encrypted keys) or OpenSSH PEM keys directly. All secrets are encrypted in your local credential vault, and list APIs never return plaintext secrets.
4. **Private key passphrase & login password**: Leave blank when editing an existing host to keep stored secrets intact. Enable **Automatically append OTP to password** (`passwordAppendOtp`) when your bastion expects `password+OTP` in a single prompt.
5. **TOTP MFA**: Paste a Base32 secret, an `otpauth://` URI, or an offline `otpauth-migration://` export URI (with an optional account hint for multi-account exports). Tether derives RFC 6238 codes locally and avoids replay before establishing the TCP connection.
6. **Full encrypted backup**: Use the **Argon2id + AES-256-GCM** backup panel to export or restore all host credentials together with host-level and project-level sync patches as an `.enc.json` file (minimum 4-character passphrase).

> [!TIP]
> Never commit `.ppk` private keys, `.enc.json` backups, or raw `otpauth://` URIs to any Git repository.

## 2. Three-Box Sync Rules & Lossless Directory Migration

When your remote Linux server exposes `/dev/fuse` and local workspace mapping is enabled, your source code stays on your local disk while remote coding agents borrow the server's CPU and GPU over SSH.

### Three-Box Sync Rules (`:sync`, `:server`, `:hide`)

Rules follow a fixed priority order with no manual sorting needed:

1. **Global default**: `:sync` (two-way sync between local disk and server).
2. **Built-in presets**: `core`, `bun-node`, `rust`, `go`, and `env-logs` are ready out of the box, with optional `python`, `c-zig`, and `jvm-gradle` groups (plus `agent-roaming-auth` for personal config roaming).
3. **Box 1 — `:server`**: Server-only read/write, ideal for dependencies, build caches, and logs (such as `node_modules/`, `target/`, and build output folders).
4. **Box 2 — `:sync`**: Override rule that brings selected files inside a `:server` folder back into two-way sync (for example, `dist/**/*.md`).
5. **Box 3 — `:hide`**: Local private (highest priority); keeps sensitive files hidden from the server even if they are tracked by Git (for example, `*.ppk`, `*.pem`, `.env.prod*`).

Files tracked by Git automatically yield against built-in preset skips so versioned source files remain intact. In the batch plaintext editor, separate rules with `|` or newlines (unprefixed entries default to `:server`; write `./:name` for literal leading colons).

### Three-Way Lossless Directory Migration

Open **SSH Sandbox & Sync Routing**, run **Preflight plan (Dry Run)** first to review the scope, then execute a lossless three-phase migration across local storage, remote overlay storage, and external server paths:

- **`RemoteOverlayToLocalBase`**: Pull a server-only directory back into local managed sidecar storage.
- **`LocalBaseToRemoteOverlay`**: Move a heavy directory onto fast remote local storage.
- **`ReleaseToExternalTarget`**: Release a directory to a real external path on the server.

Transfers stream with Zstd LDM (`128 MiB` window, adaptive levels L3–L15 or explicit 1–19), verify manifests and `XXH3_128` digests, switch routing rules atomically, and roll back automatically if any check fails.

## 3. Standalone Single-File Web Mode & External Browser Automation

Start Tether's built-in Web UI from a single executable:

```bash
./tether-linux-x64
./tether-linux-x64 --no-open --listen 127.0.0.1:6777
TETHER_DEV=1 ./tether-linux-x64 --no-open
```

- Production uses `~/.tether` and `127.0.0.1:6777`; dev mode uses `~/.tether-dev` and `127.0.0.1:6778`, so Tether runs cleanly alongside official Paseo (`:6767`).
- Standalone Web mode automatically sets `TETHER_DISABLE_BUILTIN_BROWSER_TOOLS=1`, keeping Electron-only `<webview>` browser tools disabled even after config reloads.
- For browser automation in Web mode, connect an external **CDP (Chrome DevTools Protocol)** or **Playwright** MCP server to your local Chromium, Chrome, or Edge browser (`--remote-debugging-port=9222`).

## 4. Dual-SSH Mount Isolation Verification

When running under non-root `sshd`, two SSH logins from the same user share one Linux UID. Tether verifies session lineage using process ancestry and start times so a second SSH session cannot inspect or interfere with another session's `/dev/fuse` mount.

Run the live probe against a real Linux server to confirm isolation:

```bash
cd tether
bun run probe:dual-fuse -- \
  --target user@bastion.example.com:22 \
  --key /path/to/key.ppk \
  --otp "otpauth://totp/..." \
  --password-append-otp \
  --tofu \
  --json
```

Supported flags: `--target`, `--key`, `--passphrase`, `--password`, `--password-append-otp`, `--otp`, `--host-key-fingerprint`, `--tofu`, `--agent`, `--local-dir`, `--json`, `--keep-mount` (matching `EXT_SSH_*` environment variables are also supported).

If `/dev/fuse` is unavailable on the target server, Tether automatically falls back to standard remote-directory mode without interrupting SSH terminals or coding agents.
