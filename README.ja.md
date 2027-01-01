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
  <strong>AI コーディングエージェント向けエージェントレス SSH 開発環境</strong><br>
  ソースコードはローカルに保持し、SSH <code>:22</code> ポートのみでリモート Linux ホストを操作。デスクトップ・Web・モバイルから連携開発。
</p>

---

**Tether**（`hydev.tether`）は **[Paseo](https://github.com/getpaseo/paseo)**（Apache License, Version 2.0）を基盤とした独立したプロプライエタリ派生プロジェクトです。未改造のモバイルアプリとの完全なプロトコルおよび E2E 暗号化リレー互換性を維持しつつ、エージェントレス SSH オーケストレーション、踏み台 MFA 認証、オプションの `/dev/fuse` ローカル基盤ワークスペース、デスクトップ / 単一実行ファイル Web のデュアル配布を提供します。

## 4 つの独自機能

### 1. エージェントレス SSH（`:22` のみ、ターゲット機への足跡ゼロ）

- **リモートに Node.js やデーモン不要**: 必要なのは SSH `:22` ポートのみ。リモートバイナリ、キャッシュディレクトリ、環境変数、プロセス引数に `"paseo"` の痕跡を残しません。
- **JumpServer / 踏み台 MFA 対応**: 複合ターゲット指定、PuTTY `.ppk` v2/v3（Argon2id）・OpenSSH PEM 秘密鍵、RFC 6238 TOTP MFA（`otpauth://` およびオフライン `otpauth-migration://` 解析と TCP 接続前アンチリプレイ発行）に対応します。
- **ログインシェル CLI 検出とリアルタイムフック**: ログインシェルの `PATH` からリモート CLI（`claude`、`codex`、`agy`、`bun` 等）を検出し、`rtmuxd` Unix ソケット経由でフックイベント（`0x3c HookEventPush`）をリアルタイム配信します。

### 2. オプションの Linux `/dev/fuse` ローカル基盤 VFS と 3 方向ライブ移行

- **ローカルが唯一のソース真相**: リポジトリファイルは手元に置いたまま、リモート Linux 上でビルドやテストを実行できます。
- **3 モード同期ルール**: カプセル型エディターで `:sync`、`:server`、`:hide` を視覚的に設定可能。組み込みプリセット（`core`、`bun-node`、`rust`、`go`、`env-logs`、追加で `python`/`c-zig`/`jvm-gradle`）と Git 管理ファイルの自動譲歩を備えます。
- **暗号化 CAS キャッシュと RMA1 移行**: `XXH3_128 + AEGIS-128L` チャンクキャッシュと `RMA1` Zstd LDM による 3 段階ライブ移行（`LocalBase <-> RemoteOverlay <-> ExternalTarget`）および自動ロールバックに対応。
- **セッション系譜による分離**: `(pid, starttime)` LCA 系譜チェックにより rootless `sshd` 環境でも別 SSH セッションからの FUSE 覗き見を防止。`/dev/fuse` 非搭載機ではリモートディスクへ自動的にフォールバックします。

### 3. デュアル配布 — デスクトップ（Electron）と単一実行ファイル Web モード

- **デスクトップアプリ（`Tether`, `hydev.tether`）**: 分離されたリソース、`tether://` ディープリンク変換、無効化された上流自動更新フックを備えたネイティブパッケージ。
- **スタンドアロン Web モード（`tether`）**: ブランド化済み Web UI を内蔵する単一実行ファイル（`packages/app/**` を変更せず、ビルド時に全 9 言語の `tether-i18n-patch.<hash>.js` を注入）。
- **外部ブラウザ自動化対応**: Web モードでは `TETHER_DISABLE_BUILTIN_BROWSER_TOOLS=1` を有効化して Electron 専用の `<webview>` ツールを無効化し、外部 CDP / Playwright の利用を推奨します。

### 4. 並行共存と 100% モバイル互換

- **完全分離されたローカル環境**: `~/.tether`、デーモンポート `:6777`（開発時は `~/.tether-dev` / `:6778`）、`tether://` スキームにより公式 Paseo（`:6767`）と安全に共存できます。
- **公式モバイルアプリ対応**: App Store / Google Play の未改造アプリとプロトコルおよび E2E 暗号化リレーで完全互換です。

## クイックスタート

### スタンドアロン Web モード

```bash
# Tether スタンドアロンを起動して Web UI を開く（ヘッドレス時は --no-open）
tether
tether --no-open --listen 127.0.0.1:6777

# 開発用分離モード（~/.tether-dev, :6778）
TETHER_DEV=1 tether --no-open
```

### デスクトップアプリ

**Tether** デスクトップアプリ（`hydev.tether`）を起動すると、初回に `~/.tether/config.json` が自動生成され、`127.0.0.1:6777` の管理デーモンと 9 言語対応の `ssh-remote-hosts` プラグインが起動します。

### デュアル SSH FUSE 分離検証

```bash
cd tether
bun run probe:dual-fuse -- --target user@bastion:22 --key /path/to/key.ppk --tofu
```

## ガイド

- [Tether Exclusive Features Guide (English)](tether/docs/guides/tether-exclusive-features.md)
- [Tether 独家功能使用指南（简体中文）](tether/docs/guides/tether-exclusive-features.zh-CN.md)

## 謝辞・著作権・ライセンス

Tether は **Mohamed Boudra** 氏およびコントリビューターによる **[Paseo](https://github.com/getpaseo/paseo)**（Apache License, Version 2.0、ルート [LICENSE](LICENSE)）への深い敬意のもと構築されています。

**Copyright (c) 2026-present He Yang (贺旸, @wildfire / HY-Dev). All Rights Reserved.**

Apache License, Version 2.0 第 4 条最終段落に基づき、Tether 全体および `tether/` の独自コードは**無料試用・評価向けプロプライエタリライセンス**（[tether/LICENSE](tether/LICENSE)・[NOTICE](NOTICE)）の下で提供されます。公式の未改造リリースの個人開発・評価目的でのダウンロード・インストール・実行は無料ですが、リバースエンジニアリング、再配布、商用 SaaS・マネージドホスティング提供は書面による許可なく禁止されています。

“Paseo” は各所有者の商標です。Tether は独立プロジェクトであり、上流 Paseo とは提携・後援・推奨関係にありません。Tether に関する不具合やフィードバックは上流ではなく **[Tether（CNB）](https://cnb.cool/HY-Dev/tether)** へお寄せください。
