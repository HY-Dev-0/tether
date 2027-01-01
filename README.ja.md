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
  <strong>デスクトップ・ブラウザ・スマホから、ローカルとリモート SSH サーバー上の AI コーディングツールを統合操作</strong><br>
  サーバー側への常駐環境インストールは不要。通常の SSH 接続だけで Claude Code、Codex、Antigravity などを利用でき、<br>
  ソースコードはローカルに置いたまま、どこからでも進捗確認・操作承認・作業の引き継ぎができます。
</p>

---

## Tether とは？

日々の開発でよくある 3 つの悩みを解決するために作られました。

- 席を離れたあと、実行中の AI コーディングツールの進捗確認や次の操作の承認ができなくなる。
- 社内踏み台サーバーの向こうにある Linux サーバーで作業したいが、Node.js や常駐サービスを入れたくない。
- ソースコードや秘密鍵は手元のディスクに保管したまま、ビルドやテストだけサーバーの CPU / GPU を使いたい。

**Tether**（`hydev.tether`）は、オープンソースの **[Paseo](https://github.com/getpaseo/paseo)**（Apache License, Version 2.0）をベースに構築されています。デスクトップ・Web・モバイルの使い心地はそのままに、SSH リモートホストの直接管理と、オプションのローカル〜リモート間ディレクトリマッピングを追加しました。

**`Claude Code`**、**`Codex`**、**`Antigravity`** に加え、**`GitHub Copilot`**、**`Cursor`**、**`OpenCode`**、**`Kimi Code`** など約 50 種類のネイティブ / ACP コーディングツールをひとまとめに扱えます。

## コア機能（3 つの代表的なシーン）

### 1. リモートサーバーは「インストール不要」、SSH さえ通ればすぐ使える

- **通常の SSH ポート `22`**: サーバーに Node.js やバックグラウンドサービスを入れる必要はなく、リモート側に上流ブランドの痕跡も残しません。
- **踏み台サーバーと多様な認証**: 踏み台 / JumpServer の複合ターゲット（`user@asset@bastion:22`）、PuTTY `.ppk`（v2/v3 Argon2id）・OpenSSH PEM 秘密鍵、パスワード認証、TOTP MFA（`otpauth://` およびオフライン `otpauth-migration://`）に対応します。
- **暗号化資格情報ボールトとバックアップ**: 認証情報はローカルで暗号化保存され、Argon2id + AES-256-GCM の `.enc.json` でまとめてバックアップ・復元できます。
- **CLI ツールの自動検出**: ログインシェルからリモートに導入済みのツールを自動で見つけ、接続直後から作業を開始できます。

### 2. ソースコードは手元のディスクに、重いビルドはサーバーに（オプション）

- **必要なときだけディレクトリマッピング**: Linux `/dev/fuse` 対応サーバーへ手元のプロジェクトをそのままマウントできます。`/dev/fuse` がない環境では自動的に通常のリモートディレクトリモードへ切り替わります。
- **3 ボックスの視覚的な同期ルール**:
  - **`:sync`**：ローカルとサーバー間で双方向同期（既定）。
  - **`:server`**：サーバー専用のビルド・キャッシュ領域（Node/Bun、Rust、Go、Python、C/Zig、JVM のプリセットを内蔵）。
  - **`:hide`**：ローカル専用の秘密情報ルール。Git 管理下でもサーバーからは見えません。
- **ロスレスなライブ移行と自動ロールバック**: ローカルディスクとリモートディスクの間でディレクトリを安全に移行でき、検証に失敗した場合は自動で元に戻ります。
- **SSH セッション単位の分離**: 同一ユーザー共有 UID や非 root の `sshd` 環境でも、セッションごとにマウントを厳密に分離します。

### 3. デスクトップ版 + 単一ファイル Web 版、スマホアプリと 100% 互換

- **2 つの導入形態**: Windows x64、macOS Apple Silicon（`arm64`）、Linux x64 向けのネイティブデスクトップ版と、9 言語 Web UI を内蔵した単一実行ファイルを提供します。
- **QR コードでモバイル連携**: エンドツーエンド暗号化リレーを介して公式 Paseo iOS / Android アプリとそのままペアリングできます。
- **公式 Paseo と安全に共存**: 専用の `~/.tether` ディレクトリ、`127.0.0.1:6777` ポート（開発時は `~/.tether-dev`・`127.0.0.1:6778`）、`tether://` ディープリンクを使い、公式 Paseo（`:6767`）と衝突せず同時起動できます。

## 1 分で始める

**[GitHub Releases](https://github.com/HY-Dev-0/tether/releases)** からお使いのプラットフォーム向け最新版をダウンロードしてください。

- **方法 1：デスクトップクライアント（おすすめ）**
  **Tether**（`hydev.tether`）をインストールして起動します。初回起動時に専用設定と内蔵サービスが自動で準備され、**設定 → SSH リモートホスト** からサーバーを追加できます。
- **方法 2：単一ファイル CLI / Web 版**

  ```bash
  # 起動して Web UI を自動で開く
  ./tether-linux-x64

  # ヘッドレス環境向け（ループバック待受のみ）
  ./tether-linux-x64 --no-open --listen 127.0.0.1:6777
  ```

## 応用ガイド

- [Tether Exclusive Features Guide (English)](tether/guides/tether-exclusive-features.md)
- [Tether 独家功能使用指南（简体中文）](tether/guides/tether-exclusive-features.zh-CN.md)

## 謝辞・著作権・ライセンス

### 上流プロジェクトへの謝辞

Tether は、**Mohamed Boudra** 氏とコントリビューターによって作られたオープンソースプロジェクト **[Paseo](https://github.com/getpaseo/paseo)** に深い敬意をもって構築されています。未変更の上流コンポーネントは引き続き Apache License, Version 2.0 が適用されます（ルート [LICENSE](LICENSE) を参照）。

### 著作権およびプロプライエタリライセンス

**Copyright (c) 2026-present He Yang (贺旸, @wildfire / HY-Dev). All Rights Reserved.**

Tether の派生物全体、`tether/` 配下のオリジナルコード、および He Yang (贺旸, @wildfire / HY-Dev) によるすべての変更は、無料利用・評価向けプロプライエタリライセンスが適用されます（[tether/LICENSE](tether/LICENSE) および [NOTICE](NOTICE) を参照）。

- **許可**：公式の未改変 Tether リリースを個人開発および評価目的でダウンロード・インストール・実行すること。
- **禁止**：事前の書面による許可なく、リバースエンジニアリング・逆コンパイル・逆アセンブル（強行法規で認められる場合を除く）、著作権表示の削除、専有部分の再配布・改変、および商用 SaaS / マネージドホスティングとして提供すること。

### 商標とフィードバック

“Paseo” は Mohamed Boudra / Paseo の商標です。Tether は独立プロジェクトであり、上流 Paseo とは提携・後援・推奨関係にありません。Tether に関する不具合や要望は、上流ではなく **[GitHub Issues](https://github.com/HY-Dev-0/tether/issues)** までお寄せください。
