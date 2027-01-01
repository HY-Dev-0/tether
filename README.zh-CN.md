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
  <strong>在桌面、浏览器与手机上，统一指挥本机与远端 SSH 服务器上的 AI 编程助手</strong><br>
  无需在远端服务器安装任何后台环境，仅凭常规 SSH 登录即可接入 Claude Code、Codex、Antigravity 等主流工具；<br>
  源码可留在本机，随时随地查看进度、审批操作与接力开发。
</p>

---

## Tether 是什么？

写代码时，你或许常遇到这三个困扰：

- 离开工位后，没法随时查看 AI 编程助手的进度或批准下一步操作。
- 代码和任务跑在公司内网或堡垒机后面的 Linux 服务器上，而你不想在服务器上安装 Node.js 或常驻后台服务。
- 希望把源码与私钥安全地留在本机硬盘上，同时借用远端服务器的 CPU / GPU 来完成编译与测试。

**Tether**（`hydev.tether`）正是为解决这些问题而设计的。它基于开源项目 **[Paseo](https://github.com/getpaseo/paseo)**（Apache License, Version 2.0）构建，在保留原有桌面、网页与移动端体验的基础上，新增了直接 SSH 远端主机编排与可选的本机到远端目录映射能力。

你可以用它统一管理 **`Claude Code`**、**`Codex`**、**`Antigravity`**，以及 **`GitHub Copilot`**、**`Cursor`**、**`OpenCode`**、**`Kimi Code`** 等约 50 种原生与 ACP 编程助手。

## 核心特性（三大典型场景）

### 1. 远端服务器“零安装”，连得上 SSH 就能用

- **标准 SSH 直连**：仅需常规 SSH `22` 端口，无需在远端服务器安装 Node.js 或常驻后台服务，也不会在远端留下上游品牌痕迹。
- **堡垒机与多种认证方式**：支持企业堡垒机 / JumpServer 复合地址（如 `user@asset@bastion:22`）、PuTTY `.ppk`（v2/v3 Argon2id）、OpenSSH PEM 私钥、登录密码，以及 TOTP MFA（支持 `otpauth://` 与离线 `otpauth-migration://` 链接）。
- **加密凭据库与备份**：凭据加密保存于本机，并支持 Argon2id + AES-256-GCM `.enc.json` 整包导出与恢复。
- **自动发现 CLI 工具**：通过登录 Shell 自动探测远端已安装的 AI 编程工具，连接后即可开箱使用。

### 2. 源码留在本机硬盘，重型编译交给服务器（可选）

- **按需启用目录映射**：在支持 Linux `/dev/fuse` 的服务器上可将本机项目目录映射过去；若服务器未提供 `/dev/fuse`，会自动回退到常规远端目录模式，不中断开发。
- **三框可视化同步规则**：
  - **`:sync`**：本机与服务器双向同步（默认）。
  - **`:server`**：仅在服务器存放的依赖、缓存与构建产物，内置 Node/Bun、Rust、Go、Python、C/Zig 与 JVM 预设。
  - **`:hide`**：本机私密文件规则，即使已被 Git 跟踪也严格对服务器隐藏。
- **无损热迁移与自动回滚**：可在图形界面中将目录在本机硬盘与远端硬盘之间无损迁移，校验不通过会自动回滚。
- **会话级挂载隔离**：即使在同用户共享 UID 或非 root `sshd` 环境下，也能按 SSH 会话严格隔离挂载，防止其他会话窥探。

### 3. 桌面版 + 单文件网页版，100% 兼容手机 App

- **双形态开箱即用**：提供面向 Windows x64、macOS Apple Silicon（`arm64`）与 Linux x64 的原生桌面版，以及内置 9 种界面语言网页端的单文件可执行程序。
- **扫码连接手机 App**：通过端到端加密中继，直接扫码配对官方 Paseo iOS / Android 手机 App，出门也能查看进度与审批操作。
- **与官方 Paseo 安全共存**：独立使用 `~/.tether` 目录、`127.0.0.1:6777` 端口（开发模式为 `~/.tether-dev` 与 `127.0.0.1:6778`）及 `tether://` 协议链接，可与官方 Paseo（`:6767`）同时运行而不冲突。

## 一分钟上手

前往 **[GitHub Releases](https://github.com/HY-Dev-0/tether/releases)** 下载对应平台的最新版本：

- **方式一：桌面客户端（推荐）**
  安装并启动 **Tether**（`hydev.tether`），首次运行会自动初始化独立配置并启动内置服务，在 **设置 → SSH 远端主机** 中添加你的服务器即可开始。
- **方式二：单文件 CLI / 网页版**

  ```bash
  # 启动并自动打开网页界面
  ./tether-linux-x64

  # 无头服务器模式（仅监听本机回环地址）
  ./tether-linux-x64 --no-open --listen 127.0.0.1:6777
  ```

## 进阶使用指南

- [Tether 独家功能使用指南（简体中文）](tether/guides/tether-exclusive-features.zh-CN.md)
- [Tether Exclusive Features Guide (English)](tether/guides/tether-exclusive-features.md)

## 致谢、版权与使用许可

### 上游致谢

Tether 基于 **Mohamed Boudra** 与社区贡献者创建的开源项目 **[Paseo](https://github.com/getpaseo/paseo)** 构建，在此致以诚挚感谢。仓库中未修改的上游 Paseo 组件继续适用 Apache License, Version 2.0，详见根目录 [LICENSE](LICENSE)。

### 版权与专有许可

**Copyright (c) 2026-present He Yang (贺旸, @wildfire / HY-Dev). All Rights Reserved.**

Tether 衍生整体、`tether/` 下的全部原创内容及 He Yang (贺旸, @wildfire / HY-Dev) 所作修改适用免费试用与评估专有许可（Free-to-Use and Evaluation Proprietary License），详见 [tether/LICENSE](tether/LICENSE) 与 [NOTICE](NOTICE)：

- **允许**：免费下载、安装并运行官方未修改的 Tether 发行版，用于个人开发与评估试用。
- **禁止**：未经事先书面授权，禁止逆向工程、反编译或反汇编（强制性法律另有规定的除外），禁止移除版权或归属声明，禁止二次分发或修改专有部分，也禁止将 Tether 用于商业 SaaS 或托管服务。

### 商标与问题反馈

“Paseo” 为 Mohamed Boudra / Paseo 的商标。Tether 为独立项目，与上游 Paseo 无隶属、赞助或背书关系。使用 Tether 遇到的任何问题或建议，请统一提交至 **[GitHub Issues](https://github.com/HY-Dev-0/tether/issues)**，请勿提交至上游 Paseo 仓库。
