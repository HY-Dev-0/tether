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
  <strong>面向 AI 编程 Agent 的无代理 SSH 开发环境</strong><br>
  源码留驻本机，仅凭 SSH <code>:22</code> 端口驱动远端 Linux 主机，跨桌面端、Web 与手机端协同交付。
</p>

---

**Tether**（`hydev.tether`）是基于 **[Paseo](https://github.com/getpaseo/paseo)**（Apache License, Version 2.0）构建的独立专有衍生项目。在保持与官方未修改移动端 App 100% 协议及端到端加密中继兼容的同时，带来无代理 SSH 编排、堡垒机 MFA 认证、可选 `/dev/fuse` 本机映射工作区以及桌面端 / 单文件 Web 双形态交付。

## 四大独家能力

### 1. 无代理 SSH（仅 `:22` 端口，目标机零侵入）

- **目标机零 Node.js / daemon 安装**：只需开放 SSH `:22` 端口，远端二进制、缓存目录、环境变量与进程参数均不含任何 `"paseo"` 痕迹。
- **堡垒机 / JumpServer MFA 全适配**：支持复合堡垒机地址、PuTTY `.ppk` v2/v3（Argon2id）与 OpenSSH PEM 私钥，以及 RFC 6238 TOTP MFA（离线解析 `otpauth://` 与 `otpauth-migration://`，并在建立 TCP 前执行防重放取码）。
- **登录 Shell CLI 探查与实时终端钩子**：通过登录 Shell `PATH` 自动发现远端已安装的 CLI（`claude`、`codex`、`agy`、`bun` 等），并经由 `rtmuxd` Unix 套接字实时推送终端 Agent Hook 事件（`0x3c HookEventPush`）。

### 2. 可选 Linux `/dev/fuse` 本机映射 VFS 与三向热迁移

- **本机持有唯一源码真相**：仓库源文件保留在本机，远端 Agent 直接通过 SSH 调用编译、测试与终端算力。
- **三态同步路由可视化编辑**：通过三框胶囊编辑器直观配置 `:sync`、`:server`、`:hide` 规则，内置常用预设（`core`、`bun-node`、`rust`、`go`、`env-logs`，按需展开 `python`/`c-zig`/`jvm-gradle`），并自动为受 Git 跟踪的文件让路。
- **加密块缓存与 RMA1 三向热迁移**：搭载 `XXH3_128 + AEGIS-128L` CAS 分块缓存与 `RMA1` Zstd LDM 三阶段无损热迁移（`LocalBase <-> RemoteOverlay <-> ExternalTarget`），校验失败自动回滚。
- **会话血缘强隔离**：基于 `(pid, starttime)` LCA 会话血缘校验阻断跨 SSH 会话窥探 FUSE 挂载（即使在非 root 的 rootless `sshd` 下同样生效）；目标机缺少 `/dev/fuse` 时平滑回退至远端磁盘模式。

### 3. 双形态交付 —— 桌面端（Electron）与单文件独立 Web 模式

- **桌面端（`Tether`，`hydev.tether`）**：零侵入 Electron 叠加打包，内含隔离运行时资源、`tether://` 深链映射以及已置空的上游自动更新钩子。
- **单文件独立 Web 模式（`tether`）**：单个可执行文件内置品牌化 Web UI（构建期自动注入 `tether-i18n-patch.<hash>.js` 外置 9 语种补丁，`packages/app/**` 保持零改动）。
- **纯净 Web 自动化模式**：Web 模式默认注入 `TETHER_DISABLE_BUILTIN_BROWSER_TOOLS=1` 禁用仅适用于 Electron 的内置 `<webview>` 浏览器工具，推荐改用外部 CDP / Playwright 浏览器自动化。

### 4. 双开共存与 100% 移动端兼容

- **本地状态彻底隔离**：独立使用 `~/.tether` 主目录、`:6777` daemon 端口（开发模式为 `~/.tether-dev` / `:6778`）及 `tether://` URL 协议，可与官方 Paseo（`:6767`）安全双开共存。
- **原版移动 App 无缝接入**：完全保留线协议与端到端加密中继兼容性，直接连接官方 App Store / Google Play 移动端应用。

## 快速开始

### 单文件独立 Web 模式

```bash
# 启动 Tether 独立 daemon 并打开 Web UI（无头环境加 --no-open）
tether
tether --no-open --listen 127.0.0.1:6777

# 隔离开发模式（~/.tether-dev，:6778）
TETHER_DEV=1 tether --no-open
```

### 桌面端

直接启动 **Tether** 桌面应用（`hydev.tether`）。首次启动会自动初始化 `~/.tether/config.json`，拉起监听 `127.0.0.1:6777` 的内置 daemon，并默认加载支持全部 9 种界面语言的内置 SSH 远端主机插件（`ssh-remote-hosts`）。

### 双 SSH 会话 FUSE 隔离实机核验

```bash
cd tether
bun run probe:dual-fuse -- --target user@bastion:22 --key /path/to/key.ppk --tofu
```

## 专属指南与文档

- [Tether 独家功能使用指南（简体中文）](tether/docs/guides/tether-exclusive-features.zh-CN.md)
- [Tether Exclusive Features Guide (English)](tether/docs/guides/tether-exclusive-features.md)
- [项目规范与主线合并手册](tether/docs/项目规范与主线合并手册.md)

## 致谢、版权与许可

### 上游致敬

Tether 基于 **Mohamed Boudra** 与社区贡献者打造的开源项目 **[Paseo](https://github.com/getpaseo/paseo)** 构建并致以诚挚敬意。仓库中未修改的上游 Paseo 组件继续适用 Apache License, Version 2.0，详见根目录 [LICENSE](LICENSE)。

### 版权与专有许可声明

**Copyright (c) 2026-present He Yang (贺旸, @wildfire / HY-Dev). All Rights Reserved.**

依据 Apache License, Version 2.0 第 4 条末段，Tether 衍生整体、He Yang (贺旸, @wildfire / HY-Dev) 所作全部修改及 `tether/` 目录下的全部原创代码，均适用**免费试用与评估专有许可（Free-to-Use and Evaluation Proprietary License）**，详见 [tether/LICENSE](tether/LICENSE) 与 [NOTICE](NOTICE)：

- **允许**：免费下载、安装并运行官方未修改的 Tether 发行版，仅限于个人开发与评估试用。
- **禁止**：未经事先书面授权，禁止逆向工程、反编译或反汇编（强制性法律另有规定的除外），禁止移除或篡改版权及归属声明，禁止二次分发、修改专有部分，或将 Tether 作为商业 SaaS / 托管服务对外售卖。

### 商标边界与问题反馈

“Paseo” 为其各自所有者（Mohamed Boudra / Paseo）的商标。Tether 为独立项目，与上游 Paseo 无隶属、赞助或背书关系。请将所有 Tether 问题与反馈统一提交至 **[Tether（CNB）](https://cnb.cool/HY-Dev/tether)**，切勿提交至上游 Paseo 仓库。
