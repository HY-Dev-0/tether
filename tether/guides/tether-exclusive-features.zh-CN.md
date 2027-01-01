# Tether 独家功能使用指南

[← 返回 Tether README](../../README.zh-CN.md) · [English](tether-exclusive-features.md) · 简体中文

本指南介绍 **Tether**（`hydev.tether`）的四项进阶工作流：堡垒机 / JumpServer `.ppk` 与 TOTP MFA 配置、三框同步规则与目录无损迁移、单文件独立网页版与外部浏览器自动化，以及双 SSH 会话挂载隔离实机核验。

如在使用过程中遇到问题，欢迎前往 **[GitHub Issues](https://github.com/HY-Dev-0/tether/issues)** 反馈。

## 1. 堡垒机 / JumpServer `.ppk` 与 TOTP MFA 配置

打开 Tether 桌面版或网页版的 **设置 → SSH 远端主机**，点击 **新增主机**：

1. **复合堡垒机地址（`target`）**：填写堡垒机要求的 SSH 目标格式（例如 `user@asset@bastion.example.com:22` 或 `user@host:port`）。
2. **固定主机指纹（可选）**：填写 `SHA256:...` 指纹，遇到意外变更的主机公钥时自动拒绝连接。
3. **私钥（`.ppk` v2/v3 或 OpenSSH PEM）**：可直接粘贴 PuTTY `.ppk` v2/v3（支持 Argon2id 加密密钥）或 OpenSSH PEM 私钥。所有凭据仅以加密形式保存于本机凭据库，列表接口不会返回明文。
4. **私钥口令与登录密码**：编辑已有主机时留空即可保留已保存的秘密。若堡垒机要求在一次密码输入中同时提交密码和验证码，请勾选 **密码末尾自动附加 OTP**（`passwordAppendOtp`）。
5. **TOTP MFA**：粘贴 Base32 密钥、`otpauth://` 链接，或离线 `otpauth-migration://` 导出链接（多账号时可填写提示词定位目标账号）。Tether 在本地按 RFC 6238 生成验证码，并在建立 TCP 连接前完成防重放取码。
6. **整包加密备份**：在 **Argon2id + AES-256-GCM** 备份面板中，可导出或导入全部主机凭据以及主机/项目级同步规则补丁（导出文件为 `.enc.json`，口令至少 4 位）。

> [!TIP]
> 切勿将 `.ppk` 私钥、`.enc.json` 备份文件或原始 `otpauth://` 链接提交到任何 Git 仓库。

## 2. 三框同步规则与目录无损迁移

当远端 Linux 服务器支持 `/dev/fuse` 并开启本机映射工作区时，源码可以保留在本机硬盘，远端 AI 编程助手则直接通过 SSH 使用服务器算力。

### 三框同步规则（`:sync` / `:server` / `:hide`）

规则按固定优先级自动生效，无需手动调整顺序：

1. **默认行为**：`:sync`（本机与服务器双向同步）。
2. **内置预设组**：默认开启 `core`、`bun-node`、`rust`、`go`、`env-logs`，也可按需展开 `python`、`c-zig`、`jvm-gradle`；个人配置文件漫游可使用 `agent-roaming-auth`。
3. **框 1 —— `:server`**：仅在服务器独立读写，适合依赖包、构建缓存与日志（例如 `node_modules/`、`target/`、构建产物目录）。
4. **框 2 —— `:sync`**：例外拉回，将已设为 `:server` 的目录中的少数文件重新纳入双向同步（例如 `dist/**/*.md`）。
5. **框 3 —— `:hide`**：本机私密（最高优先级），即使文件已被 Git 跟踪也会对服务器严格隐藏（例如 `*.ppk`、`*.pem`、`.env.prod*`）。

已被 Git 跟踪的文件遇到内置预设的忽略规则时会自动让路，以保持仓库完整。在批量纯文本编辑视图中，可用 `|` 或换行分隔多条规则（不带前缀时默认视为 `:server`；若文件名本身以冒号开头，请写成 `./:name`）。

### 三向目录无损迁移

在 **SSH 沙箱与同步路由** 面板中，建议先点击 **预检迁移计划 (Dry Run)** 确认影响范围，再执行三阶段无损迁移（本机目录、服务器直通目录与外部路径之间切换）：

- **`RemoteOverlayToLocalBase`**：将仅在服务器存放的目录收回本机托管旁路目录。
- **`LocalBaseToRemoteOverlay`**：将体积较大的目录迁移到服务器本地直通目录。
- **`ReleaseToExternalTarget`**：将目录释放到服务器上的真实外部路径。

迁移过程采用 Zstd LDM 流式传输（`128 MiB` 窗口，自适应 L3–L15 或手动指定 1–19 级），在校验文件清单与 `XXH3_128` 摘要通过后原子切换规则表；任一环节校验失败均会自动回滚。

## 3. 单文件独立网页版与外部浏览器自动化

使用单个可执行文件即可启动 Tether 内置网页界面：

```bash
./tether-linux-x64
./tether-linux-x64 --no-open --listen 127.0.0.1:6777
TETHER_DEV=1 ./tether-linux-x64 --no-open
```

- 正式模式使用 `~/.tether` 与 `127.0.0.1:6777`；开发模式使用 `~/.tether-dev` 与 `127.0.0.1:6778`，可与官方 Paseo（`:6767`）安全并存。
- 独立网页版默认注入 `TETHER_DISABLE_BUILTIN_BROWSER_TOOLS=1`，禁用仅适用于桌面端 Electron `<webview>` 的内置浏览器工具，即使重新加载配置也会保持禁用。
- 如需在网页版中使用浏览器自动化，请将外部 **CDP（Chrome DevTools Protocol）** 或 **Playwright** MCP 服务连接到本地 Chromium / Chrome / Edge（例如启动参数 `--remote-debugging-port=9222`）。

## 4. 双 SSH 会话挂载隔离实机核验

在非 root 权限的 `sshd` 环境中，同一用户的多条 SSH 登录共享同一个 Linux UID。Tether 会校验进程树与会话启动时间的最近公共祖先关系，确保其他 SSH 会话无法读取或干扰当前会话的 `/dev/fuse` 挂载。

可以在本地对真实 Linux 服务器运行探针命令进行验证：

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

常用参数：`--target`、`--key`、`--passphrase`、`--password`、`--password-append-otp`、`--otp`、`--host-key-fingerprint`、`--tofu`、`--agent`、`--local-dir`、`--json`、`--keep-mount`（也支持对应的 `EXT_SSH_*` 环境变量）。

当目标服务器未提供 `/dev/fuse` 时，Tether 会自动回退为常规远端目录模式，SSH 终端与 AI 编程助手仍可正常使用。
