# `tether` 协作与工程指引

`tether/` 是基于 Paseo 稳定版（锚定 `v0.23.2`）构建的**独立、可插拔 SSH 无代理远端执行与可选 FUSE 本机映射 VFS 工程目录**。核心目标：在不改动官方协议（`packages/protocol`）、客户端（`packages/client`）、手机/桌面/Web 应用源码（`packages/app`），且目标服务器仅开放 SSH `22` 端口、不运行 Paseo Daemon 的前提下，完整兼容堡垒机多因子认证、终端、Agent CLI、Git/Diff、文件浏览器与内部 MCP 能力。

## 一、活文档地图、目录职责与唯一真相源

本目录借鉴 `LakeHarvesterV2` 的协作规范——**排期与验收以 `tether/.beads/issues.jsonl` 为唯一真相（`npm --prefix tether run beads -- tree`），设计规范沉淀于 `docs/`，重要权衡写入四段式 `docs/decisions/DEC-*.md`**：

- **[架构设计](docs/架构设计.md)**：双平面无侵入架构（VirtualHost + Directory Plugin）、堡垒机单连接热通道 `rtmuxd`、父级沙箱挂载、`XXH3_128 + AEGIS-128L` 分块 CAS 缓存、动态目录三阶段无损双向热迁移、`rtmux` 中性隐身与自包含凭据包设计。
- **[项目规范与主线合并手册](docs/项目规范与主线合并手册.md)**：稳定版 `vX.Y.Z` 标签单向合并 SOP、冻结主线触点白名单、零 `paseo` 远端痕迹规范、门禁命令与隐私约束。
- **[双仓发布与签名实战手册](docs/双仓发布与签名手册.md)**：三仓职责与零源码泄露边界、CNB/GitHub Variables 与 Secrets 台账、跨编反向拉取、三端签名公证与 `release:ferry` 应急摆渡 SOP（`DEC-021`）。
- **`docs/plans/`**：仅存放当前在途或紧邻就绪单波次的实施计划；当前 `ssh-000`..`ssh-012` 已全部关闭并清理（历史见 Git 提交）。
- **`docs/spikes/`**：隔离实测基准归档（[SPIKE-001](docs/spikes/SPIKE-001-rust-core-and-bun-aot-evaluation.md)：Rust 核心 + Bun `1.5` `--compile --aot` 与 `Bun.Terminal` 对标报告）。
- **`docs/decisions/`**：四段式决策永久溯源簿（`结论`、`实证依据`、`被否决备选与显性代价`、`返工 / 调整成本`）：
  - `DEC-001`..`DEC-010`：已拍板吸收进活文档并随提交 `3c6190aca` `git rm` 收敛（完整历史见 Git 提交 `3c6190aca`）。
  - `DEC-011`..`DEC-021`：已全部经用户拍板确认、吸收进活文档并 `git rm` 收敛（四段式原文完整保存在 Git 提交 `662eb58ce`；涵盖三态同步路由与三框胶囊、`packages/server/` 4 文件 `< 100` 行 IoC 接缝、登录 `PATH` 原生 CLI 探查与 `enableTerminalAgentHooks`、`Tether` 品牌与 `He Yang (贺旸, @wildfire / HY-Dev)` 免费试用 EULA、`linux_sys`/`napi_ffi` 最小 `unsafe` 隔离、零侵入 Electron 叠加层、`LCA(muxPid, fuseSelfPid)` 会话血缘与双 SSH 互探、`targets/` 双形态与禁 Web `<webview>`、全 9 语种外置 i18n 补丁、以及 `(1+3)+4` Rust N-API + Bun `1.5` `--aot` 混合运行时与 CNB/GitHub 双仓签名发布链）。
  - [DEC-022](docs/decisions/DEC-022-electron-bundle-hardening-plugin-wasm-real-os-ci-and-public-export.md)：Electron/宿主产物零源码暴露（`build:host --minify` + `after-pack.cjs` 内层压缩 `serverBundle`）、纯安全 Rust `wasm32-unknown-unknown` 插件同步路由 `.wasm`（`182,093 B` 零导入，四端一致 + Hermes RPC 降级，已删 `tether/zig/`）、三端实机 CI 冒烟矩阵（`ci-linux-sshd-fuse-e2e.ts` / `ci-ui-smoke-e2e.ts` / `Dockerfile.cnb`）、四仓零历史脱敏导出（`export-public-release-repo.ts` -> `HY-Dev-0/tether`）与 `oven-sh/bun` `#51949`–`#51951` 上游缺陷跟进。

| 路径                                            | 核心职责                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ----------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `tether/host/src/auth/`                         | 复合堡垒机目标解析、规范化单账号 TOTP / Google 迁移 URI 解析、PuTTY `.ppk` v2/v3 检查与转换、`SshCredentialStore`（`Argon2id + AES-256-GCM`）                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `tether/host/src/transport/`                    | 单连接多路复用 `ssh2` 客户端（`SingleKeyAgent`）、堡垒机能力探测与 `RtmuxClient` 热通道多路复用 / 中性 `hostbridge` 回环网桥                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `tether/host/src/routing/`                      | 跨端纯 TS 三态同步路由引擎、内置预设组（`Bun/Node`、`Rust`、`Go` 等）、Git 已跟踪保底、三框胶囊切分与 `\|` 批量文本编解码（`DEC-012`）                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `tether/host/src/virtual-host/`                 | Virtual SSH Child Host 运行时、会话协议桥、登录 `PATH` 原生 CLI 探查、`enableTerminalAgentHooks` 实时联动、中性 Agent Hook 视图、`SshConnectedHostsProvider` 与漫游配置隔离（`ssh-004`、`ssh-006` 已关闭）                                                                                                                                                                                                                                                                                                                                                            |
| `tether/host/src/native/`                       | `tether-host-core` N-API 动态/嵌入（`__TETHER_EMBEDDED_NATIVE_CORE__`）加载桥与 Bun/Node 双运行时差分一致性测试                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `tether/host/src/release/`                      | 双仓发布管线、AOT shim、`Bun.Terminal` Windows `.cmd` 转义、`release-fetch-core` / `release-ferry` 与 CI 契约回归测试                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `tether/plugin/`                                | Paseo Directory Plugin 跨端 UI（`paseo-plugin.json`、`index.{server,client}.*`、`shared/`、`server/`、`client/`，含 `DEC-012` 三框胶囊、内嵌零导入 `#![forbid(unsafe_code)]` Rust `wasm32-unknown-unknown` 同步路由 `.wasm` `sync-policy-wasm-bytes.ts` 与 Hermes RPC 降级及沙箱面板）                                                                                                                                                                                                                                                                                |
| `tether/targets/{brand,desktop,standalone,ci}/` | 双形态打包与发布模板层：共享 `brand/` 品牌资源与 Web UI 品牌化脚本（`brand-web-ui.cjs`）、`desktop/` 零侵入 Electron 叠加打包层（`tether-bootstrap.cjs`、`electron-builder.tether.yml`、`after-pack.cjs`、`bin/tether[.cmd]`；`DEC-017`）、`standalone/` Mode `1+3` Bun `--compile --aot` 运行时（`standalone-entry.ts`、`standalone-runtime.ts`、`standalone-roles.ts`、`aot-shims.ts`、`bun-terminal-pty.ts`、`entitlements.mac.plist`；`DEC-019`/`DEC-021`）及 `ci/` 发布与冒烟模板（`github-tether-release.yml`、`github-tether-ci-smoke.yml`、`Dockerfile.cnb`） |
| `tether/host/src/guards/`                       | 自动化隔离守卫（冻结主线 Diff 范围 + `< 100` 行预算 + `DEC-016` `unsafe` 隔离 + 源码/探测脚本/`rtmuxd`/`.node`/`.wasm` 零 `paseo` 与零构建路径扫描）                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `tether/crates/tether-host-core/`               | 零外部依赖宿主机核心 Rust N-API `cdylib`/`rlib`（业务模块全部 `#![forbid(unsafe_code)]`，仅 `napi_ffi.rs` 隔离 5 处 FFI 锚点：`DEC-016`/`DEC-021`；含 `archive`、`sync`、`target`、`totp`、`ppk`）                                                                                                                                                                                                                                                                                                                                                                    |
| `tether/crates/rtmux-protocol/`                 | 零 `unsafe` 二进制帧复用协议、自适应 `zstd` 编解码、双车道调度、`cas_crypto`（37B AAD + 策略强校验）与 `ldm_archive`（RMA1）                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `tether/crates/rtmux-core/`                     | 零 `unsafe` `SyncPolicyRouter`/`OverlayRouter`、`sync_json`、`wasm_abi`、`SandboxRoot`、`MigrationCoordinator`、`MetadataSnapshotCache`、`CasBlobStore`、`DirtyWriteManager`、`LocalHostFs`                                                                                                                                                                                                                                                                                                                                                                           |
| `tether/crates/rtmux-daemon/`                   | 目标机静态守护 `rtmuxd`（业务模块全部 `#![forbid(unsafe_code)]`，仅 `linux_sys.rs` 隔离 2 处 Linux FFI：`DEC-016`；含 `mux`、`fuse_loop`、`lineage`、`vfs_gate`、`exec`、`fs`、`loopback`）                                                                                                                                                                                                                                                                                                                                                                           |
| `tether/scripts/`                               | 独立构建、冒烟与发布工具（`rust-build-utils.ts`、`build-plugin-wasm.ts`、`build-tether-core.ts`、`build-rtmuxd-linux.ts`、`build-standalone.ts`、`build-desktop.ts`、`export-public-release-repo.ts`、`release-fetch-core.ts`、`release-ferry.ts`、`ci-linux-sshd-fuse-e2e.ts`、`ci-ui-smoke-e2e.ts`、`bench-linux-large-heap-spawn.ts`、`audit-i18n.ts`、`ssh-probe.ts`、`ssh-dual-session-fuse-probe.ts`、`beads.ts`）                                                                                                                                              |
| `tether/.beads/issues.jsonl`                    | 波次依赖图、验收标准与实证闭环记录                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |

## 二、主线触点冻结预算（硬门禁）

`tether/host/src/guards/isolation-and-stealth.test.ts` 对相对稳定标签 `v0.23.2` 的全部改动实施自动拦截：

| 主线路径                             | W0 基线预算         | 后续波次上限                                                                                                        | 说明                                                                                                                                                                         |
| ------------------------------------ | ------------------- | ------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `.gitignore`                         | `1` 文件（`+6/-0`） | 保持不变                                                                                                            | 仅忽略 `tether/node_modules/`、`tether/crates/target/`、`tether/dist/`、`tether/release/`                                                                                    |
| `.cnb.yml`                           | `0` 行              | `1` 文件（`DEC-021`/`DEC-022`）                                                                                     | CNB 私有仓 `main`/`feat/ssh-agentless-daemon` 分支 `push` CI 与 `tether-v*` 标签跨编（`Dockerfile.cnb` + `tether-secrets` `imports`；上游 `.github/workflows/` 严格 `0` 行） |
| `packages/protocol/`                 | `0` 行              | **`0` 行**                                                                                                          | 严禁修改官方线协议                                                                                                                                                           |
| `packages/client/`                   | `0` 行              | **`0` 行**                                                                                                          | 严禁修改官方客户端库                                                                                                                                                         |
| `packages/app/`                      | `0` 行              | **`0` 行**（若强需文件树右键行内插槽，单独立项 `DEC-*` 并限 `~10` 行）                                              | UI 默认全部通过 Paseo Directory Plugin 动态下发                                                                                                                              |
| `packages/server/`                   | `0` 行              | `<= 4` 个极薄 IoC 接缝文件、业务净增 `< 100` 行（剔除每文件 1 行 Apache-2.0 §4(b) 变更声明头；`DEC-013`/`DEC-015`） | 仅运行时动态挂载 `VirtualHostProvider` 至 `ConnectedHosts` 与内置插件探测                                                                                                    |
| `NOTICE` / `README*.md`（9 语种）    | `0` 行              | `DEC-015` / `DEC-020` 合规致敬文件、免费试用 EULA 与 9 语种 `Tether` 特色自述（`LICENSE` 严格 `0` 行改动）          | 保留原版 `LICENSE` 并声明 `Tether` 衍生自 Paseo 与商标边界                                                                                                                   |
| `package.json` / `package-lock.json` | `0` 行              | **`0` 行**                                                                                                          | 独立依赖（如 `ssh2`）一律收敛于 `tether/package.json`                                                                                                                        |

## 三、常用门禁命令

在 `tether/` 内执行命令时，`tether/.prototools` 由 `proto` 自动锁版并解析 `bun = "1.5.0"`、`node = "26.15.1"`、`npm = "12.2.3"`、`rust = "1.101.0"`、`zig = "0.17.1"`（无需另装独立工具链）。日常开发、脚本与门禁全部走 `bun 1.5.0` 原生毫秒级管线（免 `tsc`），大波次收尾再补跑主仓 `lefthook` 兼容核查：

```powershell
# 1. 在 tether/ 内执行日常 Bun 毫秒级闭环（推荐）
Push-Location tether
bun run check        # bun check + tsgo -p tsconfig.plugin.json --noEmit + bun lint --max-warnings=0
bun run fmt:check    # bun fmt --check（100 列宽与主仓 oxfmt 字节级一致）
bun test             # 兼容 vitest 导入，运行全部单测、E2E 与守卫测试
bun run build:host   # 构建纯 Node ESM 宿主入口 dist/host/index.js（供 bootstrap.ts 与插件桥接加载）
bun run build:rtmuxd # 通过 proto Rust 1.101.0 + Zig 0.17.1 交叉编译静态 Linux ELF64
bun run build:desktop -- --dry-run # 校验 Tether 零侵入 Electron 叠加打包清单与预编插件产物
bun run build:standalone -- --dry-run # 校验 Tether 单文件独立运行时打包清单与预编插件产物
bun run beads tree
bun run beads ready
bun run beads decisions
cargo test --offline --config crates/.cargo/config.toml --manifest-path crates/Cargo.toml
Pop-Location

# 2. 仓库根目录核对主仓 lefthook 兼容与零污染（W0 仅允许 .gitignore）
$env:PATH = "$HOME\.proto\tools\node\26.15.1;$env:PATH"
npm run format:check:files -- .gitignore tether/AGENTS.md tether/package.json tether/tsconfig.json tether/vitest.config.ts tether/docs tether/host tether/plugin tether/scripts tether/targets
npm run lint -- tether/host tether/scripts tether/plugin tether/targets/brand/brand-web-ui.cjs tether/targets/standalone tether/targets/desktop/tether-bootstrap.cjs tether/targets/desktop/after-pack.cjs tether/vitest.config.ts
git diff --stat v0.23.2
```

## 四、六条不可逾越的硬红线

1. **严禁触碰主守护进程 `:6767`**：开发与验证仅使用隔离临时目录、本地 mock SSH server 或 dev 端口 `6768`。
2. **目标机零 `paseo` 痕迹**：远端二进制、缓存目录、挂载参数、`ps aux`、`env`、MCP 服务名与路径、SSH 探测信标均不得出现大小写不敏感的 `paseo`（统一使用 `rtmux` / `rtmuxd` / `hostbridge` / 随机十六进制信标）。
3. **零真实凭据入库或落日志**：严禁把用户的 `.ppk` 私钥内容、解密口令、登录密码、真实 TOTP secret 或 `otpauth-migration://` 原文写入仓库文件、测试夹具或对话输出。
4. **仅合并官方纯稳定版标签**：`feat/ssh-agentless-daemon` 仅从 `vX.Y.Z` 稳定 tag 合并升级（当前 `v0.23.2`），严禁合入 `main`、`-beta.*` 或 `-nightly.*`。
5. **单波次小步闭环、严禁跑全量主仓测试**：仅跑靶向文件（`vitest` / `cargo test`）；触及主线代码前必须先核实触点白名单并在 `DEC-*` 记录原因与替代评估。
6. **工具链统一由 `proto` 纳管锁版**：所有运行时与编译工具链（Bun / Node / npm / Rust / Zig）一律由本机 `proto` 管理并在 `tether/.prototools` 锁版，**严禁绕过 `proto` 自行下载、安装或混用独立工具链副本**。

## 五、铁三角多代理流水线、双闸门与主控空闲纪律

借鉴 `LakeHarvesterV2` 协作规范，主对话严格作为 `[MASTER]` 调度与沟通界面，**把重实现与深度审查全部卸载到后台子代理**，做到“自动往前推、主控保持空闲随时可聊、决策可追溯可回滚”：

1. **三角色、写权限隔离与双向/横向讨论（统一走 `paseo` MCP 独立会话，`DEC-009`）**：
   - **`[MASTER]`（主对话）**：**永远保持空闲以配合用户沟通**；严禁使用进程内 `invoke_subagent`（避免用户发言触发 `user force cancellation` 连坐后台），统一经 **`paseo` MCP**（`create_agent` + `subscribe: true` + `send_agent_prompt` 默认 `activeTurnBehavior: "queue"`）调度独立 Paseo Agent；严禁亲手修改 `.ts`/`.rs` 业务源码，严禁轮询等待后台；唯一可写文件为 `AGENTS.md`、`docs/`、`docs/decisions/DEC-*.md` 与 `.beads/issues.jsonl`；负责执行 **派单前全链路预审 + 送审/闭环前 `git diff` 复核双闸门**、审查缺陷三栏分诊、记录自主决策、收口门禁与波次接力。
   - **`[DEV-1]`（独立 Paseo 会话，`antigravity/gemini-pro-orchestrator-neon`，`modeId: "full-access"`）**：**同一时刻互斥最多 1 个**（防止同一工作树写冲突）；严禁修改 `AGENTS.md`、`docs/`、`.beads/` 及非本波次授权的上游文件；严格遵循 **Red-First 对抗性 TDD/E2E**（先写坏用例跑红留证，再改实现跑绿）、`proto` 锁版、`#![forbid(unsafe_code)]`、零 `paseo` 痕迹并执行靶向门禁。
   - **`[REVIEW]`（独立只读 Paseo 会话，`antigravity/gemini-pro-orchestrator`，`modeId: "full-access"`）**：主仓 100% 只读，与 `[DEV-1]` 独立视角盲审；**全口径同审源码、自动化测试（断言强度、负例/故障注入、禁静默跳过与资源泄漏）及活文档/Beads（去滞后、口径与命令真实一致）**；仅报告真实缺陷（附 `file:line`、失效场景与最小修法），零风格琐碎建议；可与不同模块的 `[DEV-1]` 并行执行。
   - **主子与子子讨论护栏**：利用 Paseo `v0.23.2` 内置 `reportTracker`/`isNotificationLoop` 去重，开放 `[DEV-1]`/`[REVIEW]` 与 `[MASTER]` 双向沟通及 `[DEV-1]` ↔ `[REVIEW]` 直接技术求证，统一遵守：① 一律用 `activeTurnBehavior: "queue"`（禁 `interrupt` 打断在途回合）；② 禁礼貌空回（“收到/谢谢”）且同一争议最多来回 **2 轮**（未收敛立即交 `[MASTER]` 裁决并记 `DEC-*`）；③ `[REVIEW]` 永远只读，红线/范围/最终关单归口 `[MASTER]`。
2. **双轨自主决策簿（不打断、不黑箱）**：
   - 凡可逆、边界清晰的工程权衡与顺序决策，**不发 A/B/C 选择题停下来等人**，由 `[MASTER]` 选最优解写入 `tether/docs/decisions/DEC-*.md`，状态标为 `主控自决·待人复核（已按最优方案推进）`，用户随时可翻案重排。
   - 仅当涉及破坏性动作、真实外部凭据、超出冻结预算改动主线或不可逆安全边界时，才升级请示用户。
3. **分级双轮评审与收口上限**：
   - **纯小改/文档**：免 `[REVIEW]`，门禁通过直接收口。
   - **跨模块状态机、加密、传输、FUSE 或主线接缝（`> 200` 行或高风险）**：强制 1 轮独立盲审 `[REVIEW]`；对 `[MUST-FIX]`/`[SOLVE-BY-DELETE]` 由 `[DEV]` 修复后最多复审 **1 轮（上限共 2 轮）**，避免无限来回打磨。
4. **单波次自动接力**：
   - 每当后台 `[DEV]` 或 `[REVIEW]` 回传消息唤醒 `[MASTER]`，立刻分诊 → 修复/闭环 → 更新 `beads` 状态与 `DEC-*` → 自动派发下一就绪波次，再以简短摘要回报用户并**立即结束回合保持空闲**。
