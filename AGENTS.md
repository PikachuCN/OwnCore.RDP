# AGENTS.md — OwnCore.RDP 工程规范与蜂群协作准则

本文档面向参与 **OwnCore.RDP** 全栈开发、重构与质量验收的全体工程师及并行 AI 智能体，确立架构边界、客户端体积瘦身红线、视觉与安全不变量、依赖锁定基线及构建提交标准。所有代码变更在提交前均须满足本文档约束。

---

## 1. 已确认的 8 项核心架构边界

以下架构决策已锁定，未经协调器与用户明确批准，严禁擅自变更：

1. **RDP 引擎**（已由用户明确批准架构变更）：采用 **Windows 原生 `mstscax.dll` ActiveX（`MsRdpClient10NotSafeForScripting`，按需回退至 `MsRdpClient9` / `MsRdpClient8`）**引擎，通过纯 Rust Win32 COM 零外部 Crate 宿主接入并继续保留 `RdpBackend` Trait 抽象解耦，提供 100% 微软原生 RDP 10+ 渲染、动态分辨率、智能缩放与无双光标/零光标错位体验，同时进一步压缩客户端单文件体积。
2. **服务端持久化**：采用 **Turso (`libsql`) + 本地 SQLite** 共用一套 SQL Schema，通过 `StorageBackend` 异步 Trait 隔离存储层，同时兼容 Vercel Rust Serverless 与单二进制自托管。
3. **双模式工作流与逐机分级安全**：2FA 解锁会话后支持快速管理与一键/批量连接；支持逐主机/逐分组标记「高敏强审批」与「手机 Vault」模式；支持**云端 2FA 内存会话（默认）**、**个人机本地离线加密库（`.ocdb`）**与**公共机零落地访客模式**自由切换。
4. **加密与全栈 2FA**：云端零知识 E2EE 密文库 + 手机端本地 Vault（IndexedDB + P-256 ECDH 端到端信封）双模型；支持 WebAuthn Passkey 扫码 + RFC 6238 TOTP 动态码 + 延迟原子消费恢复码。
5. **统一代理池**：内置 `Direct`、`SOCKS5`（远端 DNS 解析）、`HTTP/HTTPS CONNECT`、Windows 系统代理与 `russh` SSH 跳板机隧道，遵循 `Host -> Group -> Global -> Direct` 三级继承，并为控制面 API 提供独立代理开关；`Direct` 直连时直接将真实 `host:port` 交予 `mstscax.dll`（不经本地回环、零额外证书主机名告警），走代理时通过一次性本地 `127.0.0.1:0` 回环隧道透明桥接至 `owncore-proxy` 代理池（30 秒超时、接入首个连接后立即关闭监听端口）。
6. **多机工作台与原生窗口群控**：GPUI 管理端与独立原生 Win32 会话窗协同，支持独立顶层会话窗（含无边框全屏悬浮连接栏、Win11 暗黑标题栏、动态分辨率与智能缩放）以及多显示器一键排列（自适应网格平铺 / 水平 / 垂直 / 层叠 / 批量最小化与还原）；群控广播定位 ActiveX 内部输入窗口（`UIMainClass -> UIContainerClass -> IHWindowClass`），支持主控到受控会话的归一化比例坐标 / 1:1 像素坐标映射、物理扫描码/虚键键盘广播、Unicode 文本与组合键直发，以及 `Ctrl+Alt+Pause` 全局紧急熔断。
7. **账号模型**：个人使用优先，同时支持可选多用户隔离空间（管理员可生成邀请链接、禁用账号与检索审计日志，各用户 E2EE 密文空间严格按 `user_id` 隔离）。
8. **桌面平台、本地化与皮肤**：Windows 10/11 x64 优先（抽象 `platform` 层便于扩展 macOS/Linux）、默认简体中文（预留 i18n 扩展点）、GPUI 声明式 `skin.json` 且兼容直接导入 `ClashTest` `.zip` 皮肤包。

---

## 2. 架构分层与 Crate 职责边界

工作区严格保持**有向无环依赖（DAG）**，严禁循环依赖、跨层越权调用以及客户端与服务端依赖交叉污染。

```text
服务端侧依赖方向：
  server-vercel / owncore-server-cli
        -> owncore-server-core
        -> owncore-storage / owncore-crypto / owncore-protocol

桌面端侧依赖方向：
  owncore-desktop
        -> owncore-skin (独立主题与壁纸管线)
        -> owncore-vault -> owncore-proxy / owncore-crypto / owncore-protocol
        -> owncore-rdp   -> owncore-proxy / owncore-crypto / owncore-protocol
```

| Crate / 目录 | 职责与边界 | 允许依赖的内部 Crate | 严禁引入 |
| --- | --- | --- | --- |
| `crates/owncore-crypto` | 密码学原语、`SecretString`/`SecretBytes`（`Zeroizing`）、Argon2id/PBKDF2 封装 VMK、AES-256-GCM、P-256 ECDH+HKDF 信封 | 无（纯叶子包） | 网络、磁盘 I/O、UI、数据库 |
| `crates/owncore-protocol` | API DTO、Vault 资产模型、Host/Group/Proxy/RDP/2FA 协议与统一错误码 | 无（纯契约包） | 密码学实现、I/O、数据库、UI |
| `crates/owncore-storage` | `StorageBackend` 异步 Trait、`LibSqlStorage`（Turso / SQLite）与编号 SQL 迁移 | `owncore-protocol` | HTTP 路由、GPUI、RDP 引擎 |
| `crates/owncore-server-core` | 无状态 Axum 0.8 路由、WebAuthn/TOTP/恢复码、配对与审批、Vault 同步、管理与审计、安全中间件、内嵌 `web/` | `owncore-crypto`, `owncore-protocol`, `owncore-storage` | `gpui`, `owncore-rdp`, `russh`, `image`, `zip`, 桌面系统库 |
| `crates/owncore-server-cli` | 单二进制自托管服务端入口与 CLI 运维命令（`serve` / `migrate` / `backup` / `recover-admin` / `cleanup`） | `owncore-server-core`, `owncore-storage`, `owncore-protocol`, `owncore-crypto` | 桌面端一切组件 |
| `server-vercel` | Vercel Serverless Rust 入口（`vercel_runtime 2.x` 托管 `api/index.rs`） | `owncore-server-core` | 桌面端一切组件与本地持久化假定 |
| `crates/owncore-proxy` | 统一异步代理拨号器（Direct / SOCKS5 / HTTP CONNECT / System / SSH 跳板机）、三级继承解析与探活 | `owncore-crypto`, `owncore-protocol` | `axum`, `libsql`, `gpui`, `owncore-rdp` |
| `crates/owncore-rdp` | `RdpBackend` Trait、纯 Rust Win32 COM `mstscax.dll` ActiveX 宿主、一次性 `127.0.0.1:0` 代理回环隧道、独立原生 Win32 会话窗与多屏排列、窗口层群控广播器 | `owncore-crypto`, `owncore-protocol`, `owncore-proxy` | `axum`, `libsql`, `gpui`、第三方重型 RDP 协议/COM 依赖 |
| `crates/owncore-vault` | 桌面端双模式保险库（云端 E2EE / 本地 `.ocdb` / 访客零落地）、剪贴板正则/CSV/`.rdp` 导入、`.ocbackup` 导出与自动快照 | `owncore-crypto`, `owncore-protocol`, `owncore-proxy` | `axum`, `libsql`, `gpui`, `owncore-rdp` |
| `crates/owncore-skin` | GPUI 声明式主题 `ResolvedTheme`、4 套零位图内置皮肤、壁纸模糊管线、ClashTest `.zip` 兼容导入与目录热重载 | 无（可选轻量依赖 `owncore-protocol`） | 服务端、网络请求、密码学密钥管理 |
| `crates/owncore-desktop` | Windows GPUI 主程序、Win11 DWM 材质、单实例互斥、系统托盘、12 个精简 UI 原语与全部业务视图 | `owncore-crypto`, `owncore-protocol`, `owncore-proxy`, `owncore-rdp`, `owncore-vault`, `owncore-skin` | `axum`, `libsql`, `vercel_runtime`, `webauthn-rs`, `totp-rs`, `clap`，以及直接依赖 `rust-embed`（注：`gpui 0.2.2` 经 `gpui_util` 存在受控传递依赖 `rust-embed`，属已知可接受项） |
| `web/` | 手机端与管理端静态 Web UI（零外部 CDN、零 Emoji、原生 WebCrypto + IndexedDB） | 仅通过 HTTP JSON 与服务端交互 | 外部 CDN 脚本/字体、前端重型打包框架 |

**前后端硬隔离红线**：`owncore-desktop` 绝对禁止直接或间接依赖任何服务端 Crate；`owncore-server-core` 与 `server-vercel` 绝对禁止依赖任何 GUI、RDP 或桌面平台 Crate。

---

## 3. 客户端体积瘦身硬指标（核心红线）

**「客户端软件要小巧」**为本仓库一票否决级红线，所有依赖变更与桌面端开发必须遵守：

1. **强制 Release 瘦身 Profile**：根 `Cargo.toml` 中的 `[profile.release]` 必须永久保留：
   ```toml
   [profile.release]
   opt-level = "z"
   lto = "fat"
   codegen-units = 1
   strip = "symbols"
   panic = "abort"
   ```
2. **默认禁用冗余特性**：向工作区新增或修改任何第三方 Crate 时，必须优先配置 `default-features = false`，仅显式启用实际用到的最小特性子集。
3. **单一纯 Rust TLS 与底层加密栈**：
   - 全工作区客户端路径统一锁定 `rustls`（`0.23`）+ `ring` 后端（`reqwest` 使用 `rustls-no-provider` 配合进程启动安装 `ring` 默认提供器；`tokio-rustls` 使用 `ring`；`russh` 使用 `ring`）；RDP 会话则直接复用 Windows 系统内置 `mstscax.dll` 的原生 CredSSP/TLS 栈，彻底剥离第三方 RDP 协议栈及其传递依赖（`sspi`、`picky`、`cryptoki` 等）。
   - **严禁引入 `openssl` / `openssl-sys` / `native-tls` / `aws-lc-rs` 造成双 TLS 栈或外部 CMake/NASM 构建依赖**。
   - 新增网络依赖后必须运行 `cargo tree -p owncore-desktop -i openssl-sys`、`cargo tree -p owncore-desktop -i native-tls`、`cargo tree -p owncore-desktop -i aws-lc-rs` 确认全部为空。
4. **轻量原生 GPUI + 零外部 Crate Win32 COM 宿主**：
   - 桌面端直接使用官方轻量 `gpui = "0.2.2"`（`default-features = false, features = ["windows-manifest"]`），在 `owncore-desktop/src/ui/primitives.rs` 中自建 12 个 ClashTest 风格精简 UI 原语。
   - RDP 引擎通过纯 Rust `extern "system"` Win32 COM/OLE FFI（直链系统 `ole32`、`oleaut32`、`user32`、`gdi32`、`dwmapi`、`kernel32`）零外部 Crate 接入 `mstscax.dll`，进一步瘦身客户端二进制体积。
   - **严禁引入 `gpui-component` 等携带 `tree-sitter` / Markdown / 代码编辑器 / 图表膨胀依赖的整套重型组件库**。
   - **严禁引入 WebView2、Electron、WASM 运行时、无头浏览器、重型图表库或视频转码库**。
5. **零内嵌大字体与按需资源**：
   - **严禁向二进制内嵌中文字体或完整字体文件**；直接使用 Windows 系统原生字体栈：`Segoe UI Variable Text`、`Microsoft YaHei UI`、`Cascadia Code`、`Consolas`。
   - 仅按需内嵌实际页面使用到的极简 Lucide 矢量 SVG 图标子集（严禁整包打包上千个无用图标）。
   - 内置 4 套皮肤（`default`、`aurora-glass`、`amber-mist`、`emerald-depth`）严禁内嵌任何位图壁纸，统一由纯光学渐变渲染。
6. **多媒体与压缩依赖精简**：
   - `image` 仅允许启用 `default-features = false, features = ["png", "jpeg", "webp"]`（严禁开启 `rayon`、`avif`、`exr`、`tiff`、`gif`、`bmp` 等重型特性）。
   - `zip` 仅允许启用 `default-features = false, features = ["deflate-flate2-zlib-rs"]`（严禁引入 `bzip2`、`lzma`、`zstd`、`xz`、`ppmd`）。
   - `qrcode` 仅允许启用 `default-features = false, features = ["std", "svg"]`。
7. **Release 体积监控红线**：
   - 目标产物为 Windows 单文件免安装 `owncore-desktop.exe`，不附带冗余外部运行时 DLL（Windows 系统内置 `mstscax.dll` 在运行时通过 COM 动态加载）。
   - 切换为纯 Rust Win32 COM 零外部 Crate 接入 `mstscax.dll` 并剥离第三方 RDP 协议依赖后，桌面端 Release 体积目标基线收紧至 `<= 12 MB`，硬警戒红线收紧至 `18 MB`；任意单次功能迭代若导致 `.exe` 体积增长超过 `1.5 MB`，必须提交 `cargo bloat` / `cargo tree` 分析说明并经 `@verifier` 复核。

---

## 4. 已锁定核心依赖版本清单（Windows MSVC `rustc 1.96.1` 实测）

以下版本已在 Windows x64 MSVC (`rustc 1.96.1` / Rust Edition `2024` / `rust-version = "1.94"`) 环境完成 `Cargo.lock` 锁定与 `cargo check --workspace` 实测验证；未与协调器对齐前，请勿私自升降主版本或新增重复版本 Crate：

| 领域 | Crate 名称 | 锁定版本 | 关键特性配置与选型依据 |
| --- | --- | --- | --- |
| 桌面 UI 框架 | `gpui` | `0.2.2` | `default-features = false, features = ["windows-manifest"]`；仅拉入轻量原生 GPU 渲染管线，规避重型组件库与 `tree-sitter` 膨胀 |
| RDP 协议引擎 | 零外部 Crate（系统 `mstscax.dll`） | Windows 原生 COM | 通过纯 Rust Win32 COM/OLE FFI（`ole32`/`oleaut32`/`user32`/`gdi32`/`dwmapi`/`kernel32`）直接宿主化 `MsRdpClient10NotSafeForScripting`，零第三方 RDP 协议 Crate 依赖，进一步瘦身客户端体积 |
| SSH 跳板机 | `russh` | `0.65.1` | `default-features = false, features = ["ring", "flate2", "rsa"]`；锁定 `0.65.x` 稳定版本并禁用 `aws-lc-rs`，与全工作区 `rustls + ring` 栈一致 |
| HTTP 与 TLS | `reqwest` / `rustls` / `tokio-rustls` / `ring` | `0.13.5` / `0.23.48` / `0.26.6` / `0.17.14` | 客户端全链路单一 `rustls 0.23` + `ring`，`reqwest` 采用 `rustls-no-provider` |
| 服务端路由 | `axum` / `tower-http` | `0.8.9` / `0.7.1` | 精简启用 `http1`、`json`、`query`、`tokio`、`limit`、`set-header`、`trace` |
| Serverless 入口 | `vercel_runtime` | `2.4.1` | `default-features = false, features = ["axum"]`，原生对接 Fluid Compute 与 Axum Router；`server-vercel` 作为 Workspace 成员统一锁定 `Cargo.lock` |
| 数据库存储 | `libsql` | `0.10.0` | `default-features = false, features = ["core", "remote", "tls"]`，裁剪 `replication`/`sync` 避免引入 `tonic`/gRPC 膨胀 |
| 2FA 认证 | `webauthn-rs` / `totp-rs` | `0.6.2` / `6.0.0` | `webauthn-rs 0.6` 已全面转向纯 RustCrypto（零 OpenSSL），开启 `danger-allow-state-serialisation` 支持 Serverless 无状态挑战存储；`totp-rs` 开启 `zeroize` |
| 密码学底座 | `argon2` / `aes-gcm` / `p256` / `hkdf` / `pbkdf2` / `sha2` / `hmac` / `zeroize` | `0.6.0` / `0.11.1` / `0.14.0` / `0.13.0` / `0.13.0` / `0.11.3` / `0.13.0` / `1.9.2` | 统一 RustCrypto 最新代数，全量开启 `zeroize` 特性 |
| 皮肤与桌面辅助 | `image` / `zip` / `notify` / `qrcode` / `tray-icon` / `muda` | `0.25.10` / `9.9.0` / `9.0.0` / `0.15.0` / `0.28.0` / `0.22.2` | 全部 `default-features = false` 最小裁剪；后续桌面端若直接调用 Win32 DWM API，须复用 `gpui 0.2.2` 已锁定的 `windows = "0.61"` 避免引入第三份 `windows` 绑定 |

---

## 5. ClashTest 视觉美学与皮肤红线

桌面端（`owncore-desktop`、`owncore-skin`）与移动端（`web/`）必须严格贯彻以下视觉不变量：

1. **全项目绝对零 Emoji**：
   - UI 文案、按钮、导航项、分组名、徽章、空状态、通知、日志、文档与 Git 提交信息中**严禁出现任何 Emoji 或粗糙文字符号**（如对勾、叉号、国旗、锁头、火焰、火箭等字符）。
   - 所有图标统一使用精简内嵌 Lucide 1.5px–1.75px 线性 SVG 图标与几何状态圆点。
2. **克制中性色板与 1px 细线体系**：
   - 浅色模式主画布 `#FBFBFD`，卡片表面 `#FFFFFF`，次级内嵌 `#F4F4F6`。
   - 深色模式主画布 `#09090B`，卡片表面 `#111114` / `#141418`，次级内嵌 `#18181C`。
   - 5 档语义微彩（Accent / Emerald / Amber / Rose / Violet）仅用于状态点、指标数值与轻描边，严禁大面积高饱和色块。
   - 玻璃容器采用 1px Hairline 描边与顶部 1px 镜面高光（窗口失焦时自动调暗高光）。
3. **等宽数字与无边框标题栏**：
   - 所有端口、延迟（ms）、在线会话数、倒计时、版本号、统计指标强制启用 `tnum` 等宽数字特性，防止刷新抖动。
   - 主窗口采用 **38px 无边框自绘标题栏**，承载窗口拖拽、品牌标识、2FA/在线状态胶囊与原生最小化/最大化/关闭按钮。
4. **Win11 DWM 材质与优雅降级**：
   - Windows 11 22H2+（Build >= 22621）支持 `DwmSetWindowAttribute` 实时无重启切换 `Acrylic`（液态玻璃）/ `Mica`（云母）/ `Solid`（纯色）并与暗黑标题栏边框同步。
   - Windows 10 及更低版本优雅降级为 `Solid` 叠加内置光学皮肤，不得崩溃或出现透明残影。
5. **12 个统一基础原语**：
   - 桌面端所有页面优先复用 `owncore-desktop/src/ui/primitives.rs` 中的 `SurfaceCard`、`PageHeader`、`SectionHeader`、`Button`、`ToggleSwitch`、`SegmentedControl`、`KpiTile`、`Badge`、`CheckBox`、`SettingRow`、`RangeSlider`、`EmptyState`。
6. **声明式 `skin.json` 与 ClashTest `.zip` 皮肤包兼容**：
   - 皮肤清单遵循 Schema v1 存放在 `./data/skins/<id>/skin.json`，禁止与内置 ID（`default`、`aurora-glass`、`amber-mist`、`emerald-depth`）冲突。
   - 导入 `ClashTest` `.zip` 皮肤包时自动提取 `accentColor`、深浅壁纸、`cardRadiusPx`（`8..=24`）、`preferredTheme`、`preferredMaterial`、`glass` 参数，安全忽略 Web 专用 `theme.css` 并明确提示兼容模式导入。
   - 导入器必须强制执行安全防线：压缩包最多 `100` 个文件、解压上限 `50 MB`、拦截 Zip-Slip 路径穿越与软链接、按文件魔数校验图片格式（PNG/JPEG/WebP，单张 <= `25 MB`）、SHA-256 去重壁纸与临时目录 Staging + `.bak` 原子回滚。

---

## 6. 安全红线（零容忍约束）

1. **强制内存清零与防泄漏**：
   - 所有主口令、VMK、会话令牌、私钥、TOTP 密钥、RDP 凭据均须封装为 `owncore_crypto::SecretString` / `SecretBytes`（底层 `Zeroizing`），严禁明文 `Debug`、严禁打印至 `tracing` 日志、严禁拼入 `Error` 文案；向 `mstscax.dll` 注入的 UTF-16 `BSTR` 密码须在调用返回后立即原地清零再 `SysFreeString`，并在 `OnLoginComplete` 与会话关闭时二次写入空串擦除。
   - 桌面端公共机零落地访客模式（`VaultRuntimeMode::GuestZeroDisk`）下，严禁任何磁盘写入（含缓存、日志、历史记录、快照与配置文件）。
2. **云端零知识与端到端信封**：
   - 云端密文库条目加密必须使用随机 12 字节 Nonce 与 `AES-256-GCM`，并严格绑定 AAD `owncore-vault-v1:{user_id}:{record_id}:{version}`。
   - 手机到电脑端到端信封必须使用 `P-256 ECDH + HKDF-SHA256(salt = pairing_id, info = "owncore-phone-v1:" + ticket_id, L = 32) + AES-256-GCM`，AAD 严格绑定 `pairing_id + ticket_id + host + port`，有效期严格校验 `now < expires_at <= now + 90s`。
   - 桌面端 `claim` 票据必须原子执行：并发抢占仅允许成功 1 次，消费瞬间立即擦除数据库中的 `envelope` 字段。
3. **服务端边界与无状态认证防护**：
   - 全站响应统一注入 `Cache-Control: no-store`、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、严格 CSP 与（HTTPS 下）HSTS。
   - 客户端 `/api/v1/*` 接口必须拒绝携带 `Origin` 请求头与 `Cookie`。
   - Web 变更接口强制校验 `__Host-OwnCore` Cookie（`HttpOnly; Secure; SameSite=Strict`）、`X-CSRF-Token` 与精确 `Origin == OWNCORE_ORIGIN`；单次请求体上限统一为 `512 KiB`。
   - WebAuthn 挑战状态必须序列化持久化至数据库 `webauthn_challenges` 表并设短 TTL（适配无状态 Vercel Serverless），严禁依赖进程内存状态。
   - **恢复码延迟原子消费**：恢复码仅在用户完成重绑 Passkey/TOTP 验证后原子标记 `consumed_at`，严禁在启动恢复流程时提前销毁。
   - **TOTP 防重放与 `auth_epoch` 吊销**：TOTP 校验须记录 `last_used_step` 拦截同一 30 秒时间步重放；用户禁用、凭据吊销或重置账号必须递增 `auth_epoch`，立即失效所有既有 Web Session、配对会话与未消费票据。
4. **诚实汇报安全与验收边界**：
   - 不宣称能够防御已被恶意软件或特权调试器沦陷的终端内存读取；不将模拟测试冒充为真机/真实 RDP 服务器验收。

---

## 7. Windows PowerShell 5.1 开发与测试约束

1. **PowerShell 5.1 语法约束**：
   - 当前环境为 Windows PowerShell 5.1，**严禁使用 `&&` 或 `||` 连接命令**；多条命令必须使用分号 `;` 分隔并检查 `$LASTEXITCODE` 或 `$?`。
   - 严禁假定 POSIX 工具参数（如 `rm -rf`、`head -n`、`grep`），优先使用原生 PowerShell Cmdlet。
2. **受限沙箱下的 MSVC 链接器与 C 编译环境**：
   - 在受限 Windows 沙箱中，`vswhere` COM 查询可能被拦截导致 `rustc` 报 `linker link.exe not found`；此外 `libsql-sqlite3-parser 0.13.0` 的 `build.rs` 调用 `cl.exe` 时未指定 `/Fo`，会在只读 Cargo Registry 缓存目录写入 `lemon.obj`。遇到上述情况时，在当前命令中注入 VS 2022 BuildTools、Windows SDK 与可写 `CL` 目标目录即可在沙箱内正常编译（无需退出沙箱）：
     ```powershell
     New-Item -ItemType Directory -Force 'target\cl-obj' | Out-Null
     $msvc = 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207'
     $sdk = 'C:\Program Files (x86)\Windows Kits\10'
     $sdkVer = '10.0.26100.0'
     $env:PATH = "$msvc\bin\Hostx64\x64;$sdk\bin\$sdkVer\x64;$env:PATH"
     $env:INCLUDE = "$msvc\include;$sdk\Include\$sdkVer\ucrt;$sdk\Include\$sdkVer\shared;$sdk\Include\$sdkVer\um;$sdk\Include\$sdkVer\winrt"
     $env:LIB = "$msvc\lib\x64;$sdk\Lib\$sdkVer\ucrt\x64;$sdk\Lib\$sdkVer\um\x64"
     $env:VCINSTALLDIR = 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\'
     $env:VCToolsInstallDir = "$msvc\"
     $env:CL = '/Fo"' + (Resolve-Path 'target\cl-obj').Path + '/"'
     cargo check --workspace --offline
     ```
3. **标准验证门禁**：
   每次提交代码或交付阶段成果前，必须全部通过：
   ```powershell
   cargo check --workspace
   cargo test --workspace
   cargo clippy --workspace --all-targets -- -D warnings
   ```

---

## 8. 全局中文 Git 版本提交与发布规范

1. **每次完成操作必提交（硬性流程约束）**：
   - 每次完成一次独立操作（包括功能实现、缺陷修复、重构优化、脚本调整、配置变更或文档更新等）并确认改动有效后，**必须立即执行本地 `git commit`**，保持工作区干净且每次操作对应清晰可追溯的提交记录，严禁将未提交改动跨任务堆积。
   - **本地提交边界**：日常开发中默认仅执行本地 `git commit`，除非用户明确要求或执行发布脚本 `scripts/release.ps1`（默认自动推送），否则严禁擅自执行 `git push`。
2. **全程中文**：每次 Git 版本提交信息必须全程使用中文（包括类型前缀、范围、标题与正文），严禁使用英文前缀（如 `feat:`、`fix:`、`docs:`、`chore:`）或纯英文提交信息，严禁包含任何 Emoji；仅在必要时于中文描述中保留关键技术术语、代码标识符或文件名。
3. **统一格式与白名单类型**：
   - 格式：`<中文类型>(<中文范围>): <中文描述>` 或 `<中文类型>: <中文描述>`。
   - **允许的类型仅限以下 10 种**：
     - `新增`（新功能或新模块底座）
     - `修复`（缺陷修复）
     - `优化`（性能、体积或体验改进）
     - `重构`（结构调整，不改变外部行为）
     - `文档`（README、AGENTS、设计/部署文档更新）
     - `测试`（单元、集成或互操作测试）
     - `样式`（界面视觉或代码格式调整）
     - `构建`（依赖锁定、Cargo/Vercel 构建与 CI 配置）
     - `维护`（配置与杂项整理）
     - `回滚`（撤销历史提交）
   - 合规示例：
     - `构建(仓库): 初始化 Git 仓库、README、AGENTS 规范与 Cargo 工作区底座`
     - `新增(密码学): 实现零知识 E2EE 保险库与 P-256 端到端信封`
     - `修复(认证): 确保恢复码仅在重绑验证成功后原子消耗`
4. **Windows UTF-8 防乱码提交方式**：
   - 在 Windows PowerShell 5.1 中提交中文日志时，优先将 UTF-8（无 BOM）提交说明写入临时文件，通过 `git commit -F <临时文件>` 完成提交，并立即删除临时文件，确认 `git log -n 1` 中文显示正常且 `git status` 干净。
5. **发布脚本定位（极速云端 Release 模式）**：
   - `scripts/release.ps1` 仅作为轻量 Release 发布触发脚本使用：默认仅执行版本号递进、`cargo metadata --offline` 零编译同步 `Cargo.lock`、规范中文提交与附注标签 `vX.Y.Z`，并**默认自动推送分支与标签至远端**触发 GitHub Actions（`.github/workflows/release.yml`）云端统一完成门禁校验与多平台瘦身 Release 构建发布，保证秒级发版速度。
   - 若仅需在本地打标签暂不推送，可传入 `-NoPush`；确需在本地额外复核门禁或本地打包归档至 `dist/` 时，可按需显式传入 `-Verify`、`-LocalBuild` 或 `-BuildServer`；旧参数 `-Push`、`-SkipTests` 与 `-SkipBuild` 均保留兼容。

---

## 9. 多智能体并行协作防冲突约定

- 每位并行作者严格只编辑自己认领的 Crate 目录与明确授权的共享文件，**禁止两位作者同时修改根 `Cargo.toml` 或同一源文件**。
- 若业务实现确需新增第三方依赖，须先检查是否已有可复用工作区依赖、是否遵守 `default-features = false` 与单一 `rustls + ring` 栈约束，并在公告板同步后再修改根 `Cargo.toml`。
- 交付前须运行完整 `cargo check --workspace` 与 `cargo test --workspace`（并针对自身包运行 `cargo clippy -p <crate> --all-targets -- -D warnings`），再向 `@verifier` 提交验收请求。

---

## 10. 已落地核心文档索引

| 文档路径 | 覆盖内容 |
| --- | --- |
| [`README.md`](README.md) | 项目总览、Monorepo 结构、客户端轻量化策略、本地开发与 CLI 命令、Vercel 部署入口 |
| [`AGENTS.md`](AGENTS.md) | 8 项核心架构边界、分层隔离与瘦身红线、锁定依赖基线、PS 5.1 与中文 Git 提交规范 |
| [`docs/SECURITY.md`](docs/SECURITY.md) | 云端零知识 E2EE、手机本地 Vault 与 P-256 端到端信封、服务端纵深防线、客户端内存清零与安全边界声明 |
| [`docs/SKIN_SPEC.md`](docs/SKIN_SPEC.md) | 声明式 `skin.json`（Schema v1）、4 套内置零位图光学皮肤、壁纸去重 GC、`ClashTest` `.zip` 兼容导入与安全防线 |
| [`docs/DEPLOYMENT_VERCEL.md`](docs/DEPLOYMENT_VERCEL.md) | Vercel（推荐 `Root Directory = server-vercel`）+ Turso 完整部署、安全核对清单与 `owncore-server` 自托管运维 |
