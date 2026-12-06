# OwnCore.RDP

**OwnCore.RDP** 是一款面向现代多主机运维与安全远程访问场景打造的**全栈 Rust** 远程桌面平台。项目融合零知识端到端加密（E2EE）、免 App 手机浏览器两步验证（WebAuthn Passkey + TOTP）、纯 Rust 原生 RDP 渲染引擎与协议层群控、多协议内网穿透代理池，以及克制通透的液态玻璃桌面美学，在坚持**客户端小巧紧凑、零 WebView/Electron 负担**的前提下，提供从免费 Serverless 云端控制面到 Windows 原生高帧率工作台的完整闭环。

---

## 核心特性

- **全栈 Rust 单一技术栈**：服务端、Serverless 入口、CLI 运维工具、密码学底座、代理拨号器、RDP 引擎、皮肤引擎与 Windows 桌面端均由 Rust 构建，统一 Cargo Workspace 管理，共享协议类型与安全原语。
- **Vercel Serverless + Turso/SQLite 双部署**：服务端核心（`owncore-server-core`，基于 `axum 0.8`）保持完全无状态，可通过 `vercel_runtime 2.x` 原生部署至 **Vercel（Fluid Compute）** 免费 Serverless 平台并连接 **Turso (libSQL)**；同时提供 `owncore-server-cli` 单二进制自托管模式，本地默认零配置使用 SQLite WAL 模式。
- **云端零知识 E2EE + 手机端本地 Vault 双模型**：
  - 云端密文库使用 `Argon2id`（桌面端）与 `PBKDF2-HMAC-SHA256`（浏览器端）共同封装随机 256-bit `Vault Master Key (VMK)`，条目以 `AES-256-GCM` 加密并严格绑定 AAD，服务端全程盲态，无法解密任何主机配置或凭据。
  - 手机端本地 Vault 托管于浏览器 `IndexedDB`，高敏凭据永不入云；授权连接时通过 `P-256 ECDH + HKDF-SHA256 + AES-256-GCM` 封装一次性短效端到端信封，电脑端原子消费后服务端立即擦除密文。
- **全栈两步验证与安全恢复**：支持手机浏览器免 App 扫码完成 **WebAuthn Passkey** 生物识别、**RFC 6238 TOTP** 动态码验证与**延迟原子消费恢复码**（仅在重绑验证完成后才标记销毁），配合 `auth_epoch` 机制实现全端秒级会话吊销。
- **双模式桌面工作流与逐机分级安全**：
  - 2FA 解锁安全会话后，可高效管理全部主机并一键/批量直连；支持按单机或分组标记「高敏强审批」与「手机 Vault」模式。
  - 支持三种桌面运行态自由切换：**云端 2FA 内存会话模式（默认）**、**个人机离线加密库模式（`.ocdb`）**与**公共机零落地访客模式**（严禁任何磁盘写入）。
  - 支持个人优先与可选多用户隔离空间（管理员可生成邀请链接、禁用账号、查看审计日志，各用户 E2EE 密文空间完全隔离）。
- **纯 Rust IronRDP 引擎与协议层群控**：
  - 抽象 `RdpBackend` 接口，首期由纯 Rust `IronRDP` 原生内嵌 `gpui` GPU 渲染，强制 NLA/CredSSP 与 TOFU 证书指纹钉扎，支持动态分辨率（`DISPLAYCONTROL`）、双向剪贴板与指数退避重连。
  - 多会话原生工作台支持**标签页视图**、**自适应实时网格监控墙**与**多显示器独立窗拆出**。
  - 内置**协议层实时群控**：支持主控到多台受控会话的归一化比例坐标（打破异构分辨率限制）与 1:1 像素坐标映射、物理扫描码键盘广播、`UnicodeKeyboardEvent` 中英文文本与组合键直发，以及 `Ctrl+Alt+Pause` 全局紧急熔断。
- **统一异步代理池与三级继承**：原生集成 `Direct`、`SOCKS5`（远端 DNS 解析）、`HTTP/HTTPS CONNECT`、Windows 系统代理与 `russh` **SSH 跳板机隧道**，统一输出异步双向字节流直喂 IronRDP（消除 `127.0.0.1` 回环转发告警）；支持 `主机 -> 分组 -> 全局默认 -> 直连` 三级继承与控制面 API 独立代理开关。
- **ClashTest 液态玻璃美学与皮肤兼容**：
  - 严格执行**全项目零 Emoji 规范**，统一使用内嵌精简 Lucide 线性 SVG 图标与 `tnum` 等宽数字，配备 38px 无边框标题栏、全局 `Ctrl+K` 命令面板与非阻塞式 416px 外观工坊抽屉。
  - 原生支持 Windows 11 22H2+ DWM `Acrylic` / `Mica` / `Solid` 窗体材质实时热切换，内置 4 套零位图光学皮肤（`default`、`aurora-glass`、`amber-mist`、`emerald-depth`）。
  - 采用声明式 `skin.json`（Schema v1），支持**直接兼容导入 ClashTest `.zip` 皮肤包**，内置 Zip-Slip 防护、解压体积/文件数上限与图片魔数校验。

---

## Monorepo 目录结构

```text
OwnCore.RDP/
├── Cargo.toml                         # Cargo Workspace 统一依赖版本、Lints 与 Release 极致瘦身配置
├── Cargo.lock                         # 全栈锁定依赖图谱
├── vercel.json                        # 根级 Vercel 配置备份参考（CDN 静态直出场景）
├── .env.example                       # Vercel / Turso / 自托管环境变量模板
├── README.md                          # 项目说明、轻量化策略、开发与部署指南
├── AGENTS.md                          # 面向开发与多智能体协作的硬性工程规范
├── docs/                              # 安全规范、皮肤规范与部署运维文档
│   ├── SECURITY.md                    # 密码学、零知识 E2EE、服务端防线与安全边界
│   ├── SKIN_SPEC.md                   # 声明式 skin.json Schema v1 与 ClashTest 兼容规范
│   └── DEPLOYMENT_VERCEL.md           # Vercel Serverless + Turso 与单二进制自托管指南
├── scripts/
│   └── test-webcrypto-interop.mjs     # Rust 与浏览器 WebCrypto 双向加解密互操作测试
├── web/                               # 手机与 Web 配套端静态前端（零外部 CDN、零 Emoji）
├── server-vercel/                     # Vercel Serverless Rust 入口（推荐 Root Directory = server-vercel）
│   ├── Cargo.toml
│   ├── vercel.json
│   └── api/index.rs
└── crates/
    ├── owncore-crypto/                # 统一密码学底座（Argon2id/PBKDF2/P-256 ECDH/AES-256-GCM/Zeroizing）
    ├── owncore-protocol/              # 共享协议 DTO、主机/分组/代理/RDP/2FA 数据模型与错误码
    ├── owncore-storage/               # StorageBackend Trait + LibSqlStorage（Turso / 本地 SQLite）
    ├── owncore-server-core/           # 无状态 Axum 0.8 路由、WebAuthn/TOTP/配对/Vault 同步与安全中间件
    ├── owncore-server-cli/            # 单二进制自托管服务端与 CLI 运维工具（serve / migrate 等）
    ├── owncore-proxy/                 # 统一异步代理拨号器（Direct / SOCKS5 / HTTP CONNECT / System / SSH）
    ├── owncore-rdp/                   # RdpBackend Trait + 纯 Rust IronRDP 引擎 + 协议层群控广播器
    ├── owncore-vault/                 # 桌面端双模式保险库、增量同步、正则/CSV/.rdp 导入与加密快照备份
    ├── owncore-skin/                  # GPUI 液态玻璃主题与声明式皮肤引擎（含 ClashTest .zip 兼容）
    └── owncore-desktop/               # Windows GPUI 桌面客户端主程序（DWM 材质、系统托盘与完整业务视图）
```

---

## 客户端轻量化设计策略

**「客户端软件要小巧」**是 OwnCore.RDP 的核心工程原则之一，贯穿架构选型、依赖治理与编译发布全链路：

1. **极致 Release 体积编译参数**：工作区 `[profile.release]` 全局强制启用 `opt-level = "z"`、`lto = "fat"`、`codegen-units = 1`、`strip = "symbols"` 与 `panic = "abort"`。
2. **纯原生 GPUI + 自建精简 UI 原语**：采用轻量原生 `gpui` 框架并自建 12 个 ClashTest 风格核心原语，**严禁引入 WebView2 运行时封装、Electron、WASM、tree-sitter、Markdown 渲染引擎或重型可视化图表库**。
3. **零内嵌大字体与按需资源**：直接使用 Windows 系统原生字体（`Segoe UI Variable Text`、`Microsoft YaHei UI`、`Cascadia Code`、`Consolas`），不向二进制内嵌中文字体包；仅按需内嵌精简 Lucide SVG 图标子集；内置 4 套皮肤全部采用零位图纯光学渐变渲染。
4. **严格依赖特性裁剪与单一 TLS 栈**：
   - 全工作区依赖默认禁用冗余特性（`default-features = false`），按需显式声明最小特性集。
   - 统一采用纯 Rust `rustls` + `ring` 加密与 TLS 后端（涵盖 `reqwest`、`tokio-rustls`、`ironrdp-tls`、`russh`），**禁止混入 `openssl`、`native-tls` 或重复引入 `aws-lc-rs` 双加密栈**。
   - `image` 仅启用 `png`、`jpeg`、`webp` 解码（禁用 `rayon`、`avif`、`exr`、`tiff` 等重型编解码器）；`zip` 仅启用 `deflate`（禁用 `bzip2`/`lzma`/`zstd`/`xz`）；`qrcode` 仅启用 `svg`。
5. **前后端依赖硬隔离**：桌面端 `owncore-desktop` 不依赖 `axum`、`libsql`、`vercel_runtime`、`webauthn-rs` 等任何服务端组件；服务端同样不依赖 `gpui`、`ironrdp`、`russh` 等桌面端组件。

---

## 本地开发指南（Windows PowerShell 5.1）

### 环境要求

- **Rust 工具链**：`rustc 1.94+`（当前已于 Windows MSVC `rustc 1.96.1` 验证通过）
- **操作系统**：Windows 10 / Windows 11 x64（桌面端优先目标平台）
- **Node.js**（可选）：用于运行 Rust 与浏览器 WebCrypto 端到端加解密互操作测试

### 常用开发命令

注意：Windows PowerShell 5.1 不支持 `&&` / `||` 命令连接符，请使用分号 `;` 或分行执行。

```powershell
# 1. 复制环境变量模板用于本地开发
Copy-Item .env.example .env

# 2. 全工作区静态编译检查
cargo check --workspace

# 3. 运行全部单元与集成测试
cargo test --workspace

# 4. 严格静态代码审计（零告警要求）
cargo clippy --workspace --all-targets -- -D warnings

# 5. 自托管服务端 CLI 常用运维命令（二进制名 owncore-server，默认本地 SQLite WAL）
cargo run -p owncore-server-cli -- migrate
cargo run -p owncore-server-cli -- serve --listen 127.0.0.1:8787
cargo run -p owncore-server-cli -- backup --output ./backups/owncore-snapshot.db
cargo run -p owncore-server-cli -- cleanup --retention-days 90
cargo run -p owncore-server-cli -- recover-admin --username admin

# 6. 运行 Rust 与浏览器 WebCrypto 双向互操作测试（需本机安装 Node.js）
node scripts/test-webcrypto-interop.mjs

# 7. 启动桌面客户端（开发模式）
cargo run -p owncore-desktop

# 8. 构建极致瘦身版桌面客户端 Release 二进制
cargo build --release -p owncore-desktop
```

---

## Vercel 部署与自托管指南

OwnCore.RDP 服务端核心（`owncore-server-core`，无状态 `axum 0.8`）在编译期通过 `rust-embed` 内嵌全部 `web/` 静态前端资源，支持 **Vercel（Rust Runtime + Fluid Compute）+ Turso (libSQL)** 免费 Serverless 部署，以及 `owncore-server-cli` 单二进制自托管。完整步骤与运维核对清单请参阅 [`docs/DEPLOYMENT_VERCEL.md`](docs/DEPLOYMENT_VERCEL.md)。

### 1. 准备免费 Turso (libSQL) 数据库

由于 Serverless 函数无本地持久化磁盘，生产环境请先在 [Turso](https://turso.tech/) 创建免费数据库并获取：

- `TURSO_DATABASE_URL`（形如 `libsql://<db-name>-<org>.turso.io`）
- `TURSO_AUTH_TOKEN`（具备读写权限的数据库 Token）

服务端冷启动执行 `AppState::from_env()` 时会自动幂等应用 `001..004` 编号 SQL 迁移，无需手动建表。

### 2. 导入项目并设置 `Root Directory = server-vercel`（推荐）

Vercel 官方 Rust Runtime（`vercel_runtime 2.x`）约定在项目的 **Root Directory** 下识别 `Cargo.toml`（声明 `[[bin]] name = "index" path = "api/index.rs"`）与 `api/*.rs`。因此导入本仓库时**强烈推荐将 Project Settings -> General -> Root Directory 设置为 `server-vercel`**：

- 自动识别 `server-vercel/Cargo.toml`、`server-vercel/api/index.rs` 与 `server-vercel/vercel.json`（将 `/(.*)` 全部路由至 `/api/index` 并注入全站安全响应头）；
- 自动复用根 `Cargo.toml` Workspace 依赖与 `Cargo.lock` 锁定版本；
- 编译期已内嵌全部 `web/` 静态资源，页面与 API 响应头完全一致。

> 说明：仓库根目录同步保留了 `vercel.json` 供自定义边缘 CDN 直出场景参考。当前离线开发环境尚未联网实测 `vercel build`，首次上云请优先使用 `Root Directory = server-vercel` 并在 Vercel Build Logs 中确认 `/api/index` 注册成功。

在 **Project Settings -> Environment Variables** 中配置以下核心项（完整清单见 [`.env.example`](.env.example) 与 [`docs/DEPLOYMENT_VERCEL.md`](docs/DEPLOYMENT_VERCEL.md)）：

| 变量名 | 说明 |
| --- | --- |
| `OWNCORE_ORIGIN` | 对外访问规范源（例如 `https://your-app.vercel.app`，末尾不带 `/`） |
| `OWNCORE_RP_ID` | WebAuthn Relying Party ID（须与域名主机名一致，例如 `your-app.vercel.app`） |
| `OWNCORE_RP_NAME` | WebAuthn 与 TOTP 展示名称（默认 `OwnCore.RDP`） |
| `OWNCORE_SESSION_SECRET` | 至少 32 字节的高熵随机密钥，用于静态加密 TOTP 密钥与临时交接令牌 |
| `OWNCORE_INSTALL_CODE` | 一次性初始化安装码（兼容别名 `OWNCORE_INSTALL_TOKEN`），完成 `/install` 后建议删除 |
| `TURSO_DATABASE_URL` | Turso libSQL 远程连接地址 |
| `TURSO_AUTH_TOKEN` | Turso 数据库读写认证令牌 |
| `OWNCORE_COOKIE_SECURE` | 生产环境必须设为 `true`（强制启用 `__Host-OwnCore; HttpOnly; Secure; SameSite=Strict`） |
| `OWNCORE_TRUST_PROXY` | 建议设为 `true`（检测到 `VERCEL` 环境变量时亦自动开启） |
| `OWNCORE_AUDIT_RETENTION_DAYS` | 可选，审计日志保留天数（默认 `90`） |

### 3. 部署与验收

在配置好 `Root Directory = server-vercel` 的 Vercel 项目中通过 Git 推送触发自动部署，或在 `server-vercel` 目录下执行：

```powershell
vercel deploy --prod
```

部署完成后访问 `https://<your-domain>/healthz`，返回 HTTP `200` 与 `{"status":"ok","protocol_version":1}` 即表示服务就绪；随后访问 `/install` 完成首位管理员初始化并移除安装码。

---

## 核心文档索引

- [`docs/SECURITY.md`](docs/SECURITY.md)：云端零知识 E2EE、手机 Vault 与 P-256 端到端信封、服务端安全防线、内存清零与安全边界说明
- [`docs/SKIN_SPEC.md`](docs/SKIN_SPEC.md)：声明式 `skin.json`（Schema v1）、4 套内置零位图光学皮肤、壁纸去重 GC、`ClashTest` `.zip` 兼容导入与安全防线
- [`docs/DEPLOYMENT_VERCEL.md`](docs/DEPLOYMENT_VERCEL.md)：Vercel Serverless + Turso 完整部署步骤、安全核对清单与 `owncore-server` CLI 运维指南
- [`AGENTS.md`](AGENTS.md)：核心架构边界、客户端体积瘦身红线、依赖锁定基线与工程提交规范

---

## 安全边界说明

- **服务端盲态原则**：云端仅持久化经客户端 `AES-256-GCM` 加密且绑定 `owncore-vault-v1:{user_id}:{record_id}:{version}` AAD 的密文记录；手机端本地 Vault 密码永不上传云端，端到端审批信封有效期严格限制在 `now < expires_at <= now + 90s` 且桌面端原子消费后服务端立即擦除密文。
- **内存与日志防泄漏**：Rust 全栈所有口令、会话密钥与 RDP 凭据均封装于 `Zeroizing` 容器，禁止明文 `Debug` 输出与日志打印；敏感载荷采用零重分配写入杜绝堆扩容残留；公共机零落地访客模式强制阻断任何磁盘写入。
- **Web 与 API 边界防护**：客户端 `/api/v1/*` 接口拒绝携带浏览器 `Origin` 头与 `Cookie`；Web 变更接口强制校验 `__Host-OwnCore` Cookie（`HttpOnly; Secure; SameSite=Strict`）、`X-CSRF-Token` 与精确 `Origin == OWNCORE_ORIGIN`，全站限体 `512 KiB` 并注入 `Cache-Control: no-store`、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、严格 CSP 与 HSTS。
- **明确威胁边界**：本系统无法防止已被恶意木马或具备高权限调试器控制的终端读取运行中的进程内存，也不对未经真机实测的环境宣称已通过实机验收。详细安全架构与边界分析见 [`docs/SECURITY.md`](docs/SECURITY.md)。

---

## 许可证

本项目采用双许可证授权：MIT License 或 Apache License 2.0，任选其一。
