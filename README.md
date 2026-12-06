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
├── vercel.json                        # Vercel Rust Serverless 路由、函数配置与安全响应头
├── .env.example                       # Vercel / Turso / 自托管环境变量模板
├── README.md                          # 项目说明、轻量化策略、开发与部署指南
├── AGENTS.md                          # 面向开发与多智能体协作的硬性工程规范
├── web/                               # 手机与 Web 配套端静态前端（零外部 CDN、零 Emoji）
├── server-vercel/                     # Vercel Serverless Rust 入口（vercel_runtime 2.x + Axum 0.8）
│   ├── Cargo.toml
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

# 5. 启动本地自托管服务端（默认监听 127.0.0.1:8787，自动使用本地 SQLite）
cargo run -p owncore-server-cli -- serve

# 6. 启动桌面客户端（开发模式）
cargo run -p owncore-desktop

# 7. 构建极致瘦身版桌面客户端 Release 二进制
cargo build --release -p owncore-desktop
```

---

## Vercel 一键部署指南

OwnCore.RDP 服务端基于无状态 `axum 0.8` 与 `vercel_runtime 2.x` 构建，可直接部署在 Vercel 免费套餐并搭配 Turso 免费数据库运行。

### 1. 准备免费 Turso (libSQL) 数据库

由于 Serverless 函数无本地持久化磁盘，生产环境请先在 [Turso](https://turso.tech/) 创建一个免费数据库并获取：

- `TURSO_DATABASE_URL`（形如 `libsql://<db-name>-<org>.turso.io`）
- `TURSO_AUTH_TOKEN`（具备读写权限的数据库 Token）

### 2. 配置 Vercel 环境变量

将仓库导入 Vercel 项目（根目录保持为仓库根目录，自动识别 `vercel.json`、`server-vercel/api/index.rs` 与 `web/` 静态输出目录），并在 **Project Settings -> Environment Variables** 中配置以下必填项（完整字段见 [`.env.example`](.env.example)）：

| 变量名 | 说明 |
| --- | --- |
| `OWNCORE_ORIGIN` | 对外访问规范域名（例如 `https://your-app.vercel.app`，末尾不带 `/`） |
| `OWNCORE_RP_ID` | WebAuthn Relying Party ID（须与域名主机名一致，例如 `your-app.vercel.app`） |
| `OWNCORE_RP_NAME` | WebAuthn 展示名称（例如 `OwnCore.RDP`） |
| `OWNCORE_SESSION_SECRET` | 至少 32 字节的高熵随机密钥，用于会话签名与服务端敏感配置静态加密 |
| `OWNCORE_INSTALL_TOKEN` | 一次性初始化令牌，首次管理员注册完成后建议删除 |
| `TURSO_DATABASE_URL` | Turso libSQL 远程连接地址 |
| `TURSO_AUTH_TOKEN` | Turso 数据库认证令牌 |
| `OWNCORE_COOKIE_SECURE` | 生产环境必须设为 `true` |

### 3. 部署与验证

通过 Git 推送触发自动部署，或使用 Vercel CLI 手动部署：

```powershell
vercel deploy --prod
```

部署完成后访问 `https://<your-domain>/healthz`，返回 HTTP 200 及 JSON 状态即表示 Serverless 函数就绪。

---

## 安全边界说明

- **服务端盲态原则**：云端仅持久化经客户端 `AES-256-GCM` 加密且绑定 `user_id`、`record_id` 与版本号 AAD 的密文记录；手机端本地 Vault 密码永不上传云端，审批信封仅在 60–90 秒内有效且桌面端消费后即刻原子擦除。
- **内存与日志防泄漏**：Rust 全栈所有口令、会话密钥与 RDP 凭据均封装于 `Zeroizing` 容器，禁止实现明文 `Debug` 输出与日志打印；公共机零落地访客模式强制阻断任何磁盘缓存、日志与配置写入。
- **Web 与 API 边界防护**：客户端 `/api/v1/*` 接口拒绝携带浏览器 `Origin` 头与 Cookie；Web 变更接口强制校验 `__Host-OwnCore` Cookie（`HttpOnly; Secure; SameSite=Strict`）、`X-CSRF-Token` 与精确 `Origin == OWNCORE_ORIGIN`，并下发 `Cache-Control: no-store`、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer` 与严格 CSP。
- **明确威胁边界**：本系统无法防止已被恶意木马或具备高权限调试器控制的终端读取正在运行中的进程内存，也不对未经真机实测的环境宣称已通过实机验收。高风险场景请优先启用「高敏主机手机逐次强审批」与「公共机零落地访客模式」。

---

## 许可证

本项目采用双许可证授权：MIT License 或 Apache License 2.0，任选其一。
