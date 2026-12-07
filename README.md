<p align="center">
  <img src="assets/icon-512.png" alt="OwnCore.RDP Logo" width="96" height="96">
</p>

# OwnCore.RDP

**OwnCore.RDP** 是一款面向现代多主机运维与安全远程访问场景打造的**全栈 Rust** 远程桌面平台。项目融合零知识端到端加密（E2EE）、免 App 手机浏览器两步验证（WebAuthn Passkey + TOTP）、**Windows 原生 `mstscax.dll` ActiveX 远程桌面引擎**（纯 Rust Win32 COM 零外部 Crate 接入，保留 `RdpBackend` 抽象）与窗口层实时群控、基于一次性本地回环隧道的多协议内网穿透代理池，以及克制通透的液态玻璃桌面美学，在实现**更小单文件体积、零 WebView/Electron 负担与 100% 微软原生无双光标体验**的前提下，提供从免费 Serverless 云端控制面到 Windows 原生多机工作台的完整闭环。

---

## 核心特性

- **全栈 Rust 核心与原生 COM 协同**：服务端、Serverless 入口、CLI 运维工具、密码学底座、代理拨号器、RDP COM 宿主与隧道引擎、皮肤引擎与 Windows 桌面端均由 Rust 构建，统一 Cargo Workspace 管理，共享协议类型与安全原语。
- **Vercel Serverless + Turso/SQLite 双部署**：服务端核心（`owncore-server-core`，基于 `axum 0.8`）保持完全无状态，可通过 `vercel_runtime 2.x` 原生部署至 **Vercel（Fluid Compute）** 免费 Serverless 平台并连接 **Turso (libSQL)**；同时提供 `owncore-server-cli` 单二进制自托管模式，本地默认零配置使用 SQLite WAL 模式。
- **云端零知识 E2EE + 手机端本地 Vault 双模型**：
  - 云端密文库使用 `Argon2id`（桌面端）与 `PBKDF2-HMAC-SHA256`（浏览器端）共同封装随机 256-bit `Vault Master Key (VMK)`，条目以 `AES-256-GCM` 加密并严格绑定 AAD，服务端全程盲态，无法解密任何主机配置或凭据。
  - 手机端本地 Vault 托管于浏览器 `IndexedDB`，高敏凭据永不入云；授权连接时通过 `P-256 ECDH + HKDF-SHA256 + AES-256-GCM` 封装一次性短效端到端信封，电脑端原子消费后服务端立即擦除密文。
- **全栈两步验证与安全恢复**：支持手机浏览器免 App 扫码完成 **WebAuthn Passkey** 生物识别、**RFC 6238 TOTP** 动态码验证与**延迟原子消费恢复码**（仅在重绑验证完成后才标记销毁），配合 `auth_epoch` 机制实现全端秒级会话吊销。
- **双模式桌面工作流与逐机分级安全**：
  - 2FA 解锁安全会话后，可高效管理全部主机并一键/批量直连；支持按单机或分组标记「高敏强审批」与「手机 Vault」模式。
  - 支持三种桌面运行态自由切换：**云端 2FA 内存会话模式（默认）**、**个人机离线加密库模式（`.ocdb`）**与**公共机零落地访客模式**（严禁任何磁盘写入）。
  - 支持个人优先与可选多用户隔离空间（管理员可生成邀请链接、禁用账号、查看审计日志，各用户 E2EE 密文空间完全隔离）。
- **Windows 原生 `mstscax.dll` ActiveX 引擎与多机群控**：
  - 保留 `RdpBackend` 抽象接口，底层通过纯 Rust Win32 COM 零外部 Crate 宿主化 Windows 原生 `mstscax.dll` ActiveX（`MsRdpClient10NotSafeForScripting`，按需回退至 `MsRdpClient9` / `MsRdpClient8`），提供 **100% 微软原生 RDP 10+ 渲染、硬件光标同步（彻底消除双光标与光标错位）、动态分辨率更新与智能缩放**，同时大幅缩减客户端单文件体积。
  - 强制启用 NLA/CredSSP（`EnableCredSspSupport=true`）与原生证书验证提示（`AuthenticationLevel=2`），严格执行 4 项 `IMsRdpClientNonScriptable5` 凭据保存禁令写入与回读校验，禁用磁盘位图缓存（`BitmapPeristence=0` / `CachePersistenceActive=0`），并在注入 `BSTR` 密码后立即原地清零、于 `OnLoginComplete` 与断开时二次擦除。
  - 独立原生 Win32 会话窗口支持无边框全屏、可拖拽顶部悬浮连接栏（`Ctrl+Alt+Home` 唤出）、Win11 暗黑标题栏同步、`SmartSizing` 智能缩放（50%–200%）以及多显示器一键排列（自适应网格平铺 / 水平 / 垂直 / 层叠 / 批量最小化与还原）。
  - 内置**窗口层实时多机群控**：定位 ActiveX 内部输入句柄（`UIMainClass -> UIContainerClass -> IHWindowClass`），支持主控到受控会话的归一化比例坐标（打破异构分辨率限制）与 1:1 像素坐标映射、物理扫描码/虚键键盘广播、中英文 Unicode 文本与组合键直发，以及 `Ctrl+Alt+Pause` 全局紧急熔断。
- **统一异步代理池与一次性本地回环隧道**：原生集成 `Direct`、`SOCKS5`（远端 DNS 解析）、`HTTP/HTTPS CONNECT`、Windows 系统代理与 `russh` **SSH 跳板机隧道**，支持 `主机 -> 分组 -> 全局默认 -> 直连` 三级继承与控制面 API 独立代理开关。直连主机直接将真实 `host:port` 交给 `mstscax.dll`（不经回环、零额外证书主机名告警）；走代理主机自动拉起**一次性本地 `127.0.0.1:0` 回环隧道**（30 秒超时、接入首个连接后立即关闭监听端口）透明复用 `owncore-proxy` 异步双向流，会话关闭即释放端口。
- **ClashTest 液态玻璃美学与皮肤兼容**：
  - 严格执行**全项目零 Emoji 规范**，统一使用内嵌精简 Lucide 线性 SVG 图标与 `tnum` 等宽数字，配备 38px 无边框标题栏、全局 `Ctrl+K` 命令面板与非阻塞式 416px 外观工坊抽屉。
  - 原生支持 Windows 11 22H2+ DWM `Acrylic` / `Mica` / `Solid` 窗体材质实时热切换，内置 4 套零位图光学皮肤（`default`、`aurora-glass`、`amber-mist`、`emerald-depth`）。
  - 采用声明式 `skin.json`（Schema v1），支持**直接兼容导入 ClashTest `.zip` 皮肤包**，内置 Zip-Slip 防护、解压体积/文件数上限与图片魔数校验。

---

## 系统架构与连接数据流

```text
+-----------------------------------------------------------------------------+
|  owncore-desktop (GPUI 液态玻璃管理工作台 / 皮肤工坊 / 2FA 与 E2EE Vault)   |
+--------------------------------------+--------------------------------------+
                                       | RdpBackend Trait 抽象
                                       v
+-----------------------------------------------------------------------------+
|  owncore-rdp (纯 Rust Win32 COM 零外部 Crate 宿主)                          |
|   - mstscax.dll ActiveX (MsRdpClient10NotSafeForScripting)                  |
|   - 独立原生 Win32 会话窗 / 多屏平铺与层叠 / 悬浮连接栏 / 窗口层群控广播    |
+-------------------+--------------------------------------+------------------+
                    | Direct 直连（零回环、零额外告警）    | 命中代理规则
                    v                                      v
             目标 RDP 主机                 一次性本地 127.0.0.1:0 回环隧道
              (host:port)                  (30s 超时、接连即关监听 Socket)
                                                           |
                                                           v
                                         owncore-proxy 统一异步代理池
                                    (SOCKS5 / HTTP CONNECT / System / SSH)
                                                           |
                                                           v
                                                     目标 RDP 主机
```

---

## Monorepo 目录结构

```text
OwnCore.RDP/
├── .github/
│   └── workflows/
│       ├── ci.yml                     # GitHub Actions 持续集成（Windows 全工作区 + Linux 服务端）
│       └── release.yml                # GitHub Actions 自动发版（v* 标签触发多平台编译与 Release 发布）
├── assets/                            # 品牌图标与 Windows EXE 资源清单（icon-512.png / icon.ico / app.rc）
├── Cargo.toml                         # Cargo Workspace 统一依赖版本、Lints 与 Release 极致瘦身配置
├── Cargo.lock                         # 全栈锁定依赖图谱
├── vercel.json                        # 根级 Vercel 配置备份参考（CDN 静态直出场景）
├── .env.example                       # Vercel / Turso / 自托管环境变量模板
├── README.md                          # 项目说明、轻量化策略、开发、发布与部署指南
├── AGENTS.md                          # 面向开发与多智能体协作的硬性工程规范
├── docs/                              # 安全规范、皮肤规范与部署运维文档
│   ├── SECURITY.md                    # 密码学、零知识 E2EE、服务端防线与安全边界
│   ├── SKIN_SPEC.md                   # 声明式 skin.json Schema v1 与 ClashTest 兼容规范
│   └── DEPLOYMENT_VERCEL.md           # Vercel Serverless + Turso 与单二进制自托管指南
├── scripts/
│   ├── release.ps1                    # 极速发布脚本：一键递增版本、同步 Cargo.lock、中文提交打标签并推送触发云端 Release
│   ├── deploy-vercel.ps1              # Vercel 便捷部署、密钥安全生成与环境变量初始化助手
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
    ├── owncore-rdp/                   # RdpBackend Trait + 原生 mstscax.dll COM 宿主 + 一次性回环隧道 + 独立会话窗与群控广播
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
4. **零外部 Crate 接入 `mstscax.dll` 与严格依赖裁剪**：
   - RDP 引擎通过纯 Rust `extern "system"` Win32 COM FFI 直接宿主化 Windows 系统内置 `mstscax.dll`，**零新增第三方 RDP 协议或编解码 Crate**，彻底移除外部协议栈与传递安全库体积开销，将客户端 Release 单文件目标基线进一步收紧至 `<= 12 MB`（硬警戒红线 `18 MB`）。
   - 全工作区依赖默认禁用冗余特性（`default-features = false`），按需显式声明最小特性集。
   - 客户端网络路径统一采用纯 Rust `rustls` + `ring` 加密与 TLS 后端（涵盖 `reqwest`、`tokio-rustls`、`russh`），**禁止混入 `openssl`、`native-tls` 或重复引入 `aws-lc-rs` 双加密栈**。
   - `image` 仅启用 `png`、`jpeg`、`webp` 解码（禁用 `rayon`、`avif`、`exr`、`tiff` 等重型编解码器）；`zip` 仅启用 `deflate`（禁用 `bzip2`/`lzma`/`zstd`/`xz`）；`qrcode` 仅启用 `svg`。
5. **前后端依赖硬隔离**：桌面端 `owncore-desktop` 不依赖 `axum`、`libsql`、`vercel_runtime`、`webauthn-rs` 等任何服务端组件；服务端同样不依赖 `gpui`、`owncore-rdp`、`russh` 等桌面端组件。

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

## 一键递增版本与极速发布到 Git

仓库内置 Windows PowerShell 5.1 发布脚本 [`scripts/release.ps1`](scripts/release.ps1)，默认定位为**极速云端发版触发器**：自动递增版本号、零编译同步 `Cargo.lock`、规范中文提交与打附注标签 `vX.Y.Z` 并**默认自动推送远端**，由 GitHub Actions 云端统一完成全套门禁测试与跨平台瘦身 Release 构建发布，避免本地重复验证与长耗时编译拖慢发版速度。

### 常用发布命令（Windows PowerShell 5.1）

```powershell
# 1. 安全预演（零修改磁盘、零提交、零推送，预览即将递增的版本与命令计划）
.\scripts\release.ps1 -DryRun

# 2. 极速一键发版：自动递进修订号（如 0.1.2 -> 0.1.3）、同步 Cargo.lock、中文提交打标签并自动推送触发云端 Release
.\scripts\release.ps1

# 3. 递进次版本号（如 0.1.2 -> 0.2.0）并附带中文发布说明，自动推送触发发版
.\scripts\release.ps1 -Bump minor -Message "优化液态玻璃外观与原生 RDP 群控响应"

# 4. 仅在本地完成版本同步、提交与打标签（不推送远端，结尾输出单行推送命令）
.\scripts\release.ps1 -Bump minor -NoPush

# 5. 显式指定目标语义化版本（必要时通过 -Remote 配置或 -ForceRemote 更新 origin）
.\scripts\release.ps1 -Version 1.0.0

# 6. 如确需本地额外执行门禁测试或本地打包归档至 dist/，可按需附加 -Verify / -LocalBuild / -BuildServer
.\scripts\release.ps1 -Bump patch -Verify -LocalBuild -BuildServer
```

脚本执行细节：

- **默认极速零编译并自动推送**：跳过本地 MSVC/SDK 探测、本地门禁检查与本地 Release 编译，仅通过 `cargo metadata --format-version 1 --offline` 零编译同步 `Cargo.lock` 全部工作区包版本，提交打标签后**默认自动推送分支与标签**触发云端 Release；仅需本地保留时传入 `-NoPush`，确需本地复核或本地归档至 `dist/` 时再显式传入 `-Verify` / `-LocalBuild` / `-BuildServer`（并保留旧参数 `-Push` / `-SkipTests` / `-SkipBuild` 兼容）。
- **精准同步工作区版本**：仅更新根 `Cargo.toml` 中 `[workspace.package]` 的 `version` 并同步 `Cargo.lock`，提交时仅暂存 `Cargo.toml` 与 `Cargo.lock`（绝不误提交 `dist/` 二进制），提交前若任何阶段失败会自动回滚版本文件。
- **可选本地产物与体积监控**：显式传入 `-LocalBuild` 时自动探测并注入 VS 2022 BuildTools 与 Windows SDK，归档至 `dist/OwnCore.RDP-vX.Y.Z-windows-x64.exe` 与 `dist/SHA256SUMS.txt` 并对照 `<= 12 MB` 目标基线与 `18 MB` 硬警戒红线提示。
- **规范中文提交与防乱码**：通过 UTF-8 无 BOM 临时文件执行 `git commit -F` 与 `git tag -a -F` 并在结束后立即清理临时文件。

### GitHub Actions 持续集成与自动发布流水线

- **[`.github/workflows/ci.yml`](.github/workflows/ci.yml)**：在提交 Pull Request 或手动触发（`workflow_dispatch`）时自动并行运行（避免向 `main` 推送或执行 `release.ps1` 发版时与 `release.yml` 重复触发）：
  - `windows-workspace`（`windows-latest`）：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace` 与 `node scripts/test-webcrypto-interop.mjs`；
  - `linux-server`（`ubuntu-latest`）：验证 `owncore-storage`、`owncore-server-core`、`owncore-server-cli` 与 `owncore-server-vercel` 在 Linux 下编译、Clippy 与测试全绿（保障 Vercel 与 Linux VPS 兼容）。
- **[`.github/workflows/release.yml`](.github/workflows/release.yml)**：当推送 `v*` 标签（或通过 `workflow_dispatch` 手动触发）时自动执行：
  1. 严格校验标签与根 `Cargo.toml` 版本一致；
  2. 在 `windows-latest` 上通过全套门禁后编译 `OwnCore.RDP-<tag>-windows-x64.exe` 与 `owncore-server-<tag>-windows-x64.exe`；
  3. 在 `ubuntu-latest` 上测试并打包 `owncore-server-<tag>-linux-x64.tar.gz`；
  4. 汇总并校验全平台 `SHA256SUMS.txt`，自动创建并发布含中文说明的 GitHub Release。

---

## Vercel 部署与自托管指南

OwnCore.RDP 服务端核心（`owncore-server-core`，无状态 `axum 0.8`）在编译期通过 `rust-embed` 内嵌全部 `web/` 静态前端资源，支持 **Vercel（Rust Runtime + Fluid Compute）+ Turso (libSQL)** 免费 Serverless 部署，以及 `owncore-server-cli` 单二进制自托管。完整步骤与运维核对清单请参阅 [`docs/DEPLOYMENT_VERCEL.md`](docs/DEPLOYMENT_VERCEL.md)。

### 1. 准备免费 Turso (libSQL) 数据库

由于 Serverless 函数无本地持久化磁盘，生产环境请先在 [Turso](https://turso.tech/) 创建免费数据库并获取：

- `TURSO_DATABASE_URL`（形如 `libsql://<db-name>-<org>.turso.io`）
- `TURSO_AUTH_TOKEN`（具备读写权限的数据库 Token）

服务端冷启动执行 `AppState::from_env()` 时会自动幂等应用 `001..004` 编号 SQL 迁移，无需手动建表。

### 2. 导入项目并设置 `Root Directory = server-vercel`（推荐）

Vercel 官方 Rust Runtime（`vercel_runtime 2.x`）约定在项目的 **Root Directory** 下识别 `Cargo.toml`（声明 `[[bin]] name = "index" path = "api/index.rs"`）与 `api/*.rs`。因此导入本仓库时**强烈推荐将 Project Settings -> General -> Root Directory 设置为 `server-vercel`，并开启 `Include files outside the root directory in the Build Step`**（确保 Monorepo 上层 `Cargo.toml`、`Cargo.lock`、`crates/` 与 `web/` 一并参与构建）：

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

### 3. 使用便捷脚本或 Git 推送完成部署与验收

仓库内置 [`scripts/deploy-vercel.ps1`](scripts/deploy-vercel.ps1)（Windows PowerShell 5.1），支持一键密码学安全生成密钥、核对/写入环境变量及从仓库根目录执行部署：

```powershell
# 1. 安全生成高熵 OWNCORE_SESSION_SECRET（32 字节 Base64url）与 24 字符 OWNCORE_INSTALL_CODE（绝不落盘）
.\scripts\deploy-vercel.ps1 -GenerateSecrets

# 2. 离线预演：检查 Monorepo 入口、项目关联与完整上线核对清单（零修改）
.\scripts\deploy-vercel.ps1 -DryRun

# 3. 交互式检查并写入 Vercel 环境变量（加 -Prod 写入 production 环境，省略则写入 preview）
.\scripts\deploy-vercel.ps1 -InitEnv -Prod

# 4. 校验 owncore-server-vercel 编译后从仓库根目录执行 Preview / Production 部署
.\scripts\deploy-vercel.ps1
.\scripts\deploy-vercel.ps1 -Prod
```

**GitHub 推送自动触发部署闭环**：在 Vercel 项目关联本 GitHub 仓库并完成上述 `Root Directory = server-vercel`（含开启 `Include files outside the root directory`）及环境变量配置后，日常只需执行 `.\scripts\release.ps1`，默认自动推送 `main` 与 `vX.Y.Z` 标签即可**同步触发 GitHub Actions 云端发布二进制 Release 与 Vercel 生产环境自动部署**。

部署完成后访问 `https://<your-domain>/healthz`，返回 HTTP `200` 与 `{"status":"ok","protocol_version":1}` 即表示服务就绪；随后访问 `/install` 完成首位管理员初始化并立即移除 `OWNCORE_INSTALL_CODE`。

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
