# OwnCore.RDP 部署指南（Vercel Serverless + Turso / 单二进制自托管）

本文档说明如何将 OwnCore.RDP 服务端部署至 **Vercel（Rust Runtime + Fluid Compute）+ Turso (libSQL)** 免费 Serverless 架构，以及如何使用 `owncore-server-cli` 进行单二进制自托管部署与日常运维。

---

## 一、架构与目录约定说明

OwnCore.RDP 服务端核心逻辑完全封装在无状态 Crate `owncore-server-core`（Axum 0.8）中，包含：

- 全部客户端接口（`/api/v1/*`）、Web 认证接口（`/auth/*`）、手机配对控制接口（`/pair/*`）、极简管理后台接口（`/admin/api/*`）与健康检查（`/healthz`）；
- 编译期通过 `rust-embed` 内嵌的 `web/` 静态 SPA 资源（`/`, `/install`, `/enroll`, `/recover`, `/pair`, `/authorize`, `/vault`, `/account`, `/admin`, `/styles/*`, `/js/*`）；
- 全站强制安全响应头（`Cache-Control: no-store`、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、严格 CSP、`Permissions-Policy` 与 HTTPS 下的 HSTS）。

### 推荐 Vercel 部署方式：`Root Directory = server-vercel`

Vercel 官方 Rust Runtime（`vercel_runtime 2.x`）的标准约定是在 Vercel 项目的 **Root Directory** 下放置 `Cargo.toml`（声明 `[[bin]] name = "index" path = "api/index.rs"`）与 `api/*.rs`。

因此，在 Vercel 控制台导入本仓库时，**强烈推荐将 Project Settings -> General -> Root Directory 设置为 `server-vercel`，并务必开启 `Include files outside the root directory in the Build Step`**，理由如下：

1. Vercel 在 Monorepo 中检出完整仓库后，会在 `server-vercel/` 目录下自动识别 `server-vercel/Cargo.toml`、`server-vercel/api/index.rs` 与 `server-vercel/vercel.json`；
2. 开启 `Include files outside the root directory` 后，`server-vercel/Cargo.toml` 可以正常解析相对路径依赖 `../crates/owncore-server-core`，并自动继承根 `Cargo.toml` Workspace 依赖与 `Cargo.lock` 锁定版本；
3. `owncore-server-core` 在编译期已将仓库根 `web/` 完整内嵌至 Serverless 二进制中，由 `server-vercel/vercel.json` 将 `/(.*)` 全部路由至 `/api/index`，保证所有页面、静态资源与 API 响应头完全一致且不依赖相对输出目录。

> 仓库根目录同时保留了同步更新的 `vercel.json`（含完整 CSP、HSTS、安全头与全部 SPA 路由重写），供需要将 `web/` 交由边缘 CDN 直出或自定义部署流水线的场景参考。注意：当前离线开发环境尚未联网实测 `vercel build`，首次上云时请优先采用 `Root Directory = server-vercel` 并在 Vercel Build Logs 中确认函数路由 `/api/index` 注册成功。

---

## 二、准备免费 Turso (libSQL) 数据库

Vercel Serverless Functions 无本地持久化磁盘，生产环境必须配置远程 Turso (libSQL) 数据库：

1. 在 [Turso](https://turso.tech/) 注册并创建免费数据库（如 `owncore-rdp`）：
   ```powershell
   turso db create owncore-rdp
   turso db show owncore-rdp --url
   turso db tokens create owncore-rdp
   ```
2. 记录以下两项凭据：
   - `TURSO_DATABASE_URL`：形如 `libsql://owncore-rdp-<org>.turso.io`
   - `TURSO_AUTH_TOKEN`：具备读写权限的 JWT Token
3. 服务端在冷启动调用 `AppState::from_env()` 时会自动幂等执行 `crates/owncore-storage/migrations/001..004` 编号 SQL 迁移，无需手动建表。

---

## 三、配置 Vercel 环境变量

在 **Vercel Dashboard -> Project Settings -> Environment Variables** 中添加以下环境变量（Production / Preview 按需区分）：

| 变量名 | 是否必填 | 说明与示例 |
| --- | --- | --- |
| `OWNCORE_ORIGIN` | 必填 | 对外规范访问源，末尾不带 `/`（如 `https://owncore.example.com`） |
| `OWNCORE_RP_ID` | 必填 | WebAuthn Relying Party ID，必须与域名主机名一致（如 `owncore.example.com`） |
| `OWNCORE_RP_NAME` | 建议 | WebAuthn 与 TOTP 展示名称（默认 `OwnCore.RDP`） |
| `OWNCORE_SESSION_SECRET` | 必填 | 至少 32 字节高熵随机密钥，用于静态加密 TOTP 密钥与临时令牌（严禁泄露或随意轮换） |
| `OWNCORE_INSTALL_CODE` | 首次必填 | 首次管理员初始化安装码（兼容别名 `OWNCORE_INSTALL_TOKEN`）；完成 `/install` 后建议从环境变量删除 |
| `TURSO_DATABASE_URL` | 必填 | Turso 远程数据库地址（`libsql://...`） |
| `TURSO_AUTH_TOKEN` | 必填 | Turso 读写认证令牌 |
| `OWNCORE_COOKIE_SECURE` | 必填 | 生产环境必须设为 `true`（强制启用 `__Host-OwnCore; HttpOnly; Secure; SameSite=Strict`） |
| `OWNCORE_TRUST_PROXY` | 建议 | Vercel 边缘代理下设为 `true`（服务端检测到 `VERCEL` 环境变量时亦自动开启） |
| `OWNCORE_AUDIT_RETENTION_DAYS` | 可选 | 审计日志保留天数（默认 `90`） |

推荐使用内置脚本一键生成高熵 `OWNCORE_SESSION_SECRET`（32 字节 Base64url）与 24 字符 `OWNCORE_INSTALL_CODE`（仅输出至终端，绝不向仓库写入任何明文文件）：

```powershell
.\scripts\deploy-vercel.ps1 -GenerateSecrets
```

如需手动在 Windows PowerShell 5.1 中生成 32 字节高熵随机密钥，也可执行：

```powershell
$bytes = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
[Convert]::ToBase64String($bytes)
```

---

## 四、使用 `scripts/deploy-vercel.ps1` 一键部署与 GitHub 自动发布闭环

### 1. CLI 便捷部署脚本（Windows PowerShell 5.1）

仓库提供 [`scripts/deploy-vercel.ps1`](../scripts/deploy-vercel.ps1)，自动完成 `vercel` CLI 检测、`cargo check -p owncore-server-vercel` 编译预检、Monorepo 关联状态核查、环境变量初始化与部署：

```powershell
# 1. 离线预演：查看当前环境变量状态、Monorepo 检查项与部署计划（零修改）
.\scripts\deploy-vercel.ps1 -DryRun

# 2. 生成随机密钥（不落盘）
.\scripts\deploy-vercel.ps1 -GenerateSecrets

# 3. 交互式检查并写入 Vercel 生产环境变量（也可组合 -GenerateSecrets 自动预填随机密钥）
.\scripts\deploy-vercel.ps1 -GenerateSecrets -InitEnv -Prod

# 4. 首次关联 Vercel 项目（在仓库根目录执行，关联前请在 Vercel 设置 Root Directory = server-vercel）
vercel login
vercel link

# 5. 从仓库根目录执行预览部署（Preview）或生产部署（Production）
.\scripts\deploy-vercel.ps1
.\scripts\deploy-vercel.ps1 -Prod
```

> 说明：由于 `server-vercel` 依赖仓库上层 `crates/` 与根 `Cargo.toml`，使用 Vercel CLI 部署时请**始终在仓库根目录**执行 `vercel` / `vercel --prod`（本脚本已自动切换至仓库根目录执行），并在 Vercel Project Settings 中保持 `Root Directory = server-vercel` 且开启 `Include files outside the root directory`。

### 2. GitHub 推送自动触发 Vercel 与 Release 双闭环

将本仓库推送至 GitHub 并在 Vercel Dashboard 导入关联后（按上述配置 `Root Directory = server-vercel`、开启 `Include files outside the root directory` 并配齐 Turso 与安全环境变量），日常发版可直接使用仓库内置发布脚本 [`scripts/release.ps1`](../scripts/release.ps1)：

```powershell
# 安全预演版本递进与发布计划
.\scripts\release.ps1 -DryRun -Bump patch

# 极速发版：递进版本号、零编译同步 Cargo.lock、中文提交打标签并推送至 GitHub（由云端统一门禁测试与编译发布）
.\scripts\release.ps1 -Bump patch -Push
```

推送 `main` 分支与 `vX.Y.Z` 标签后将自动并行触发两条云端流水线：

1. **Vercel 生产自动部署**：检测到 `main` 分支新提交，自动拉取 Monorepo 工作区并编译部署最新的 `server-vercel/api/index.rs`；
2. **GitHub Actions 自动发版**（[`.github/workflows/release.yml`](../.github/workflows/release.yml)）：检测到 `vX.Y.Z` 标签后，自动在 Windows 与 Linux runner 上完成测试与瘦身 Release 编译，发布包含桌面客户端、双平台服务端与 `SHA256SUMS.txt` 的 GitHub Release。

---

## 五、首次部署验收与安全核对清单

1. **检查健康状态**：访问 `https://<your-domain>/healthz`，应返回 HTTP `200` 与 `{"status":"ok","protocol_version":1}`。
2. **核对安全响应头**：确认响应头包含：
   - `Cache-Control: no-store`
   - `X-Frame-Options: DENY`
   - `X-Content-Type-Options: nosniff`
   - `Referrer-Policy: no-referrer`
   - `Strict-Transport-Security: max-age=63072000; includeSubDomains`
   - `Content-Security-Policy: default-src 'self'; script-src 'self'; ...`
3. **初始化首位管理员**：在手机或桌面浏览器打开 `https://<your-domain>/install`，输入 `OWNCORE_INSTALL_CODE` 与管理员账号完成初始化，妥善离线抄录一次性恢复码，并立即绑定 Passkey 与 TOTP。
4. **移除安装码**：初始化完成后，在 Vercel 环境变量中删除 `OWNCORE_INSTALL_CODE` / `OWNCORE_INSTALL_TOKEN` 并触发重新部署。
5. **边界隔离确认**：对 `/api/v1/pairings` 发送携带 `Origin` 或 `Cookie` 请求头的测试请求，应严格返回 HTTP `403`（`origin_rejected`）。

---

## 六、单二进制自托管部署与 CLI 运维（`owncore-server-cli`）

若需部署在自有 Linux / Windows 服务器，可编译单二进制 `owncore-server`，默认零外部依赖使用本地 SQLite WAL 文件（`OWNCORE_DATABASE_URL=file:./data/owncore.db`），也可同样配置 `TURSO_DATABASE_URL` 连接远程 Turso。

### 常用运维子命令

```powershell
# 1. 执行数据库迁移并校验探针
owncore-server migrate

# 2. 启动 HTTP 服务（默认监听 127.0.0.1:8787，自动后台定期清理过期数据）
owncore-server serve --listen 127.0.0.1:8787

# 3. 对本地 SQLite 执行在线一致快照备份（VACUUM INTO + 原子替换）
owncore-server backup --output ./backups/owncore-snapshot.db

# 4. 立即清理过期挑战、会话、配对、票据、限流与超期审计日志
owncore-server cleanup --retention-days 90

# 5. 管理员紧急恢复（重新启用管理员、吊销全部旧会话并签发 10 组新恢复码）
owncore-server recover-admin --username admin
```

### 自托管反向代理注意项

- 生产环境务必在 Nginx / Caddy / Cloudflare 等 TLS 终结层之后运行 `owncore-server`，并保持：
  - `OWNCORE_ORIGIN=https://<your-domain>`
  - `OWNCORE_COOKIE_SECURE=true`
  - `OWNCORE_TRUST_PROXY=true`（仅当 `owncore-server` 仅监听 `127.0.0.1` 且所有公网流量均经受控反向代理转入时开启）
- 反向代理允许的请求体大小应设置为至少 `512 KiB`（与服务端硬上限对齐），避免截断手机端批量审批信封请求。
