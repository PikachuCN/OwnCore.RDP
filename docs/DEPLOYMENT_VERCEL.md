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

因此，在 Vercel 控制台导入本仓库时，**强烈推荐将 Project Settings -> General -> Root Directory 设置为 `server-vercel`**，理由如下：

1. Vercel 在 Monorepo 中检出完整仓库后，会在 `server-vercel/` 目录下自动识别 `server-vercel/Cargo.toml`、`server-vercel/api/index.rs` 与 `server-vercel/vercel.json`；
2. `server-vercel/Cargo.toml` 自动继承根 `Cargo.toml` Workspace 依赖与 `Cargo.lock` 锁定版本；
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

在 Windows PowerShell 5.1 中生成 32 字节高熵随机密钥示例：

```powershell
$bytes = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
[Convert]::ToBase64String($bytes)
```

---

## 四、首次部署验收与安全核对清单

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

## 五、单二进制自托管部署与 CLI 运维（`owncore-server-cli`）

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
