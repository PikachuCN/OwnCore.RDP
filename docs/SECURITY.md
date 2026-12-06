# OwnCore.RDP 安全规范与密码学架构

本文档精确描述 **OwnCore.RDP** 当前已落地的全栈密码学设计、服务端边界防线、桌面与浏览器端内存清零机制，以及客观的安全边界与实测范围说明。文中所有参数、AAD 格式、表结构与防御策略均严格对齐仓库源码实现。

相关参考：

- 部署与运维核对清单：[`docs/DEPLOYMENT_VERCEL.md`](DEPLOYMENT_VERCEL.md)
- 皮肤插件与压缩包安全防线：[`docs/SKIN_SPEC.md`](SKIN_SPEC.md)
- 项目工程红线：[`AGENTS.md`](../AGENTS.md)

---

## 1. 安全总体架构与威胁模型

OwnCore.RDP 采用「**零知识云端控制面 + 手机本地高敏 Vault + 内存态桌面客户端**」三端分层信任模型：

1. **服务端盲态（Zero-Knowledge Control Plane）**：服务端仅托管身份认证元数据、短效配对状态、经客户端加密的云端密文库条目（`vault_items`）以及手机 Vault 非敏感主机索引（`phone_vault_refs`）。服务端从不接触用户的保险库主口令、`VaultMasterKey (VMK)` 或任意 RDP 明文密码。
2. **手机本地隔离（Phone Vault）**：高敏主机凭据可完全留在手机浏览器本地 `IndexedDB` 中，永不入云；每次桌面连接时由手机通过 `P-256 ECDH` 端到端信封定向加密给当前桌面会话的临时公钥，桌面消费后服务端瞬时擦除密文。
3. **客户端三运行态隔离**：桌面端支持**云端 2FA 内存会话（`CloudSession`，默认）**、**个人工作站本地离线加密库（`LocalOffline`，`.ocdb`）**与**公共电脑零落地访客模式（`GuestZeroDisk`）**，按终端信任级别精准控制磁盘持久化边界。
4. **全链路单一纯 Rust 密码学栈与 Windows 原生 RDP 安全栈**：桌面客户端控制面与代理（HTTPS/SSH）路径统一锁定 `rustls 0.23` + `ring` 提供器（禁用 `openssl-sys`、`native-tls` 与 `aws-lc-rs`），密码学原语统一收敛于纯叶子包 `crates/owncore-crypto`（零网络、零磁盘 I/O、零数据库依赖）；RDP 远程桌面会话直接由 Windows 原生 `mstscax.dll` ActiveX 执行 CredSSP/NLA 与原生证书校验。

---

## 2. 云端零知识 E2EE 与本地离线加密架构

核心实现位于 `crates/owncore-crypto/src/vault_crypto.rs`、`crates/owncore-vault/src/sync.rs`、`crates/owncore-vault/src/local_store.rs`、`crates/owncore-vault/src/export.rs` 与 `web/js/crypto.js`。

### 2.1 主密钥（VMK）与双端 KDF 封装

每个加密保险库由操作系统密码学安全随机源（Rust 侧 `getrandom`，浏览器侧 `crypto.getRandomValues`）生成一把独立随机的 **256 位（32 字节）`VaultMasterKey (VMK)`**。VMK 不会以明文落盘或上传，而是通过用户主口令派生的 32 字节封装密钥（KEK）经 `AES-256-GCM` 封装为 `WrappedVmk`（`version = 1`）。

为兼顾桌面端抗 GPU/ASIC 破解强度与浏览器原生 `WebCrypto` 互操作，云端账号支持 `DualWrappedVmk` 双封装槽位，分别封装同一把随机 32 字节 VMK：

| 封装槽位 | 算法 | 生产默认参数 | 校验允许范围 | 适用端 |
| --- | --- | --- | --- | --- |
| `argon2id` | Argon2id (`v0x13`) | `m_cost_kib = 65536` (64 MiB), `t_cost = 3`, `p_cost = 4` | `m: 8..=1,048,576 KiB`, `t: 1..=64`, `p: 1..=64` | 桌面端（云端解锁、本地 `.ocdb`、`.ocbackup` 默认） |
| `pbkdf2_sha256` | PBKDF2-HMAC-SHA256 | `iterations = 600,000` | `1,000..=10,000,000` | 手机/Web 浏览器（WebCrypto 100% 字节级互通） |

封装约束与参数绑定：

- **随机盐与口令上限**：默认随机盐长度 `16` 字节（`VAULT_SALT_LEN`，解封校验允许 `16..=64` 字节）；主口令最大长度 `4,096` UTF-8 字节（`MAX_PASSPHRASE_BYTES`），禁止空口令。
- **封装 AEAD 与防参数降级 AAD**：使用 12 字节随机 Nonce 与 `AES-256-GCM` 加密 32 字节 VMK（产出 32 字节密文 + 16 字节认证标签，合计 48 字节，编码为无填充 Base64url），并强制绑定包含 KDF 参数与上下文的 AAD（`vmk_wrap_aad`）：
  - Argon2id：`owncore-vmk-wrap-v1:argon2id:{m_cost_kib}:{t_cost}:{p_cost}:{context}`
  - PBKDF2-SHA256：`owncore-vmk-wrap-v1:pbkdf2-sha256:{iterations}:{context}`
- **AAD 域段防碰撞校验**：所有参与拼接 AAD 的标识域段（`validate_aad_segment`）均禁止为空、超过 256 字节或包含 `:`、`\0`、`\r`、`\n`，杜绝域段拼接歧义。

### 2.2 条目级 AES-256-GCM 与跨域 AAD 隔离

所有零知识密文载荷均遵循统一的 `EncryptedPayload` 结构（`version = 1`、`nonce_b64` 为 12 字节随机 Nonce、`ciphertext_b64` 含尾部 16 字节 GCM 标签，全部采用 RFC 4648 无填充 Base64url，单条密文上限 `16 MiB`）。不同业务域强制使用互不重叠的 AAD 前缀，防止跨场景、跨用户、跨版本密文重放或替换：

| 业务域 | AAD 规范格式 | 绑定保护范围 |
| --- | --- | --- |
| 云端零知识密文库条目 | `owncore-vault-v1:{user_id}:{record_id}:{version}` | 隔离不同用户空间、不同记录 ID 与乐观锁版本号；推送时绑定 `next_version = expected_version + 1` |
| 桌面本地离线库（`.ocdb`） | `owncore-local-vault-v1:{vault_id}:snapshot:{revision}` | 绑定本地库唯一 UUID 与单调递增 `revision`，防止离线库密文被旧快照回滚替换 |
| 手机本地 Vault（IndexedDB） | `owncore-phone-vault-v1:{owner}:{cred_id}` | 隔离不同账号句柄与单条主机凭据记录 |
| 加密备份包（`.ocbackup` / `.ocvault`） | `owncore-backup-v1:{backup_id}:{format_version}` | 绑定单份备份唯一 ID 与格式版本号 |

额外完整性与同步保障：

- **云端多用户隔离与乐观锁**：数据库 `vault_items` 以 `PRIMARY KEY (user_id, id)` 严格按认证用户隔离；`POST /api/v1/vault/push` 单批上限 `200` 条，逐条校验 Nonce 长度（12B）、密文长度（`16B..=16 MiB`）与 `expected_version`，发生版本冲突时返回 HTTP `409 Conflict` 及服务端最新密文，由客户端解密合并（支持 `KeepLocal` / `KeepRemote` / `KeepBothDuplicate`）。客户端解密时额外核验明文内部资产 UUID 与外层元数据 ID 一致，防止密文串包。
- **本地离线库（`.ocdb`）**：魔数 `OWNCORE-LOCAL-VAULT-V1`，格式版本 `1`，文件读取上限 `32 MiB`。每次修改仅经同目录随机 `.tmp` 文件写入并执行 `sync_all()` 后原子 `rename` 替换。
- **加密备份包（`.ocbackup`）与脱敏 CSV 导出**：`.ocbackup` 读取上限 `32 MiB`，非加密头记录资产计数与规范化逻辑内容摘要 `content_sha256` 以便列表预览与去重；还原时强制复算解密后快照的 `content_sha256` 并核对 `host_count`、`group_count`、`proxy_count`，拦截对明文清单头的篡改。CSV 导出默认 `include_plaintext_passwords = false`（输出 `[已脱敏]` 或 `[手机Vault]`），仅在调用方显式二次确认传入 `true` 时输出明文密码。
- **Rust 与 WebCrypto 跨语言互操作**：仓库内 `scripts/test-webcrypto-interop.mjs` 与 `crates/owncore-crypto/examples/webcrypto_interop.rs` 对 PBKDF2-600k、AES-256-GCM 条目、RDP 凭据信封与 VMK 交接信封执行了双向字节级加解密及篡改拒收验证。

---

## 3. 手机端本地 Vault 与端到端信封协议

核心实现位于 `web/js/vault.js`、`web/js/crypto.js`、`web/js/app.js`、`crates/owncore-crypto/src/envelope.rs` 与 `crates/owncore-vault/src/api_client.rs`。

### 3.1 手机本地 Vault（IndexedDB + 统一解锁会话 + `.ocvault`）

1. **本地密文存储**：使用浏览器原生 IndexedDB 数据库 `OwnCore-Phone-Vault`（v1），包含 `meta`（按账号 `owner` 存储 `PBKDF2-HMAC-SHA256 (600,000)` 封装的 `wrapped_vmk`，封装上下文 `phone-vault_{owner}`）与 `credentials`（键为 `{owner}:{cred_id}`，仅存 `AES-256-GCM` 密文）两个对象存储。云端 `phone_vault_refs` 表仅保存非敏感展示元数据（名称、主机、端口、用户名、域），密码永不上传。
2. **主口令与回读核验**：手机 Vault 主口令要求 `12..=1024` 字符，永不离开浏览器；每次保存或更新凭据后强制执行回读解密校验，确保密文完整落盘；修改主口令时仅重新封装 VMK，无需重写全部凭据密文。
3. **统一解锁会话与自动清零**：`PhoneVaultManager` 在输入一次主口令后解封 32 字节 VMK，将其导入为不可导出（`extractable: false`）的 WebCrypto `CryptoKey` 并立即在 `finally` 块调用 `zeroizeBytes(rawVmk)` 清零原始密钥字节。一次解锁即可批量封装多台不同密码主机的审批信封。会话默认空闲 `15 分钟`（`DEFAULT_UNLOCK_TTL_MS`）自动锁定，每次活动自动刷新到期时间，并支持手动一键锁定。
4. **前端敏感状态防泄漏**：
   - `web/js/app.js` 在入口解析扫码链接 `#<pairing_id>.<qr_token>.<pk_pc>` 或邀请链接 `#<enroll_token>` 后，立即调用 `window.history.replaceState` 剥离 URL `#fragment`，防止配对令牌、桌面公钥或邀请令牌残留在地址栏与浏览历史。
   - 监听 `window` 的 `pagehide` 事件执行 `scrubSensitiveDomAndState()`：清空全部密码与 `[data-sensitive]` 输入框、立即锁定 `phoneVault` 并擦除内存态 `qrToken`、`enrollToken`、`recovery.token`、TOTP 初始化密钥、恢复码与邀请链接。
   - 桌面端 `build_pairing_qr_url` 严格校验服务端返回的扫码 URL 必须为 `http`/`https`、不含内联用户凭据且与配置控制面 `base_url` 同源（scheme + host + port 一致），否则强制回退至 `base_url + "/pair"`，防范二维码链接劫持。
5. **`.ocvault` 加密备份**：格式标识 `owncore-phone-vault-backup`（`format_version = 1`）。导出时随机生成独立 32 字节导出密钥 `exportKey`，使用独立备份口令经 `PBKDF2-HMAC-SHA256 (600,000)` 封装（上下文绑定 `backup_id`），明文凭据集合经 `AES-256-GCM` + `owncore-backup-v1:{backup_id}:1` 加密，导出与还原结束均在 `finally` 块中清零 `exportKey` 与明文字节数组。

### 3.2 P-256 ECDH 端到端信封（`PhoneEnvelope`）

当手机向桌面定向下发一次性高敏 RDP 凭据或免输主密码解锁所需的 VMK 时，双方使用与 WebCrypto 字节级一致的端到端密文信封（`version = 1`）：

1. **临时 P-256 密钥协商**：
   - 桌面端发起配对时在内存生成临时 `P256KeyPair`（Drop 时清零私钥），将 65 字节非压缩 SEC1 公钥 `pk_pc` 置于二维码 `#fragment` 并提交给服务端核对。
   - 手机端每次封包重新生成一次性临时 P-256 密钥对（前向保密），与 `pk_pc` 执行 ECDH 得到 32 字节共享密钥。
   - **严格公钥格式校验**：两端与服务端均严格要求 65 字节非压缩 SEC1 格式（`0x04 || X(32B) || Y(32B)`，无填充 Base64url 固定 87 字符），拒绝 33 字节压缩点、非 `0x04` 前缀、全零/无穷远点以及不在 P-256 曲线上的伪造点。
2. **HKDF-SHA256 密钥派生**：
   - `salt = pairing_id`（UTF-8 字节）
   - `info = "owncore-phone-v1:" || ticket_id`（UTF-8 字节）
   - `L = 32` 字节，作为一次性 `AES-256-GCM` 密钥（12 字节随机 IV + 16 字节认证标签；密文解码上限 `24 KiB`）。
3. **严格 90 秒时间窗（`validate_expiry_window`）**：
   - 加密与解密两端均强制要求 `now < expires_at <= now + 90`（`ENVELOPE_MAX_TTL_SECS = 90`，默认推荐有效期 `60` 秒），同时拒绝已过期票据与伪造超长有效期的信封。
4. **跨类型 AAD 隔离与强上下文校验**：

| 信封类型 | AAD 格式 | 解密后强制上下文比对字段 |
| --- | --- | --- |
| `RdpCredentialEnvelope` | `owncore-phone-v1:{pairing_id}:{ticket_id}:{host}:{port}` | `pairing_id`、`ticket_id`、`credential_id`、`host`（支持 IPv6 冒号）、`port`（`1..=65535`）、`username`、归一化 `domain`（`None` 与 `Some("")` 等价）；密码须为 `1..=2048` 字节且不含 `\0` |
| `VaultKeyHandoffEnvelope` | `owncore-phone-vmk-v1:{pairing_id}:{ticket_id}` | `pairing_id`、`ticket_id`、`user_id`（严格多用户隔离）与 32 字节 VMK 长度校验 |

由于两类信封使用不同的 AAD 域前缀，将 `VaultKeyHandoffEnvelope` 重放伪装为 `RdpCredentialEnvelope`（或反向重放）会在 AEAD 认证阶段直接被拒收（`CryptoError::AeadFailure`）。

---

## 4. 服务端安全防线

核心实现位于 `crates/owncore-server-core/src/`（`security.rs`、`config.rs`、`auth.rs`、`totp.rs`、`pairings.rs`、`vault_api.rs`、`admin.rs`）与 `crates/owncore-storage/src/libsql_store.rs`。

### 4.1 无状态 WebAuthn Passkey 挑战持久化

- 基于 `webauthn-rs 0.6`（纯 RustCrypto，零 OpenSSL）并启用 `danger-allow-state-serialisation` 以适配无状态 Vercel Serverless。
- 注册与登录挑战状态（`PasskeyRegistration` / `PasskeyAuthentication`）及其绑定上下文（`RegisterChallengeContext` / `LoginChallengeContext`）序列化持久化至数据库 `webauthn_challenges` 表，有效期 `120` 秒（`WEBAUTHN_CHALLENGE_TTL_SECS`），同时写入 `context_hash = SHA-256(context_json)` 并在消费时以常量时间比对防篡改。
- `consume_webauthn_challenge` 在 `TransactionBehavior::Immediate` 写事务中读取并 `DELETE` 挑战记录，保证单次消费、防并发重放。
- 凭证最小保留不变量：吊销 Passkey 时校验账号至少保留另一把 Passkey 或已启用 TOTP；关闭 TOTP 时校验至少保留 1 把 Passkey（否则返回 `LastCredentialForbidden`）；管理后台禁止停用或降级最后一个活跃管理员（`LastAdminForbidden`）。

### 4.2 RFC 6238 TOTP 静态加密与防重放

- 参数标准：160-bit 随机密钥、HMAC-SHA1、6 位数字、30 秒周期、允许前后 1 步时钟偏移（`skew = 1`）。
- **静态加密**：服务端从 `OWNCORE_SESSION_SECRET`（至少 32 字节；HTTPS 与 Vercel 生产环境强制必填）派生 `sealing_key = SHA-256("owncore-server-seal-v1:" || session_secret)`，使用 `AES-256-GCM` 加密 TOTP 原始密钥落库，AAD 绑定 `owncore-totp-secret-v1:{user_id}`。
- **禁止静默覆盖**：`POST /auth/totp/setup` 强制 `WebAuthPolicy::SENSITIVE_MUTATION`（近 5 分钟强认证 + Origin + CSRF），同时在接口层与 SQL 层（`ON CONFLICT ... WHERE totp_secrets.enabled = 0`）双重禁止覆盖已启用的 TOTP，防止绕过凭证保留限制。
- **`last_used_step` 原子防重放**：启用确认（`enable_and_consume_totp_step`）、登录/验证/桌面解锁（`consume_totp_step`）与恢复完成（`complete_recovery_with_totp`）均在 `Immediate` 事务中执行条件更新 `WHERE user_id = ?2 AND ... AND (last_used_step IS NULL OR last_used_step < ?1)`，严格拦截同一 30 秒时间步及更早时间步的重放（返回 `TotpReplay`）。

### 4.3 恢复码延迟原子消费

- 系统初始化、邀请重置、恢复完成或手动重生成时均签发 **10 组**随机 96-bit（12 字节十六进制）一次性恢复码；`recovery_codes` 表仅持久化归一化（去空白、去连字符、转小写）后的 SHA-256 哈希。
- **两阶段延迟消费**：
  1. `POST /auth/recovery/begin` 校验恢复码有效且 `consumed_at IS NULL` 后，仅创建 `600` 秒有效期的 `recovery_sessions` 记录，**绝不更新 `recovery_codes.consumed_at`**。
  2. `POST /auth/recovery/finish` 必须先通过新 Passkey 注册校验，或通过已正式启用（`totp_secrets.enabled = 1`，明确拒绝未确认的 pending TOTP）的 TOTP 动态码校验，随后在单笔 `Immediate` 事务内原子标记 `recovery_codes.consumed_at` 与 `recovery_sessions.consumed_at`、递增 `auth_epoch`、清空旧 Passkey（Passkey 分支）与旧会话/配对并签发 10 组新恢复码。任何前置验证失败或中途放弃均不消耗原恢复码。

### 4.4 配对审批证明、票据单次原子抢占与 `auth_epoch` 吊销

- **120 秒手机审批证明（`approval_proof_hash`）**：手机通过 WebAuthn 或 TOTP 登录/验证时，若提交与配对记录 `qr_hash` 常量时间匹配的 `(pairing_id, qr_token)`，服务端在 `web_sessions` 记录 `approval_proof_hash = SHA-256("{pairing_id}:{qr_hash}")` 及 `120` 秒到期时间；`POST /pair/bind` 强制 `SENSITIVE_MUTATION` 并严格校验当前二维码对应且未过期的 `approval_proof_hash`，阻止无审批证明直接绑定。
- **配对与审批边界**：扫码二维码有效期 `120` 秒，绑定后默认 TTL `1,800` 秒，桌面端心跳离线宽限 `90` 秒；`POST /pair/approve-batch` 单批上限 `64` 台主机，票据 TTL 固定 `60` 秒，并拦截批内与表内重复 `ticket_id`（`TicketReplay`）。
- **暂存交接令牌一次性弹出**：`POST /pair/approve-session` 签发的桌面会话令牌经 `sealing_key` 静态加密（AAD `owncore-pairing-handoff-v1:{pairing_id}`）暂存于配对记录，桌面端首次调用 `heartbeat_pairing` 时在 `Immediate` 事务中一次性取出并立即将 `pending_desktop_token_cipher`、`vmk_handoff_envelope_json` 与 `vmk_handoff_ticket_id` 全部置为 `NULL`。
- **票据单次原子抢占与瞬时擦除 `envelope`**：`POST /api/v1/pairings/{id}/claim` 在 `TransactionBehavior::Immediate` 写事务中核验配对状态与用户 `auth_epoch` 后，执行条件更新：
  ```sql
  UPDATE pair_tickets
  SET status = 'claimed', session_state = 'connecting', envelope_json = NULL
  WHERE id = ?1 AND pairing_id = ?2 AND status = 'approved' AND expires_at > ?3
  ```
  并发抢占仅允许成功 1 次（其余返回 `TicketAlreadyClaimed`），消费瞬间即刻擦除数据库中的 `envelope_json`；配对关闭、过期或用户吊销时同样立即清空所有待领取票据的 `envelope_json`。
- **`auth_epoch` 全端即时吊销**：发生账号停用、角色变更、管理员强制踢出、吊销 Passkey、关闭 TOTP、重置绑定或恢复完成时，服务端在写事务内递增 `users.auth_epoch`，立即将活跃配对标记为 `revoked` 并清除全部待领票据密文与暂存交接数据。后续任意 Web 会话（空闲超时 `900s`、最大存活 `28,800s`、敏感操作/管理后台要求近 `300s` 强认证）或桌面 Bearer 会话（默认 `3,600s`，范围 `60..=43,200s`）访问时均校验 `session.auth_epoch == user.auth_epoch`，失配立即拒收并返回 `SessionRevoked (401)`。

### 4.5 HTTP 边界隔离、安全响应头、限体与防 IP 伪造限流

1. **全站安全响应头**（`security_headers_middleware` 运行时注入，并与 `server-vercel/vercel.json` 及根 `vercel.json` 保持完全同步）：
   - `Cache-Control: no-store`
   - `X-Frame-Options: DENY`
   - `X-Content-Type-Options: nosniff`
   - `Referrer-Policy: no-referrer`
   - `Permissions-Policy: camera=(), microphone=(), geolocation=()`
   - `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'`
   - `Strict-Transport-Security: max-age=63072000; includeSubDomains`（HTTPS 或受信任代理 `X-Forwarded-Proto: https` 下强制下发）
   - `X-Request-Id`（16 位随机十六进制追踪 ID）
2. **双面接口边界**：
   - 客户端接口 `/api/v1/*` 挂载 `client_api_guard_middleware`，任何携带 `Origin` 或 `Cookie` 请求头的请求立即返回 HTTP `403`（`origin_rejected`），仅接受 `Authorization: Bearer <token>`（数据库仅存令牌 SHA-256 哈希）。
   - Web 变更接口强制校验精确 `Origin == OWNCORE_ORIGIN`（常量时间比对）、会话 Cookie（生产强制 `__Host-OwnCore; Path=/; HttpOnly; Secure; SameSite=Strict`，本地纯 HTTP 开发允许降级 `OwnCore-Session`）以及 `X-CSRF-Token`（常量时间比对）。
   - 静态前端 `web/` 零外部 CDN、零内联脚本/样式、所有动态文本插值经 `esc()` HTML 转义。
3. **请求体硬上限与错误脱敏**：
   - 全站请求体上限统一为 **`512 KiB`**（`DefaultBodyLimit::max(512 * 1024)` 叠加 `SafeJson` / `OptionalSafeJson` 显式读取上限与 `application/json` 类型校验）。
   - 所有数据库异常与内部错误均脱敏为统一 `ApiEnvelope` 结构与语义错误码，严禁暴露底层 SQL、栈追踪或密钥信息。
4. **防 `X-Forwarded-For` 伪造限流与审计日志**：
   - 分布式固定窗口限流持久化于 `rate_limits` 表（支持 Serverless 多实例共享计数）。
   - `extract_remote_ip` 在 `OWNCORE_TRUST_PROXY = true`（Vercel 环境默认自动开启）时，按优先级读取 `X-Vercel-Forwarded-For` 最右非空段 -> `X-Real-IP` -> `X-Forwarded-For` **最右侧非空段**，防止攻击者通过前置伪造 `X-Forwarded-For: 1.2.3.4` 绕过限流；未开启反代信任时，自托管服务（`owncore-server-cli` 启用 `into_make_service_with_connect_info::<SocketAddr>()`）直接提取 TCP 对端真实 IP。
   - 关键认证、配对、同步与管理事件写入脱敏 `audit_logs` 表（默认保留 `90` 天，可通过 `OWNCORE_AUDIT_RETENTION_DAYS` 或 `owncore-server cleanup` 调整）。

---

## 5. 客户端内存清零、零落地模式与传输层安全

### 5.1 强制内存清零与零重分配序列化

- **受保护内存容器**：`owncore_crypto` 中的 `SecretString`、`SecretBytes`、`VaultMasterKey` 与 `owncore_protocol` 中的 `SensitiveString` 底层均由 `zeroize::Zeroizing` 托管；`P256KeyPair` 底层持有析构自动清零的 `p256::SecretKey`。上述容器均自定义 `Debug` 脱敏输出 `[REDACTED]` 且不实现隐式 `Display`。
- **会话与生命周期擦除**：
  - `VaultManager::lock()` 与 `Drop` 逐项清零 `secrets`、`proxies` 内联凭据、`session_token` 与 `vmk`，并清空全部内存资产表。
  - `ControlPlaneClient` 的 `HttpRequestData` 在 `Drop` 时原地清零全部请求头值（含 `Authorization`）与请求体字节，且 `Debug` 自动脱敏 `Authorization` 头；客户端直连默认禁用 Cookie、自动重定向与隐式系统代理劫持（`Policy::none()` + `.no_proxy()`）。
  - Windows 原生 `mstscax.dll` COM 宿主（`crates/owncore-rdp/src/mstscax_com.rs`）通过 `IMsTscNonScriptable::put_ClearTextPassword` 注入临时 UTF-16 `BSTR` 密码后，**立即原地覆写清零 `BSTR` 原始字节再执行 `SysFreeString`**；并在连接点 `OnLoginComplete` 回调与会话关闭（`Close`）时再次写入空串实施二次擦除。
- **零重分配序列化防旧堆块残留**：
  - `crates/owncore-vault/src/local_store.rs` 中的 `serialize_json_zeroizing` 与 `export.rs` 中的 `export_csv_bytes` 采用两遍写入：第一遍由 `CountingWriter` 零分配计算精确字节数 `n`，第二遍一次性分配容量为 `n` 的 `Zeroizing<Vec<u8>>` 并经 `NoReallocWriter` 写入，确保任意体积载荷（含超 1 KiB 保险库或 SSH 私钥）在序列化期间均不触发 `Vec` 扩容复制，杜绝旧堆块残留明文副本。
  - 快照内容摘要 `compute_snapshot_content_sha256` 使用 `Sha256StreamWriter` 流式直写哈希，不在堆上构造完整明文 JSON。
  - `crates/owncore-crypto/src/envelope.rs` 在封包序列化时使用一次性预分配的 `BoundedZeroizingWriter`（上限 `24 KiB - 16 B`），同样保证零重分配。

### 5.2 公共机零落地访客模式（`VaultRuntimeMode::GuestZeroDisk`）

- 所有本地磁盘持久化与导出入口（`LocalVaultStore`、`atomic_write_bytes`、`BackupManager`、`export_ocbackup_to_file`、`export_csv_to_file`、`VaultManager::persist_local`、`VaultManager::create_auto_backup`）在创建目录或触碰文件系统前均强制调用 `ensure_disk_write_allowed(mode)`，在 `GuestZeroDisk` 下恒定拦截并返回 `VaultError::DiskWriteForbiddenInGuestMode`。
- 切换至 `GuestZeroDisk` 时立即断开 `local_store` 句柄、强制置 `auto_backup_enabled = false`，且 `VaultManager::maybe_persist_local()` 保证为零 I/O 空操作。

### 5.3 原生 `mstscax.dll` ActiveX 安全模型、零残留策略与群控急停

核心实现位于 `crates/owncore-rdp/src/mstscax_com.rs`、`tunnel.rs`、`host_window.rs` 与 `broadcast.rs`：

- **强制 NLA（CredSSP）与原生服务器证书校验提示**：
  - 宿主初始化 `MsRdpClient10NotSafeForScripting`（按需回退至 `MsRdpClient9` / `MsRdpClient8`）时，强制写入 `EnableCredSspSupport = true` 启用网络级身份验证（NLA/CredSSP），并强制配置 `AuthenticationLevel = 2`（由 Windows 原生校验服务器证书并在不受信任或主机名失配时弹出安全提示供用户确认，严禁静默绕过证书验证）。
- **`PublicMode = false` 与 `IMsRdpClientNonScriptable5` 四项凭据保存禁令强制回读校验**：
  - 配置 `PublicMode = false` 以允许 Windows 原生证书记忆，同时严格阻断 ActiveX 控件向系统凭据管理器保存密码或绕过保险库弹窗索密；
  - 建连前强制通过 `IMsRdpClientNonScriptable5`（`{4F6996D5-D7B1-412C-B0FF-063718566907}`）将以下 4 项安全开关全部写入 `0`（`VARIANT_FALSE`），并**逐项回读核验全为 `0`**（任一项回读非 `0` 立即中止建连，实现失败关闭）：
    - `PromptForCredentials = 0`（禁止向用户弹窗提示输入凭据）
    - `AllowCredentialSaving = 0`（禁止将 RDP 凭据保存至 Windows 凭据管理器）
    - `PromptForCredsOnClient = 0`（禁止客户端侧凭据交互弹窗）
    - `AllowPromptingForCredentials = 0`（禁止触发任何凭据输入提示流程）
- **零磁盘位图缓存与最小重定向收敛**：
  - 强制配置 `BitmapPeristence = 0` 与 `CachePersistenceActive = 0`，彻底关闭 `mstscax.dll` 本地持久化位图缓存文件（避免远程桌面敏感画面落盘，保障公共机零落地访客模式）。
  - 默认关闭非必要外设重定向（`RedirectPrinters`、`RedirectPorts`、`RedirectSmartCards`、`RedirectDevices`、`RedirectPOSDevices`、`AudioCaptureRedirectionMode` 均置为 `false`）；剪贴板、本地驱动器映射与音频播放按主机 `RdpOptions` 显式授权控制。
- **`BSTR` 凭据注入后原地清零与 `OnLoginComplete` 二次擦除**：
  - 经 `IMsTscNonScriptable`（`{C1E6743A-41C1-4A74-832A-0DD06C1C7A0E}`）vtable 槽位 3（`put_ClearTextPassword`）传入临时分配的 UTF-16 `BSTR` 密码，**调用返回后立即原地覆写清零整个 `BSTR` 字节区间再调用 `SysFreeString`**；
  - 收到 `IMsTscAxEvents::OnLoginComplete` 回调后，以及会话关闭/断开（`Close`）时，均立即再次写入空字符串执行二次擦除，将控件内部密码驻留窗口压缩至最低。
- **代理模式一次性 `127.0.0.1:0` 本地回环隧道**：
  - 主机解析为 `Direct` 时，完全不启动本地回环监听，直接将真实 `host:port` 交给 `mstscax.dll`（零本地端口暴露、零额外证书主机名告警）；
  - 主机命中代理（`Socks5` / `HttpConnect` / `System` / `SshJump`）时，先通过 `owncore_proxy::ProxyDialer::dial` 建好上游隧道流，再在 `127.0.0.1:0` 上临时启动一次性 `TcpListener`：强制 **`30 秒` accept 超时**、**接入首个本地连接后立即关闭监听 Socket**（拒绝二次连接）并执行单连接双向转发；会话断开或取消时即刻中止任务并释放端口。
- **窗口层群控紧急熔断**：
  - `BroadcastController` 仅向经 `find_mstscax_input_hwnd` 精确定位的 ActiveX 内部输入句柄（`UIMainClass -> UIContainerClass -> IHWindowClass`）投递输入事件，并内置 `Ctrl+Alt+Pause` 全局紧急熔断检测器，触发瞬间停止广播并向所有受控会话释放修饰键，避免修饰键卡死导致误操作。

### 5.4 代理池与 SSH 跳板机失败关闭指纹校验

核心实现位于 `crates/owncore-proxy/src/`（`dialer.rs`、`socks5.rs`、`http_connect.rs`、`ssh_tunnel.rs`）：

- **SOCKS5**：默认启用 `remote_dns = true`（对域名严格使用 `ATYP = 0x03` 交由远端代理服务器解析），防止内网主机名在本地 DNS 泄露；RFC 1929 用户名/密码子协商包构造于 `Zeroizing` 缓冲并在发送后立即释放清零。
- **HTTP / HTTPS CONNECT**：严格拦截目标主机与 Basic 凭据中的 `\r`、`\n`、`\0`（防范 CRLF 请求走私/头注入）；精确预分配 `Zeroizing` 缓冲构造 `Proxy-Authorization: Basic` 请求头避免重分配；响应头逐字节读取至 `\r\n\r\n` 且限制上限 `16 KiB`；HTTPS 代理强制 TLS 1.2+ 与 `rustls-platform-verifier` 操作系统信任库校验。
- **SSH 跳板机失败关闭主机指纹校验**：基于 `russh 0.65`（`ring` 后端）直出异步 `direct-tcpip` 隧道流（`owncore-proxy` 本身不常驻本地端口转发服务；仅在交由 `mstscax.dll` 建连时由 `owncore-rdp/src/tunnel.rs` 临时拉起一次性 `127.0.0.1:0` 接连即关回环桥接）。`ProxyDialer::new()` 默认锁定失败关闭策略 **`SshHostKeyPolicy::PinnedOnly`**：
  - 未配置 `ssh_host_key_sha256` 时默认直接拒绝连接（返回 `ProxyError::HostKeyUntrusted`），仅当调用方显式切换到 `TrustOnFirstUse` 回调模式确认指纹后才允许首次建连；
  - 只要配置了 `ssh_host_key_sha256`，在任何策略下均执行常量时间 SHA-256 指纹比对，不匹配即中止握手返回 `ProxyError::HostKeyMismatch`；
  - SSH 会话复用池键仅保存包含认证材料的 SHA-256 摘要（`pool_auth_digest`，中间缓冲由 `Zeroizing` 托管），避免明文密码或私钥滞留池键。

---

## 6. 安全边界与诚实验收声明

为避免过度承诺，特此明确以下安全与测试边界：

1. **不防御已被沦陷的终端内存读取**：本系统无法阻止已在用户电脑或手机上获得代码执行、恶意木马驻留、键盘记录或特权调试器权限的攻击者读取运行中进程的内存明文（包括已解锁的 VMK、活跃 RDP 会话凭据或浏览器内存态密钥）或截取屏幕画面。在不受信任的公共终端上，请仅使用「公共机零落地访客模式」并配合「手机逐次强审批 + 手机本地 Vault」。
2. **运行时、原生 COM 与反序列化清零边界**：
   - 在浏览器 JavaScript 环境中，字符串为不可变对象且生命周期由垃圾回收器管理，`web/js/crypto.js` 的 `zeroizeBytes` 仅能原地擦除 `Uint8Array` 原始字节缓冲，无法保证清除已分配的 JS 字符串副本。
   - 在 Rust 客户端调用 `serde_json::from_slice` 反序列化含转义字符的 JSON 字符串时，标准反序列化库内部可能短暂使用临时 scratch 缓冲，属于标准库层面的尽力而为清零边界。
   - Windows 原生 `mstscax.dll` 为操作系统闭源 COM 组件，其内部 CredSSP/SSPI 凭据缓存与堆回收策略由 Windows 掌控；OwnCore.RDP 通过 `BSTR` 原地清零、`OnLoginComplete`/`Close` 二次写入空串、`IMsRdpClientNonScriptable5` 四项禁令强制回读校验与禁用位图缓存落实客户端可控范围内的最大防护，但不能代替操作系统对进程内闭源 DLL 私有内存的回收语义。
3. **代理模式本地一次性 `127.0.0.1:0` 回环监听窗口边界**：
   - 遵循 `AGENTS.md` 第 6.4 节诚实汇报原则，明确声明：仅当主机经代理（SOCKS5 / HTTP CONNECT / 系统代理 / SSH 跳板机）建连时，`owncore-rdp/src/tunnel.rs` 会在本机 `127.0.0.1:<随机端口>` 短暂开启一次性监听窗口供 `mstscax.dll` 接入。尽管已施加**仅绑定 `127.0.0.1`、`30 秒` accept 超时、接入首个连接后立即关闭监听 Socket** 以及**会话退出即终止转发**等收口措施，但在监听开启到 `mstscax.dll` 完成本地接通的极短时间窗内，同一终端上的恶意本地进程理论上仍可能抢占该端口（从而劫持或打断本次代理隧道连接；不过 RDP 密码仅经进程内 COM 接口注入至 `mstscax.dll`，本地监听端口本身不会对外吐出凭据）。该机制不防御已被本地恶意软件沦陷的终端；直连主机不开启任何本地回环监听。
   - 此外，代理模式下 `mstscax.dll` 见到的连接地址为 `127.0.0.1`，在 `AuthenticationLevel = 2` 下若远端服务器证书未签发给回环地址，Windows 原生校验将提示证书主机名不匹配，需由用户人工核对目标服务器证书主体与指纹后确认放行。
4. **非加密元数据可见性与口令强度**：`.ocdb`、`.ocbackup` 与 `.ocvault` 的外层清单头保留非敏感元数据（格式版本、时间戳、资产计数、KDF 参数及内容摘要）以便不解密预览与去重；若本地文件泄露，加密强度取决于主口令熵值，请避免使用弱口令。
5. **当前测试与实机验收边界**：上述密码学原语、服务端原子事务、防重放、防伪造限流、代理/一次性本地回环隧道、`mstscax.dll` COM 探针与属性回读校验、群控坐标与急停逻辑及 Rust 与 WebCrypto 跨语言互操作均已通过工作区自动化单元与集成测试验证；当前离线与 Windows 沙箱环境下尚未联网实测 `vercel build` 上云构建与真机手机浏览器 WebAuthn 生物识别（生产环境原生 `mstscax.dll` 与远端 Windows RDP 服务器的完整连接体验需在交互式桌面环境下逐项真机验收）。生产上线前请对照 [`docs/DEPLOYMENT_VERCEL.md`](DEPLOYMENT_VERCEL.md) 的首次部署核对清单完成真机端到端验收。
