//! 桌面端控制面 HTTP API 客户端（配对、端到端信封解封、TOTP 快速解锁、云端 Vault 同步与手机 Vault 索引）。
//!
//! 设计约束：
//! - 支持调用方外部注入任意配置好代理策略的 `reqwest::Client`，同时提供默认安全客户端构造器与可插拔 [`ControlPlaneTransport`] 传输抽象；
//! - 严格遵循 `/api/v1/*` 服务端安全边界：绝不发送 `Origin` 请求头与 `Cookie`，使用 `Authorization: Bearer`；
//! - 每次发起配对自动在内存生成临时 P-256 密钥对（Drop 清零），组装 `#pairing_id.qr_token.pk_pc` 扫码链接；
//! - 领取票据时自动使用临时私钥解密 [`RdpCredentialEnvelope`] 与 [`VaultKeyHandoffEnvelope`]，
//!   严格校验 `now < expires_at <= now + 90` 时间窗与上下文绑定；
//! - 兼容 `ApiEnvelope<T>` 包装响应及 `409 Conflict` 携带 `VaultPushResponse` 的冲突回传。

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use owncore_crypto::{
    P256KeyPair, PhoneEnvelope as CryptoPhoneEnvelope, RdpCredentialEnvelope, RdpEnvelopeContext,
    VaultKeyHandoffEnvelope, VmkHandoffContext, decrypt_rdp_credential_envelope,
    decrypt_rdp_credential_envelope_now, decrypt_vmk_handoff_envelope,
    decrypt_vmk_handoff_envelope_now,
};
use owncore_protocol::{
    ApiEnvelope, ApiError, ClaimTicketRequest, ClaimTicketResponse, CreatePairingRequest,
    CreatePairingResponse, ErrorCode, PROTOCOL_VERSION, PairingHeartbeatRequest,
    PairingHeartbeatResponse, PairingSessionMode, PhoneEnvelope as ProtocolPhoneEnvelope,
    PhoneVaultRef, ReportTicketRequest, SensitiveString, TotpUnlockRequest, TotpUnlockResponse,
    VaultChangesResponse, VaultPushRequest, VaultPushResponse,
};
use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use url::Url;
use zeroize::Zeroize;

use crate::error::{VaultError, VaultResult};
use crate::local_store::serialize_json_zeroizing;

/// 手机端通过 `approve-session` 省略 `handoff_ticket_id` 时约定的默认交接票据 ID。
pub const DEFAULT_VMK_HANDOFF_TICKET_ID: &str = "vmk-handoff";

/// 服务端在 `PairingState.tickets` 中标记 VMK 交接票据摘要的固定 `phone_cred_ref` 值。
pub const VMK_HANDOFF_CRED_REF: &str = "__vmk_handoff__";

/// 控制面底层 HTTP 请求载荷（Drop 时自动原地清零请求头值与请求体，避免 Bearer 令牌或 TOTP 码残留内存）。
#[derive(Clone)]
pub struct HttpRequestData {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

impl fmt::Debug for HttpRequestData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(k, v)| {
                if k.eq_ignore_ascii_case("authorization") {
                    (k.as_str(), "[REDACTED]")
                } else {
                    (k.as_str(), v.as_str())
                }
            })
            .collect();
        f.debug_struct("HttpRequestData")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("headers", &redacted_headers)
            .field("body_len", &self.body.as_ref().map(Vec::len))
            .finish()
    }
}

impl Drop for HttpRequestData {
    fn drop(&mut self) {
        for (_, v) in &mut self.headers {
            v.zeroize();
        }
        if let Some(body) = &mut self.body {
            body.zeroize();
        }
    }
}

/// 控制面底层 HTTP 响应载荷。
#[derive(Clone)]
pub struct HttpResponseData {
    pub status: u16,
    pub body: Vec<u8>,
}

impl fmt::Debug for HttpResponseData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponseData")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// 控制面异步传输 Future 类型别名。
pub type TransportFuture<'a> =
    Pin<Box<dyn Future<Output = VaultResult<HttpResponseData>> + Send + 'a>>;

/// 控制面底层 HTTP 传输抽象（默认由 [`ReqwestTransport`] 实现，也可注入进程内 Mock 或 `tower::Service` 适配器）。
pub trait ControlPlaneTransport: Send + Sync {
    fn execute<'a>(&'a self, request: HttpRequestData) -> TransportFuture<'a>;
}

/// 基于 `reqwest::Client` 的标准 HTTPS/HTTP 控制面传输实现。
#[derive(Clone)]
pub struct ReqwestTransport {
    client: Client,
}

impl ReqwestTransport {
    /// 包装调用方注入的 `reqwest::Client`。
    pub fn new(client: Client) -> Self {
        Self { client }
    }

    /// 返回底层 `reqwest::Client` 引用。
    pub fn client(&self) -> &Client {
        &self.client
    }
}

impl ControlPlaneTransport for ReqwestTransport {
    fn execute<'a>(&'a self, mut request: HttpRequestData) -> TransportFuture<'a> {
        Box::pin(async move {
            let method = Method::from_bytes(request.method.as_bytes()).map_err(|_| {
                VaultError::InvalidFormat(format!("无效的 HTTP 方法: {}", request.method))
            })?;
            let mut builder = self.client.request(method, &request.url);
            for (name, value) in &request.headers {
                builder = builder.header(name.as_str(), value.as_str());
            }
            if let Some(body) = request.body.take() {
                builder = builder.body(body);
            }

            let response = builder
                .send()
                .await
                .map_err(|e| VaultError::Http(sanitize_reqwest_error(&e)))?;
            let status = response.status().as_u16();
            let bytes = response
                .bytes()
                .await
                .map_err(|e| VaultError::Http(sanitize_reqwest_error(&e)))?;
            Ok(HttpResponseData {
                status,
                body: bytes.to_vec(),
            })
        })
    }
}

/// 构造默认安全的桌面控制面直连 `reqwest::Client`（锁定 `rustls` + `ring`，禁用自动重定向、Cookie 与隐式系统代理劫持）。
///
/// 当用户启用控制面代理（如跟随系统代理或指定代理池节点）时，由上层按配置构造 `reqwest::Client`
/// 后通过 [`ControlPlaneClient::new`] 注入，或调用 [`build_system_proxy_http_client`]。
pub fn build_default_http_client() -> VaultResult<Client> {
    // 幂等安装纯 Rust `ring` TLS 提供器，契合客户端单栈瘦身红线。
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    Client::builder()
        .use_rustls_tls()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .user_agent("OwnCore.RDP-Desktop/0.1")
        .build()
        .map_err(|e| VaultError::Http(format!("初始化 HTTP 客户端失败: {e}")))
}

/// 构造跟随操作系统代理设置的桌面控制面 `reqwest::Client`（仍锁定 `rustls` + `ring` 且禁用自动重定向）。
pub fn build_system_proxy_http_client() -> VaultResult<Client> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    Client::builder()
        .use_rustls_tls()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .user_agent("OwnCore.RDP-Desktop/0.1")
        .build()
        .map_err(|e| VaultError::Http(format!("初始化系统代理 HTTP 客户端失败: {e}")))
}

/// 桌面端活跃配对会话上下文（包含内存态临时 P-256 私钥与 Bearer 密钥，Drop 清零且 `Debug` 脱敏）。
pub struct ActivePairingSession {
    pub pairing_id: String,
    pub client_secret: SensitiveString,
    pub qr_token: SensitiveString,
    /// 标准化扫码链接（恒定携带 `#<pairing_id>.<qr_token>.<pk_pc>` 片段）。
    pub qr_url: SensitiveString,
    pub verification_code: String,
    pub expires_at: i64,
    pub keypair: P256KeyPair,
    pub ticket_cursor: i64,
}

impl ActivePairingSession {
    /// 返回桌面端临时 P-256 65 字节非压缩公钥（无填充 Base64url）。
    pub fn client_public_key_b64(&self) -> String {
        self.keypair.public_key_b64url()
    }

    /// 使用本配对会话的临时私钥解密高敏/手机 Vault 一次性 RDP 凭据信封。
    pub fn decrypt_rdp_envelope(
        &self,
        envelope: &ProtocolPhoneEnvelope,
        expected: &RdpEnvelopeContext<'_>,
        now_unix: Option<i64>,
    ) -> VaultResult<RdpCredentialEnvelope> {
        let crypto_env = to_crypto_envelope(envelope);
        let opened = match now_unix {
            Some(now) => {
                decrypt_rdp_credential_envelope(&self.keypair, &crypto_env, expected, now)?
            }
            None => decrypt_rdp_credential_envelope_now(&self.keypair, &crypto_env, expected)?,
        };
        Ok(opened)
    }

    /// 使用本配对会话的临时私钥解密手机下发的一次性 E2EE VMK 交接信封。
    pub fn decrypt_vmk_handoff(
        &self,
        envelope: &ProtocolPhoneEnvelope,
        ticket_id: &str,
        user_id: &str,
        now_unix: Option<i64>,
    ) -> VaultResult<VaultKeyHandoffEnvelope> {
        let crypto_env = to_crypto_envelope(envelope);
        let ctx = VmkHandoffContext {
            pairing_id: &self.pairing_id,
            ticket_id,
            user_id,
        };
        let opened = match now_unix {
            Some(now) => decrypt_vmk_handoff_envelope(&self.keypair, &crypto_env, &ctx, now)?,
            None => decrypt_vmk_handoff_envelope_now(&self.keypair, &crypto_env, &ctx)?,
        };
        Ok(opened)
    }
}

impl fmt::Debug for ActivePairingSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActivePairingSession")
            .field("pairing_id", &self.pairing_id)
            .field("client_secret", &"[REDACTED]")
            .field("qr_token", &"[REDACTED]")
            .field("qr_url", &"[REDACTED]")
            .field("verification_code", &self.verification_code)
            .field("expires_at", &self.expires_at)
            .field("keypair", &self.keypair)
            .field("ticket_cursor", &self.ticket_cursor)
            .finish()
    }
}

/// 已原子领取并完成端到端解密的 RDP 审批票据结果（密码仅存受保护内存）。
#[derive(Debug)]
pub struct ClaimedRdpTicket {
    pub ticket: ClaimTicketResponse,
    pub credential: RdpCredentialEnvelope,
}

/// 心跳轮询完整结果（包含原始响应、服务端附带的 `handoff_ticket_id` 及可选已自动解封的 VMK）。
#[derive(Debug)]
pub struct HeartbeatOutcome {
    pub response: PairingHeartbeatResponse,
    pub handoff_ticket_id: Option<String>,
    pub vmk_handoff: Option<VaultKeyHandoffEnvelope>,
}

/// 云端 Vault 批量推送返回结果（统一封装 `200 OK` 与 `409 Conflict` 乐观锁冲突场景）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultPushOutcome {
    pub response: VaultPushResponse,
    pub had_http_conflict: bool,
}

/// 桌面端控制面无状态 API 客户端。
#[derive(Clone)]
pub struct ControlPlaneClient {
    base_url: Url,
    transport: Arc<dyn ControlPlaneTransport>,
}

impl fmt::Debug for ControlPlaneClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlPlaneClient")
            .field("base_url", &self.base_url.as_str())
            .finish()
    }
}

impl ControlPlaneClient {
    /// 使用外部注入的 `reqwest::Client` 构造控制面客户端（便于按需接入控制面代理池）。
    pub fn new(base_url: &str, http: Client) -> VaultResult<Self> {
        Self::with_transport(base_url, Arc::new(ReqwestTransport::new(http)))
    }

    /// 使用默认安全直连 `reqwest::Client` 构造控制面客户端。
    pub fn with_default_client(base_url: &str) -> VaultResult<Self> {
        let http = build_default_http_client()?;
        Self::new(base_url, http)
    }

    /// 使用自定义 [`ControlPlaneTransport`] 构造控制面客户端（便于进程内联调与全链路测试）。
    pub fn with_transport(
        base_url: &str,
        transport: Arc<dyn ControlPlaneTransport>,
    ) -> VaultResult<Self> {
        let mut parsed = Url::parse(base_url.trim())
            .map_err(|e| VaultError::InvalidUrl(format!("无效的控制面地址: {e}")))?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return Err(VaultError::InvalidUrl(
                "控制面地址必须使用 http 或 https 协议且包含有效主机名".to_string(),
            ));
        }
        let trimmed_path = parsed.path().trim_end_matches('/').to_string();
        parsed.set_path(&trimmed_path);
        parsed.set_query(None);
        parsed.set_fragment(None);
        Ok(Self {
            base_url: parsed,
            transport,
        })
    }

    /// 返回规范化后的服务端根 URL。
    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    // ------------------------------------------------------------------------
    // 配对、心跳、原子领取与信封解封
    // ------------------------------------------------------------------------

    /// `POST /api/v1/pairings`：自动生成临时 P-256 密钥对、发起配对并拼装含 `#pairing_id.qr_token.pk_pc` 的扫码链接。
    pub async fn create_pairing(
        &self,
        device_name: Option<String>,
        requested_mode: PairingSessionMode,
    ) -> VaultResult<ActivePairingSession> {
        let keypair = P256KeyPair::generate()?;
        let pk_pc = keypair.public_key_b64url();

        let req = CreatePairingRequest {
            client_public_key: pk_pc.clone(),
            device_name,
            protocol_version: PROTOCOL_VERSION,
            requested_mode,
        };
        let url = self.endpoint(&["api", "v1", "pairings"])?;
        let resp: CreatePairingResponse =
            self.send_json(Method::POST, url, None, Some(&req)).await?;

        let qr_url = build_pairing_qr_url(
            &self.base_url,
            resp.qr_url.expose(),
            &resp.pairing_id,
            resp.qr_token.expose(),
            &pk_pc,
        );

        Ok(ActivePairingSession {
            pairing_id: resp.pairing_id,
            client_secret: resp.client_secret,
            qr_token: resp.qr_token,
            qr_url,
            verification_code: resp.verification_code,
            expires_at: resp.expires_at,
            keypair,
            ticket_cursor: 0,
        })
    }

    /// `POST /api/v1/pairings/{id}/heartbeat`：按游标分页拉取配对状态与新审批票据，自动推进 `ticket_cursor`。
    pub async fn heartbeat_pairing(
        &self,
        session: &mut ActivePairingSession,
    ) -> VaultResult<PairingHeartbeatResponse> {
        let (resp, _) = self.heartbeat_pairing_raw(session).await?;
        Ok(resp)
    }

    /// `POST /api/v1/pairings/{id}/heartbeat`：拉取配对状态，若服务端下发 `vmk_handoff_envelope`
    /// 则自动按同级 `handoff_ticket_id`、`state.tickets` 中的 `__vmk_handoff__` 摘要或默认 `"vmk-handoff"` 解封校验 VMK。
    pub async fn heartbeat_pairing_and_decrypt_vmk(
        &self,
        session: &mut ActivePairingSession,
        now_unix: Option<i64>,
    ) -> VaultResult<HeartbeatOutcome> {
        let (response, sibling_handoff_ticket_id) = self.heartbeat_pairing_raw(session).await?;

        let resolved_ticket_id = sibling_handoff_ticket_id
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                response
                    .state
                    .tickets
                    .iter()
                    .find(|t| t.phone_cred_ref.as_deref() == Some(VMK_HANDOFF_CRED_REF))
                    .map(|t| t.ticket_id.clone())
            });

        let vmk_handoff = if let Some(envelope) = response.vmk_handoff_envelope.as_ref() {
            let user = response.user.as_ref().ok_or_else(|| {
                VaultError::InvalidFormat("心跳响应包含 VMK 交接信封但缺少归属用户摘要".to_string())
            })?;
            let ticket_id = resolved_ticket_id
                .as_deref()
                .unwrap_or(DEFAULT_VMK_HANDOFF_TICKET_ID);
            let user_id_str = user.id.to_string();
            Some(session.decrypt_vmk_handoff(envelope, ticket_id, &user_id_str, now_unix)?)
        } else {
            None
        };

        Ok(HeartbeatOutcome {
            response,
            handoff_ticket_id: resolved_ticket_id,
            vmk_handoff,
        })
    }

    async fn heartbeat_pairing_raw(
        &self,
        session: &mut ActivePairingSession,
    ) -> VaultResult<(PairingHeartbeatResponse, Option<String>)> {
        let req = PairingHeartbeatRequest {
            ticket_cursor: session.ticket_cursor,
        };
        let url = self.endpoint(&["api", "v1", "pairings", &session.pairing_id, "heartbeat"])?;
        let raw: serde_json::Value = self
            .send_json(Method::POST, url, Some(&session.client_secret), Some(&req))
            .await?;

        let handoff_ticket_id = raw
            .get("handoff_ticket_id")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned);
        let resp: PairingHeartbeatResponse =
            serde_json::from_value(raw).map_err(|e| VaultError::Serialization(e.to_string()))?;

        if resp.state.next_ticket_cursor > session.ticket_cursor {
            session.ticket_cursor = resp.state.next_ticket_cursor;
        }
        Ok((resp, handoff_ticket_id))
    }

    /// `POST /api/v1/pairings/{id}/claim`：原子领取审批票据原始响应（领取瞬间服务端擦除持久化信封）。
    pub async fn claim_ticket_raw(
        &self,
        session: &ActivePairingSession,
        ticket_id: &str,
    ) -> VaultResult<ClaimTicketResponse> {
        let req = ClaimTicketRequest {
            ticket_id: ticket_id.to_string(),
        };
        let url = self.endpoint(&["api", "v1", "pairings", &session.pairing_id, "claim"])?;
        self.send_json(Method::POST, url, Some(&session.client_secret), Some(&req))
            .await
    }

    /// 原子领取 RDP 审批票据并自动使用临时私钥解密 [`RdpCredentialEnvelope`]，严格校验时间窗与上下文。
    pub async fn claim_rdp_ticket(
        &self,
        session: &ActivePairingSession,
        ticket_id: &str,
        now_unix: Option<i64>,
    ) -> VaultResult<ClaimedRdpTicket> {
        self.claim_rdp_ticket_with_credential_id(session, ticket_id, None, now_unix)
            .await
    }

    /// 原子领取 RDP 审批票据并按可选覆盖的 `credential_id` 解密校验 [`RdpCredentialEnvelope`]。
    pub async fn claim_rdp_ticket_with_credential_id(
        &self,
        session: &ActivePairingSession,
        ticket_id: &str,
        credential_id_override: Option<&str>,
        now_unix: Option<i64>,
    ) -> VaultResult<ClaimedRdpTicket> {
        let ticket = self.claim_ticket_raw(session, ticket_id).await?;
        let envelope = ticket.envelope.as_ref().ok_or_else(|| {
            VaultError::InvalidFormat("已领取票据缺少端到端加密凭据信封".to_string())
        })?;

        let fallback_host_id = ticket.host_id.map(|id| id.to_string());
        let credential_id = credential_id_override
            .or(ticket.phone_cred_ref.as_deref())
            .or(fallback_host_id.as_deref())
            .unwrap_or(ticket.ticket_id.as_str());

        let ctx = RdpEnvelopeContext {
            pairing_id: &session.pairing_id,
            ticket_id: &ticket.ticket_id,
            credential_id,
            host: &ticket.host,
            port: ticket.port,
            username: &ticket.username,
            domain: ticket.domain.as_deref(),
        };
        let credential = session.decrypt_rdp_envelope(envelope, &ctx, now_unix)?;
        Ok(ClaimedRdpTicket { ticket, credential })
    }

    /// 原子领取并解密手机下发的一次性 E2EE VMK 交接票据（[`VaultKeyHandoffEnvelope`]）。
    pub async fn claim_vmk_handoff(
        &self,
        session: &ActivePairingSession,
        ticket_id: &str,
        user_id: &str,
        now_unix: Option<i64>,
    ) -> VaultResult<VaultKeyHandoffEnvelope> {
        let ticket = self.claim_ticket_raw(session, ticket_id).await?;
        let envelope = ticket.envelope.as_ref().ok_or_else(|| {
            VaultError::InvalidFormat("已领取的 VMK 交接票据缺少端到端信封".to_string())
        })?;
        session.decrypt_vmk_handoff(envelope, &ticket.ticket_id, user_id, now_unix)
    }

    /// `POST /api/v1/pairings/{id}/report`：向服务端回报已领取票据的 RDP 连接执行状态。
    pub async fn report_ticket(
        &self,
        session: &ActivePairingSession,
        req: &ReportTicketRequest,
    ) -> VaultResult<()> {
        let url = self.endpoint(&["api", "v1", "pairings", &session.pairing_id, "report"])?;
        let _: serde_json::Value = self
            .send_json(Method::POST, url, Some(&session.client_secret), Some(req))
            .await?;
        Ok(())
    }

    /// `POST /api/v1/pairings/{id}/close`：主动关闭桌面配对会话。
    pub async fn close_pairing(&self, session: &ActivePairingSession) -> VaultResult<()> {
        let url = self.endpoint(&["api", "v1", "pairings", &session.pairing_id, "close"])?;
        let _: serde_json::Value = self
            .send_json::<serde_json::Value, _>(
                Method::POST,
                url,
                Some(&session.client_secret),
                None,
            )
            .await?;
        Ok(())
    }

    // ------------------------------------------------------------------------
    // 桌面端快速 TOTP 解锁
    // ------------------------------------------------------------------------

    /// `POST /api/v1/sessions/totp-unlock`：使用 6 位 RFC 6238 动态码换取桌面端短期会话令牌。
    pub async fn totp_unlock(&self, req: &TotpUnlockRequest) -> VaultResult<TotpUnlockResponse> {
        let url = self.endpoint(&["api", "v1", "sessions", "totp-unlock"])?;
        self.send_json(Method::POST, url, None, Some(req)).await
    }

    // ------------------------------------------------------------------------
    // 云端零知识 Vault 增量拉取与乐观锁推送
    // ------------------------------------------------------------------------

    /// `GET /api/v1/vault/changes?since=<seq>&limit=<n>`：增量拉取盲态密文变更。
    pub async fn fetch_vault_changes(
        &self,
        session_token: &SensitiveString,
        since: i64,
        limit: Option<u32>,
    ) -> VaultResult<VaultChangesResponse> {
        let mut url = self.endpoint(&["api", "v1", "vault", "changes"])?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("since", &since.to_string());
            if let Some(lim) = limit {
                pairs.append_pair("limit", &lim.to_string());
            }
        }
        self.send_json::<(), _>(Method::GET, url, Some(session_token), None)
            .await
    }

    /// `POST /api/v1/vault/push`：批量提交加密条目变更，同时优雅解包 `200 OK` 与 `409 Conflict` 冲突响应。
    pub async fn push_vault_changes(
        &self,
        session_token: &SensitiveString,
        req: &VaultPushRequest,
    ) -> VaultResult<VaultPushOutcome> {
        let url = self.endpoint(&["api", "v1", "vault", "push"])?;
        let response = self
            .execute_json_request(Method::POST, url, Some(session_token), Some(req))
            .await?;
        let status =
            StatusCode::from_u16(response.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);

        if status.is_success() {
            let parsed: VaultPushResponse = decode_envelope_or_direct(&response.body)?;
            return Ok(VaultPushOutcome {
                response: parsed,
                had_http_conflict: false,
            });
        }

        if status == StatusCode::CONFLICT
            && let Some(conflict_resp) = try_extract_vault_push_conflict(&response.body)
        {
            return Ok(VaultPushOutcome {
                response: conflict_resp,
                had_http_conflict: true,
            });
        }

        Err(decode_http_error(status, &response.body))
    }

    // ------------------------------------------------------------------------
    // 手机本地 Vault 元数据索引（非敏感索引，密码永不入云）
    // ------------------------------------------------------------------------

    /// `GET /api/v1/vault/phone-refs`：列出当前用户的手机 Vault 元数据引用列表。
    pub async fn list_phone_refs(
        &self,
        session_token: &SensitiveString,
    ) -> VaultResult<Vec<PhoneVaultRef>> {
        let url = self.endpoint(&["api", "v1", "vault", "phone-refs"])?;
        let raw: serde_json::Value = self
            .send_json::<(), _>(Method::GET, url, Some(session_token), None)
            .await?;

        if let Some(refs_val) = raw.get("refs") {
            let refs: Vec<PhoneVaultRef> = serde_json::from_value(refs_val.clone())
                .map_err(|e| VaultError::Serialization(e.to_string()))?;
            return Ok(refs);
        }
        if let Some(items_val) = raw.get("items") {
            let refs: Vec<PhoneVaultRef> = serde_json::from_value(items_val.clone())
                .map_err(|e| VaultError::Serialization(e.to_string()))?;
            return Ok(refs);
        }
        serde_json::from_value(raw).map_err(|e| VaultError::Serialization(e.to_string()))
    }

    /// `PUT /api/v1/vault/phone-refs/{id}`：新增或更新单条手机 Vault 元数据引用。
    pub async fn upsert_phone_ref(
        &self,
        session_token: &SensitiveString,
        item: &PhoneVaultRef,
    ) -> VaultResult<PhoneVaultRef> {
        if item.id.trim().is_empty() {
            return Err(VaultError::InvalidFormat(
                "phone_vault_ref.id 不能为空".to_string(),
            ));
        }
        let url = self.endpoint(&["api", "v1", "vault", "phone-refs", &item.id])?;
        self.send_json(Method::PUT, url, Some(session_token), Some(item))
            .await
    }

    /// `DELETE /api/v1/vault/phone-refs/{id}`：删除指定手机 Vault 元数据引用。
    pub async fn delete_phone_ref(
        &self,
        session_token: &SensitiveString,
        id: &str,
    ) -> VaultResult<()> {
        if id.trim().is_empty() {
            return Err(VaultError::InvalidFormat(
                "phone_vault_ref.id 不能为空".to_string(),
            ));
        }
        let url = self.endpoint(&["api", "v1", "vault", "phone-refs", id])?;
        let _: serde_json::Value = self
            .send_json::<(), _>(Method::DELETE, url, Some(session_token), None)
            .await?;
        Ok(())
    }

    // ------------------------------------------------------------------------
    // 内部路径构造与统一 JSON 编解码
    // ------------------------------------------------------------------------

    fn endpoint(&self, segments: &[&str]) -> VaultResult<Url> {
        let mut url = self.base_url.clone();
        {
            let mut path_segments = url
                .path_segments_mut()
                .map_err(|_| VaultError::InvalidUrl("控制面基础地址不支持路径拼接".to_string()))?;
            path_segments.pop_if_empty();
            for seg in segments {
                path_segments.push(seg);
            }
        }
        Ok(url)
    }

    async fn execute_json_request<Req>(
        &self,
        method: Method,
        url: Url,
        bearer: Option<&SensitiveString>,
        body: Option<&Req>,
    ) -> VaultResult<HttpResponseData>
    where
        Req: Serialize + ?Sized,
    {
        // 严格仅发送必要安全头，绝不附带 Origin 或 Cookie，满足 /api/v1/* 安全门禁。
        let mut headers = vec![
            ("Accept".to_string(), "application/json".to_string()),
            ("Cache-Control".to_string(), "no-store".to_string()),
        ];

        if let Some(token) = bearer {
            headers.push((
                "Authorization".to_string(),
                format!("Bearer {}", token.expose()),
            ));
        }

        let body_bytes = if let Some(payload) = body {
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
            let mut zeroizing_body = serialize_json_zeroizing(payload)?;
            Some(std::mem::take(&mut *zeroizing_body))
        } else {
            None
        };

        let request = HttpRequestData {
            method: method.as_str().to_string(),
            url: url.to_string(),
            headers,
            body: body_bytes,
        };
        self.transport.execute(request).await
    }

    async fn send_json<Req, Resp>(
        &self,
        method: Method,
        url: Url,
        bearer: Option<&SensitiveString>,
        body: Option<&Req>,
    ) -> VaultResult<Resp>
    where
        Req: Serialize + ?Sized,
        Resp: DeserializeOwned,
    {
        let response = self.execute_json_request(method, url, bearer, body).await?;
        let status =
            StatusCode::from_u16(response.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);

        if status.is_success() {
            if response.body.is_empty() {
                return serde_json::from_str("null")
                    .map_err(|e| VaultError::Serialization(e.to_string()));
            }
            return decode_envelope_or_direct(&response.body);
        }

        Err(decode_http_error(status, &response.body))
    }
}

/// 组装或补齐标准扫码链接，确保片段恒为 `#<pairing_id>.<qr_token>.<pk_pc>`。
///
/// 安全约束：仅当服务端返回的 `server_qr_url` 为 `http`/`https`、不含内联用户凭据且与 `base_url`
/// 严格同源（scheme + host + port 一致）时才采纳其路径；任何跨源域名、协议降级、端口变更或
/// `javascript:` / `data:` 危险协议均强制回退至 `base_url + "/pair"`，防止配对令牌与公钥被劫持外泄。
pub fn build_pairing_qr_url(
    base_url: &Url,
    server_qr_url: &str,
    pairing_id: &str,
    qr_token: &str,
    pk_pc: &str,
) -> SensitiveString {
    let expected_fragment = format!("{pairing_id}.{qr_token}.{pk_pc}");
    if let Ok(mut parsed) = Url::parse(server_qr_url.trim())
        && matches!(parsed.scheme(), "http" | "https")
        && parsed.origin() == base_url.origin()
        && parsed.username().is_empty()
        && parsed.password().is_none()
    {
        parsed.set_fragment(Some(&expected_fragment));
        return SensitiveString::new(parsed.to_string());
    }

    let mut fallback = base_url.clone();
    fallback.set_path("/pair");
    fallback.set_query(None);
    fallback.set_fragment(Some(&expected_fragment));
    SensitiveString::new(fallback.to_string())
}

/// 将 `owncore_protocol::PhoneEnvelope` 转换为 `owncore_crypto::PhoneEnvelope`。
pub fn to_crypto_envelope(env: &ProtocolPhoneEnvelope) -> CryptoPhoneEnvelope {
    CryptoPhoneEnvelope {
        version: env.version,
        public_key: env.public_key.clone(),
        iv: env.iv.clone(),
        ciphertext: env.ciphertext.clone(),
    }
}

/// 将 `owncore_crypto::PhoneEnvelope` 转换为 `owncore_protocol::PhoneEnvelope`。
pub fn to_protocol_envelope(env: &CryptoPhoneEnvelope) -> ProtocolPhoneEnvelope {
    ProtocolPhoneEnvelope {
        version: env.version,
        public_key: env.public_key.clone(),
        iv: env.iv.clone(),
        ciphertext: env.ciphertext.clone(),
    }
}

fn decode_envelope_or_direct<T: DeserializeOwned>(body: &[u8]) -> VaultResult<T> {
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) {
        let looks_like_envelope = value.get("ok").is_some_and(serde_json::Value::is_boolean)
            && value
                .get("version")
                .is_some_and(serde_json::Value::is_number);
        if looks_like_envelope {
            let envelope: ApiEnvelope<serde_json::Value> = serde_json::from_value(value)
                .map_err(|e| VaultError::Serialization(e.to_string()))?;
            let data = envelope.into_result().map_err(VaultError::Api)?;
            return serde_json::from_value(data)
                .map_err(|e| VaultError::Serialization(e.to_string()));
        }
        return serde_json::from_value(value).map_err(|e| VaultError::Serialization(e.to_string()));
    }

    Err(VaultError::InvalidFormat(
        "服务端返回了非 JSON 响应体".to_string(),
    ))
}

#[derive(Deserialize)]
struct RawPushEnvelope {
    #[serde(default)]
    data: Option<VaultPushResponse>,
    #[serde(default)]
    error: Option<ApiError>,
}

fn try_extract_vault_push_conflict(body: &[u8]) -> Option<VaultPushResponse> {
    if let Ok(env) = serde_json::from_slice::<RawPushEnvelope>(body) {
        if let Some(data) = env.data {
            return Some(data);
        }
        if let Some(err) = env.error
            && let Some(details) = err.details
            && let Ok(resp) = serde_json::from_value::<VaultPushResponse>(*details)
        {
            return Some(resp);
        }
    }
    serde_json::from_slice::<VaultPushResponse>(body).ok()
}

fn decode_http_error(status: StatusCode, body: &[u8]) -> VaultError {
    if let Ok(env) = serde_json::from_slice::<ApiEnvelope<serde_json::Value>>(body)
        && let Some(err) = env.error
    {
        return VaultError::Api(err);
    }
    if let Ok(err) = serde_json::from_slice::<ApiError>(body) {
        return VaultError::Api(err);
    }

    let code = match status {
        StatusCode::BAD_REQUEST => ErrorCode::ValidationError,
        StatusCode::UNAUTHORIZED => ErrorCode::Unauthorized,
        StatusCode::FORBIDDEN => ErrorCode::Forbidden,
        StatusCode::NOT_FOUND => ErrorCode::NotFound,
        StatusCode::CONFLICT => ErrorCode::Conflict,
        StatusCode::PAYLOAD_TOO_LARGE => ErrorCode::PayloadTooLarge,
        StatusCode::TOO_MANY_REQUESTS => ErrorCode::RateLimited,
        _ => ErrorCode::InternalError,
    };
    VaultError::Api(ApiError::new(
        code,
        format!("控制面接口返回 HTTP 状态码 {}", status.as_u16()),
    ))
}

fn sanitize_reqwest_error(err: &reqwest::Error) -> String {
    if err.is_timeout() {
        "请求超时".to_string()
    } else if err.is_connect() {
        "无法连接控制面服务端".to_string()
    } else if err.is_decode() {
        "响应内容解码失败".to_string()
    } else {
        "网络传输异常".to_string()
    }
}
