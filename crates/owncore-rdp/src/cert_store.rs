//! 自定义 `rustls` RDP 服务器证书 TOFU（Trust On First Use）校验与指纹钉扎模块。
//!
//! 安全不变量：
//! - 始终提取对端叶子证书 DER 的 SHA-256 指纹（小写 64 位十六进制）与主体/颁发者/有效期元数据；
//! - 若配置了 `pinned_cert_sha256`，使用常量时间比对验证；指纹发生任何变化立即中止 TLS 握手并
//!   返回 [`RdpError::CertificateMismatch`] 阻断中间人攻击；
//! - TLS 1.2 / 1.3 握手签名始终使用 `rustls::crypto::ring` 执行真实密码学验签，杜绝伪造重放证书。

use std::sync::Arc;

use owncore_crypto::{constant_time_eq_str, sha256_hex};
use owncore_protocol::TlsCertFingerprint;
use owncore_proxy::ensure_rustls_ring_provider;
use parking_lot::Mutex;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use x509_cert::Certificate;
use x509_cert::der::Decode as _;

use crate::RdpError;

/// 证书首次连接时的用户确认回调类型（返回 `true` 表示信任并继续握手）。
pub type CertConfirmCallback = Arc<dyn Fn(&TlsCertFingerprint) -> bool + Send + Sync>;

/// TOFU 证书信任策略（仅作用于尚未钉扎指纹的首次连接；已钉扎主机始终强制严格匹配）。
#[derive(Clone, Default)]
pub enum CertTrustPolicy {
    /// 首次连接即中止握手并返回 [`RdpError::CertificateFirstUse`]，由上层弹窗确认后再重连钉扎。
    #[default]
    StrictFirstUsePrompt,
    /// 首次连接时同步调用回调由上层确认是否信任当前证书指纹。
    ConfirmCallback(CertConfirmCallback),
    /// 首次连接自动接受并向调用方回报 `FirstUse` 决策以便写入加密库持久化钉扎。
    AcceptFirstUse,
}

impl std::fmt::Debug for CertTrustPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StrictFirstUsePrompt => f.write_str("CertTrustPolicy::StrictFirstUsePrompt"),
            Self::ConfirmCallback(_) => f.write_str("CertTrustPolicy::ConfirmCallback(<callback>)"),
            Self::AcceptFirstUse => f.write_str("CertTrustPolicy::AcceptFirstUse"),
        }
    }
}

/// TOFU 证书校验结果决策。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertVerificationDecision {
    /// 命中已钉扎的服务器证书 SHA-256 指纹。
    MatchedPinned(TlsCertFingerprint),
    /// 首次连接观测到的证书（可写入加密库作为 `pinned_cert_sha256`）。
    FirstUse(TlsCertFingerprint),
    /// 服务器证书指纹与已钉扎值不匹配（疑似中间人攻击，已阻断）。
    Mismatch {
        expected: String,
        actual: TlsCertFingerprint,
    },
    /// 首次连接被策略或用户拒绝。
    RejectedFirstUse(TlsCertFingerprint),
}

/// TLS 升级成功后的证书与公钥上下文（供 CredSSP / NLA 通道绑定使用）。
#[derive(Clone, Debug)]
pub struct TofuTlsOutcome {
    /// 已通过校验的证书指纹元数据。
    pub fingerprint: TlsCertFingerprint,
    /// TOFU 校验决策（`MatchedPinned` 或 `FirstUse`）。
    pub decision: CertVerificationDecision,
    /// 对端证书 SPKI 原始公钥字节（供 `ironrdp_tokio::connect_finalize` 校验 CredSSP 绑定）。
    pub server_public_key: Vec<u8>,
}

/// 从叶子证书 DER 字节解析并构造标准化的 [`TlsCertFingerprint`]。
#[must_use]
pub fn extract_cert_fingerprint(der_bytes: &[u8]) -> TlsCertFingerprint {
    let sha256 = sha256_hex(der_bytes);
    if let Ok(cert) = Certificate::from_der(der_bytes) {
        let tbs = cert.tbs_certificate();
        let subject = tbs.subject().to_string();
        let issuer = tbs.issuer().to_string();
        let not_before = i64::try_from(tbs.validity().not_before.to_unix_duration().as_secs()).ok();
        let not_after = i64::try_from(tbs.validity().not_after.to_unix_duration().as_secs()).ok();
        TlsCertFingerprint {
            sha256_hex: sha256,
            subject: (!subject.is_empty()).then_some(subject),
            issuer: (!issuer.is_empty()).then_some(issuer),
            not_before,
            not_after,
        }
    } else {
        TlsCertFingerprint {
            sha256_hex: sha256,
            subject: None,
            issuer: None,
            not_before: None,
            not_after: None,
        }
    }
}

/// 从叶子证书 DER 提取 SPKI 公钥原始字节（CredSSP/NLA 必需）。
pub fn extract_server_public_key_from_der(der_bytes: &[u8]) -> Result<Vec<u8>, RdpError> {
    let cert = Certificate::from_der(der_bytes)
        .map_err(|e| RdpError::Tls(format!("解析对端 X.509 证书失败: {e}")))?;
    let pub_key = ironrdp_tls::extract_tls_server_public_key(&cert)
        .ok_or_else(|| RdpError::Tls("对端 X.509 证书缺少有效公钥字节".to_owned()))?;
    Ok(pub_key.to_vec())
}

/// 自定义 `rustls` TOFU 服务器证书校验器。
#[derive(Debug)]
pub struct TofuServerCertVerifier {
    pinned_sha256: Option<String>,
    policy: CertTrustPolicy,
    supported_algs: WebPkiSupportedAlgorithms,
    last_decision: Arc<Mutex<Option<CertVerificationDecision>>>,
}

impl TofuServerCertVerifier {
    /// 构造 TOFU 证书校验器。若提供 `pinned_cert_sha256`，须为合法 SHA-256 十六进制字符串。
    pub fn new(
        pinned_cert_sha256: Option<&str>,
        policy: CertTrustPolicy,
    ) -> Result<Self, RdpError> {
        ensure_rustls_ring_provider();
        let normalized_pin = match pinned_cert_sha256.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let norm = TlsCertFingerprint::normalize_sha256(raw).ok_or_else(|| {
                    RdpError::InvalidConfig(
                        "钉扎的服务器证书 SHA-256 指纹格式无效（须为 64 位十六进制）".to_owned(),
                    )
                })?;
                Some(norm)
            }
            None => None,
        };

        // 架构规范锁定全客户端单一 `rustls + ring` 加密栈（严禁引入 aws-lc-rs）
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        Ok(Self {
            pinned_sha256: normalized_pin,
            policy,
            supported_algs: provider.signature_verification_algorithms,
            last_decision: Arc::new(Mutex::new(None)),
        })
    }

    /// 读取最近一次证书校验产出的决策（用于在握手被拒后还原精确的 `CertificateFirstUse` / `CertificateMismatch` 错误）。
    #[must_use]
    pub fn last_decision(&self) -> Option<CertVerificationDecision> {
        self.last_decision.lock().clone()
    }

    /// 独立评估叶子证书 DER 的 TOFU 决策（同时可供单元测试与非流式校验复用）。
    pub fn evaluate_leaf_cert(
        &self,
        leaf_der: &[u8],
    ) -> Result<CertVerificationDecision, RdpError> {
        let fingerprint = extract_cert_fingerprint(leaf_der);

        if let Some(ref expected) = self.pinned_sha256 {
            if constant_time_eq_str(expected, &fingerprint.sha256_hex) {
                let decision = CertVerificationDecision::MatchedPinned(fingerprint);
                *self.last_decision.lock() = Some(decision.clone());
                return Ok(decision);
            }
            let decision = CertVerificationDecision::Mismatch {
                expected: expected.clone(),
                actual: fingerprint.clone(),
            };
            *self.last_decision.lock() = Some(decision);
            return Err(RdpError::CertificateMismatch {
                expected: expected.clone(),
                actual: Box::new(fingerprint),
            });
        }

        match &self.policy {
            CertTrustPolicy::StrictFirstUsePrompt => {
                let decision = CertVerificationDecision::FirstUse(fingerprint.clone());
                *self.last_decision.lock() = Some(decision);
                Err(RdpError::CertificateFirstUse {
                    fingerprint: Box::new(fingerprint),
                })
            }
            CertTrustPolicy::ConfirmCallback(cb) => {
                if cb(&fingerprint) {
                    let decision = CertVerificationDecision::FirstUse(fingerprint);
                    *self.last_decision.lock() = Some(decision.clone());
                    Ok(decision)
                } else {
                    let decision = CertVerificationDecision::RejectedFirstUse(fingerprint.clone());
                    *self.last_decision.lock() = Some(decision);
                    Err(RdpError::CertificateRejected(Box::new(fingerprint)))
                }
            }
            CertTrustPolicy::AcceptFirstUse => {
                let decision = CertVerificationDecision::FirstUse(fingerprint);
                *self.last_decision.lock() = Some(decision.clone());
                Ok(decision)
            }
        }
    }
}

impl ServerCertVerifier for TofuServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        match self.evaluate_leaf_cert(end_entity.as_ref()) {
            Ok(
                CertVerificationDecision::MatchedPinned(_) | CertVerificationDecision::FirstUse(_),
            ) => Ok(ServerCertVerified::assertion()),
            Ok(CertVerificationDecision::Mismatch { .. })
            | Err(RdpError::CertificateMismatch { .. }) => Err(RustlsError::InvalidCertificate(
                rustls::CertificateError::Other(rustls::OtherError(Arc::new(
                    TofuRustlsDetail::Mismatch,
                ))),
            )),
            Ok(CertVerificationDecision::RejectedFirstUse(_))
            | Err(RdpError::CertificateRejected(_)) => Err(RustlsError::InvalidCertificate(
                rustls::CertificateError::Other(rustls::OtherError(Arc::new(
                    TofuRustlsDetail::Rejected,
                ))),
            )),
            Err(RdpError::CertificateFirstUse { .. }) => Err(RustlsError::InvalidCertificate(
                rustls::CertificateError::Other(rustls::OtherError(Arc::new(
                    TofuRustlsDetail::FirstUseConfirmationRequired,
                ))),
            )),
            Err(other) => Err(RustlsError::General(other.to_string())),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.supported_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

#[derive(Debug)]
enum TofuRustlsDetail {
    FirstUseConfirmationRequired,
    Mismatch,
    Rejected,
}

impl std::fmt::Display for TofuRustlsDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FirstUseConfirmationRequired => f.write_str("首次连接需确认服务器证书指纹"),
            Self::Mismatch => f.write_str("服务器证书指纹与已钉扎记录不匹配"),
            Self::Rejected => f.write_str("用户拒绝信任服务器证书"),
        }
    }
}

impl std::error::Error for TofuRustlsDetail {}

/// 构造挂载了 [`TofuServerCertVerifier`] 的 `rustls::ClientConfig`（仅允许 TLS 1.2+，禁用会话恢复以适配 CredSSP）。
pub fn build_tofu_rustls_config(
    pinned_cert_sha256: Option<&str>,
    policy: CertTrustPolicy,
) -> Result<(Arc<ClientConfig>, Arc<TofuServerCertVerifier>), RdpError> {
    let verifier = Arc::new(TofuServerCertVerifier::new(pinned_cert_sha256, policy)?);
    let mut config = ClientConfig::builder_with_protocol_versions(&[
        &rustls::version::TLS13,
        &rustls::version::TLS12,
    ])
    .dangerous()
    .with_custom_certificate_verifier(Arc::clone(&verifier) as Arc<dyn ServerCertVerifier>)
    .with_no_client_auth();
    // CredSSP / RDP 要求完整握手交换证书，禁用 TLS 会话票据恢复
    config.resumption = rustls::client::Resumption::disabled();
    Ok((Arc::new(config), verifier))
}

/// 将底层 RDP 传输流升级为受 TOFU 证书钉扎保护的 TLS 流，并提取 CredSSP 所需的服务器公钥。
pub async fn upgrade_tls_with_tofu<S>(
    stream: S,
    server_host: &str,
    pinned_cert_sha256: Option<&str>,
    policy: CertTrustPolicy,
) -> Result<(TlsStream<S>, TofuTlsOutcome), RdpError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (config, verifier) = build_tofu_rustls_config(pinned_cert_sha256, policy)?;

    let server_name = ServerName::try_from(server_host.to_owned())
        .or_else(|_| ServerName::try_from("rdp.local".to_owned()))
        .map_err(|_| RdpError::InvalidConfig(format!("无效的 TLS SNI 主机名: {server_host}")))?;

    let mut tls_stream = match TlsConnector::from(config)
        .connect(server_name, stream)
        .await
    {
        Ok(s) => s,
        Err(io_err) => {
            // 若是 TOFU 校验器主动拦截，还原精确的语义错误类型（FirstUse / Mismatch / Rejected）
            if let Some(decision) = verifier.last_decision() {
                match decision {
                    CertVerificationDecision::Mismatch { expected, actual } => {
                        return Err(RdpError::CertificateMismatch {
                            expected,
                            actual: Box::new(actual),
                        });
                    }
                    CertVerificationDecision::RejectedFirstUse(fp) => {
                        return Err(RdpError::CertificateRejected(Box::new(fp)));
                    }
                    CertVerificationDecision::FirstUse(fp) => {
                        return Err(RdpError::CertificateFirstUse {
                            fingerprint: Box::new(fp),
                        });
                    }
                    CertVerificationDecision::MatchedPinned(_) => {}
                }
            }
            return Err(RdpError::Tls(format!("RDP TLS 握手失败: {io_err}")));
        }
    };

    tls_stream
        .flush()
        .await
        .map_err(|e| RdpError::Tls(format!("刷新 RDP TLS 握手缓冲失败: {e}")))?;

    let leaf_der = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .ok_or_else(|| RdpError::Tls("对端未提供 TLS 服务器证书".to_owned()))?
        .as_ref()
        .to_vec();

    let server_public_key = extract_server_public_key_from_der(&leaf_der)?;
    let decision = verifier
        .last_decision()
        .unwrap_or_else(|| CertVerificationDecision::FirstUse(extract_cert_fingerprint(&leaf_der)));
    let fingerprint = match &decision {
        CertVerificationDecision::MatchedPinned(fp) | CertVerificationDecision::FirstUse(fp) => {
            fp.clone()
        }
        CertVerificationDecision::Mismatch { expected, actual } => {
            return Err(RdpError::CertificateMismatch {
                expected: expected.clone(),
                actual: Box::new(actual.clone()),
            });
        }
        CertVerificationDecision::RejectedFirstUse(fp) => {
            return Err(RdpError::CertificateRejected(Box::new(fp.clone())));
        }
    };

    Ok((
        tls_stream,
        TofuTlsOutcome {
            fingerprint,
            decision,
            server_public_key,
        },
    ))
}
