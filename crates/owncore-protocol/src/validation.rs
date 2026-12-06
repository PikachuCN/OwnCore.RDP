//! 输入校验、主机端口解析、分辨率标准化、可点击 URL 单元格解析与隐私脱敏工具。

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::error::{ApiError, ErrorCode};

/// 远程桌面显式分辨率允许的最小宽度。
pub const MIN_RESOLUTION_WIDTH: u16 = 640;

/// 远程桌面显式分辨率允许的最小高度。
pub const MIN_RESOLUTION_HEIGHT: u16 = 480;

/// 远程桌面显式分辨率允许的最大宽度（8K UHD）。
pub const MAX_RESOLUTION_WIDTH: u16 = 7680;

/// 远程桌面显式分辨率允许的最大高度（8K UHD）。
pub const MAX_RESOLUTION_HEIGHT: u16 = 4320;

/// 协议层输入校验错误。
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ValidationError {
    #[error("主机地址不能为空")]
    EmptyHost,
    #[error("主机地址包含非法空白或控制字符")]
    InvalidCharacters,
    #[error("主机地址不应包含协议前缀、路径或用户信息")]
    UnexpectedUrlComponents,
    #[error("无效的 IPv6 地址格式（携带端口时请使用方括号，如 [::1]:3389）")]
    InvalidIpv6,
    #[error("无效的 IPv4、单段主机名或域名格式")]
    InvalidHost,
    #[error("端口必须为 1..=65535 之间的整数")]
    InvalidPort,
    #[error("用户名长度应为 3..=40 位且仅允许字母、数字、点、下划线或连字符")]
    InvalidUsername,
    #[error("分辨率格式无效，请使用如 1920x1080、1920*1080 或 auto")]
    InvalidResolutionFormat,
    #[error("分辨率超出支持范围（需为 auto/0x0，或 640x480 至 7680x4320）")]
    ResolutionOutOfRange,
}

impl From<ValidationError> for ApiError {
    fn from(err: ValidationError) -> Self {
        Self::new(ErrorCode::ValidationError, err.to_string())
    }
}

/// 识别后的主机地址类别。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostKind {
    Ipv4,
    Ipv6,
    SingleLabelHostname,
    Domain,
}

/// 解析并标准化后的主机与端口。
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ParsedHostPort {
    /// 标准化后的主机名或 IP 文本（IPv6 不带外层方括号，按标准压缩格式表示）。
    pub host: String,
    /// 目标端口（`1..=65535`）。
    pub port: u16,
    /// 输入中是否显式携带了端口。
    pub port_explicit: bool,
    /// 识别到的主机地址类别。
    pub kind: HostKind,
}

impl ParsedHostPort {
    /// 格式化为标准显示字符串；若指定 `omit_default_port` 且端口一致则省略端口后缀。
    pub fn to_display_addr(&self, omit_default_port: Option<u16>) -> String {
        let show_port = omit_default_port != Some(self.port);
        match (self.kind, show_port) {
            (HostKind::Ipv6, true) => format!("[{}]:{}", self.host, self.port),
            (HostKind::Ipv6, false) => self.host.clone(),
            (_, true) => format!("{}:{}", self.host, self.port),
            (_, false) => self.host.clone(),
        }
    }
}

/// 解析并校验主机与可选端口（完整支持 IPv4、方括号 IPv6 `[::1]:3389`、裸 IPv6、
/// 单段主机名 `localhost`/`WIN-SRV01` 与多段域名，端口范围 `1..=65535`）。
pub fn parse_host_port(input: &str, default_port: u16) -> Result<ParsedHostPort, ValidationError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ValidationError::EmptyHost);
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ValidationError::InvalidCharacters);
    }
    if trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('@')
    {
        return Err(ValidationError::UnexpectedUrlComponents);
    }

    // 1. 方括号包裹的 IPv6 地址（如 `[::1]` 或 `[2001:db8::1]:3389`）
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some(end_bracket) = rest.find(']') else {
            return Err(ValidationError::InvalidIpv6);
        };
        let addr_str = &rest[..end_bracket];
        let after = &rest[end_bracket + 1..];
        let ipv6: Ipv6Addr = addr_str.parse().map_err(|_| ValidationError::InvalidIpv6)?;

        let (port, port_explicit) = if after.is_empty() {
            (validate_port_value(default_port)?, false)
        } else if let Some(port_str) = after.strip_prefix(':') {
            (parse_port_str(port_str)?, true)
        } else {
            return Err(ValidationError::InvalidIpv6);
        };

        return Ok(ParsedHostPort {
            host: ipv6.to_string(),
            port,
            port_explicit,
            kind: HostKind::Ipv6,
        });
    }

    if trimmed.contains('[') || trimmed.contains(']') {
        return Err(ValidationError::InvalidIpv6);
    }

    // 2. 包含多个冒号：仅允许裸 IPv6（无端口），否则提示使用方括号格式
    let colon_count = trimmed.bytes().filter(|&b| b == b':').count();
    if colon_count >= 2 {
        let ipv6: Ipv6Addr = trimmed.parse().map_err(|_| ValidationError::InvalidIpv6)?;
        let port = validate_port_value(default_port)?;
        return Ok(ParsedHostPort {
            host: ipv6.to_string(),
            port,
            port_explicit: false,
            kind: HostKind::Ipv6,
        });
    }

    // 3. 拆分可选 `:port`
    let (host_part, port, port_explicit) = if let Some((h, p)) = trimmed.split_once(':') {
        (h, parse_port_str(p)?, true)
    } else {
        (trimmed, validate_port_value(default_port)?, false)
    };

    let (canonical_host, kind) = validate_non_ipv6_host(host_part)?;
    Ok(ParsedHostPort {
        host: canonical_host,
        port,
        port_explicit,
        kind,
    })
}

/// 校验单个不含端口与方括号的主机地址并返回其地址类型。
pub fn validate_host(host: &str) -> Result<HostKind, ValidationError> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err(ValidationError::EmptyHost);
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ValidationError::InvalidCharacters);
    }
    if trimmed.contains('[') || trimmed.contains(']') {
        return Err(ValidationError::InvalidIpv6);
    }
    if trimmed.contains(':') {
        trimmed
            .parse::<Ipv6Addr>()
            .map_err(|_| ValidationError::InvalidIpv6)?;
        return Ok(HostKind::Ipv6);
    }
    let (_, kind) = validate_non_ipv6_host(trimmed)?;
    Ok(kind)
}

fn validate_port_value(port: u16) -> Result<u16, ValidationError> {
    if port == 0 {
        Err(ValidationError::InvalidPort)
    } else {
        Ok(port)
    }
}

fn parse_port_str(port_str: &str) -> Result<u16, ValidationError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ValidationError::InvalidPort);
    }
    let port: u16 = port_str.parse().map_err(|_| ValidationError::InvalidPort)?;
    validate_port_value(port)
}

fn validate_non_ipv6_host(host: &str) -> Result<(String, HostKind), ValidationError> {
    if host.is_empty() || host.len() > 253 {
        return Err(ValidationError::InvalidHost);
    }

    if let Ok(ipv4) = host.parse::<Ipv4Addr>() {
        return Ok((ipv4.to_string(), HostKind::Ipv4));
    }

    // 拦截形如 `999.1.2.3` 或 `1.2.3` 的纯数字点分误填
    let labels: Vec<&str> = host.split('.').collect();
    if labels
        .iter()
        .all(|label| !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(ValidationError::InvalidHost);
    }

    for &label in &labels {
        if !is_valid_dns_label(label) {
            return Err(ValidationError::InvalidHost);
        }
    }

    if labels.len() == 1 {
        // 单段主机名（如 localhost、WIN-SRV01、srv01）至少包含一个 ASCII 字母，避免将纯数字误当主机名
        if !labels[0].bytes().any(|b| b.is_ascii_alphabetic()) {
            return Err(ValidationError::InvalidHost);
        }
        return Ok((host.to_string(), HostKind::SingleLabelHostname));
    }

    // 多段域名末尾标签（TLD）不可全为数字（RFC 3696）
    if let Some(tld) = labels.last()
        && tld.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ValidationError::InvalidHost);
    }

    Ok((host.to_string(), HostKind::Domain))
}

fn is_valid_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
}

/// 校验账号用户名（3..=40 位，允许字母、数字、点、下划线、连字符）。
pub fn validate_username(username: &str) -> Result<(), ValidationError> {
    let bytes = username.as_bytes();
    if !(3..=40).contains(&bytes.len()) {
        return Err(ValidationError::InvalidUsername);
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(ValidationError::InvalidUsername);
    }
    Ok(())
}

// ============================================================================
// 分辨率标准化
// ============================================================================

/// 标准化后的 RDP 分辨率（`0x0` 表示自动适配窗口）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NormalizedResolution {
    pub width: u16,
    pub height: u16,
}

impl NormalizedResolution {
    /// 自动适配窗口尺寸常量。
    pub const AUTO: Self = Self {
        width: 0,
        height: 0,
    };

    /// 是否为自动适配尺寸。
    pub const fn is_auto(self) -> bool {
        self.width == 0 && self.height == 0
    }

    /// 输出标准化文本（自动为 `"auto"`，固定尺寸为 `"WxH"`）。
    pub fn to_canonical_string(self) -> String {
        if self.is_auto() {
            "auto".to_string()
        } else {
            format!("{}x{}", self.width, self.height)
        }
    }
}

impl fmt::Display for NormalizedResolution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_auto() {
            f.write_str("auto")
        } else {
            write!(f, "{}x{}", self.width, self.height)
        }
    }
}

/// 解析分辨率字符串（支持 `1920*1080`、`1920x1080`、`1920X1080`、`1920×1080`、`auto`、`0x0`）。
pub fn parse_resolution(input: &str) -> Result<NormalizedResolution, ValidationError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ValidationError::InvalidResolutionFormat);
    }
    if trimmed.eq_ignore_ascii_case("auto") || trimmed == "自动" {
        return Ok(NormalizedResolution::AUTO);
    }

    let mut parts = trimmed.split(['*', 'x', 'X', '\u{00D7}']);
    let Some(w_raw) = parts.next() else {
        return Err(ValidationError::InvalidResolutionFormat);
    };
    let Some(h_raw) = parts.next() else {
        return Err(ValidationError::InvalidResolutionFormat);
    };
    if parts.next().is_some() {
        return Err(ValidationError::InvalidResolutionFormat);
    }

    let w_str = w_raw.trim();
    let h_str = h_raw.trim();
    if w_str.is_empty()
        || h_str.is_empty()
        || !w_str.bytes().all(|b| b.is_ascii_digit())
        || !h_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ValidationError::InvalidResolutionFormat);
    }

    let width: u16 = w_str
        .parse()
        .map_err(|_| ValidationError::ResolutionOutOfRange)?;
    let height: u16 = h_str
        .parse()
        .map_err(|_| ValidationError::ResolutionOutOfRange)?;

    if width == 0 && height == 0 {
        return Ok(NormalizedResolution::AUTO);
    }
    if !(MIN_RESOLUTION_WIDTH..=MAX_RESOLUTION_WIDTH).contains(&width)
        || !(MIN_RESOLUTION_HEIGHT..=MAX_RESOLUTION_HEIGHT).contains(&height)
    {
        return Err(ValidationError::ResolutionOutOfRange);
    }

    Ok(NormalizedResolution { width, height })
}

/// 标准化分辨率字符串（例如 `"1920*1080"` -> `"1920x1080"`，`" 2560 × 1440 "` -> `"2560x1440"`）。
pub fn normalize_resolution(input: &str) -> Result<String, ValidationError> {
    parse_resolution(input).map(NormalizedResolution::to_canonical_string)
}

// ============================================================================
// 可点击 URL 单元格解析（继承 RDM `标签|https://...`）
// ============================================================================

/// 表格单元格中解析出的安全可点击链接（仅允许 `http://` 与 `https://`）。
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UrlCell {
    /// 展示文本（未提供自定义标签时与 `url` 相同）。
    pub label: String,
    /// 经安全协议白名单校验的 `http://` 或 `https://` 链接。
    pub url: String,
}

/// 解析 RDM 风格单元格链接：支持 `"标签|https://..."` 或裸 `"https://..."`。
///
/// 严格限制协议白名单为 `http://` / `https://`，拒绝 `javascript:`、`file:`、`data:` 等危险协议。
pub fn parse_url_cell(cell: &str) -> Option<UrlCell> {
    let trimmed = cell.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some((raw_label, raw_url)) = trimmed.split_once('|') {
        let url = raw_url.trim();
        if !is_safe_http_url(url) {
            return None;
        }
        let label = raw_label.trim();
        let display_label = if label.is_empty() {
            url.to_string()
        } else {
            label.to_string()
        };
        return Some(UrlCell {
            label: display_label,
            url: url.to_string(),
        });
    }

    if is_safe_http_url(trimmed) {
        return Some(UrlCell {
            label: trimmed.to_string(),
            url: trimmed.to_string(),
        });
    }

    None
}

fn is_safe_http_url(url: &str) -> bool {
    if url.is_empty() || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let lower = url.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("https://") {
        r
    } else if let Some(r) = lower.strip_prefix("http://") {
        r
    } else {
        return false;
    };

    // 必须包含非空主机权威段
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    !authority.is_empty() && !authority.starts_with('.') && !authority.starts_with(':')
}

// ============================================================================
// 隐私脱敏工具（复刻 ClashTest PrivacyMode）
// ============================================================================

/// 对 IPv4 地址执行脱敏（如 `107.148.23.45` -> `107.148.*.*`）。
pub fn mask_ipv4_addr(ip: Ipv4Addr) -> String {
    let [a, b, _, _] = ip.octets();
    format!("{a}.{b}.*.*")
}

/// 对 IPv4 字符串执行脱敏；若非有效 IPv4，回退到通用主机脱敏。
pub fn mask_ipv4(ip: &str) -> String {
    let trimmed = ip.trim();
    if let Ok(addr) = trimmed.parse::<Ipv4Addr>() {
        mask_ipv4_addr(addr)
    } else {
        mask_token(trimmed)
    }
}

/// 对 IPv6 地址执行脱敏（如 `2001:db8:85a3::1` -> `2001:db8:*:*`，IPv4 映射地址保留 `::ffff:` 前缀）。
pub fn mask_ipv6_addr(ip: Ipv6Addr) -> String {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return format!("::ffff:{}", mask_ipv4_addr(v4));
    }
    let [s0, s1, ..] = ip.segments();
    if s0 == 0 && s1 == 0 {
        "::*".to_string()
    } else {
        format!("{s0:x}:{s1:x}:*:*")
    }
}

/// 对 IPv6 字符串执行脱敏（兼容带方括号输入）。
pub fn mask_ipv6(ip: &str) -> String {
    let trimmed = ip.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(addr) = inner.parse::<Ipv6Addr>() {
        mask_ipv6_addr(addr)
    } else {
        mask_token(trimmed)
    }
}

/// 对域名或单段主机名执行脱敏（如 `rdp.corp.example.com` -> `r***.***.com`，`example.com` -> `e***.com`）。
pub fn mask_domain(domain: &str) -> String {
    let trimmed = domain.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    let labels: Vec<&str> = trimmed.split('.').filter(|s| !s.is_empty()).collect();
    match labels.as_slice() {
        [] => String::new(),
        [single] => mask_token(single),
        [first, tld] => format!("{}.{tld}", mask_label_prefix(first)),
        [first, .., tld] => format!("{}.***.{tld}", mask_label_prefix(first)),
    }
}

/// 对端口号执行隐私脱敏（固定 4 字符等宽星号 `****`，对齐 `tnum` 列宽）。
pub fn mask_port(_port: u16) -> String {
    "****".to_string()
}

/// 智能脱敏任意主机字符串（自动识别 IPv4、IPv6、带端口 `[::1]:3389` / `1.2.3.4:3389`、域名与单段主机名）。
pub fn mask_host(host_or_addr: &str) -> String {
    let trimmed = host_or_addr.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    if let Ok(parsed) = parse_host_port(trimmed, 3389) {
        let masked_host = match parsed.kind {
            HostKind::Ipv4 => mask_ipv4(&parsed.host),
            HostKind::Ipv6 => mask_ipv6(&parsed.host),
            HostKind::Domain | HostKind::SingleLabelHostname => mask_domain(&parsed.host),
        };
        return match (parsed.kind, parsed.port_explicit) {
            (HostKind::Ipv6, true) => format!("[{masked_host}]:{}", mask_port(parsed.port)),
            (_, true) => format!("{masked_host}:{}", mask_port(parsed.port)),
            (_, false) => masked_host,
        };
    }

    mask_token(trimmed)
}

/// 对用户名执行隐私脱敏（兼容普通用户名、`DOMAIN\user` 与 `user@domain.com` UPN 格式）。
pub fn mask_username(username: &str) -> String {
    let trimmed = username.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    if let Some((domain, user)) = trimmed.split_once('\\') {
        return format!("{}\\{}", mask_token(domain), mask_token(user));
    }

    if let Some((user, domain)) = trimmed.split_once('@') {
        return format!("{}@{}", mask_token(user), mask_domain(domain));
    }

    mask_token(trimmed)
}

/// 根据隐私模式开关决定原样展示或执行指定脱敏函数。
pub fn mask_if_private(value: &str, privacy_mode: bool, masker: fn(&str) -> String) -> String {
    if privacy_mode {
        masker(value)
    } else {
        value.to_string()
    }
}

fn mask_label_prefix(label: &str) -> String {
    let mut chars = label.chars();
    let Some(first) = chars.next() else {
        return "***".to_string();
    };
    if chars.next().is_none() {
        "*".to_string()
    } else {
        format!("{first}***")
    }
}

fn mask_token(token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    match chars.len() {
        0 => String::new(),
        1..=2 => "***".to_string(),
        3..=4 => format!("{}***", chars[0]),
        _ => format!("{}{}***", chars[0], chars[1]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_host_port_supports_ipv4_ipv6_single_label_and_domains() {
        // IPv4 无端口与显式端口
        let v4 = parse_host_port("107.148.23.45", 3389).expect("valid ipv4");
        assert_eq!(v4.host, "107.148.23.45");
        assert_eq!(v4.port, 3389);
        assert!(!v4.port_explicit);
        assert_eq!(v4.kind, HostKind::Ipv4);

        let v4p = parse_host_port("192.168.1.10:3390", 3389).expect("valid ipv4+port");
        assert_eq!(v4p.port, 3390);
        assert!(v4p.port_explicit);
        assert_eq!(v4p.to_display_addr(Some(3389)), "192.168.1.10:3390");

        // 方括号 IPv6 + 端口
        let v6p = parse_host_port("[::1]:3389", 3389).expect("valid bracketed ipv6");
        assert_eq!(v6p.host, "::1");
        assert_eq!(v6p.port, 3389);
        assert!(v6p.port_explicit);
        assert_eq!(v6p.kind, HostKind::Ipv6);
        assert_eq!(v6p.to_display_addr(Some(3390)), "[::1]:3389");
        assert_eq!(v6p.to_display_addr(Some(3389)), "::1");

        // 方括号 IPv6 无端口与裸 IPv6
        let v6_bracket = parse_host_port("[2001:0db8::1]", 3389).expect("bracketed ipv6 no port");
        assert_eq!(v6_bracket.host, "2001:db8::1");
        assert!(!v6_bracket.port_explicit);

        let v6_bare = parse_host_port("2001:db8::42", 3389).expect("bare ipv6");
        assert_eq!(v6_bare.host, "2001:db8::42");
        assert_eq!(v6_bare.kind, HostKind::Ipv6);

        // 单段主机名（修复旧版 RDM 限制）
        let local = parse_host_port("localhost", 3389).expect("localhost");
        assert_eq!(local.kind, HostKind::SingleLabelHostname);
        let win = parse_host_port("WIN-SRV01:3399", 3389).expect("single label with port");
        assert_eq!(win.host, "WIN-SRV01");
        assert_eq!(win.port, 3399);
        assert_eq!(win.kind, HostKind::SingleLabelHostname);

        // 多段域名
        let dom = parse_host_port("rdp-01.corp.example.com:443", 3389).expect("domain");
        assert_eq!(dom.host, "rdp-01.corp.example.com");
        assert_eq!(dom.port, 443);
        assert_eq!(dom.kind, HostKind::Domain);
    }

    #[test]
    fn parse_host_port_rejects_malformed_inputs() {
        let invalid = [
            "",
            "   ",
            "999.1.2.3",
            "1.2.3",
            "12345",
            "127.0.0.1:0",
            "127.0.0.1:65536",
            "127.0.0.1:abc",
            "[::1]:0",
            "[::1]:70000",
            "[::1]extra",
            "[not-ipv6]:3389",
            "http://example.com",
            "example.com/path",
            "user@example.com",
            "-bad.example.com",
            "bad-.example.com",
            "bad..example.com",
            "host.123",
            "host name",
        ];
        for case in invalid {
            assert!(
                parse_host_port(case, 3389).is_err(),
                "expected invalid host input to fail: {case:?}"
            );
        }
        assert!(parse_host_port("localhost", 0).is_err());
        assert_eq!(
            validate_host("WIN-SRV01").expect("valid host"),
            HostKind::SingleLabelHostname
        );
        assert_eq!(validate_host("::1").expect("valid v6"), HostKind::Ipv6);
        assert!(validate_host("[::1]").is_err());
    }

    #[test]
    fn resolution_normalization_handles_variants_and_bounds() {
        assert_eq!(
            normalize_resolution("1920*1080").expect("star"),
            "1920x1080"
        );
        assert_eq!(
            normalize_resolution("1920X1080").expect("upper X"),
            "1920x1080"
        );
        assert_eq!(
            normalize_resolution(" 2560 × 1440 ").expect("unicode multiply"),
            "2560x1440"
        );
        assert_eq!(normalize_resolution("auto").expect("auto"), "auto");
        assert_eq!(normalize_resolution("自动").expect("zh auto"), "auto");
        assert_eq!(normalize_resolution("0*0").expect("0x0"), "auto");
        assert!(parse_resolution("0x0").expect("auto parsed").is_auto());

        for bad in [
            "",
            "1920",
            "0x1080",
            "320x240",
            "9000x5000",
            "1920*1080*60",
            "axb",
        ] {
            assert!(
                normalize_resolution(bad).is_err(),
                "expected invalid resolution: {bad:?}"
            );
        }
    }

    #[test]
    fn parse_url_cell_accepts_http_https_and_rejects_dangerous_schemes() {
        let labeled = parse_url_cell("控制台|https://panel.example.com/vm/12").expect("labeled");
        assert_eq!(labeled.label, "控制台");
        assert_eq!(labeled.url, "https://panel.example.com/vm/12");

        let bare = parse_url_cell("http://10.0.0.1:8080/login").expect("bare");
        assert_eq!(bare.label, "http://10.0.0.1:8080/login");
        assert_eq!(bare.url, "http://10.0.0.1:8080/login");

        let empty_label = parse_url_cell(" | HTTPS://Example.COM/a ").expect("empty label");
        assert_eq!(empty_label.label, "HTTPS://Example.COM/a");

        for unsafe_cell in [
            "点击|javascript:alert(1)",
            "文件|file:///C:/Windows/win.ini",
            "数据|data:text/html,<h1>x</h1>",
            "脚本|vbscript:msgbox(1)",
            "空链接|https://",
            "含空格|https://example.com/a b",
            "普通备注文本",
            "",
        ] {
            assert!(
                parse_url_cell(unsafe_cell).is_none(),
                "expected unsafe or non-url cell to return None: {unsafe_cell:?}"
            );
        }
    }

    #[test]
    fn privacy_masking_matches_clashtest_style() {
        assert_eq!(mask_ipv4("107.148.23.45"), "107.148.*.*");
        assert_eq!(mask_host("107.148.23.45"), "107.148.*.*");
        assert_eq!(mask_host("107.148.23.45:3389"), "107.148.*.*:****");

        assert_eq!(mask_ipv6("2001:db8:85a3::8a2e:370:7334"), "2001:db8:*:*");
        assert_eq!(mask_ipv6("::1"), "::*");
        assert_eq!(mask_ipv6("::ffff:107.148.23.45"), "::ffff:107.148.*.*");
        assert_eq!(mask_host("[2001:db8::1]:3390"), "[2001:db8:*:*]:****");

        assert_eq!(mask_domain("example.com"), "e***.com");
        assert_eq!(mask_domain("rdp.corp.example.com"), "r***.***.com");
        assert_eq!(mask_host("rdp.corp.example.com:3389"), "r***.***.com:****");
        assert_eq!(mask_host("WIN-SRV01"), "WI***");

        assert_eq!(mask_port(3389), "****");

        assert_eq!(mask_username("Administrator"), "Ad***");
        assert_eq!(mask_username("root"), "r***");
        assert_eq!(mask_username("ab"), "***");
        assert_eq!(mask_username("CORP\\Administrator"), "C***\\Ad***");
        assert_eq!(
            mask_username("alice@corp.example.com"),
            "al***@c***.***.com"
        );
        assert_eq!(mask_username("管理员账号"), "管理***");

        assert_eq!(
            mask_if_private("107.148.23.45", false, mask_host),
            "107.148.23.45"
        );
        assert_eq!(
            mask_if_private("107.148.23.45", true, mask_host),
            "107.148.*.*"
        );
    }

    #[test]
    fn validate_username_checks_length_and_charset() {
        assert!(validate_username("admin").is_ok());
        assert!(validate_username("ops_user-01.prod").is_ok());
        assert!(validate_username("ab").is_err());
        assert!(validate_username("bad user").is_err());
        assert!(validate_username("bad@user").is_err());
    }
}
