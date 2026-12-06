//! 系统代理自动发现（环境变量 + Windows 注册表 `Internet Settings`），未配置或命中绕过规则时优雅降级直连。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use owncore_protocol::{ProxyAuth, SensitiveString};
use url::Url;

use crate::dialer::ProxyError;

/// 从操作系统或环境变量解析出的代理端点。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DetectedSystemProxy {
    /// 未启用系统代理或目标命中绕过规则，降级直连。
    Direct,
    /// SOCKS5 代理端点。
    Socks5 {
        host: String,
        port: u16,
        remote_dns: bool,
        auth: ProxyAuth,
    },
    /// HTTP / HTTPS CONNECT 代理端点。
    HttpConnect {
        host: String,
        port: u16,
        use_tls: bool,
        auth: ProxyAuth,
    },
}

/// Windows 注册表 `Internet Settings` 原始读取快照。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowsInternetSettings {
    pub proxy_enable: bool,
    pub proxy_server: Option<String>,
    pub proxy_override: Option<String>,
}

/// 自动探测针对指定目标 `(target_host, target_port)` 的系统代理配置。
///
/// 探测顺序：
/// 1. 环境变量 `ALL_PROXY` / `HTTPS_PROXY` / `HTTP_PROXY`（同时尊重 `NO_PROXY`）；
/// 2. Windows 平台下读取 `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
///    （`ProxyEnable` / `ProxyServer` / `ProxyOverride`）；
/// 3. 均未启用、解析失败或命中绕过列表时优雅降级返回 [`DetectedSystemProxy::Direct`]。
#[must_use]
pub fn detect_system_proxy_for_target(target_host: &str, target_port: u16) -> DetectedSystemProxy {
    let env_no_proxy = read_env_any(&["NO_PROXY", "no_proxy"]).unwrap_or_default();
    let env_bypass = split_bypass_rules(&env_no_proxy);

    if let Some(raw_env) = read_env_any(&[
        "ALL_PROXY",
        "all_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ]) {
        if is_bypassed(target_host, target_port, &env_bypass) {
            return DetectedSystemProxy::Direct;
        }
        if let Ok(parsed) = parse_proxy_url(&raw_env) {
            return parsed;
        }
    }

    #[cfg(windows)]
    {
        if let Some(settings) = read_windows_internet_settings()
            && settings.proxy_enable
        {
            let mut rules = env_bypass;
            if let Some(ref ov) = settings.proxy_override {
                rules.extend(split_bypass_rules(ov));
            }
            if is_bypassed(target_host, target_port, &rules) {
                return DetectedSystemProxy::Direct;
            }
            if let Some(ref raw_server) = settings.proxy_server
                && let Ok(Some(parsed)) = parse_windows_proxy_server(raw_server)
            {
                return parsed;
            }
        }
    }

    DetectedSystemProxy::Direct
}

/// 探测系统代理的通用入口（不带特定目标绕过检查，供控制面与代理探活使用）。
#[must_use]
pub fn detect_system_proxy() -> DetectedSystemProxy {
    if let Some(raw_env) = read_env_any(&[
        "ALL_PROXY",
        "all_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ]) && let Ok(parsed) = parse_proxy_url(&raw_env)
    {
        return parsed;
    }

    #[cfg(windows)]
    {
        if let Some(settings) = read_windows_internet_settings()
            && settings.proxy_enable
            && let Some(ref raw_server) = settings.proxy_server
            && let Ok(Some(parsed)) = parse_windows_proxy_server(raw_server)
        {
            return parsed;
        }
    }

    DetectedSystemProxy::Direct
}

/// 解析标准代理 URL（支持 `socks5h://`、`socks5://`、`http://`、`https://` 与裸 `host:port`）。
pub fn parse_proxy_url(raw: &str) -> Result<DetectedSystemProxy, ProxyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DetectedSystemProxy::Direct);
    }

    let normalized = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("http://{trimmed}")
    };

    let url = Url::parse(&normalized)
        .map_err(|e| ProxyError::InvalidConfig(format!("无效的系统代理 URL 格式: {e}")))?;

    let host = url
        .host_str()
        .ok_or_else(|| ProxyError::InvalidConfig("系统代理 URL 缺少主机名".to_owned()))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();

    let auth = extract_url_auth(&url);
    match url.scheme().to_ascii_lowercase().as_str() {
        "socks5" => Ok(DetectedSystemProxy::Socks5 {
            host,
            port: url.port().unwrap_or(1080),
            remote_dns: true,
            auth,
        }),
        "socks5h" | "socks" => Ok(DetectedSystemProxy::Socks5 {
            host,
            port: url.port().unwrap_or(1080),
            remote_dns: true,
            auth,
        }),
        "http" => Ok(DetectedSystemProxy::HttpConnect {
            host,
            port: url.port().unwrap_or(8080),
            use_tls: false,
            auth,
        }),
        "https" => Ok(DetectedSystemProxy::HttpConnect {
            host,
            port: url.port().unwrap_or(443),
            use_tls: true,
            auth,
        }),
        scheme => Err(ProxyError::Unsupported(format!(
            "不支持的系统代理协议方案: {scheme}"
        ))),
    }
}

/// 解析 Windows 注册表 `ProxyServer` 字段值。
///
/// 兼容两种格式：
/// - 单一地址：`127.0.0.1:7890` 或 `http://127.0.0.1:7890`
/// - 分协议列表：`http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:7891`
///   （面向 RDP TCP 隧道优先选用 `socks`，其次 `https`，再次 `http`）。
pub fn parse_windows_proxy_server(raw: &str) -> Result<Option<DetectedSystemProxy>, ProxyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    if !trimmed.contains('=') {
        return Ok(Some(parse_proxy_url(trimmed)?));
    }

    let mut socks_entry: Option<&str> = None;
    let mut https_entry: Option<&str> = None;
    let mut http_entry: Option<&str> = None;

    for part in trimmed.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let Some((scheme, addr)) = part.split_once('=') else {
            continue;
        };
        let addr = addr.trim();
        if addr.is_empty() {
            continue;
        }
        match scheme.trim().to_ascii_lowercase().as_str() {
            "socks" | "socks5" | "socks5h" => socks_entry = Some(addr),
            "https" => https_entry = Some(addr),
            "http" => http_entry = Some(addr),
            _ => {}
        }
    }

    if let Some(addr) = socks_entry {
        let url_str = if addr.contains("://") {
            addr.to_owned()
        } else {
            format!("socks5h://{addr}")
        };
        return Ok(Some(parse_proxy_url(&url_str)?));
    }
    if let Some(addr) = https_entry {
        // Windows ProxyServer 中 `https=127.0.0.1:7890` 通常表示 HTTPS 流量经明文 HTTP CONNECT 代理转发，
        // 仅当显式写出 `https://` 时才启用代理外层 TLS。
        let url_str = if addr.contains("://") {
            addr.to_owned()
        } else {
            format!("http://{addr}")
        };
        return Ok(Some(parse_proxy_url(&url_str)?));
    }
    if let Some(addr) = http_entry {
        let url_str = if addr.contains("://") {
            addr.to_owned()
        } else {
            format!("http://{addr}")
        };
        return Ok(Some(parse_proxy_url(&url_str)?));
    }

    Ok(None)
}

/// 将 `,` 或 `;` 分隔的 `NO_PROXY` / `ProxyOverride` 规则拆分为标准列表。
#[must_use]
pub fn split_bypass_rules(raw: &str) -> Vec<String> {
    raw.split([',', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// 判断目标主机与端口是否命中绕过代理规则列表（支持 `<local>`、`*`、域名后缀、通配符与 IPv4 CIDR）。
#[must_use]
pub fn is_bypassed(target_host: &str, target_port: u16, bypass_rules: &[String]) -> bool {
    let host_clean = target_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if host_clean.is_empty() {
        return false;
    }
    let host_ip = host_clean.parse::<IpAddr>().ok();

    for rule_raw in bypass_rules {
        let rule = rule_raw.trim().to_ascii_lowercase();
        if rule.is_empty() {
            continue;
        }
        if rule == "*" {
            return true;
        }
        if rule == "<local>" {
            if !host_clean.contains('.') && host_ip.is_none() {
                return true;
            }
            if matches!(host_ip, Some(ip) if ip.is_loopback()) {
                return true;
            }
            continue;
        }

        // 支持 IPv4 CIDR（如 `10.0.0.0/8` 或 `192.168.0.0/16`）
        if let Some((net_str, prefix_str)) = rule.split_once('/') {
            if let (Some(IpAddr::V4(target_v4)), Ok(net_v4), Ok(prefix)) = (
                host_ip,
                net_str.parse::<Ipv4Addr>(),
                prefix_str.parse::<u32>(),
            ) && prefix <= 32
            {
                let mask = if prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix)
                };
                if (u32::from(target_v4) & mask) == (u32::from(net_v4) & mask) {
                    return true;
                }
            }
            continue;
        }

        // 支持 `host:port` 精确规则（兼容 `[::1]:3389`）
        let (rule_host, rule_port) = split_rule_host_port(&rule);
        if let Some(p) = rule_port
            && p != target_port
        {
            continue;
        }

        // 通配符前缀匹配（如 `*.corp.local`、`10.*`）
        if let Some(suffix) = rule_host.strip_prefix("*.") {
            if host_clean == suffix || host_clean.ends_with(&format!(".{suffix}")) {
                return true;
            }
            continue;
        }
        if let Some(prefix) = rule_host.strip_suffix('*') {
            if host_clean.starts_with(prefix) {
                return true;
            }
            continue;
        }
        if let Some(suffix) = rule_host.strip_prefix('.') {
            if host_clean == suffix || host_clean.ends_with(&format!(".{suffix}")) {
                return true;
            }
            continue;
        }

        if host_clean == rule_host {
            return true;
        }
        if host_ip.is_none() && host_clean.ends_with(&format!(".{rule_host}")) {
            return true;
        }
    }

    false
}

fn split_rule_host_port(rule: &str) -> (&str, Option<u16>) {
    if let Some(rest) = rule.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        let h = &rest[..end];
        let after = &rest[end + 1..];
        if let Some(port_str) = after.strip_prefix(':')
            && let Ok(port) = port_str.parse::<u16>()
        {
            return (h, Some(port));
        }
        return (h, None);
    }

    if rule.parse::<Ipv6Addr>().is_ok() {
        return (rule, None);
    }

    if let Some((h, p_str)) = rule.rsplit_once(':')
        && !h.contains(':')
        && let Ok(port) = p_str.parse::<u16>()
    {
        return (h, Some(port));
    }

    (rule, None)
}

fn extract_url_auth(url: &Url) -> ProxyAuth {
    let raw_user = url.username();
    if raw_user.is_empty() && url.password().is_none() {
        return ProxyAuth::None;
    }
    let username = percent_decode_simple(raw_user);
    let password = url
        .password()
        .map(|p| SensitiveString::new(percent_decode_simple(p)));
    ProxyAuth::UsernamePassword {
        username,
        secret_id: None,
        password,
    }
}

fn percent_decode_simple(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_owned())
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn read_env_any(keys: &[&str]) -> Option<String> {
    for &key in keys {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

/// 读取 Windows `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings`。
#[cfg(windows)]
#[must_use]
pub fn read_windows_internet_settings() -> Option<WindowsInternetSettings> {
    win_reg::read_internet_settings()
}

#[cfg(not(windows))]
#[must_use]
pub fn read_windows_internet_settings() -> Option<WindowsInternetSettings> {
    None
}

#[cfg(windows)]
#[allow(clippy::upper_case_acronyms)]
mod win_reg {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use super::WindowsInternetSettings;

    type HKEY = isize;
    type LSTATUS = i32;
    type DWORD = u32;

    const HKEY_CURRENT_USER: HKEY = -2147483647isize; // 0x8000_0001
    const KEY_READ: DWORD = 0x0002_0019;
    const ERROR_SUCCESS: LSTATUS = 0;
    const REG_SZ: DWORD = 1;
    const REG_EXPAND_SZ: DWORD = 2;
    const REG_DWORD: DWORD = 4;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            hkey: HKEY,
            lp_sub_key: *const u16,
            ul_options: DWORD,
            sam_desired: DWORD,
            phk_result: *mut HKEY,
        ) -> LSTATUS;

        fn RegQueryValueExW(
            hkey: HKEY,
            lp_value_name: *const u16,
            lp_reserved: *mut DWORD,
            lp_type: *mut DWORD,
            lp_data: *mut u8,
            lpcb_data: *mut DWORD,
        ) -> LSTATUS;

        fn RegCloseKey(hkey: HKEY) -> LSTATUS;
    }

    struct RegKeyGuard(HKEY);

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            // SAFETY: 句柄由 RegOpenKeyExW 成功返回且仅在此处关闭一次。
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn query_dword(hkey: HKEY, name: &str) -> Option<u32> {
        let wide_name = to_wide_nul(name);
        let mut reg_type: DWORD = 0;
        let mut value: u32 = 0;
        let mut size: DWORD = std::mem::size_of::<u32>() as DWORD;
        // SAFETY: 传入有效 HKEY、NUL 结尾宽字符串与 4 字节栈缓冲区。
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                wide_name.as_ptr(),
                ptr::null_mut(),
                &mut reg_type,
                (&mut value as *mut u32).cast::<u8>(),
                &mut size,
            )
        };
        if status == ERROR_SUCCESS && reg_type == REG_DWORD && size == 4 {
            Some(value)
        } else {
            None
        }
    }

    fn query_string(hkey: HKEY, name: &str) -> Option<String> {
        let wide_name = to_wide_nul(name);
        let mut reg_type: DWORD = 0;
        let mut size: DWORD = 0;

        // 首次查询所需字节长度
        // SAFETY: lp_data 为空指针时 RegQueryValueExW 仅填充所需字节长度。
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                wide_name.as_ptr(),
                ptr::null_mut(),
                &mut reg_type,
                ptr::null_mut(),
                &mut size,
            )
        };
        if status != ERROR_SUCCESS
            || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ)
            || size == 0
            || size > 64 * 1024
        {
            return None;
        }

        let wide_len = (size as usize).div_ceil(2);
        let mut buf = vec![0u16; wide_len];
        let mut actual_size = (buf.len() * 2) as DWORD;
        // SAFETY: buf 已分配足够字节，长度与 actual_size 一致。
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                wide_name.as_ptr(),
                ptr::null_mut(),
                &mut reg_type,
                buf.as_mut_ptr().cast::<u8>(),
                &mut actual_size,
            )
        };
        if status != ERROR_SUCCESS {
            return None;
        }

        let valid_u16s = (actual_size as usize) / 2;
        let slice = &buf[..valid_u16s.min(buf.len())];
        let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        let decoded = String::from_utf16_lossy(&slice[..end]);
        let trimmed = decoded.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    }

    pub fn read_internet_settings() -> Option<WindowsInternetSettings> {
        let subkey = to_wide_nul(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        let mut hkey: HKEY = 0;
        // SAFETY: 传入静态预定义 HKEY_CURRENT_USER 与 NUL 结尾宽字符串。
        let status =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
        if status != ERROR_SUCCESS {
            return None;
        }
        let guard = RegKeyGuard(hkey);
        let proxy_enable = query_dword(guard.0, "ProxyEnable").unwrap_or(0) != 0;
        let proxy_server = query_string(guard.0, "ProxyServer");
        let proxy_override = query_string(guard.0, "ProxyOverride");

        Some(WindowsInternetSettings {
            proxy_enable,
            proxy_server,
            proxy_override,
        })
    }
}
