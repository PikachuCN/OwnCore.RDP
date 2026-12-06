//! 结构化内存环形日志收集层（供底部可折叠日志抽屉实时检索，严禁记录任何明文凭据或写入访客磁盘）。

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::RwLock;
use time::OffsetDateTime;
use tracing::field::{Field, Visit};
use tracing::metadata::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

/// 内存日志环形缓冲区默认容量（防止长时间运行内存膨胀）。
pub const MAX_LOG_ENTRIES: usize = 600;

/// 日志级别过滤枚举。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}

impl LogLevel {
    #[must_use]
    pub const fn from_tracing(level: &Level) -> Self {
        match *level {
            Level::ERROR => Self::Error,
            Level::WARN => Self::Warn,
            Level::INFO => Self::Info,
            Level::DEBUG => Self::Debug,
            Level::TRACE => Self::Trace,
        }
    }

    #[must_use]
    pub const fn to_level_filter(self) -> LevelFilter {
        match self {
            Self::Trace => LevelFilter::TRACE,
            Self::Debug => LevelFilter::DEBUG,
            Self::Info => LevelFilter::INFO,
            Self::Warn => LevelFilter::WARN,
            Self::Error => LevelFilter::ERROR,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Trace => "TRACE",
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

/// 零外部依赖的 `RUST_LOG` 级别过滤器（支持全局级别、`off` 与 `module::path=level` 最长前缀匹配）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvLevelFilter {
    default_level: Option<LogLevel>,
    target_rules: Vec<(String, Option<LogLevel>)>,
}

impl Default for EnvLevelFilter {
    fn default() -> Self {
        Self {
            default_level: Some(LogLevel::Info),
            target_rules: Vec::new(),
        }
    }
}

impl EnvLevelFilter {
    /// 读取 `RUST_LOG` 环境变量构建过滤器；未设置或无有效指令时回退为 `INFO`。
    #[must_use]
    pub fn from_env() -> Self {
        match std::env::var("RUST_LOG") {
            Ok(raw) => Self::parse(&raw),
            Err(_) => Self::default(),
        }
    }

    /// 解析逗号分隔的过滤规则（例如 `info`、`debug`、`warn,owncore_rdp=debug,hyper=off`）。
    #[must_use]
    pub fn parse(spec: &str) -> Self {
        let mut default_level: Option<Option<LogLevel>> = None;
        let mut target_rules: Vec<(String, Option<LogLevel>)> = Vec::new();

        for part in spec.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((raw_target, raw_level)) = trimmed.split_once('=') {
                let target = raw_target.trim();
                if target.is_empty() {
                    continue;
                }
                if let Some(parsed_level) = parse_level_directive(raw_level) {
                    if let Some(existing) = target_rules.iter_mut().find(|(t, _)| t == target) {
                        existing.1 = parsed_level;
                    } else {
                        target_rules.push((target.to_string(), parsed_level));
                    }
                }
            } else if let Some(parsed_level) = parse_level_directive(trimmed) {
                default_level = Some(parsed_level);
            }
        }

        // 按目标前缀长度降序排序，确保最具体的 `module::sub` 规则优先命中
        target_rules.sort_by_key(|rule| std::cmp::Reverse(rule.0.len()));

        Self {
            default_level: default_level.unwrap_or(Some(LogLevel::Info)),
            target_rules,
        }
    }

    /// 判断给定日志目标与级别是否允许通过。
    #[must_use]
    pub fn allows(&self, target: &str, level: LogLevel) -> bool {
        self.effective_threshold(target)
            .is_some_and(|min_level| level >= min_level)
    }

    /// 返回允许的最细粒度级别提示，供 `tracing` 在调用点静态短路。
    #[must_use]
    pub fn max_level_filter(&self) -> LevelFilter {
        let mut most_verbose = self.default_level;
        for (_, rule_level) in &self.target_rules {
            if let Some(lvl) = *rule_level {
                most_verbose = Some(most_verbose.map_or(lvl, |cur| cur.min(lvl)));
            }
        }
        most_verbose.map_or(LevelFilter::OFF, LogLevel::to_level_filter)
    }

    fn effective_threshold(&self, target: &str) -> Option<LogLevel> {
        for (prefix, rule_level) in &self.target_rules {
            if target_matches_prefix(target, prefix) {
                return *rule_level;
            }
        }
        self.default_level
    }
}

fn parse_level_directive(raw: &str) -> Option<Option<LogLevel>> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "trace" => Some(Some(LogLevel::Trace)),
        "debug" => Some(Some(LogLevel::Debug)),
        "info" => Some(Some(LogLevel::Info)),
        "warn" | "warning" => Some(Some(LogLevel::Warn)),
        "error" => Some(Some(LogLevel::Error)),
        "off" => Some(None),
        _ => None,
    }
}

fn target_matches_prefix(target: &str, prefix: &str) -> bool {
    if target == prefix {
        return true;
    }
    let Some(rest) = target.strip_prefix(prefix) else {
        return false;
    };
    rest.starts_with("::")
}

/// 单条结构化内存日志记录。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub id: u64,
    pub timestamp: String,
    pub level: LogLevel,
    pub target: String,
    pub message: String,
}

/// 线程安全内存环形日志存储（绝不落盘，确保公共机访客模式零磁盘写入）。
#[derive(Clone)]
pub struct StructuredLogStore {
    entries: Arc<RwLock<VecDeque<LogEntry>>>,
    next_id: Arc<AtomicU64>,
    capacity: usize,
}

impl Default for StructuredLogStore {
    fn default() -> Self {
        Self::new(MAX_LOG_ENTRIES)
    }
}

impl StructuredLogStore {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: Arc::new(RwLock::new(VecDeque::with_capacity(capacity.min(1024)))),
            next_id: Arc::new(AtomicU64::new(1)),
            capacity: capacity.max(32),
        }
    }

    /// 写入一条脱敏后的结构化日志。
    pub fn push(&self, level: LogLevel, target: impl Into<String>, message: impl Into<String>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let entry = LogEntry {
            id,
            timestamp: format_now_hms(),
            level,
            target: target.into(),
            message: redact_sensitive_fragments(&message.into()),
        };
        let mut guard = self.entries.write();
        if guard.len() >= self.capacity {
            guard.pop_front();
        }
        guard.push_back(entry);
    }

    /// 清空全部内存日志。
    pub fn clear(&self) {
        self.entries.write().clear();
    }

    /// 返回当前日志总条数。
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.read().len()
    }

    /// 按最低级别与关键词过滤快照（最新日志排前或按时间正序由调用方决定，此处按时间正序）。
    #[must_use]
    pub fn snapshot_filtered(&self, min_level: Option<LogLevel>, query: &str) -> Vec<LogEntry> {
        let q = query.trim().to_ascii_lowercase();
        let guard = self.entries.read();
        guard
            .iter()
            .filter(|e| {
                if let Some(min) = min_level
                    && e.level < min
                {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                e.message.to_ascii_lowercase().contains(&q)
                    || e.target.to_ascii_lowercase().contains(&q)
                    || e.level.label().to_ascii_lowercase().contains(&q)
            })
            .cloned()
            .collect()
    }
}

/// 直接实现 `tracing::Subscriber` 的轻量内存日志订阅器（零 `tracing-subscriber` 依赖、内建 `RUST_LOG` 过滤与脱敏）。
pub struct RingLogLayer {
    store: StructuredLogStore,
    filter: EnvLevelFilter,
}

impl RingLogLayer {
    /// 读取 `RUST_LOG` 环境变量并创建内存日志订阅器（默认 `INFO` 级别）。
    #[must_use]
    pub fn new(store: StructuredLogStore) -> Self {
        Self {
            store,
            filter: EnvLevelFilter::from_env(),
        }
    }

    /// 使用显式过滤规则字符串创建内存日志订阅器（供单元测试验证 `RUST_LOG` 解析与脱敏过滤）。
    #[cfg(test)]
    #[must_use]
    pub fn with_filter_spec(store: StructuredLogStore, spec: &str) -> Self {
        Self {
            store,
            filter: EnvLevelFilter::parse(spec),
        }
    }
}

/// 严禁记录明文的敏感字段键名黑名单。
const SENSITIVE_FIELD_KEYS: &[&str] = &[
    "password",
    "passphrase",
    "secret",
    "token",
    "vmk",
    "private_key",
    "authorization",
    "totp",
    "qr_token",
    "client_secret",
];

fn is_sensitive_key(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SENSITIVE_FIELD_KEYS.iter().any(|k| lower.contains(k))
}

struct SafeFieldVisitor {
    message: String,
    extras: Vec<String>,
}

impl SafeFieldVisitor {
    fn new() -> Self {
        Self {
            message: String::new(),
            extras: Vec::new(),
        }
    }

    fn format_combined(self) -> String {
        if self.extras.is_empty() {
            self.message
        } else if self.message.is_empty() {
            self.extras.join(" ")
        } else {
            format!("{} ({})", self.message, self.extras.join(", "))
        }
    }
}

impl Visit for SafeFieldVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let name = field.name();
        if is_sensitive_key(name) {
            self.extras.push(format!("{name}=[REDACTED]"));
            return;
        }
        let rendered = format!("{value:?}");
        if name == "message" {
            self.message = rendered.trim_matches('"').to_string();
        } else {
            self.extras.push(format!("{name}={rendered}"));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        let name = field.name();
        if is_sensitive_key(name) {
            self.extras.push(format!("{name}=[REDACTED]"));
            return;
        }
        if name == "message" {
            self.message = value.to_string();
        } else {
            self.extras.push(format!("{name}={value}"));
        }
    }
}

impl Subscriber for RingLogLayer {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        self.filter
            .allows(metadata.target(), LogLevel::from_tracing(metadata.level()))
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(self.filter.max_level_filter())
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        // 桌面端内存日志仅采集脱敏事件，不维护跨度存储表，返回固定非零占位 ID
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let meta = event.metadata();
        if !self.enabled(meta) {
            return;
        }
        let mut visitor = SafeFieldVisitor::new();
        event.record(&mut visitor);
        let combined = visitor.format_combined();
        self.store.push(
            LogLevel::from_tracing(meta.level()),
            meta.target(),
            combined,
        );
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

/// 二次兜底拦截日志文本中可能意外出现的全部 `Bearer ...` 令牌片段（大小写不敏感，循环脱敏多片段）。
#[must_use]
pub fn redact_sensitive_fragments(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    let needle = "bearer ";
    if !lower.contains(needle) {
        return raw.to_string();
    }

    let mut out = String::with_capacity(raw.len());
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find(needle) {
        let start = cursor + rel;
        let token_start = start + needle.len();
        out.push_str(&raw[cursor..token_start]);
        let rest = &raw[token_start..];
        let token_len = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ')' | ';' | '}'))
            .unwrap_or(rest.len());
        out.push_str("[REDACTED]");
        cursor = token_start + token_len;
    }
    out.push_str(&raw[cursor..]);
    out
}

fn format_now_hms() -> String {
    let now = OffsetDateTime::now_utc();
    format!("{:02}:{:02}:{:02}", now.hour(), now.minute(), now.second())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_store_redacts_bearer_and_respects_capacity() {
        let store = StructuredLogStore::new(32);
        for idx in 0..40 {
            store.push(LogLevel::Info, "owncore::test", format!("事件 {idx}"));
        }
        assert_eq!(store.len(), 32);

        store.push(
            LogLevel::Warn,
            "owncore::http",
            "请求头 Authorization: Bearer secret_token_12345 失败，二次重试 bearer another_tok_999, BEARER third_tok",
        );
        let filtered = store.snapshot_filtered(Some(LogLevel::Warn), "Authorization");
        assert_eq!(filtered.len(), 1);
        assert!(filtered[0].message.contains("[REDACTED]"));
        assert!(!filtered[0].message.contains("secret_token_12345"));
        assert!(!filtered[0].message.contains("another_tok_999"));
        assert!(!filtered[0].message.contains("third_tok"));
        assert_eq!(filtered[0].message.matches("[REDACTED]").count(), 3);
    }

    #[test]
    fn env_level_filter_parses_default_global_module_and_off_rules() {
        // 空或无效配置回退 INFO
        let fallback = EnvLevelFilter::parse("");
        assert!(!fallback.allows("owncore::desktop", LogLevel::Debug));
        assert!(fallback.allows("owncore::desktop", LogLevel::Info));
        assert!(fallback.allows("owncore::desktop", LogLevel::Error));
        assert_eq!(fallback.max_level_filter(), LevelFilter::INFO);

        let invalid = EnvLevelFilter::parse("not_a_level,foo=bar");
        assert!(!invalid.allows("foo", LogLevel::Debug));
        assert!(invalid.allows("foo", LogLevel::Info));

        // 组合规则：全局 warn + 子模块精确覆盖 + 禁用特定模块
        let filter = EnvLevelFilter::parse(
            "warn, owncore_rdp=debug, owncore_rdp::noise=error, hyper=off",
        );
        assert_eq!(filter.max_level_filter(), LevelFilter::DEBUG);

        // 全局回退 warn
        assert!(!filter.allows("owncore_vault::sync", LogLevel::Info));
        assert!(filter.allows("owncore_vault::sync", LogLevel::Warn));

        // 模块前缀匹配（不误伤前缀相似模块 owncore_rdp_extra）
        assert!(filter.allows("owncore_rdp", LogLevel::Debug));
        assert!(filter.allows("owncore_rdp::host_window", LogLevel::Debug));
        assert!(!filter.allows("owncore_rdp::host_window", LogLevel::Trace));
        assert!(!filter.allows("owncore_rdp_extra", LogLevel::Info));

        // 最长前缀优先
        assert!(!filter.allows("owncore_rdp::noise::tick", LogLevel::Warn));
        assert!(filter.allows("owncore_rdp::noise::tick", LogLevel::Error));

        // off 完全静默
        assert!(!filter.allows("hyper::client", LogLevel::Error));

        // 全 off
        let all_off = EnvLevelFilter::parse("off");
        assert_eq!(all_off.max_level_filter(), LevelFilter::OFF);
        assert!(!all_off.allows("owncore::desktop", LogLevel::Error));
    }

    #[test]
    fn ring_log_subscriber_filters_events_and_redacts_sensitive_fields() {
        let store = StructuredLogStore::new(64);
        let subscriber = RingLogLayer::with_filter_spec(store.clone(), "warn,owncore_rdp=debug");

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "owncore_vault", "应被全局 warn 过滤掉");
            tracing::warn!(target: "owncore_vault", password = "plain_secret_value", "告警保留并脱敏");
            tracing::debug!(target: "owncore_rdp::host", "模块级 debug 放行");
            tracing::trace!(target: "owncore_rdp::host", "模块级 trace 拦截");
        });

        let entries = store.snapshot_filtered(None, "");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].level, LogLevel::Warn);
        assert_eq!(entries[0].target, "owncore_vault");
        assert!(entries[0].message.contains("password=[REDACTED]"));
        assert!(!entries[0].message.contains("plain_secret_value"));
        assert_eq!(entries[1].level, LogLevel::Debug);
        assert_eq!(entries[1].target, "owncore_rdp::host");
        assert!(entries[1].message.contains("模块级 debug 放行"));
    }
}
