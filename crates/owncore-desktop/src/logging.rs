//! 结构化内存环形日志收集层（供底部可折叠日志抽屉实时检索，严禁记录任何明文凭据或写入访客磁盘）。

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::RwLock;
use time::OffsetDateTime;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context as TracingContext;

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

/// 接入 `tracing_subscriber` 的自定义内存日志 Layer。
pub struct RingLogLayer {
    store: StructuredLogStore,
}

impl RingLogLayer {
    #[must_use]
    pub fn new(store: StructuredLogStore) -> Self {
        Self { store }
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

impl<S: Subscriber> Layer<S> for RingLogLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: TracingContext<'_, S>) {
        let meta = event.metadata();
        let mut visitor = SafeFieldVisitor::new();
        event.record(&mut visitor);
        let combined = visitor.format_combined();
        self.store.push(
            LogLevel::from_tracing(meta.level()),
            meta.target(),
            combined,
        );
    }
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
}
