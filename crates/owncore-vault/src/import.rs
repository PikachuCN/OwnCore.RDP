//! 多格式批量导入引擎：剪贴板正则解析器（复刻 RDM `formImport.cs`）、RFC-4180 CSV 与微软 `.rdp` 文件。

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use owncore_protocol::{
    AudioRedirectionMode, ColorDepth, CredentialSource, DEFAULT_RDP_PORT, HostEntry, HostKind,
    KeyboardHookMode, NetworkSpeedProfile, ProxyBinding, RdpDisplayMode, RdpOptions,
    RdpOptionsOverride, SecurityTier, SensitiveString, parse_host_port, parse_resolution,
};
use regex::{NoExpand, Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{VaultError, VaultResult};
use crate::export::CSV_REDACTED_PASSWORD_PLACEHOLDER;
use crate::local_store::current_unix_secs;

/// 剪贴板预览单个单元格默认最大字符数（复刻 `formImport.cs` 的 1000 字符安全限制）。
pub const DEFAULT_MAX_CELL_CHARS: usize = 1_000;

/// 剪贴板预览单行默认最大列数（复刻 `formImport.cs` 的 `< 27` 限制）。
pub const DEFAULT_MAX_IMPORT_COLUMNS: usize = 26;

/// 批量导入重复主机处理策略。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuplicatePolicy {
    /// 自动去重：跳过与现存主机重复及批内重复的条目（默认）。
    #[default]
    AutoDeduplicate,
    /// 导入全部：保留所有解析出的条目（包含重复地址）。
    ImportAll,
}

/// 剪贴板或 CSV 列到主机字段的目标映射。
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportFieldTarget {
    /// 忽略该列。
    Ignore,
    /// 显示名称。
    Name,
    /// 目标主机地址（支持 `host`、`host:port`、`[ipv6]:port`）。
    Host,
    /// 独立端口列。
    Port,
    /// Windows 域。
    Domain,
    /// 登录用户名（兼容 `DOMAIN\user` 自动拆域）。
    Username,
    /// 登录密码（受 `SensitiveString` 内存清零保护）。
    Password,
    /// 所属分组名称。
    Group,
    /// 备注文本。
    Notes,
    /// 标签（分号或逗号分隔）。
    Tags,
    /// 分辨率（支持 `1920x1080`、`1920*1080`、`auto`）。
    Resolution,
    /// 写入 `HostEntry.custom_fields` 的自定义列键名。
    CustomField(String),
}

/// 解析出的单台待入库主机草稿（密码字段强制在 `Debug` 中脱敏）。
#[derive(Clone, PartialEq, Eq)]
pub struct ImportedHostDraft {
    pub host: HostEntry,
    pub password: Option<SensitiveString>,
    pub group_name: Option<String>,
    pub source_row: usize,
}

impl fmt::Debug for ImportedHostDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportedHostDraft")
            .field("host", &self.host)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("group_name", &self.group_name)
            .field("source_row", &self.source_row)
            .finish()
    }
}

/// 重复检测统计结果。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DuplicateSummary {
    /// 与本次导入批次内先前行重复的条数。
    pub in_batch_duplicates: usize,
    /// 与现有保险库主机重复的条数。
    pub existing_duplicates: usize,
    /// 重复主机地址键（`host:port` 格式）。
    pub duplicate_keys: Vec<String>,
}

impl DuplicateSummary {
    /// 总重复条数（批内重复 + 与现存重复）。
    pub const fn total(&self) -> usize {
        self.in_batch_duplicates + self.existing_duplicates
    }
}

/// 批量导入最终解析结果（尚未提交或可直接交由 `VaultManager::commit_import` 入库）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportOutcome {
    /// 按所选 [`DuplicatePolicy`] 产出的最终待导入草稿列表。
    pub drafts: Vec<ImportedHostDraft>,
    /// 去重前成功解析的主机总条数。
    pub all_parsed_count: usize,
    /// 因格式不符、无有效主机地址或长度超限被过滤的行数。
    pub filtered_rows: usize,
    /// 重复主机统计摘要。
    pub duplicates: DuplicateSummary,
    /// 非致命告警说明（如某行端口异常或密码被跳过）。
    pub warnings: Vec<String>,
}

// ============================================================================
// 1. 剪贴板正则批量解析器（完整复刻 formImport.cs 查找替换与预览分列）
// ============================================================================

/// 剪贴板预处理查找替换配置（支持大小写敏感、正则表达式及 `\x09` / `\x0D` / `\x0A` 转义符）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindReplaceOptions {
    pub find: String,
    pub replace: String,
    pub case_sensitive: bool,
    pub use_regex: bool,
}

/// 剪贴板行列拆分与过滤配置。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardParseOptions {
    /// 行分隔符（留空时：正则模式默认 `[\x0D\x0A]+`，字面量模式自动识别 `\r\n` 与 `\n`）。
    pub row_separator: String,
    /// 列分隔符（留空时：正则模式默认 `\x20*\x09\x20*`，字面量模式默认 `\x09` 制表符）。
    pub cell_separator: String,
    /// 分隔符是否区分大小写。
    pub case_sensitive: bool,
    /// 是否将行/列分隔符作为正则表达式解析。
    pub use_regex: bool,
    /// 单个单元格允许的最大字符长度（默认 1000）。
    pub max_cell_chars: usize,
    /// 单行允许的最大列数（默认 26）。
    pub max_columns: usize,
    /// 主机未显式携带端口时使用的默认端口（默认 3389）。
    pub default_port: u16,
}

impl Default for ClipboardParseOptions {
    fn default() -> Self {
        Self {
            row_separator: String::new(),
            cell_separator: String::new(),
            case_sensitive: false,
            use_regex: false,
            max_cell_chars: DEFAULT_MAX_CELL_CHARS,
            max_columns: DEFAULT_MAX_IMPORT_COLUMNS,
            default_port: DEFAULT_RDP_PORT,
        }
    }
}

/// 剪贴板预览表中的单个解析单元格（保留原文起止字节偏移便于界面联动高亮）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedCellSegment {
    pub source_start: usize,
    pub source_end: usize,
    pub text: String,
    pub is_valid_host: bool,
}

/// 剪贴板实时预览分列结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClipboardPreview {
    pub rows: Vec<Vec<ParsedCellSegment>>,
    pub max_columns: usize,
    pub filtered_rows: usize,
    pub suggested_mapping: Vec<ImportFieldTarget>,
}

/// 展开 RDM 风格的十六进制控制符转义序列：`\x09` -> Tab，`\x0D` -> CR，`\x0A` -> LF（不区分大小写）。
pub fn unescape_control_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 4 <= bytes.len()
            && bytes[i] == b'\\'
            && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
        {
            let h1 = bytes[i + 2].to_ascii_uppercase();
            let h2 = bytes[i + 3].to_ascii_uppercase();
            match (h1, h2) {
                (b'0', b'9') => {
                    out.push('\t');
                    i += 4;
                    continue;
                }
                (b'0', b'D') => {
                    out.push('\r');
                    i += 4;
                    continue;
                }
                (b'0', b'A') => {
                    out.push('\n');
                    i += 4;
                    continue;
                }
                _ => {}
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// 对原始剪贴板文本执行全部查找替换，返回替换后的新文本与实际替换次数。
pub fn apply_find_replace(source: &str, opts: &FindReplaceOptions) -> VaultResult<(String, usize)> {
    if opts.find.is_empty() || source.is_empty() {
        return Ok((source.to_string(), 0));
    }

    let replacement = unescape_control_tokens(&opts.replace);

    if !opts.use_regex {
        let needle = unescape_control_tokens(&opts.find);
        if needle.is_empty() {
            return Ok((source.to_string(), 0));
        }

        let regex = RegexBuilder::new(&regex::escape(&needle))
            .case_insensitive(!opts.case_sensitive)
            .build()
            .map_err(|e| VaultError::InvalidRegex(e.to_string()))?;
        let count = regex.find_iter(source).count();
        if count == 0 {
            return Ok((source.to_string(), 0));
        }
        let replaced = regex.replace_all(source, NoExpand(replacement.as_str()));
        return Ok((replaced.into_owned(), count));
    }

    let regex = RegexBuilder::new(&opts.find)
        .case_insensitive(!opts.case_sensitive)
        .build()
        .map_err(|e| VaultError::InvalidRegex(e.to_string()))?;
    let count = regex.find_iter(source).count();
    if count == 0 {
        return Ok((source.to_string(), 0));
    }
    let replaced = regex.replace_all(source, replacement.as_str());
    Ok((replaced.into_owned(), count))
}

/// 解析剪贴板原始文本为实时预览二维表格，自动过滤无有效主机地址或超长/超列行。
pub fn parse_clipboard_preview(
    source: &str,
    opts: &ClipboardParseOptions,
) -> VaultResult<ClipboardPreview> {
    if source.trim().is_empty() {
        return Ok(ClipboardPreview {
            rows: Vec::new(),
            max_columns: 0,
            filtered_rows: 0,
            suggested_mapping: Vec::new(),
        });
    }

    let row_segments = split_rows(source, opts)?;
    let cell_regex = build_cell_splitter(opts)?;

    let mut rows: Vec<Vec<ParsedCellSegment>> = Vec::new();
    let mut max_columns = 0usize;
    let mut filtered_rows = 0usize;

    for (row_start, row_text) in row_segments {
        let raw_cells = split_with_regex(row_text, &cell_regex);
        let mut parsed_cells = Vec::with_capacity(raw_cells.len());
        let mut has_valid_host = false;
        let mut row_invalid = false;

        for (rel_start, raw_cell) in raw_cells {
            let trimmed = raw_cell.trim();
            if trimmed.chars().count() > opts.max_cell_chars
                || trimmed.contains('\r')
                || trimmed.contains('\n')
            {
                row_invalid = true;
                break;
            }
            let is_valid_host =
                !trimmed.is_empty() && parse_host_port(trimmed, opts.default_port).is_ok();
            if is_valid_host {
                has_valid_host = true;
            }
            parsed_cells.push(ParsedCellSegment {
                source_start: row_start + rel_start,
                source_end: row_start + rel_start + raw_cell.len(),
                text: trimmed.to_string(),
                is_valid_host,
            });
        }

        if !row_invalid
            && has_valid_host
            && !parsed_cells.is_empty()
            && parsed_cells.len() <= opts.max_columns
        {
            max_columns = max_columns.max(parsed_cells.len());
            rows.push(parsed_cells);
        } else {
            filtered_rows += 1;
        }
    }

    let suggested_mapping = infer_clipboard_column_mapping(&rows, max_columns, opts.default_port);

    Ok(ClipboardPreview {
        rows,
        max_columns,
        filtered_rows,
        suggested_mapping,
    })
}

/// 根据列映射表将 [`ClipboardPreview`] 转换为带重复检测结果的主机草稿集合。
pub fn import_from_clipboard_preview(
    preview: &ClipboardPreview,
    column_mapping: &[ImportFieldTarget],
    existing_hosts: &[HostEntry],
    policy: DuplicatePolicy,
    default_port: u16,
) -> VaultResult<ImportOutcome> {
    if preview.rows.is_empty() {
        return Err(VaultError::EmptyImportData);
    }

    validate_column_mapping(column_mapping)?;

    let mut parsed_drafts = Vec::with_capacity(preview.rows.len());
    let mut warnings = Vec::new();
    let mut filtered_rows = preview.filtered_rows;
    let now = current_unix_secs();

    for (row_idx, cells) in preview.rows.iter().enumerate() {
        let cell_texts: Vec<&str> = cells.iter().map(|c| c.text.as_str()).collect();
        match build_draft_from_cells(
            &cell_texts,
            column_mapping,
            row_idx + 1,
            default_port,
            now,
            false,
        ) {
            Ok((draft, mut row_warnings)) => {
                warnings.append(&mut row_warnings);
                parsed_drafts.push(draft);
            }
            Err(reason) => {
                filtered_rows += 1;
                warnings.push(format!("第 {} 行跳过: {reason}", row_idx + 1));
            }
        }
    }

    finalize_import_outcome(
        parsed_drafts,
        filtered_rows,
        warnings,
        existing_hosts,
        policy,
    )
}

fn split_rows<'a>(
    source: &'a str,
    opts: &ClipboardParseOptions,
) -> VaultResult<Vec<(usize, &'a str)>> {
    let row_regex = if opts.use_regex {
        let pattern = if opts.row_separator.is_empty() {
            r"[\x0D\x0A]+"
        } else {
            opts.row_separator.as_str()
        };
        RegexBuilder::new(pattern)
            .case_insensitive(!opts.case_sensitive)
            .build()
            .map_err(|e| VaultError::InvalidRegex(e.to_string()))?
    } else if opts.row_separator.is_empty() {
        Regex::new(r"\r\n|\n|\r").map_err(|e| VaultError::InvalidRegex(e.to_string()))?
    } else {
        let literal = unescape_control_tokens(&opts.row_separator);
        RegexBuilder::new(&regex::escape(&literal))
            .case_insensitive(!opts.case_sensitive)
            .build()
            .map_err(|e| VaultError::InvalidRegex(e.to_string()))?
    };

    let segments = split_with_regex(source, &row_regex)
        .into_iter()
        .filter(|(_, text)| !text.trim().is_empty())
        .collect();
    Ok(segments)
}

fn build_cell_splitter(opts: &ClipboardParseOptions) -> VaultResult<Regex> {
    if opts.use_regex {
        let pattern = if opts.cell_separator.is_empty() {
            r"\x20*\x09\x20*"
        } else {
            opts.cell_separator.as_str()
        };
        RegexBuilder::new(pattern)
            .case_insensitive(!opts.case_sensitive)
            .build()
            .map_err(|e| VaultError::InvalidRegex(e.to_string()))
    } else {
        let literal = if opts.cell_separator.is_empty() {
            "\t".to_string()
        } else {
            unescape_control_tokens(&opts.cell_separator)
        };
        RegexBuilder::new(&regex::escape(&literal))
            .case_insensitive(!opts.case_sensitive)
            .build()
            .map_err(|e| VaultError::InvalidRegex(e.to_string()))
    }
}

fn split_with_regex<'a>(text: &'a str, regex: &Regex) -> Vec<(usize, &'a str)> {
    let mut result = Vec::new();
    let mut last = 0usize;
    for m in regex.find_iter(text) {
        result.push((last, &text[last..m.start()]));
        last = m.end();
    }
    result.push((last, &text[last..]));
    result
}

fn infer_clipboard_column_mapping(
    rows: &[Vec<ParsedCellSegment>],
    max_columns: usize,
    default_port: u16,
) -> Vec<ImportFieldTarget> {
    if rows.is_empty() || max_columns == 0 {
        return Vec::new();
    }

    let mut mapping = vec![ImportFieldTarget::Ignore; max_columns];
    let mut best_host_col: Option<(usize, usize)> = None;

    for col in 0..max_columns {
        // 强特征主机（IPv4 / IPv6 / 域名 / 显式携带端口）权重高于单段主机名，避免与用户名列混淆
        let score: usize = rows
            .iter()
            .filter_map(|r| r.get(col))
            .filter(|c| c.is_valid_host)
            .filter_map(|c| parse_host_port(&c.text, default_port).ok())
            .map(|parsed| match parsed.kind {
                HostKind::Ipv4 | HostKind::Ipv6 => 4,
                HostKind::Domain => 3,
                HostKind::SingleLabelHostname if parsed.port_explicit => 3,
                HostKind::SingleLabelHostname => 1,
            })
            .sum();
        if score > 0 && best_host_col.is_none_or(|(_, prev_best)| score > prev_best) {
            best_host_col = Some((col, score));
        }
    }

    if let Some((host_col, _)) = best_host_col {
        mapping[host_col] = ImportFieldTarget::Host;
    }

    // 尝试将全列均为合法端口号的列自动映射为 Port
    for (col, slot) in mapping.iter_mut().enumerate().take(max_columns) {
        if *slot != ImportFieldTarget::Ignore {
            continue;
        }
        let all_ports = rows.iter().all(|r| {
            r.get(col)
                .map(|c| c.text.as_str())
                .filter(|t| !t.is_empty())
                .is_some_and(|t| t.parse::<u16>().is_ok_and(|p| p > 0))
        });
        if all_ports {
            *slot = ImportFieldTarget::Port;
            break;
        }
    }

    mapping
}

// ============================================================================
// 2. RFC-4180 CSV 导入器
// ============================================================================

/// 根据表头名称自动推断目标字段（支持中英文常见别名，未识别列自动映射为自定义列）。
pub fn map_csv_header_to_target(header: &str) -> ImportFieldTarget {
    let trimmed = header.trim().trim_start_matches('\u{FEFF}');
    if trimmed.is_empty() {
        return ImportFieldTarget::Ignore;
    }
    let normalized = trimmed.to_ascii_lowercase().replace([' ', '-'], "_");
    match normalized.as_str() {
        "name" | "display_name" | "title" | "alias" | "名称" | "别名" | "显示名称" | "显示名" => {
            ImportFieldTarget::Name
        }
        "host" | "hostname" | "address" | "ip" | "ip_address" | "server" | "computer"
        | "full_address" | "计算机" | "主机" | "主机地址" | "地址" | "服务器" | "ip地址" => {
            ImportFieldTarget::Host
        }
        "port" | "rdp_port" | "端口" | "端口号" => ImportFieldTarget::Port,
        "domain" | "workgroup" | "域" | "域名" => ImportFieldTarget::Domain,
        "username" | "user" | "login" | "account" | "用户名" | "账号" | "账户" => {
            ImportFieldTarget::Username
        }
        "password" | "pass" | "pwd" | "secret" | "密码" => ImportFieldTarget::Password,
        "group" | "group_name" | "folder" | "category" | "分组" | "目录" | "组" => {
            ImportFieldTarget::Group
        }
        "notes" | "note" | "remark" | "remarks" | "comment" | "comments" | "description"
        | "备注" | "说明" => ImportFieldTarget::Notes,
        "tags" | "tag" | "labels" | "标签" => ImportFieldTarget::Tags,
        "resolution" | "screen_size" | "分辨率" => ImportFieldTarget::Resolution,
        _ => ImportFieldTarget::CustomField(trimmed.to_string()),
    }
}

/// 从 RFC-4180 CSV 字节流自动映射表头并批量导入主机（支持 UTF-8 BOM）。
pub fn import_from_csv(
    csv_bytes: &[u8],
    existing_hosts: &[HostEntry],
    policy: DuplicatePolicy,
    default_port: u16,
) -> VaultResult<ImportOutcome> {
    let cleaned_bytes = csv_bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(csv_bytes);
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .trim(csv::Trim::All)
        .from_reader(cleaned_bytes);

    let headers = reader
        .headers()
        .map_err(|e| VaultError::Csv(e.to_string()))?
        .clone();
    if headers.is_empty() {
        return Err(VaultError::EmptyImportData);
    }

    let mut seen_targets = HashSet::new();
    let mut mapping = Vec::with_capacity(headers.len());
    for h in headers.iter() {
        let mut target = map_csv_header_to_target(h);
        if target != ImportFieldTarget::Ignore && !seen_targets.insert(target.clone()) {
            // 若 CSV 含重复别名的列（如同时有 host 与 ip），后续列降级为自定义列避免直接失败
            let fallback = ImportFieldTarget::CustomField(h.trim().to_string());
            if seen_targets.insert(fallback.clone()) {
                target = fallback;
            } else {
                target = ImportFieldTarget::Ignore;
            }
        }
        mapping.push(target);
    }

    import_from_csv_with_mapping(
        cleaned_bytes,
        &mapping,
        existing_hosts,
        policy,
        default_port,
    )
}

/// 使用显式指定的列映射表从 RFC-4180 CSV 字节流批量导入主机。
pub fn import_from_csv_with_mapping(
    csv_bytes: &[u8],
    column_mapping: &[ImportFieldTarget],
    existing_hosts: &[HostEntry],
    policy: DuplicatePolicy,
    default_port: u16,
) -> VaultResult<ImportOutcome> {
    validate_column_mapping(column_mapping)?;

    let cleaned_bytes = csv_bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(csv_bytes);
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .trim(csv::Trim::All)
        .from_reader(cleaned_bytes);

    let mut drafts = Vec::new();
    let mut filtered_rows = 0usize;
    let mut warnings = Vec::new();
    let now = current_unix_secs();

    for (idx, record_res) in reader.records().enumerate() {
        let row_num = idx + 2; // 第 1 行为表头
        let record = record_res.map_err(|e| VaultError::Csv(e.to_string()))?;
        if record.iter().all(|field| field.trim().is_empty()) {
            continue;
        }
        let cells: Vec<&str> = record.iter().collect();
        match build_draft_from_cells(&cells, column_mapping, row_num, default_port, now, true) {
            Ok((draft, mut row_warnings)) => {
                warnings.append(&mut row_warnings);
                drafts.push(draft);
            }
            Err(reason) => {
                filtered_rows += 1;
                warnings.push(format!("CSV 第 {row_num} 行跳过: {reason}"));
            }
        }
    }

    finalize_import_outcome(drafts, filtered_rows, warnings, existing_hosts, policy)
}

// ============================================================================
// 3. 微软标准 `.rdp` 文件导入器（支持 UTF-8 与 Windows UTF-16LE/BE BOM）
// ============================================================================

/// 从字节流解析微软 `.rdp` 文件（自动识别 UTF-8 / UTF-16LE / UTF-16BE BOM）。
pub fn import_from_rdp_bytes(
    bytes: &[u8],
    fallback_name: Option<&str>,
) -> VaultResult<ImportedHostDraft> {
    let text = decode_rdp_text(bytes)?;
    import_from_rdp_file(&text, fallback_name)
}

/// 解析微软标准 `.rdp` 文本内容并生成主机草稿（自动映射分辨率、全屏、色深、剪贴板、音频等参数）。
pub fn import_from_rdp_file(
    content: &str,
    fallback_name: Option<&str>,
) -> VaultResult<ImportedHostDraft> {
    let mut full_address: Option<String> = None;
    let mut server_port: Option<u16> = None;
    let mut username = String::new();
    let mut domain: Option<String> = None;
    let mut rdp_override = RdpOptionsOverride::default();

    for raw_line in content.lines() {
        let line = raw_line.trim().trim_start_matches('\u{FEFF}');
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((key_raw, rest)) = line.split_once(':') else {
            continue;
        };
        let Some((val_type, value_raw)) = rest.split_once(':') else {
            continue;
        };
        let key = key_raw.trim().to_ascii_lowercase();
        let val_type = val_type.trim().to_ascii_lowercase();
        let value = value_raw.trim();

        match (key.as_str(), val_type.as_str()) {
            ("full address", "s") => {
                if !value.is_empty() {
                    full_address = Some(value.to_string());
                }
            }
            ("server port", "i") => {
                if let Some(p) = parse_rdp_int(value).and_then(|v| u16::try_from(v).ok())
                    && p > 0
                {
                    server_port = Some(p);
                }
            }
            ("username", "s") => {
                username = value.to_string();
            }
            ("domain", "s") => {
                if !value.is_empty() {
                    domain = Some(value.to_string());
                }
            }
            ("desktopwidth", "i") => {
                if let Some(w) = parse_rdp_int(value).and_then(|v| u16::try_from(v).ok()) {
                    rdp_override.width = Some(w);
                }
            }
            ("desktopheight", "i") => {
                if let Some(h) = parse_rdp_int(value).and_then(|v| u16::try_from(v).ok()) {
                    rdp_override.height = Some(h);
                }
            }
            ("screen mode id", "i") => {
                if let Some(mode) = parse_rdp_int(value) {
                    rdp_override.fullscreen = Some(mode == 2);
                }
            }
            ("session bpp", "i") => {
                if let Some(bits) = parse_rdp_int(value).and_then(|v| u8::try_from(v).ok())
                    && let Some(depth) = ColorDepth::from_bits(bits)
                {
                    rdp_override.color_depth = Some(depth);
                }
            }
            ("redirectclipboard", "i") => {
                if let Some(flag) = parse_rdp_int(value) {
                    rdp_override.redirect_clipboard = Some(flag != 0);
                }
            }
            ("audiomode", "i") => {
                if let Some(mode) = parse_rdp_int(value) {
                    rdp_override.audio_mode = Some(match mode {
                        0 => AudioRedirectionMode::PlayOnThisComputer,
                        1 => AudioRedirectionMode::PlayOnRemoteComputer,
                        _ => AudioRedirectionMode::DoNotPlay,
                    });
                }
            }
            ("audiocapturemode", "i") => {
                if let Some(flag) = parse_rdp_int(value) {
                    rdp_override.redirect_microphone = Some(flag != 0);
                }
            }
            ("smart sizing", "i") => {
                if let Some(flag) = parse_rdp_int(value) {
                    rdp_override.smart_sizing = Some(flag != 0);
                }
            }
            ("autoreconnection enabled", "i") => {
                if let Some(flag) = parse_rdp_int(value) {
                    rdp_override.auto_reconnect = Some(flag != 0);
                }
            }
            ("bitmapcachepersistenable", "i") => {
                if let Some(flag) = parse_rdp_int(value) {
                    rdp_override.persistent_bitmap_caching = Some(flag != 0);
                }
            }
            ("keyboardhook", "i") => {
                if let Some(hook) = parse_rdp_int(value) {
                    rdp_override.keyboard_hook_mode = Some(match hook {
                        0 => KeyboardHookMode::OnLocalComputer,
                        1 => KeyboardHookMode::OnRemoteComputer,
                        _ => KeyboardHookMode::OnlyWhenFullScreen,
                    });
                }
            }
            ("desktopscalefactor", "i") => {
                if let Some(scale) = parse_rdp_int(value).and_then(|v| u16::try_from(v).ok()) {
                    rdp_override.desktop_scale_factor = Some(RdpOptions::clamp_dpi_scale(scale));
                }
            }
            ("dynamic resolution", "i") => {
                if let Some(flag) = parse_rdp_int(value) {
                    rdp_override.dynamic_resolution = Some(flag != 0);
                }
            }
            ("enablecredsspsupport", "i") => {
                if let Some(flag) = parse_rdp_int(value) {
                    rdp_override.enable_nla = Some(flag != 0);
                }
            }
            ("connection type", "i") => {
                if let Some(kind) = parse_rdp_int(value) {
                    rdp_override.network_speed = Some(match kind {
                        1 => NetworkSpeedProfile::Modem56k,
                        2 => NetworkSpeedProfile::BroadbandLow,
                        3 => NetworkSpeedProfile::Satellite,
                        4 => NetworkSpeedProfile::BroadbandHigh,
                        5 => NetworkSpeedProfile::Wan,
                        6 => NetworkSpeedProfile::Lan,
                        _ => NetworkSpeedProfile::AutoDetect,
                    });
                }
            }
            _ => {}
        }
    }

    rdp_override.display_mode = match (rdp_override.dynamic_resolution, rdp_override.smart_sizing) {
        (Some(true), _) => Some(RdpDisplayMode::DynamicResolution),
        (Some(false), Some(false)) | (None, Some(false)) => Some(RdpDisplayMode::FixedZoom),
        (Some(false), Some(true)) | (Some(false), None) => Some(RdpDisplayMode::FitAspect),
        _ => None,
    };

    let raw_addr = full_address.ok_or_else(|| {
        VaultError::InvalidFormat(".rdp 文件缺少 full address:s: 字段".to_string())
    })?;
    let default_port = server_port.unwrap_or(DEFAULT_RDP_PORT);
    let parsed = parse_host_port(&raw_addr, default_port)?;

    // 若未显式提供 `domain:s:`，尝试从 `DOMAIN\username` 拆分域
    if domain.is_none()
        && let Some((dom, usr)) = username.split_once('\\')
        && !dom.trim().is_empty()
        && !usr.trim().is_empty()
    {
        domain = Some(dom.trim().to_string());
        username = usr.trim().to_string();
    }

    let name = fallback_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| parsed.host.clone());
    let now = current_unix_secs();

    Ok(ImportedHostDraft {
        host: HostEntry {
            id: Uuid::new_v4(),
            name,
            host: parsed.host,
            port: parsed.port,
            domain,
            username,
            credential_source: CredentialSource::AskOnConnect,
            security_tier: SecurityTier::FastSession,
            group_id: None,
            mark: None,
            tags: Vec::new(),
            notes: String::new(),
            custom_fields: BTreeMap::new(),
            proxy_override: ProxyBinding::Inherit,
            rdp_override,
            pinned_cert_sha256: None,
            sort_order: 0,
            favorite: false,
            last_connected_at: None,
            created_at: now,
            updated_at: now,
        },
        password: None,
        group_name: None,
        source_row: 1,
    })
}

/// 批量导入多个 `.rdp` 文件（每项为 `(文件名或建议名称, 原始字节内容)`），自动执行重复检测与去重策略。
pub fn import_from_rdp_files(
    files: &[(String, Vec<u8>)],
    existing_hosts: &[HostEntry],
    policy: DuplicatePolicy,
) -> VaultResult<ImportOutcome> {
    if files.is_empty() {
        return Err(VaultError::EmptyImportData);
    }

    let mut drafts = Vec::with_capacity(files.len());
    let mut filtered_rows = 0usize;
    let mut warnings = Vec::new();

    for (idx, (file_name, bytes)) in files.iter().enumerate() {
        let fallback_name = file_name
            .strip_suffix(".rdp")
            .or_else(|| file_name.strip_suffix(".RDP"))
            .unwrap_or(file_name);
        match import_from_rdp_bytes(bytes, Some(fallback_name)) {
            Ok(mut draft) => {
                draft.source_row = idx + 1;
                drafts.push(draft);
            }
            Err(err) => {
                filtered_rows += 1;
                warnings.push(format!(".rdp 文件 '{file_name}' 解析失败: {err}"));
            }
        }
    }

    finalize_import_outcome(drafts, filtered_rows, warnings, existing_hosts, policy)
}

// ============================================================================
// 内部通用构造与去重辅助
// ============================================================================

fn validate_column_mapping(mapping: &[ImportFieldTarget]) -> VaultResult<()> {
    let mut seen = HashSet::new();
    let mut has_host = false;

    for target in mapping {
        if matches!(target, ImportFieldTarget::Ignore) {
            continue;
        }
        if matches!(target, ImportFieldTarget::Host) {
            has_host = true;
        }
        if !seen.insert(target.clone()) {
            return Err(VaultError::DuplicateColumnMapping(format!("{target:?}")));
        }
    }

    if !has_host {
        return Err(VaultError::MissingRequiredColumn(
            "计算机 (Host)".to_string(),
        ));
    }
    Ok(())
}

fn build_draft_from_cells(
    cells: &[&str],
    mapping: &[ImportFieldTarget],
    source_row: usize,
    default_port: u16,
    now: i64,
    skip_csv_redacted_placeholders: bool,
) -> Result<(ImportedHostDraft, Vec<String>), String> {
    let mut raw_host: Option<&str> = None;
    let mut raw_port: Option<&str> = None;
    let mut name = String::new();
    let mut domain: Option<String> = None;
    let mut username = String::new();
    let mut password: Option<SensitiveString> = None;
    let mut group_name: Option<String> = None;
    let mut notes = String::new();
    let mut tags = Vec::new();
    let mut rdp_override = RdpOptionsOverride::default();
    let mut custom_fields = BTreeMap::new();
    let mut warnings = Vec::new();

    for (col_idx, target) in mapping.iter().enumerate() {
        let cell = cells.get(col_idx).copied().unwrap_or("").trim();
        if cell.is_empty() {
            continue;
        }
        match target {
            ImportFieldTarget::Ignore => {}
            ImportFieldTarget::Name => name = cell.to_string(),
            ImportFieldTarget::Host => raw_host = Some(cell),
            ImportFieldTarget::Port => raw_port = Some(cell),
            ImportFieldTarget::Domain => domain = Some(cell.to_string()),
            ImportFieldTarget::Username => username = cell.to_string(),
            ImportFieldTarget::Password => {
                if skip_csv_redacted_placeholders
                    && (cell == CSV_REDACTED_PASSWORD_PLACEHOLDER || cell == "[手机Vault]")
                {
                    warnings.push(format!("第 {source_row} 行跳过脱敏密码占位符"));
                } else {
                    password = Some(SensitiveString::from(cell));
                }
            }
            ImportFieldTarget::Group => group_name = Some(cell.to_string()),
            ImportFieldTarget::Notes => notes = cell.to_string(),
            ImportFieldTarget::Tags => {
                for tag in cell.split([';', ',', '，']) {
                    let t = tag.trim();
                    if !t.is_empty() && !tags.iter().any(|x| x == t) {
                        tags.push(t.to_string());
                    }
                }
            }
            ImportFieldTarget::Resolution => match parse_resolution(cell) {
                Ok(res) => {
                    rdp_override.width = Some(res.width);
                    rdp_override.height = Some(res.height);
                }
                Err(_) => warnings.push(format!("第 {source_row} 行分辨率格式无效，已忽略")),
            },
            ImportFieldTarget::CustomField(key) => {
                if !key.trim().is_empty() {
                    custom_fields.insert(key.clone(), cell.to_string());
                }
            }
        }
    }

    let host_str = raw_host.ok_or_else(|| "缺少有效主机地址".to_string())?;
    let parsed = parse_host_port(host_str, default_port).map_err(|e| e.to_string())?;
    let port = if let Some(port_str) = raw_port {
        match port_str.parse::<u16>() {
            Ok(p) if p > 0 => {
                if parsed.port_explicit {
                    parsed.port
                } else {
                    p
                }
            }
            _ => {
                warnings.push(format!(
                    "第 {source_row} 行端口无效，已回退至 {}",
                    parsed.port
                ));
                parsed.port
            }
        }
    } else {
        parsed.port
    };

    if domain.is_none()
        && let Some((dom, usr)) = username.split_once('\\')
        && !dom.trim().is_empty()
        && !usr.trim().is_empty()
    {
        domain = Some(dom.trim().to_string());
        username = usr.trim().to_string();
    }

    if name.is_empty() {
        name = parsed.host.clone();
    }

    let draft = ImportedHostDraft {
        host: HostEntry {
            id: Uuid::new_v4(),
            name,
            host: parsed.host,
            port,
            domain,
            username,
            credential_source: CredentialSource::AskOnConnect,
            security_tier: SecurityTier::FastSession,
            group_id: None,
            mark: None,
            tags,
            notes,
            custom_fields,
            proxy_override: ProxyBinding::Inherit,
            rdp_override,
            pinned_cert_sha256: None,
            sort_order: 0,
            favorite: false,
            last_connected_at: None,
            created_at: now,
            updated_at: now,
        },
        password,
        group_name,
        source_row,
    };

    Ok((draft, warnings))
}

fn finalize_import_outcome(
    all_drafts: Vec<ImportedHostDraft>,
    filtered_rows: usize,
    warnings: Vec<String>,
    existing_hosts: &[HostEntry],
    policy: DuplicatePolicy,
) -> VaultResult<ImportOutcome> {
    if all_drafts.is_empty() {
        return Err(VaultError::EmptyImportData);
    }

    let existing_keys: HashSet<(String, u16)> = existing_hosts
        .iter()
        .map(|h| (h.host.to_ascii_lowercase(), h.port))
        .collect();
    let mut seen_in_batch: HashSet<(String, u16)> = HashSet::new();

    let mut deduped = Vec::with_capacity(all_drafts.len());
    let mut duplicates = DuplicateSummary::default();

    for draft in &all_drafts {
        let key = (draft.host.host.to_ascii_lowercase(), draft.host.port);
        if existing_keys.contains(&key) {
            duplicates.existing_duplicates += 1;
            duplicates
                .duplicate_keys
                .push(format!("{}:{}", draft.host.host, draft.host.port));
        } else if !seen_in_batch.insert(key) {
            duplicates.in_batch_duplicates += 1;
            duplicates
                .duplicate_keys
                .push(format!("{}:{}", draft.host.host, draft.host.port));
        } else {
            deduped.push(draft.clone());
        }
    }

    let all_parsed_count = all_drafts.len();
    let drafts = match policy {
        DuplicatePolicy::AutoDeduplicate => deduped,
        DuplicatePolicy::ImportAll => all_drafts,
    };

    Ok(ImportOutcome {
        drafts,
        all_parsed_count,
        filtered_rows,
        duplicates,
        warnings,
    })
}

fn decode_rdp_text(bytes: &[u8]) -> VaultResult<String> {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        if rest.len() % 2 != 0 {
            return Err(VaultError::InvalidFormat(
                "UTF-16LE .rdp 文件字节长度无效".to_string(),
            ));
        }
        let words: Vec<u16> = rest
            .chunks_exact(2)
            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
            .collect();
        return String::from_utf16(&words)
            .map_err(|_| VaultError::InvalidFormat("UTF-16LE .rdp 文件解码失败".to_string()));
    }

    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        if rest.len() % 2 != 0 {
            return Err(VaultError::InvalidFormat(
                "UTF-16BE .rdp 文件字节长度无效".to_string(),
            ));
        }
        let words: Vec<u16> = rest
            .chunks_exact(2)
            .map(|chunk| u16::from_be_bytes([chunk[0], chunk[1]]))
            .collect();
        return String::from_utf16(&words)
            .map_err(|_| VaultError::InvalidFormat("UTF-16BE .rdp 文件解码失败".to_string()));
    }

    let utf8_bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8(utf8_bytes.to_vec())
        .map_err(|_| VaultError::InvalidFormat("UTF-8 .rdp 文件解码失败".to_string()))
}

fn parse_rdp_int(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if let Some(hex_str) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        i64::from_str_radix(hex_str, 16).ok()
    } else {
        trimmed.parse::<i64>().ok()
    }
}
