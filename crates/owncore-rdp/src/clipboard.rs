//! 基于 `ironrdp-cliprdr 0.9` 的双向纯文本剪贴板后端实现（`CF_UNICODETEXT` UTF-16LE + NUL）。

use std::sync::Arc;

use ironrdp_cliprdr::backend::{ClipboardMessage, CliprdrBackend};
use ironrdp_cliprdr::pdu::{
    ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags, FileContentsRequest,
    FileContentsResponse, FormatDataRequest, FormatDataResponse, LockDataId,
    OwnedFormatDataResponse,
};
use ironrdp_core::impl_as_any;
use parking_lot::Mutex;
use tokio::sync::mpsc;

/// 双向文本剪贴板共享状态（连接 [`TextCliprdrBackend`] 与会话主循环）。
#[derive(Clone, Debug)]
pub struct TextClipboardState {
    local_text: Arc<Mutex<Option<String>>>,
}

impl Default for TextClipboardState {
    fn default() -> Self {
        Self::new()
    }
}

impl TextClipboardState {
    /// 创建空白剪贴板共享状态。
    #[must_use]
    pub fn new() -> Self {
        Self {
            local_text: Arc::new(Mutex::new(None)),
        }
    }

    /// 更新本机待向远端提供的剪贴板文本。
    pub fn set_local_text(&self, text: String) {
        *self.local_text.lock() = Some(text);
    }

    /// 获取最近一次设置的本机剪贴板文本。
    #[must_use]
    pub fn local_text(&self) -> Option<String> {
        self.local_text.lock().clone()
    }
}

/// 面向纯文本双向同步的 `ironrdp_cliprdr::backend::CliprdrBackend` 实现。
#[derive(Debug)]
pub struct TextCliprdrBackend {
    state: TextClipboardState,
    pending_request_format: Option<ClipboardFormatId>,
    clipboard_tx: mpsc::UnboundedSender<ClipboardMessage>,
    remote_text_tx: mpsc::UnboundedSender<String>,
    temp_dir: String,
}

impl TextCliprdrBackend {
    /// 创建文本剪贴板后端实例。
    ///
    /// - `clipboard_tx`：回传给 RDP 会话事件循环以驱动 `CliprdrClient::initiate_copy/paste/submit_format_data`；
    /// - `remote_text_tx`：解码后的远端 UTF-8 文本推送通道（最终触发 `RdpEvent::ClipboardTextReceived`）。
    #[must_use]
    pub fn new(
        state: TextClipboardState,
        clipboard_tx: mpsc::UnboundedSender<ClipboardMessage>,
        remote_text_tx: mpsc::UnboundedSender<String>,
    ) -> Self {
        Self {
            state,
            pending_request_format: None,
            clipboard_tx,
            remote_text_tx,
            temp_dir: "C:\\Windows\\Temp".to_owned(),
        }
    }

    /// 构造公告 `CF_UNICODETEXT` 的标准格式列表。
    #[must_use]
    pub fn unicode_text_format_list() -> Vec<ClipboardFormat> {
        vec![ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)]
    }
}

impl_as_any!(TextCliprdrBackend);

impl CliprdrBackend for TextCliprdrBackend {
    fn temporary_directory(&self) -> &str {
        &self.temp_dir
    }

    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
    }

    fn on_ready(&mut self) {}

    fn on_request_format_list(&mut self) {
        let formats = if self.state.local_text().is_some() {
            Self::unicode_text_format_list()
        } else {
            Vec::new()
        };
        let _ = self
            .clipboard_tx
            .send(ClipboardMessage::SendInitiateCopy(formats));
    }

    fn on_process_negotiated_capabilities(
        &mut self,
        _capabilities: ClipboardGeneralCapabilityFlags,
    ) {
    }

    fn on_remote_copy(&mut self, available_formats: &[ClipboardFormat]) {
        // 优先请求 CF_UNICODETEXT，无 Unicode 时退回 CF_TEXT
        let chosen = available_formats
            .iter()
            .find(|f| f.id == ClipboardFormatId::CF_UNICODETEXT)
            .or_else(|| {
                available_formats
                    .iter()
                    .find(|f| f.id == ClipboardFormatId::CF_TEXT)
            })
            .map(|f| f.id);

        if let Some(format_id) = chosen {
            self.pending_request_format = Some(format_id);
            let _ = self
                .clipboard_tx
                .send(ClipboardMessage::SendInitiatePaste(format_id));
        }
    }

    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        let response = match (request.format, self.state.local_text()) {
            (ClipboardFormatId::CF_UNICODETEXT, Some(text)) => {
                OwnedFormatDataResponse::new_data(encode_windows_unicode_text(&text))
            }
            (ClipboardFormatId::CF_TEXT, Some(text)) => {
                let mut bytes = normalize_crlf(&text).into_bytes();
                bytes.push(0);
                OwnedFormatDataResponse::new_data(bytes)
            }
            _ => OwnedFormatDataResponse::new_error(),
        };
        let _ = self
            .clipboard_tx
            .send(ClipboardMessage::SendFormatData(response));
    }

    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        let requested_format = self.pending_request_format.take();
        if response.is_error() {
            return;
        }
        let decoded = match requested_format {
            Some(ClipboardFormatId::CF_TEXT) => decode_windows_ansi_text(response.data()),
            _ => decode_windows_unicode_text(response.data()),
        };
        if let Some(text) = decoded {
            let _ = self.remote_text_tx.send(text);
        }
    }

    fn on_file_contents_request(&mut self, request: FileContentsRequest) {
        let _ = self
            .clipboard_tx
            .send(ClipboardMessage::SendFileContentsResponse(
                FileContentsResponse::new_error(request.stream_id),
            ));
    }

    fn on_file_contents_response(&mut self, _response: FileContentsResponse<'_>) {}

    fn on_lock(&mut self, _data_id: LockDataId) {}

    fn on_unlock(&mut self, _data_id: LockDataId) {}
}

/// 将 UTF-8 文本编码为 Windows `CF_UNICODETEXT` 线缆格式（CRLF 换行 + UTF-16LE + 双字节 NUL 终止）。
#[must_use]
pub fn encode_windows_unicode_text(text: &str) -> Vec<u8> {
    let normalized = normalize_crlf(text);
    let mut out = Vec::with_capacity((normalized.len() + 1) * 2);
    for unit in normalized.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// 解码 Windows `CF_UNICODETEXT`（UTF-16LE，截断至首个 NUL 终止符并统一换行为 `\n`）。
#[must_use]
pub fn decode_windows_unicode_text(raw: &[u8]) -> Option<String> {
    if raw.len() < 2 {
        return None;
    }
    let mut units = Vec::with_capacity(raw.len() / 2);
    for pair in raw.chunks_exact(2) {
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    let text = String::from_utf16_lossy(&units);
    Some(text.replace("\r\n", "\n"))
}

fn decode_windows_ansi_text(raw: &[u8]) -> Option<String> {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let text = String::from_utf8_lossy(&raw[..end]).into_owned();
    Some(text.replace("\r\n", "\n"))
}

fn normalize_crlf(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_cr = false;
    for ch in text.chars() {
        if ch == '\n' && !prev_cr {
            out.push('\r');
        }
        out.push(ch);
        prev_cr = ch == '\r';
    }
    out
}
