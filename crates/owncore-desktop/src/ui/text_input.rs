//! 轻量 GPUI 原生文本输入组件（支持 Windows 中文 IME、密码掩码、Drop 原地清零与只读态）。
//!
//! 严格遵循零重型组件库红线：纯 `gpui` 原生实现，支持 `EntityInputHandler`（IME 组合输入）、
//! 复制/粘贴、光标移动、占位提示（含多选批量编辑 `"（多个值）"`）以及敏感口令退出即 `Zeroize`。

use std::ops::Range;

use gpui::{
    App, Bounds, ClipboardItem, Context, ElementInputHandler, EntityInputHandler, EventEmitter,
    FocusHandle, Focusable, KeyDownEvent, MouseButton, MouseDownEvent, Pixels, Point, Render,
    SharedString, UTF16Selection, Window, canvas, div, prelude::*, px,
};
use owncore_crypto::SecretString;
use owncore_skin::ResolvedTheme;
use zeroize::{Zeroize, Zeroizing};

use crate::ui::primitives::FontFallbacksExt;

/// 清洗外部注入文本，统一过滤控制字符（防止 Windows `WM_CHAR` 混入 `\x08`/`\x1b`/`\x01` 等字符）。
///
/// - 单行模式：丢弃全部 `c.is_control()`；
/// - 多行模式：将 `\r\n` 与独立 `\r` 规范化为 `\n`，并丢弃除 `\n` 外的全部 `c.is_control()`。
#[must_use]
pub(crate) fn sanitize_input_text(text: &str, multiline: bool) -> String {
    if !multiline {
        return text.chars().filter(|c| !c.is_control()).collect();
    }
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push('\n');
            }
            '\n' => out.push('\n'),
            _ if !c.is_control() => out.push(c),
            _ => {}
        }
    }
    out
}

/// 判断本次 `replace_text_in_range` 是否应作为纯控制字符噪声（如 `Esc`/`Tab`/`Ctrl+*` 触发的 `WM_CHAR`）直接忽略。
///
/// 当原始 `raw` 非空但清洗后为空，且未指定替换范围也无活跃 IME 组合串时返回 `true`，
/// 避免误清全选状态或触发无效 `Changed` 事件；IME 取消组合（`raw.is_empty()` 且 `has_marked`）则返回 `false`。
#[inline]
#[must_use]
const fn should_ignore_control_only_replace(
    raw: &str,
    cleaned: &str,
    has_range: bool,
    has_marked: bool,
) -> bool {
    !raw.is_empty() && cleaned.is_empty() && !has_range && !has_marked
}

/// 将指定字节偏移安全向下钳位至 `value` 的合法 UTF-8 字符边界。
#[inline]
#[must_use]
fn clamp_to_char_boundary(value: &str, byte_offset: usize) -> usize {
    let mut pos = byte_offset.min(value.len());
    while pos > 0 && !value.is_char_boundary(pos) {
        pos -= 1;
    }
    pos
}

/// 按光标字节位置将展示文本拆分为 `(before, after)` 两段。
///
/// - 先将 `cursor_byte` 安全钳位至合法 UTF-8 字符边界，避免多字节中文切分越界；
/// - 非掩码态返回光标前后的原文切片拷贝；
/// - 掩码态（`masked == true`）按光标前后的 Unicode 字符数分别生成等长 `'*'` 串，严禁向 UI 暴露明文。
#[must_use]
pub(crate) fn split_text_at_cursor(
    value: &str,
    cursor_byte: usize,
    masked: bool,
) -> (String, String) {
    let cursor = clamp_to_char_boundary(value, cursor_byte);
    let before = &value[..cursor];
    let after = &value[cursor..];
    if masked {
        (
            "*".repeat(before.chars().count()),
            "*".repeat(after.chars().count()),
        )
    } else {
        (before.to_string(), after.to_string())
    }
}

/// 文本输入框向父视图发出的轻量事件。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TextInputEvent {
    Changed(String),
    Submitted(String),
    TabNext,
    TabPrev,
}

/// 根据 Shift 修饰键状态返回对应的焦点切换事件（`Shift+Tab` -> `TabPrev`，`Tab` -> `TabNext`）。
#[inline]
#[must_use]
pub(crate) const fn tab_event_for_modifiers(shift: bool) -> TextInputEvent {
    if shift {
        TextInputEvent::TabPrev
    } else {
        TextInputEvent::TabNext
    }
}

/// 轻量 GPUI 原生文本输入框实体。
pub struct TextInput {
    focus_handle: FocusHandle,
    value: String,
    placeholder: SharedString,
    masked: bool,
    readonly: bool,
    multiline: bool,
    monospace: bool,
    cursor_byte: usize,
    marked_range: Option<Range<usize>>,
    select_all: bool,
}

impl Drop for TextInput {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

impl EventEmitter<TextInputEvent> for TextInput {}

impl Focusable for TextInput {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl TextInput {
    /// 创建单行文本输入框。
    pub fn new(placeholder: impl Into<SharedString>, cx: &mut Context<Self>) -> Self {
        Self {
            focus_handle: cx.focus_handle(),
            value: String::new(),
            placeholder: placeholder.into(),
            masked: false,
            readonly: false,
            multiline: false,
            monospace: false,
            cursor_byte: 0,
            marked_range: None,
            select_all: false,
        }
    }

    #[must_use]
    pub fn with_value(mut self, initial: impl Into<String>) -> Self {
        let s = initial.into();
        self.cursor_byte = s.len();
        self.value = s;
        self
    }

    #[must_use]
    pub const fn masked(mut self, masked: bool) -> Self {
        self.masked = masked;
        self
    }

    #[must_use]
    pub const fn multiline(mut self, multiline: bool) -> Self {
        self.multiline = multiline;
        self
    }

    #[must_use]
    pub const fn monospace(mut self, monospace: bool) -> Self {
        self.monospace = monospace;
        self
    }

    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }

    /// 将当前敏感输入内容安全读取为 `Zeroizing<String>`（Drop 自动清零）。
    #[must_use]
    pub fn value_zeroizing(&self) -> Zeroizing<String> {
        Zeroizing::new(self.value.clone())
    }

    /// 安全取出当前密码为 `SecretString` 并原地清零输入框内部缓冲，避免残留明文副本。
    pub fn take_secret(&mut self, cx: &mut Context<Self>) -> SecretString {
        let taken = std::mem::take(&mut self.value);
        self.cursor_byte = 0;
        self.marked_range = None;
        self.select_all = false;
        cx.emit(TextInputEvent::Changed(String::new()));
        cx.notify();
        SecretString::new(taken)
    }

    fn emit_changed(&self, cx: &mut Context<Self>) {
        // 掩码框严禁在每次击键事件中克隆明文密码到堆上，统一发送空串并由调用方按需读取
        if self.masked {
            cx.emit(TextInputEvent::Changed(String::new()));
        } else {
            cx.emit(TextInputEvent::Changed(self.value.clone()));
        }
    }

    fn emit_submitted(&self, cx: &mut Context<Self>) {
        if self.masked {
            cx.emit(TextInputEvent::Submitted(String::new()));
        } else {
            cx.emit(TextInputEvent::Submitted(self.value.clone()));
        }
    }

    /// 安全更新输入框文本（若为敏感掩码框，先原地清零旧值）。
    pub fn set_value(&mut self, next: impl Into<String>, cx: &mut Context<Self>) {
        if self.masked {
            self.value.zeroize();
        }
        self.value = next.into();
        self.cursor_byte = self.value.len();
        self.marked_range = None;
        self.select_all = false;
        cx.notify();
    }

    /// 立即清零并重置输入内容。
    pub fn clear(&mut self, cx: &mut Context<Self>) {
        self.value.zeroize();
        self.value.clear();
        self.cursor_byte = 0;
        self.marked_range = None;
        self.select_all = false;
        cx.emit(TextInputEvent::Changed(String::new()));
        cx.notify();
    }

    pub fn set_placeholder(
        &mut self,
        placeholder: impl Into<SharedString>,
        cx: &mut Context<Self>,
    ) {
        self.placeholder = placeholder.into();
        cx.notify();
    }

    pub fn set_readonly(&mut self, readonly: bool, cx: &mut Context<Self>) {
        self.readonly = readonly;
        cx.notify();
    }

    #[must_use]
    pub const fn is_readonly(&self) -> bool {
        self.readonly
    }

    fn clamp_cursor(&mut self) {
        self.cursor_byte = clamp_to_char_boundary(&self.value, self.cursor_byte);
    }

    fn prev_char_boundary(&self, pos: usize) -> usize {
        if pos == 0 {
            return 0;
        }
        let mut p = pos.saturating_sub(1).min(self.value.len());
        while p > 0 && !self.value.is_char_boundary(p) {
            p -= 1;
        }
        p
    }

    fn next_char_boundary(&self, pos: usize) -> usize {
        if pos >= self.value.len() {
            return self.value.len();
        }
        let mut p = (pos + 1).min(self.value.len());
        while p < self.value.len() && !self.value.is_char_boundary(p) {
            p += 1;
        }
        p
    }

    fn insert_text(&mut self, raw: &str, cx: &mut Context<Self>) {
        if self.readonly {
            return;
        }
        let cleaned = sanitize_input_text(raw, self.multiline);
        if cleaned.is_empty() {
            return;
        }
        if self.select_all {
            if self.masked {
                self.value.zeroize();
            }
            self.value.clear();
            self.cursor_byte = 0;
            self.select_all = false;
        }
        self.marked_range = None;
        self.clamp_cursor();
        self.value.insert_str(self.cursor_byte, &cleaned);
        self.cursor_byte += cleaned.len();
        self.emit_changed(cx);
        cx.notify();
    }

    fn handle_key_down(
        &mut self,
        event: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let key = event.keystroke.key.as_str();
        let mods = event.keystroke.modifiers;
        let ctrl = mods.control || mods.platform;

        if ctrl && !mods.alt {
            match key {
                "a" | "A" => {
                    self.select_all = !self.value.is_empty();
                    self.cursor_byte = self.value.len();
                    cx.notify();
                    cx.stop_propagation();
                    return;
                }
                "c" | "C" => {
                    if !self.masked && !self.value.is_empty() {
                        cx.write_to_clipboard(ClipboardItem::new_string(self.value.clone()));
                    }
                    cx.stop_propagation();
                    return;
                }
                "x" | "X" => {
                    if !self.masked && !self.readonly && !self.value.is_empty() {
                        cx.write_to_clipboard(ClipboardItem::new_string(self.value.clone()));
                        self.clear(cx);
                    }
                    cx.stop_propagation();
                    return;
                }
                "v" | "V" => {
                    if !self.readonly
                        && let Some(item) = cx.read_from_clipboard()
                        && let Some(text) = item.text()
                    {
                        self.insert_text(&text, cx);
                    }
                    cx.stop_propagation();
                    return;
                }
                "enter" => {
                    self.emit_submitted(cx);
                    cx.stop_propagation();
                    return;
                }
                // 未消费的组合快捷键（如 Ctrl+K / Ctrl+F / Ctrl+Shift+L）保持冒泡，不调用 stop_propagation
                _ => return,
            }
        }

        if ctrl {
            // Ctrl+Alt+*（如 Ctrl+Alt+Pause 全局群控急停或 AltGr 字符输入）保持冒泡
            return;
        }

        match key {
            "backspace" => {
                cx.stop_propagation();
                if self.readonly {
                    return;
                }
                if self.select_all {
                    self.clear(cx);
                    return;
                }
                self.clamp_cursor();
                if self.cursor_byte > 0 {
                    let prev = self.prev_char_boundary(self.cursor_byte);
                    self.value.replace_range(prev..self.cursor_byte, "");
                    self.cursor_byte = prev;
                    self.emit_changed(cx);
                    cx.notify();
                }
            }
            "delete" => {
                cx.stop_propagation();
                if self.readonly {
                    return;
                }
                if self.select_all {
                    self.clear(cx);
                    return;
                }
                self.clamp_cursor();
                if self.cursor_byte < self.value.len() {
                    let next = self.next_char_boundary(self.cursor_byte);
                    self.value.replace_range(self.cursor_byte..next, "");
                    self.emit_changed(cx);
                    cx.notify();
                }
            }
            "left" => {
                self.select_all = false;
                self.cursor_byte = self.prev_char_boundary(self.cursor_byte);
                cx.notify();
                cx.stop_propagation();
            }
            "right" => {
                self.select_all = false;
                self.cursor_byte = self.next_char_boundary(self.cursor_byte);
                cx.notify();
                cx.stop_propagation();
            }
            "home" => {
                self.select_all = false;
                self.cursor_byte = 0;
                cx.notify();
                cx.stop_propagation();
            }
            "end" => {
                self.select_all = false;
                self.cursor_byte = self.value.len();
                cx.notify();
                cx.stop_propagation();
            }
            "tab" => {
                if !mods.alt {
                    cx.emit(tab_event_for_modifiers(mods.shift));
                    cx.stop_propagation();
                }
            }
            "enter" => {
                if self.multiline {
                    self.insert_text("\n", cx);
                } else {
                    self.emit_submitted(cx);
                }
                cx.stop_propagation();
            }
            // 普通可打印字符、空格与未消费键（如 Escape）不调用 stop_propagation：
            // - 普通字符由 GPUI Windows 后端 translate_message -> WM_CHAR 单通道写入 EntityInputHandler；
            // - Escape 等全局动作继续冒泡至根容器处理。
            _ => {}
        }
    }

    fn utf16_to_utf8_offset(&self, utf16_offset: usize) -> usize {
        let mut units = 0usize;
        for (byte_idx, ch) in self.value.char_indices() {
            if units >= utf16_offset {
                return byte_idx;
            }
            units += ch.len_utf16();
        }
        self.value.len()
    }

    fn utf8_to_utf16_offset(&self, byte_offset: usize) -> usize {
        let clamped = clamp_to_char_boundary(&self.value, byte_offset);
        self.value[..clamped].chars().map(char::len_utf16).sum()
    }

    /// 按当前 `cursor_byte` 将待渲染正文拆分为 `(before, after)` 两段（支持 UTF-8 与密码掩码）。
    #[must_use]
    pub(crate) fn split_display_at_cursor(&self) -> (String, String) {
        split_text_at_cursor(&self.value, self.cursor_byte, self.masked)
    }
}

impl EntityInputHandler for TextInput {
    fn text_for_range(
        &mut self,
        range: Range<usize>,
        adjusted_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        // 敏感掩码密码框严禁向外部操作系统 IME/无障碍接口暴露明文内容
        if self.masked {
            return None;
        }
        let start = self.utf16_to_utf8_offset(range.start);
        let end = self.utf16_to_utf8_offset(range.end);
        adjusted_range.replace(self.utf8_to_utf16_offset(start)..self.utf8_to_utf16_offset(end));
        Some(self.value[start..end].to_string())
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        let range = if self.select_all {
            0..self.utf8_to_utf16_offset(self.value.len())
        } else {
            let pos = self.utf8_to_utf16_offset(self.cursor_byte);
            pos..pos
        };
        Some(UTF16Selection {
            range,
            reversed: false,
        })
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Range<usize>> {
        self.marked_range.clone()
    }

    fn unmark_text(&mut self, _window: &mut Window, _cx: &mut Context<Self>) {
        self.marked_range = None;
    }

    fn replace_text_in_range(
        &mut self,
        range: Option<Range<usize>>,
        text: &str,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.readonly {
            return;
        }
        let cleaned = sanitize_input_text(text, self.multiline);
        if should_ignore_control_only_replace(
            text,
            &cleaned,
            range.is_some(),
            self.marked_range.is_some(),
        ) {
            return;
        }
        let replace_range = if let Some(r) = range {
            let s = self.utf16_to_utf8_offset(r.start);
            let e = self.utf16_to_utf8_offset(r.end);
            s..e
        } else if let Some(m) = self.marked_range.take() {
            let s = self.utf16_to_utf8_offset(m.start);
            let e = self.utf16_to_utf8_offset(m.end);
            s..e
        } else if self.select_all {
            self.select_all = false;
            if self.masked {
                self.value.zeroize();
                self.value.clear();
                0..0
            } else {
                0..self.value.len()
            }
        } else {
            self.clamp_cursor();
            self.cursor_byte..self.cursor_byte
        };

        self.value.replace_range(replace_range.clone(), &cleaned);
        self.cursor_byte = replace_range.start + cleaned.len();
        self.marked_range = None;
        self.emit_changed(cx);
        cx.notify();
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range: Option<Range<usize>>,
        new_text: &str,
        _new_selected_range: Option<Range<usize>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.readonly {
            return;
        }
        let cleaned = sanitize_input_text(new_text, self.multiline);
        if should_ignore_control_only_replace(
            new_text,
            &cleaned,
            range.is_some(),
            self.marked_range.is_some(),
        ) {
            return;
        }
        let start_utf16 = if let Some(r) = range.as_ref() {
            r.start
        } else if let Some(m) = self.marked_range.as_ref() {
            m.start
        } else if self.select_all {
            0
        } else {
            self.clamp_cursor();
            self.utf8_to_utf16_offset(self.cursor_byte)
        };
        self.replace_text_in_range(range, new_text, window, cx);
        if !cleaned.is_empty() {
            let len_utf16: usize = cleaned.chars().map(char::len_utf16).sum();
            self.marked_range = Some(start_utf16..start_utf16 + len_utf16);
        }
    }

    fn bounds_for_range(
        &mut self,
        _range_utf16: Range<usize>,
        element_bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        Some(element_bounds)
    }

    fn character_index_for_point(
        &mut self,
        _point: Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        Some(self.utf8_to_utf16_offset(self.cursor_byte))
    }
}

impl Render for TextInput {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.global::<ResolvedTheme>().clone();
        let is_focused = self.focus_handle.is_focused(window);
        let entity = cx.entity().clone();
        let focus = self.focus_handle.clone();

        let border_color = if is_focused && !self.readonly {
            theme.accent.fg
        } else {
            theme.border_hairline
        };

        let bg_color = if self.readonly {
            theme.card_subtle_bg
        } else {
            theme.inset_bg
        };

        let text_color = if self.readonly {
            theme.text_secondary
        } else {
            theme.text_primary
        };

        let show_placeholder = self.value.is_empty();
        let show_caret = is_focused && !self.readonly;
        let (before, after) = self.split_display_at_cursor();

        let (font_family, font_fallbacks) = if self.monospace {
            (
                theme.fonts.mono_family.clone(),
                theme.fonts.mono_font_fallbacks(),
            )
        } else {
            (
                theme.fonts.ui_family.clone(),
                theme.fonts.ui_font_fallbacks(),
            )
        };

        let min_h = if self.multiline { px(84.0) } else { px(32.0) };
        let content_min_h = if self.multiline { px(70.0) } else { px(18.0) };
        let caret_color = theme.accent.fg;
        let make_caret = move || div().w(px(1.5)).h(px(14.0)).bg(caret_color).flex_shrink_0();

        // 内部视口容器：占位提示层绝对定位铺底（不占据光标横向流），正文与光标在上层按 cursor_byte 精确渲染。
        let mut viewport = div()
            .relative()
            .w_full()
            .min_w_0()
            .min_h(content_min_h)
            .flex()
            .when(self.multiline, |el| el.flex_col().items_start())
            .when(!self.multiline, |el| el.items_center().whitespace_nowrap())
            .overflow_hidden();

        if show_placeholder && !self.placeholder.is_empty() {
            let placeholder_layer = if self.multiline {
                div()
                    .absolute()
                    .inset_0()
                    .flex()
                    .items_start()
                    .overflow_hidden()
                    .text_color(theme.text_muted.opacity(0.65))
                    .child(div().w_full().min_w_0().child(self.placeholder.clone()))
            } else {
                div()
                    .absolute()
                    .inset_0()
                    .flex()
                    .items_center()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_color(theme.text_muted.opacity(0.65))
                    .child(
                        div()
                            .flex_shrink_0()
                            .whitespace_nowrap()
                            .child(self.placeholder.clone()),
                    )
            };
            viewport = viewport.child(placeholder_layer);
        }

        if self.select_all && !self.value.is_empty() {
            let mut full_display = before;
            full_display.push_str(&after);

            if self.multiline {
                let mut col = div().w_full().min_w_0().flex().flex_col().items_start();
                let lines: Vec<&str> = full_display.split('\n').collect();
                let last_idx = lines.len().saturating_sub(1);
                for (idx, line) in lines.into_iter().enumerate() {
                    let mut row = div()
                        .w_full()
                        .min_w_0()
                        .min_h(px(18.0))
                        .flex()
                        .items_center();
                    if !line.is_empty() {
                        row = row.child(
                            div()
                                .bg(theme.accent.bg)
                                .rounded(px(3.0))
                                .child(SharedString::from(line.to_string())),
                        );
                    }
                    if idx == last_idx && show_caret {
                        row = row.child(make_caret());
                    }
                    col = col.child(row);
                }
                viewport = viewport.child(col);
            } else {
                let content_row = div()
                    .w_full()
                    .min_w_0()
                    .flex()
                    .items_center()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .child(
                        div()
                            .flex_shrink_0()
                            .bg(theme.accent.bg)
                            .rounded(px(3.0))
                            .whitespace_nowrap()
                            .child(SharedString::from(full_display)),
                    )
                    .when(show_caret, |el| el.child(make_caret()));
                viewport = viewport.child(content_row);
            }
        } else if self.multiline {
            let before_lines: Vec<&str> = before.split('\n').collect();
            let after_lines: Vec<&str> = after.split('\n').collect();
            let cursor_before = before_lines.last().copied().unwrap_or("");
            let cursor_after = after_lines.first().copied().unwrap_or("");

            let mut col = div().w_full().min_w_0().flex().flex_col().items_start();

            for line in &before_lines[..before_lines.len().saturating_sub(1)] {
                let mut line_div = div().w_full().min_w_0().min_h(px(18.0));
                if !line.is_empty() {
                    line_div = line_div.child(SharedString::from((*line).to_string()));
                }
                col = col.child(line_div);
            }

            let mut cursor_row = div()
                .w_full()
                .min_w_0()
                .min_h(px(18.0))
                .flex()
                .items_center()
                .overflow_hidden();
            if !cursor_before.is_empty() {
                cursor_row = cursor_row.child(
                    div()
                        .flex_shrink_0()
                        .whitespace_nowrap()
                        .child(SharedString::from(cursor_before.to_string())),
                );
            }
            if show_caret {
                cursor_row = cursor_row.child(make_caret());
            }
            if !cursor_after.is_empty() {
                cursor_row = cursor_row.child(
                    div()
                        .flex_shrink_0()
                        .whitespace_nowrap()
                        .child(SharedString::from(cursor_after.to_string())),
                );
            }
            col = col.child(cursor_row);

            for line in after_lines.iter().skip(1) {
                let mut line_div = div().w_full().min_w_0().min_h(px(18.0));
                if !line.is_empty() {
                    line_div = line_div.child(SharedString::from((*line).to_string()));
                }
                col = col.child(line_div);
            }

            viewport = viewport.child(col);
        } else {
            let mut content_row = div()
                .w_full()
                .min_w_0()
                .flex()
                .items_center()
                .overflow_hidden()
                .whitespace_nowrap();
            if !before.is_empty() {
                content_row = content_row.child(
                    div()
                        .flex_shrink_0()
                        .whitespace_nowrap()
                        .child(SharedString::from(before)),
                );
            }
            if show_caret {
                content_row = content_row.child(make_caret());
            }
            if !after.is_empty() {
                content_row = content_row.child(
                    div()
                        .flex_shrink_0()
                        .whitespace_nowrap()
                        .child(SharedString::from(after)),
                );
            }
            viewport = viewport.child(content_row);
        }

        div()
            .relative()
            .w_full()
            .min_h(min_h)
            .flex_shrink_0()
            .px(px(10.0))
            .py(px(6.0))
            .rounded(px(theme.control_radius_px))
            .border_1()
            .border_color(border_color)
            .bg(bg_color)
            .font_family(font_family)
            .font_fallbacks(font_fallbacks)
            .text_size(px(12.5))
            .line_height(px(18.0))
            .text_color(text_color)
            .flex()
            .when(self.multiline, |el| el.items_start())
            .when(!self.multiline, |el| el.items_center())
            .overflow_hidden()
            .track_focus(&self.focus_handle)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _ev: &MouseDownEvent, window, cx| {
                    window.focus(&this.focus_handle);
                    this.select_all = false;
                    this.cursor_byte = this.value.len();
                    cx.notify();
                }),
            )
            .on_key_down(cx.listener(Self::handle_key_down))
            .child(viewport)
            // 注册 IME 文本输入处理器
            .child(
                canvas(
                    move |_bounds, _window, _cx| (),
                    move |bounds, (), window, cx| {
                        window.handle_input(
                            &focus,
                            ElementInputHandler::new(bounds, entity.clone()),
                            cx,
                        );
                    },
                )
                .absolute()
                .inset_0(),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_single_line_strips_all_control_characters() {
        assert_eq!(
            sanitize_input_text("abc\x08\x1b\x01\t\r\n\x7fdef", false),
            "abcdef"
        );
        assert_eq!(
            sanitize_input_text("生产服务器-01 10.0.0.8:3389", false),
            "生产服务器-01 10.0.0.8:3389"
        );
        assert_eq!(sanitize_input_text("\x08", false), "");
        assert_eq!(sanitize_input_text("\x1b", false), "");
        assert_eq!(sanitize_input_text("\x01", false), "");
        assert_eq!(sanitize_input_text("\t", false), "");
        assert_eq!(sanitize_input_text("\r\n", false), "");
    }

    #[test]
    fn sanitize_multiline_normalizes_newlines_and_strips_other_controls() {
        assert_eq!(
            sanitize_input_text("row1\r\nrow2\rrow3\nrow4", true),
            "row1\nrow2\nrow3\nrow4"
        );
        assert_eq!(
            sanitize_input_text("a\r\r\nb\x08\x1b\x01\t\x7fc", true),
            "a\n\nbc"
        );
        assert_eq!(sanitize_input_text("\x08\x1b\x01\t", true), "");
        assert_eq!(
            sanitize_input_text("中文行一\r\n中文行二", true),
            "中文行一\n中文行二"
        );
    }

    #[test]
    fn control_only_replace_guard_ignores_wm_char_noise_but_allows_ime_cancel() {
        // Esc / Tab / Backspace 意外触发 WM_CHAR 且无 range / marked_range 时必须忽略
        assert!(should_ignore_control_only_replace("\x1b", "", false, false));
        assert!(should_ignore_control_only_replace("\t", "", false, false));
        assert!(should_ignore_control_only_replace("\x08", "", false, false));
        assert!(should_ignore_control_only_replace("\x01", "", false, false));

        // IME 取消组合：raw 为空且存在 marked_range，不得忽略（必须清空组合串）
        assert!(!should_ignore_control_only_replace("", "", false, true));

        // 正常字符输入与 IME 上屏均不得忽略
        assert!(!should_ignore_control_only_replace("a", "a", false, false));
        assert!(!should_ignore_control_only_replace("你", "你", false, true));

        // 显式指定替换范围时不得忽略
        assert!(!should_ignore_control_only_replace("\x1b", "", true, false));
    }

    #[test]
    fn source_guard_prevents_double_write_and_enforces_stop_propagation() {
        let full_src = include_str!("text_input.rs");
        let prod_src = full_src
            .split("#[cfg(test)]")
            .next()
            .expect("源码应包含测试模块边界");

        let key_down_start = prod_src
            .find("fn handle_key_down(")
            .expect("应存在 handle_key_down");
        let key_down_end = prod_src[key_down_start..]
            .find("fn utf16_to_utf8_offset(")
            .map(|offset| key_down_start + offset)
            .expect("应存在 handle_key_down 结束边界");
        let handle_key_down_src = &prod_src[key_down_start..key_down_end];

        // 严禁在 handle_key_down 中直接消费 key_char（避免与 Windows WM_CHAR 双写）
        assert!(
            !handle_key_down_src.contains("key_char"),
            "handle_key_down 严禁再消费 key_char，普通字符必须唯一经 EntityInputHandler 写入"
        );

        // 确认所有已消费编辑/导航/快捷键分支（含 ctrl+enter 与普通 enter）均调用 cx.stop_propagation()
        for branch_marker in [
            "\"a\" | \"A\" =>",
            "\"c\" | \"C\" =>",
            "\"x\" | \"X\" =>",
            "\"v\" | \"V\" =>",
            "\"backspace\" =>",
            "\"delete\" =>",
            "\"left\" =>",
            "\"right\" =>",
            "\"home\" =>",
            "\"end\" =>",
            "\"tab\" =>",
            "\"enter\" =>",
        ] {
            let matches: Vec<usize> = handle_key_down_src
                .match_indices(branch_marker)
                .map(|(idx, _)| idx)
                .collect();
            assert!(
                !matches.is_empty(),
                "handle_key_down 缺少分支: {branch_marker}"
            );
            for pos in matches {
                let next_window = &handle_key_down_src[pos + branch_marker.len()..];
                let arm_end = [
                    next_window.find("\n            \""),
                    next_window.find("\n                \""),
                    next_window.find("\n            _ =>"),
                    next_window.find("\n                _ =>"),
                    next_window.find("\n            // "),
                    next_window.find("\n                // "),
                ]
                .into_iter()
                .flatten()
                .min()
                .unwrap_or(next_window.len());
                let arm_body = &next_window[..arm_end];
                assert!(
                    arm_body.contains("cx.stop_propagation()"),
                    "分支 {branch_marker} 必须调用 cx.stop_propagation() 防止 WM_CHAR 杂字符或父级误触发"
                );
            }
        }

        // 确认默认兜底分支 `_ => {}` 不调用 stop_propagation（保证全局快捷键冒泡与 WM_CHAR 正常触发）
        let fallback_pos = handle_key_down_src
            .rfind("_ =>")
            .expect("应存在未消费键兜底分支");
        assert!(
            !handle_key_down_src[fallback_pos..].contains("stop_propagation"),
            "未消费按键兜底分支不得调用 stop_propagation"
        );
    }

    #[test]
    fn split_display_at_cursor_handles_empty_ascii_and_bounds() {
        assert_eq!(split_text_at_cursor("", 0, false), ("".into(), "".into()));
        assert_eq!(split_text_at_cursor("", 42, false), ("".into(), "".into()));
        assert_eq!(split_text_at_cursor("", 0, true), ("".into(), "".into()));

        assert_eq!(
            split_text_at_cursor("10.0.0.8", 0, false),
            ("".into(), "10.0.0.8".into())
        );
        assert_eq!(
            split_text_at_cursor("10.0.0.8", 3, false),
            ("10.".into(), "0.0.8".into())
        );
        assert_eq!(
            split_text_at_cursor("10.0.0.8", 8, false),
            ("10.0.0.8".into(), "".into())
        );
        assert_eq!(
            split_text_at_cursor("10.0.0.8", 999, false),
            ("10.0.0.8".into(), "".into())
        );
    }

    #[test]
    fn split_display_at_cursor_clamps_multibyte_utf8_boundaries_safely() {
        // 每个中文字符占 3 字节：'生'(0..3) '产'(3..6) '主'(6..9) '机'(9..12)
        let zh = "生产主机";
        assert_eq!(
            split_text_at_cursor(zh, 0, false),
            ("".into(), "生产主机".into())
        );
        assert_eq!(
            split_text_at_cursor(zh, 1, false),
            ("".into(), "生产主机".into())
        );
        assert_eq!(
            split_text_at_cursor(zh, 2, false),
            ("".into(), "生产主机".into())
        );
        assert_eq!(
            split_text_at_cursor(zh, 3, false),
            ("生".into(), "产主机".into())
        );
        assert_eq!(
            split_text_at_cursor(zh, 4, false),
            ("生".into(), "产主机".into())
        );
        assert_eq!(
            split_text_at_cursor(zh, 5, false),
            ("生".into(), "产主机".into())
        );
        assert_eq!(
            split_text_at_cursor(zh, 6, false),
            ("生产".into(), "主机".into())
        );
        assert_eq!(
            split_text_at_cursor(zh, 12, false),
            ("生产主机".into(), "".into())
        );

        // 中英混排 + 4 字节非 BMP 扩展汉字（\u{20000} 占 4 字节）
        let mixed = "db-\u{20000}库";
        assert_eq!(
            split_text_at_cursor(mixed, 5, false),
            ("db-".into(), "\u{20000}库".into())
        );
        assert_eq!(
            split_text_at_cursor(mixed, 7, false),
            ("db-\u{20000}".into(), "库".into())
        );
    }

    #[test]
    fn split_display_at_cursor_masks_passwords_by_char_count_without_plaintext() {
        let ascii_pwd = "P@ssw0rd!";
        let (before, after) = split_text_at_cursor(ascii_pwd, 4, true);
        assert_eq!(before, "****");
        assert_eq!(after, "*****");
        assert!(before.chars().all(|c| c == '*'));
        assert!(after.chars().all(|c| c == '*'));
        assert!(!before.contains('P') && !after.contains('r'));

        // 中文 + ASCII 混合口令：'密'(0..3) 'a'(3..4) '码'(4..7) '9'(7..8)
        let mixed_pwd = "密a码9";
        let (b0, a0) = split_text_at_cursor(mixed_pwd, 0, true);
        assert_eq!((b0.as_str(), a0.as_str()), ("", "****"));

        // 落在 '码' 内部第 5 字节时应安全钳位至 4（'密','a' 共 2 字符；'码','9' 共 2 字符）
        let (b_mid, a_mid) = split_text_at_cursor(mixed_pwd, 5, true);
        assert_eq!((b_mid.as_str(), a_mid.as_str()), ("**", "**"));
        assert!(b_mid.chars().all(|c| c == '*'));
        assert!(a_mid.chars().all(|c| c == '*'));
        assert!(!b_mid.contains('密') && !b_mid.contains('a'));
        assert!(!a_mid.contains('码') && !a_mid.contains('9'));

        let (b_end, a_end) = split_text_at_cursor(mixed_pwd, mixed_pwd.len(), true);
        assert_eq!((b_end.as_str(), a_end.as_str()), ("****", ""));
    }

    #[test]
    fn source_guard_separates_placeholder_overlay_from_cursor_flow() {
        let full_src = include_str!("text_input.rs");
        let prod_src = full_src
            .split("#[cfg(test)]")
            .next()
            .expect("源码应包含测试模块边界");

        let render_start = prod_src
            .find("impl Render for TextInput")
            .expect("应存在 Render 实现");
        let render_src = &prod_src[render_start..];

        // 必须按 cursor_byte 拆分展示文本，严禁再把 placeholder 塞进同一 display_str 推动光标
        assert!(
            render_src.contains("self.split_display_at_cursor()"),
            "Render 必须调用 split_display_at_cursor 按真实光标位置拆分正文"
        );
        assert!(
            !render_src.contains("display_str"),
            "Render 严禁复用旧的 display_str 将 placeholder 与正文混排在同一光标流中"
        );
        assert!(
            render_src.contains(".absolute()")
                && render_src.contains(".inset_0()")
                && render_src.contains("theme.text_muted.opacity(0.65)"),
            "placeholder 必须渲染为独立的绝对定位底层提示（.absolute().inset_0() + text_muted.opacity(0.65)）"
        );
        assert!(
            render_src.contains("show_placeholder = self.value.is_empty()"),
            "placeholder 仅允许在 self.value.is_empty() 时展示"
        );
        assert!(
            render_src.contains(".whitespace_nowrap()") && render_src.contains(".items_start()"),
            "单行模式必须启用 whitespace_nowrap 防止 32px 内折行，多行模式必须使用 items_start 顶左对齐"
        );
    }

    #[test]
    fn tab_navigation_maps_shift_and_prevents_wm_char_leak() {
        assert_eq!(tab_event_for_modifiers(false), TextInputEvent::TabNext);
        assert_eq!(tab_event_for_modifiers(true), TextInputEvent::TabPrev);
        // Tab 字符若经 WM_CHAR 漏入亦会被控制字符清洗拦截
        assert_eq!(sanitize_input_text("\t", false), "");
        assert!(should_ignore_control_only_replace("\t", "", false, false));
    }
}
