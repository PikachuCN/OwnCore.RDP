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

/// 文本输入框向父视图发出的轻量事件。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TextInputEvent {
    Changed(String),
    Submitted(String),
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

    fn clamp_cursor(&mut self) {
        self.cursor_byte = self.cursor_byte.min(self.value.len());
        while self.cursor_byte > 0 && !self.value.is_char_boundary(self.cursor_byte) {
            self.cursor_byte -= 1;
        }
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
        let cleaned: String = if self.multiline {
            raw.replace('\r', "")
        } else {
            raw.replace(['\r', '\n'], "")
        };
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

        if ctrl {
            match key {
                "a" | "A" => {
                    self.select_all = !self.value.is_empty();
                    self.cursor_byte = self.value.len();
                    cx.notify();
                    return;
                }
                "c" | "C" => {
                    if !self.masked && !self.value.is_empty() {
                        cx.write_to_clipboard(ClipboardItem::new_string(self.value.clone()));
                    }
                    return;
                }
                "x" | "X" => {
                    if !self.masked && !self.readonly && !self.value.is_empty() {
                        cx.write_to_clipboard(ClipboardItem::new_string(self.value.clone()));
                        self.clear(cx);
                    }
                    return;
                }
                "v" | "V" => {
                    if !self.readonly
                        && let Some(item) = cx.read_from_clipboard()
                        && let Some(text) = item.text()
                    {
                        self.insert_text(&text, cx);
                    }
                    return;
                }
                _ => return,
            }
        }

        match key {
            "backspace" => {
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
            }
            "right" => {
                self.select_all = false;
                self.cursor_byte = self.next_char_boundary(self.cursor_byte);
                cx.notify();
            }
            "home" => {
                self.select_all = false;
                self.cursor_byte = 0;
                cx.notify();
            }
            "end" => {
                self.select_all = false;
                self.cursor_byte = self.value.len();
                cx.notify();
            }
            "enter" => {
                if self.multiline && !mods.control {
                    self.insert_text("\n", cx);
                } else {
                    self.emit_submitted(cx);
                }
            }
            _ => {
                if let Some(ch) = event.keystroke.key_char.as_deref()
                    && !ch.is_empty()
                    && !ch.chars().all(char::is_control)
                {
                    self.insert_text(ch, cx);
                }
            }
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
        let clamped = byte_offset.min(self.value.len());
        self.value[..clamped].chars().map(char::len_utf16).sum()
    }

    fn display_text(&self) -> String {
        if self.masked {
            "*".repeat(self.value.chars().count())
        } else {
            self.value.clone()
        }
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

        let cleaned = if self.multiline {
            text.replace('\r', "")
        } else {
            text.replace(['\r', '\n'], "")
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
        let start_utf16 = range
            .as_ref()
            .map(|r| r.start)
            .unwrap_or_else(|| self.utf8_to_utf16_offset(self.cursor_byte));
        self.replace_text_in_range(range, new_text, window, cx);
        if !new_text.is_empty() {
            let len_utf16: usize = new_text.chars().map(char::len_utf16).sum();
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

        let display = self.display_text();
        let show_placeholder = display.is_empty();
        let display_str: SharedString = if show_placeholder {
            self.placeholder.clone()
        } else {
            SharedString::from(display)
        };

        let text_color = if show_placeholder {
            theme.text_muted
        } else if self.readonly {
            theme.text_secondary
        } else {
            theme.text_primary
        };

        let font_family = if self.monospace {
            theme.fonts.mono_family.clone()
        } else {
            theme.fonts.ui_family.clone()
        };

        let min_h = if self.multiline { px(84.0) } else { px(32.0) };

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
            .text_size(px(12.5))
            .text_color(text_color)
            .flex()
            .items_center()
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
            .child(
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .gap(px(1.0))
                    .overflow_hidden()
                    .when(self.select_all && !show_placeholder, |el| {
                        el.bg(theme.accent.bg).rounded(px(3.0))
                    })
                    .child(display_str)
                    .when(is_focused && !self.readonly, |el| {
                        el.child(
                            div()
                                .w(px(1.5))
                                .h(px(14.0))
                                .bg(theme.accent.fg)
                                .flex_shrink_0(),
                        )
                    }),
            )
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
