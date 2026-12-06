//! 协议层输入事件到 IronRDP `FastPathInputEvent` PDU 的精确映射与紧急熔断快捷键检测。
//!
//! - 鼠标：移动（绝对像素与归一化比例坐标）、左/中/右/X1/X2 按键、垂直/水平滚轮（自动按 9 位补码范围 `-256..=255` 拆分）；
//! - 键盘：PS/2 Set 1 物理扫描码 + 扩展键标志；
//! - Unicode 文本：按 UTF-16 码元拆解（原生支持简体中文 BMP 字符及非 BMP 代理对），逐码元发出按下+释放 `UnicodeKeyboardEvent`；
//! - 系统组合键：`Ctrl+Alt+Del`、`Win+R`、`Win+L`、`Win+D`、`Win+E`、`Win+X`、`Alt+Tab`、`Alt+F4`、`Ctrl+Shift+Esc`、`PrintScreen`；
//! - 全局紧急熔断检测：精确识别 `Ctrl+Alt+Pause`（含 Pause `0x45` 与 Ctrl+Break 扩展键 `0x46`）。

use ironrdp_pdu::input::fast_path::{FastPathInputEvent, KeyboardFlags};
use ironrdp_pdu::input::mouse::{MousePdu, PointerFlags};
use ironrdp_pdu::input::mouse_x::{MouseXPdu, PointerXFlags};
use owncore_protocol::{MouseButton, RdpInputEvent, RdpKeyCombo};

/// 常见 PS/2 Set 1 物理扫描码常量。
pub mod scancode {
    pub const ESC: u8 = 0x01;
    pub const TAB: u8 = 0x0F;
    pub const KEY_E: u8 = 0x12;
    pub const KEY_R: u8 = 0x13;
    pub const L_CTRL: u8 = 0x1D;
    pub const R_CTRL: u8 = 0x1D; // extended = true
    pub const KEY_D: u8 = 0x20;
    pub const KEY_L: u8 = 0x26;
    pub const L_SHIFT: u8 = 0x2A;
    pub const KEY_X: u8 = 0x2D;
    pub const R_SHIFT: u8 = 0x36;
    pub const PRINT_SCREEN: u8 = 0x37; // extended = true
    pub const L_ALT: u8 = 0x38;
    pub const R_ALT: u8 = 0x38; // extended = true
    pub const F4: u8 = 0x3E;
    pub const PAUSE: u8 = 0x45;
    pub const CTRL_BREAK: u8 = 0x46; // extended = true (Ctrl + Pause 产生 Break 扫描码)
    pub const DELETE: u8 = 0x53; // extended = true
    pub const L_WIN: u8 = 0x5B; // extended = true
    pub const R_WIN: u8 = 0x5C; // extended = true
}

/// 将归一化比例坐标 `(rx, ry)`（自动钳制至 `0.0..=1.0`）映射到目标桌面像素坐标 `(x, y)`。
#[must_use]
pub fn map_ratio_to_pixels(rx: f64, ry: f64, width: u16, height: u16) -> (u16, u16) {
    let max_x = f64::from(width.saturating_sub(1));
    let max_y = f64::from(height.saturating_sub(1));
    let clamped_rx = if rx.is_finite() {
        rx.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let clamped_ry = if ry.is_finite() {
        ry.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let x = (clamped_rx * max_x).round().clamp(0.0, max_x) as u16;
    let y = (clamped_ry * max_y).round().clamp(0.0, max_y) as u16;
    (x, y)
}

/// 将源桌面绝对像素坐标 `(x, y)` 转换为归一化比例坐标 `(rx, ry)`（范围 `0.0..=1.0`）。
#[must_use]
pub fn pixels_to_ratio(x: u16, y: u16, width: u16, height: u16) -> (f64, f64) {
    let max_x = f64::from(width.saturating_sub(1));
    let max_y = f64::from(height.saturating_sub(1));
    let rx = if max_x > 0.0 {
        (f64::from(x) / max_x).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let ry = if max_y > 0.0 {
        (f64::from(y) / max_y).clamp(0.0, 1.0)
    } else {
        0.0
    };
    (rx, ry)
}

/// 将单条协议层 [`RdpInputEvent`] 转换为一条或多条 IronRDP [`FastPathInputEvent`] PDU。
#[must_use]
pub fn to_fast_path_events(
    event: &RdpInputEvent,
    desktop_width: u16,
    desktop_height: u16,
) -> Vec<FastPathInputEvent> {
    match event {
        RdpInputEvent::MouseMove { x, y } => vec![FastPathInputEvent::MouseEvent(MousePdu {
            flags: PointerFlags::MOVE,
            number_of_wheel_rotation_units: 0,
            x_position: *x,
            y_position: *y,
        })],
        RdpInputEvent::MouseMoveRatio { rx, ry } => {
            let (x, y) = map_ratio_to_pixels(*rx, *ry, desktop_width, desktop_height);
            vec![FastPathInputEvent::MouseEvent(MousePdu {
                flags: PointerFlags::MOVE,
                number_of_wheel_rotation_units: 0,
                x_position: x,
                y_position: y,
            })]
        }
        RdpInputEvent::MouseButton {
            button,
            pressed,
            x,
            y,
        } => match button {
            MouseButton::Left | MouseButton::Right | MouseButton::Middle => {
                let mut flags = match button {
                    MouseButton::Left => PointerFlags::LEFT_BUTTON,
                    MouseButton::Right => PointerFlags::RIGHT_BUTTON,
                    MouseButton::Middle => PointerFlags::MIDDLE_BUTTON_OR_WHEEL,
                    MouseButton::X1 | MouseButton::X2 => unreachable!(),
                };
                if *pressed {
                    flags.insert(PointerFlags::DOWN);
                }
                vec![FastPathInputEvent::MouseEvent(MousePdu {
                    flags,
                    number_of_wheel_rotation_units: 0,
                    x_position: *x,
                    y_position: *y,
                })]
            }
            MouseButton::X1 | MouseButton::X2 => {
                let mut flags = match button {
                    MouseButton::X1 => PointerXFlags::BUTTON1,
                    MouseButton::X2 => PointerXFlags::BUTTON2,
                    _ => unreachable!(),
                };
                if *pressed {
                    flags.insert(PointerXFlags::DOWN);
                }
                vec![FastPathInputEvent::MouseEventEx(MouseXPdu {
                    flags,
                    x_position: *x,
                    y_position: *y,
                })]
            }
        },
        RdpInputEvent::MouseWheel {
            horizontal,
            delta,
            x,
            y,
        } => encode_mouse_wheel(*horizontal, *delta, *x, *y),
        RdpInputEvent::KeyScancode {
            scancode,
            extended,
            pressed,
        } => vec![make_scancode_event(*scancode, *extended, *pressed)],
        RdpInputEvent::UnicodeText { text } => encode_unicode_text(text),
        RdpInputEvent::KeyCombo { combo } => encode_key_combo(*combo),
        RdpInputEvent::ReleaseAllModifiers => encode_release_all_modifiers(),
    }
}

/// 批量将多条 [`RdpInputEvent`] 展开为有序 [`FastPathInputEvent`] 序列。
#[must_use]
pub fn batch_to_fast_path_events(
    events: &[RdpInputEvent],
    desktop_width: u16,
    desktop_height: u16,
) -> Vec<FastPathInputEvent> {
    let mut out = Vec::with_capacity(events.len());
    for ev in events {
        out.extend(to_fast_path_events(ev, desktop_width, desktop_height));
    }
    out
}

/// 将任意 UTF-8 字符串按 UTF-16 码元编码为 `UnicodeKeyboardEvent` 按下/释放事件对（完整支持中文与代理对）。
#[must_use]
pub fn encode_unicode_text(text: &str) -> Vec<FastPathInputEvent> {
    let mut out = Vec::with_capacity(text.len() * 2);
    let mut utf16_buf = [0u16; 2];
    for ch in text.chars() {
        for code_unit in ch.encode_utf16(&mut utf16_buf).iter().copied() {
            out.push(FastPathInputEvent::UnicodeKeyboardEvent(
                KeyboardFlags::empty(),
                code_unit,
            ));
            out.push(FastPathInputEvent::UnicodeKeyboardEvent(
                KeyboardFlags::RELEASE,
                code_unit,
            ));
        }
    }
    out
}

/// 将系统组合键展开为「依次按下全部键 -> 逆序释放全部键」的物理扫描码序列。
#[must_use]
pub fn encode_key_combo(combo: RdpKeyCombo) -> Vec<FastPathInputEvent> {
    let keys: &[(u8, bool)] = match combo {
        RdpKeyCombo::CtrlAltDel => &[
            (scancode::L_CTRL, false),
            (scancode::L_ALT, false),
            (scancode::DELETE, true),
        ],
        RdpKeyCombo::WinR => &[(scancode::L_WIN, true), (scancode::KEY_R, false)],
        RdpKeyCombo::WinL => &[(scancode::L_WIN, true), (scancode::KEY_L, false)],
        RdpKeyCombo::WinD => &[(scancode::L_WIN, true), (scancode::KEY_D, false)],
        RdpKeyCombo::WinE => &[(scancode::L_WIN, true), (scancode::KEY_E, false)],
        RdpKeyCombo::WinX => &[(scancode::L_WIN, true), (scancode::KEY_X, false)],
        RdpKeyCombo::AltTab => &[(scancode::L_ALT, false), (scancode::TAB, false)],
        RdpKeyCombo::AltF4 => &[(scancode::L_ALT, false), (scancode::F4, false)],
        RdpKeyCombo::CtrlShiftEsc => &[
            (scancode::L_CTRL, false),
            (scancode::L_SHIFT, false),
            (scancode::ESC, false),
        ],
        RdpKeyCombo::PrintScreen => &[(scancode::PRINT_SCREEN, true)],
    };

    let mut out = Vec::with_capacity(keys.len() * 2);
    for &(code, ext) in keys {
        out.push(make_scancode_event(code, ext, true));
    }
    for &(code, ext) in keys.iter().rev() {
        out.push(make_scancode_event(code, ext, false));
    }
    out
}

/// 生成释放左右 Ctrl / Shift / Alt / Win 全部修饰键的扫描码事件序列。
#[must_use]
pub fn encode_release_all_modifiers() -> Vec<FastPathInputEvent> {
    const MODIFIERS: [(u8, bool); 8] = [
        (scancode::L_CTRL, false),
        (scancode::R_CTRL, true),
        (scancode::L_SHIFT, false),
        (scancode::R_SHIFT, false),
        (scancode::L_ALT, false),
        (scancode::R_ALT, true),
        (scancode::L_WIN, true),
        (scancode::R_WIN, true),
    ];
    MODIFIERS
        .into_iter()
        .map(|(code, ext)| make_scancode_event(code, ext, false))
        .collect()
}

fn make_scancode_event(code: u8, extended: bool, pressed: bool) -> FastPathInputEvent {
    let mut flags = KeyboardFlags::empty();
    if extended {
        flags.insert(KeyboardFlags::EXTENDED);
    }
    if !pressed {
        flags.insert(KeyboardFlags::RELEASE);
    }
    FastPathInputEvent::KeyboardEvent(flags, code)
}

fn encode_mouse_wheel(horizontal: bool, delta: i16, x: u16, y: u16) -> Vec<FastPathInputEvent> {
    if delta == 0 {
        return Vec::new();
    }
    let base_flag = if horizontal {
        PointerFlags::HORIZONTAL_WHEEL
    } else {
        PointerFlags::VERTICAL_WHEEL
    };

    // Per MS-RDPBCGR 2.2.8.1.1.3.1.1.3，滚轮增量线缆格式为 9 位补码 (-256..=255)，超界须拆包发送
    let mut remaining = i32::from(delta);
    let mut events = Vec::new();
    while remaining != 0 {
        let step = remaining.clamp(-256, 255) as i16;
        remaining -= i32::from(step);
        let mut flags = base_flag;
        if step < 0 {
            flags.insert(PointerFlags::WHEEL_NEGATIVE);
        }
        events.push(FastPathInputEvent::MouseEvent(MousePdu {
            flags,
            number_of_wheel_rotation_units: step,
            x_position: x,
            y_position: y,
        }));
    }
    events
}

/// 协议层群控 `Ctrl+Alt+Pause` 全局紧急熔断状态机检测器。
#[derive(Clone, Copy, Debug, Default)]
pub struct EmergencyStopDetector {
    left_ctrl: bool,
    right_ctrl: bool,
    left_alt: bool,
    right_alt: bool,
}

impl EmergencyStopDetector {
    /// 重置全部修饰键跟踪状态（紧急熔断后或窗口失焦时调用）。
    pub fn reset(&mut self) {
        self.left_ctrl = false;
        self.right_ctrl = false;
        self.left_alt = false;
        self.right_alt = false;
    }

    /// 返回当前是否同时按住了任意 Ctrl 与任意 Alt。
    #[must_use]
    pub const fn ctrl_and_alt_held(&self) -> bool {
        (self.left_ctrl || self.right_ctrl) && (self.left_alt || self.right_alt)
    }

    /// 喂入一条协议层输入事件，若触发 `Ctrl+Alt+Pause`（含 Ctrl+Break `0x46` 扩展扫描码）返回 `true`。
    pub fn observe(&mut self, event: &RdpInputEvent) -> bool {
        match event {
            RdpInputEvent::ReleaseAllModifiers => {
                self.reset();
                false
            }
            RdpInputEvent::KeyScancode {
                scancode,
                extended,
                pressed,
            } => {
                match (*scancode, *extended) {
                    (scancode::L_CTRL, false) => {
                        self.left_ctrl = *pressed;
                        false
                    }
                    (scancode::R_CTRL, true) => {
                        self.right_ctrl = *pressed;
                        false
                    }
                    (scancode::L_ALT, false) => {
                        self.left_alt = *pressed;
                        false
                    }
                    (scancode::R_ALT, true) => {
                        self.right_alt = *pressed;
                        false
                    }
                    // Windows 下按 Ctrl+Pause 可能产生 Pause (0x45) 或扩展 Break (0x46)
                    (scancode::PAUSE, false) | (scancode::CTRL_BREAK, true) => {
                        *pressed && self.ctrl_and_alt_held()
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }
}
