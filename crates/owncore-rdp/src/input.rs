//! 协议/窗口层输入映射辅助：PS/2 Set 1 扫描码、归一化坐标转换、Win32 键鼠消息打包与 `Ctrl+Alt+Pause` 紧急熔断检测。

use owncore_protocol::{RdpInputEvent, RdpKeyCombo};

/// 常见 PS/2 Set 1 物理扫描码常量。
pub mod scancode {
    pub const ESC: u8 = 0x01;
    pub const TAB: u8 = 0x0F;
    pub const KEY_E: u8 = 0x12;
    pub const KEY_R: u8 = 0x13;
    pub const RETURN: u8 = 0x1C;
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
    pub const HOME: u8 = 0x47; // extended = true
    pub const END: u8 = 0x4F; // extended = true
    pub const DELETE: u8 = 0x53; // extended = true
    pub const L_WIN: u8 = 0x5B; // extended = true
    pub const R_WIN: u8 = 0x5C; // extended = true
}

/// 全部 8 个修饰键 `(scancode, extended)` 列表，用于紧急熔断或窗口失焦时彻底防卡键。
pub const ALL_MODIFIER_SCANCODES: [(u8, bool); 8] = [
    (scancode::L_CTRL, false),
    (scancode::R_CTRL, true),
    (scancode::L_SHIFT, false),
    (scancode::R_SHIFT, false),
    (scancode::L_ALT, false),
    (scancode::R_ALT, true),
    (scancode::L_WIN, true),
    (scancode::R_WIN, true),
];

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

/// 将系统组合键展开为有序 `(scancode, extended)` 按键元组（下发时依次按下、逆序释放）。
#[must_use]
pub const fn key_combo_scancodes(combo: RdpKeyCombo) -> &'static [(u8, bool)] {
    match combo {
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
    }
}

/// 打包 Win32 `WM_KEYDOWN` / `WM_KEYUP` / `WM_SYSKEYDOWN` / `WM_SYSKEYUP` 的 `lParam` 位域。
///
/// - bits `0..=15`：重复计数 `1`；
/// - bits `16..=23`：PS/2 Set 1 扫描码；
/// - bit `24`：扩展键标志；
/// - bit `30` / `31`：释放时置位（先前状态 + 转换状态）。
#[must_use]
pub const fn pack_key_lparam(scancode: u8, extended: bool, pressed: bool) -> isize {
    let mut raw: u32 = 1u32 | ((scancode as u32) << 16);
    if extended {
        raw |= 1u32 << 24;
    }
    if !pressed {
        raw |= (1u32 << 30) | (1u32 << 31);
    }
    raw as i32 as isize
}

/// 从 Win32 键盘消息 `lParam` 解包 `(scancode, extended)`。
#[must_use]
pub const fn unpack_key_lparam(l_param: isize) -> (u8, bool) {
    let bits = l_param as usize;
    let code = ((bits >> 16) & 0xFF) as u8;
    let extended = ((bits >> 24) & 1) != 0;
    (code, extended)
}

/// 打包 Win32 鼠标消息的 `(x, y)` `lParam`（低 16 位为有符号 `x`，高 16 位为有符号 `y`）。
#[must_use]
pub const fn pack_point_lparam(x: i32, y: i32) -> isize {
    let lx = (x as i16 as u16) as usize;
    let ly = (y as i16 as u16) as usize;
    (lx | (ly << 16)) as isize
}

/// 从 Win32 鼠标消息 `lParam` 解包有符号 `(x, y)` 客户区坐标。
#[must_use]
pub const fn unpack_point_lparam(l_param: isize) -> (i32, i32) {
    let bits = l_param as usize;
    let x = (bits & 0xFFFF) as u16 as i16 as i32;
    let y = ((bits >> 16) & 0xFFFF) as u16 as i16 as i32;
    (x, y)
}

/// 将 PS/2 Set 1 扫描码映射为 Win32 虚拟键码（`VK_*`）。
#[must_use]
pub fn scancode_to_vk(code: u8, extended: bool) -> u32 {
    // 先处理特殊与扩展控制键，保证在任何键盘布局下行为一致
    match (code, extended) {
        (scancode::ESC, false) => return 0x1B,         // VK_ESCAPE
        (scancode::TAB, false) => return 0x09,         // VK_TAB
        (scancode::RETURN, _) => return 0x0D,          // VK_RETURN
        (scancode::L_CTRL, false) => return 0xA2,      // VK_LCONTROL
        (scancode::R_CTRL, true) => return 0xA3,       // VK_RCONTROL
        (scancode::L_SHIFT, false) => return 0xA0,     // VK_LSHIFT
        (scancode::R_SHIFT, false) => return 0xA1,     // VK_RSHIFT
        (scancode::L_ALT, false) => return 0xA4,       // VK_LMENU
        (scancode::R_ALT, true) => return 0xA5,        // VK_RMENU
        (scancode::L_WIN, true) => return 0x5B,        // VK_LWIN
        (scancode::R_WIN, true) => return 0x5C,        // VK_RWIN
        (scancode::DELETE, true) => return 0x2E,       // VK_DELETE
        (scancode::HOME, true) => return 0x24,         // VK_HOME
        (scancode::END, true) => return 0x23,          // VK_END
        (scancode::PRINT_SCREEN, true) => return 0x2C, // VK_SNAPSHOT
        (scancode::PAUSE, false) => return 0x13,       // VK_PAUSE
        (scancode::CTRL_BREAK, true) => return 0x03,   // VK_CANCEL
        (scancode::F4, false) => return 0x73,          // VK_F4
        (0x48, true) => return 0x26,                   // VK_UP
        (0x50, true) => return 0x28,                   // VK_DOWN
        (0x4B, true) => return 0x25,                   // VK_LEFT
        (0x4D, true) => return 0x27,                   // VK_RIGHT
        (0x49, true) => return 0x21,                   // VK_PRIOR (PageUp)
        (0x51, true) => return 0x22,                   // VK_NEXT (PageDown)
        (0x52, true) => return 0x2D,                   // VK_INSERT
        _ => {}
    }

    #[cfg(windows)]
    {
        #[link(name = "user32")]
        unsafe extern "system" {
            fn MapVirtualKeyW(u_code: u32, u_map_type: u32) -> u32;
        }
        const MAPVK_VSC_TO_VK: u32 = 1;
        const MAPVK_VSC_TO_VK_EX: u32 = 3;

        let combined = if extended {
            0xE000u32 | u32::from(code)
        } else {
            u32::from(code)
        };
        // SAFETY: `MapVirtualKeyW` 为纯只读键盘布局查表 API。
        let vk = unsafe { MapVirtualKeyW(combined, MAPVK_VSC_TO_VK_EX) };
        if vk != 0 {
            return vk;
        }
        // SAFETY: 回退至基础映射表。
        let fallback = unsafe { MapVirtualKeyW(u32::from(code), MAPVK_VSC_TO_VK) };
        if fallback != 0 {
            return fallback;
        }
    }

    // 非 Windows 或特殊键兜底 US-QWERTY 映射
    match code {
        0x02..=0x0A => u32::from(b'1' + (code - 0x02)),
        0x0B => u32::from(b'0'),
        0x10 => u32::from(b'Q'),
        0x11 => u32::from(b'W'),
        0x12 => u32::from(b'E'),
        0x13 => u32::from(b'R'),
        0x14 => u32::from(b'T'),
        0x15 => u32::from(b'Y'),
        0x16 => u32::from(b'U'),
        0x17 => u32::from(b'I'),
        0x18 => u32::from(b'O'),
        0x19 => u32::from(b'P'),
        0x1E => u32::from(b'A'),
        0x1F => u32::from(b'S'),
        0x20 => u32::from(b'D'),
        0x21 => u32::from(b'F'),
        0x22 => u32::from(b'G'),
        0x23 => u32::from(b'H'),
        0x24 => u32::from(b'J'),
        0x25 => u32::from(b'K'),
        0x26 => u32::from(b'L'),
        0x2C => u32::from(b'Z'),
        0x2D => u32::from(b'X'),
        0x2E => u32::from(b'C'),
        0x2F => u32::from(b'V'),
        0x30 => u32::from(b'B'),
        0x31 => u32::from(b'N'),
        0x32 => u32::from(b'M'),
        0x39 => 0x20, // VK_SPACE
        0x0E => 0x08, // VK_BACK
        _ => 0,
    }
}

/// 检测 Win32 键盘消息虚键码是否命中 `Ctrl+Alt+Pause`（含 `VK_PAUSE=0x13` 与 `VK_CANCEL=0x03`）。
#[must_use]
pub const fn is_vk_emergency_stop(vk: u32, ctrl_held: bool, alt_held: bool) -> bool {
    ctrl_held && alt_held && (vk == 0x13 || vk == 0x03)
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
