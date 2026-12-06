//! Windows 原生纯 `extern "system"` Win32 FFI 层（零额外依赖 crate）：
//! - 单实例进程互斥锁（`CreateMutexW`）与二次启动唤醒既有窗口；
//! - Win11 22H2+（Build >= 22621）`DwmSetWindowAttribute` 实时热切换 `Acrylic` / `Mica` / `Solid`；
//! - `DWMWA_USE_IMMERSIVE_DARK_MODE` 暗黑标题栏边框同步；
//! - `GetLastInputInfo` 系统键鼠空闲时长检测驱动自动锁屏；
//! - 窗口隐藏/恢复/最大化切换与多显示器定位；
//! - 从可执行文件内嵌资源（ID=1）为 GPUI 主窗与拆出窗挂载高清多分辨率品牌图标。

use std::ffi::c_void;
use std::mem::size_of;
use std::ptr::{null, null_mut};

use owncore_skin::WindowMaterial;

use super::{DwmSupportInfo, MAIN_WINDOW_TITLE};

const ERROR_ALREADY_EXISTS: u32 = 183;
const SW_HIDE: i32 = 0;
const SW_MAXIMIZE: i32 = 3;
const SW_SHOW: i32 = 5;
const SW_RESTORE: i32 = 9;
const HWND_TOPMOST: isize = -1;
const HWND_NOTOPMOST: isize = -2;
const SWP_NOSIZE: u32 = 0x0001;
const SWP_NOMOVE: u32 = 0x0002;
const SWP_NOACTIVATE: u32 = 0x0010;

const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
const DWMWA_SYSTEMBACKDROP_TYPE: u32 = 38;
const DWMSBT_NONE: i32 = 1;
const DWMSBT_MAINWINDOW: i32 = 2; // Mica
const DWMSBT_TRANSIENTWINDOW: i32 = 3; // Acrylic

const APP_ICON_RESOURCE_ID: usize = 1;
const IMAGE_ICON: u32 = 1;
const LR_DEFAULTSIZE: u32 = 0x0040;
const LR_SHARED: u32 = 0x8000;
const SM_CXICON: i32 = 11;
const SM_CYICON: i32 = 12;
const SM_CXSMICON: i32 = 49;
const SM_CYSMICON: i32 = 50;
const WM_SETICON: u32 = 0x0080;
const ICON_SMALL: usize = 0;
const ICON_BIG: usize = 1;
const GCLP_HICON: i32 = -14;
const GCLP_HICONSM: i32 = -34;

#[repr(C)]
struct Margins {
    cx_left_width: i32,
    cx_right_width: i32,
    cy_top_height: i32,
    cy_bottom_height: i32,
}

#[repr(C)]
struct LastInputInfo {
    cb_size: u32,
    dw_time: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateMutexW(
        lp_mutex_attributes: *mut c_void,
        b_initial_owner: i32,
        lp_name: *const u16,
    ) -> isize;
    fn GetLastError() -> u32;
    fn CloseHandle(h_object: isize) -> i32;
    fn GetCurrentProcessId() -> u32;
    fn GetTickCount() -> u32;
    fn GetModuleHandleW(lp_module_name: *const u16) -> isize;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn FindWindowW(lp_class_name: *const u16, lp_window_name: *const u16) -> isize;
    fn ShowWindowAsync(hwnd: isize, n_cmd_show: i32) -> i32;
    fn SetWindowPos(
        hwnd: isize,
        hwnd_insert_after: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        u_flags: u32,
    ) -> i32;
    fn SetForegroundWindow(hwnd: isize) -> i32;
    fn IsZoomed(hwnd: isize) -> i32;
    fn GetLastInputInfo(plii: *mut LastInputInfo) -> i32;
    fn EnumWindows(
        lp_enum_func: unsafe extern "system" fn(isize, isize) -> i32,
        l_param: isize,
    ) -> i32;
    fn GetWindowThreadProcessId(hwnd: isize, lpdw_process_id: *mut u32) -> u32;
    fn GetWindowTextW(hwnd: isize, lp_string: *mut u16, n_max_count: i32) -> i32;
    fn GetSystemMetrics(n_index: i32) -> i32;
    fn LoadImageW(
        h_inst: isize,
        name: *const u16,
        img_type: u32,
        cx: i32,
        cy: i32,
        fu_load: u32,
    ) -> isize;
    fn SendMessageW(hwnd: isize, msg: u32, w_param: usize, l_param: isize) -> isize;
    #[cfg(target_pointer_width = "64")]
    fn SetClassLongPtrW(hwnd: isize, n_index: i32, dw_new_long: isize) -> isize;
    #[cfg(target_pointer_width = "32")]
    fn SetClassLongW(hwnd: isize, n_index: i32, dw_new_long: i32) -> u32;
}

#[link(name = "dwmapi")]
unsafe extern "system" {
    fn DwmSetWindowAttribute(
        hwnd: isize,
        dw_attribute: u32,
        pv_attribute: *const c_void,
        cb_attribute: u32,
    ) -> i32;
    fn DwmExtendFrameIntoClientArea(hwnd: isize, p_mar_inset: *const Margins) -> i32;
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn RtlGetNtVersionNumbers(major: *mut u32, minor: *mut u32, build: *mut u32);
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 尝试创建命名单实例互斥锁；若已存在则唤醒既有窗口并返回 `None`。
pub fn acquire_single_instance_mutex(mutex_name: &str) -> Option<isize> {
    let wide = to_wide_null(mutex_name);
    // SAFETY: `wide` 为合法 NUL 结尾 UTF-16 字符串，指针在调用期间有效。
    let handle = unsafe { CreateMutexW(null_mut(), 1, wide.as_ptr()) };
    if handle == 0 {
        // 极端权限受限场景下不阻断应用启动
        return Some(0);
    }
    // SAFETY: 立即读取同线程 `CreateMutexW` 的系统错误码。
    let err = unsafe { GetLastError() };
    if err == ERROR_ALREADY_EXISTS {
        wake_existing_window_by_title(MAIN_WINDOW_TITLE);
        close_handle(handle);
        return None;
    }
    Some(handle)
}

/// 关闭 Win32 内核句柄。
pub fn close_handle(handle: isize) {
    if handle != 0 {
        // SAFETY: 仅关闭由 `CreateMutexW` 返回的有效非零句柄。
        unsafe {
            let _ = CloseHandle(handle);
        }
    }
}

/// 通过窗口标题查找并唤醒既有实例的主窗口。
pub fn wake_existing_window_by_title(title: &str) {
    let wide = to_wide_null(title);
    // SAFETY: `wide` 为有效 NUL 结尾 UTF-16 字符串。
    let hwnd = unsafe { FindWindowW(null(), wide.as_ptr()) };
    if hwnd != 0 {
        restore_and_focus_window(hwnd);
    }
}

/// 查询真实 Windows 版本构建号（绕过 Manifest 兼容性谎报），判定 Win11 22H2+ DWM 支持。
#[must_use]
pub fn query_dwm_support() -> DwmSupportInfo {
    let mut major = 0u32;
    let mut minor = 0u32;
    let mut build_raw = 0u32;
    // SAFETY: 三个输出指针均指向有效的栈上 `u32` 变量。
    unsafe {
        RtlGetNtVersionNumbers(&mut major, &mut minor, &mut build_raw);
    }
    // `RtlGetNtVersionNumbers` 高 16 位可能带内部标志位，取低 16 位为真实 Build 号。
    let build = build_raw & 0xFFFF;
    DwmSupportInfo {
        os_build: build,
        supports_backdrop_material: major > 10 || (major == 10 && build >= 22621),
        supports_dark_border: major > 10 || (major == 10 && build >= 19041),
    }
}

/// 实时将 DWM 窗体材质与暗黑边框写入指定 HWND（Win10 优雅降级为 Solid）。
pub fn apply_dwm_material(
    hwnd: isize,
    material: WindowMaterial,
    is_dark: bool,
    support: &DwmSupportInfo,
) {
    if hwnd == 0 {
        return;
    }

    if support.supports_dark_border {
        let dark_val: i32 = i32::from(is_dark);
        // SAFETY: `dark_val` 为有效的 4 字节 BOOL 值，符合 `DWMWA_USE_IMMERSIVE_DARK_MODE` 要求。
        unsafe {
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                (&dark_val as *const i32).cast::<c_void>(),
                size_of::<i32>() as u32,
            );
        }
    }

    if !support.supports_backdrop_material {
        return;
    }

    let (backdrop_type, margins) = match material {
        WindowMaterial::Glass => (
            DWMSBT_TRANSIENTWINDOW,
            Margins {
                cx_left_width: -1,
                cx_right_width: -1,
                cy_top_height: -1,
                cy_bottom_height: -1,
            },
        ),
        WindowMaterial::Mica => (
            DWMSBT_MAINWINDOW,
            Margins {
                cx_left_width: -1,
                cx_right_width: -1,
                cy_top_height: -1,
                cy_bottom_height: -1,
            },
        ),
        WindowMaterial::Solid => (
            DWMSBT_NONE,
            Margins {
                cx_left_width: 0,
                cx_right_width: 0,
                cy_top_height: 0,
                cy_bottom_height: 0,
            },
        ),
    };

    // SAFETY: `margins` 与 `backdrop_type` 均为栈上有效 POD 结构体与 4 字节整型。
    unsafe {
        let _ = DwmExtendFrameIntoClientArea(hwnd, &margins);
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_SYSTEMBACKDROP_TYPE,
            (&backdrop_type as *const i32).cast::<c_void>(),
            size_of::<i32>() as u32,
        );
    }
}

/// 查询自上次全局键鼠输入以来经过的空闲秒数（驱动空闲自动锁屏）。
#[must_use]
pub fn idle_duration_secs() -> u64 {
    let mut info = LastInputInfo {
        cb_size: size_of::<LastInputInfo>() as u32,
        dw_time: 0,
    };
    // SAFETY: `info.cb_size` 严格等于 `size_of::<LastInputInfo>()`。
    let ok = unsafe { GetLastInputInfo(&mut info) };
    if ok == 0 {
        return 0;
    }
    // SAFETY: `GetTickCount` 无副作用且返回同为 32 位毫秒计数器，使用 `wrapping_sub` 免疫 49.7 天回绕。
    let now = unsafe { GetTickCount() };
    let elapsed_ms = now.wrapping_sub(info.dw_time);
    u64::from(elapsed_ms / 1000)
}

/// 查找属于当前进程且标题匹配的顶层窗口句柄。
#[must_use]
pub fn find_current_process_window(expected_title: &str) -> Option<isize> {
    struct SearchCtx<'a> {
        pid: u32,
        expected: &'a str,
        exact_match: isize,
        fallback_match: isize,
    }

    unsafe extern "system" fn enum_proc(hwnd: isize, l_param: isize) -> i32 {
        // SAFETY: `l_param` 指向 `find_current_process_window` 栈帧中的有效 `SearchCtx`。
        let ctx = unsafe { &mut *(l_param as *mut SearchCtx<'_>) };
        let mut win_pid = 0u32;
        // SAFETY: `win_pid` 为有效栈指针。
        unsafe {
            let _ = GetWindowThreadProcessId(hwnd, &mut win_pid);
        }
        if win_pid != ctx.pid {
            return 1;
        }

        let mut buf = [0u16; 256];
        // SAFETY: `buf` 长度与 `n_max_count` 一致。
        let len = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
        if len > 0 {
            let title = String::from_utf16_lossy(&buf[..len as usize]);
            if title == ctx.expected {
                ctx.exact_match = hwnd;
                return 0;
            }
            if ctx.fallback_match == 0 && title.starts_with(ctx.expected) {
                ctx.fallback_match = hwnd;
            }
        }
        1
    }

    // SAFETY: `GetCurrentProcessId` 始终安全。
    let pid = unsafe { GetCurrentProcessId() };
    let mut ctx = SearchCtx {
        pid,
        expected: expected_title,
        exact_match: 0,
        fallback_match: 0,
    };
    // SAFETY: `ctx` 在 `EnumWindows` 同步返回前始终有效。
    unsafe {
        let _ = EnumWindows(enum_proc, (&mut ctx as *mut SearchCtx<'_>) as isize);
    }
    if ctx.exact_match != 0 {
        Some(ctx.exact_match)
    } else if ctx.fallback_match != 0 {
        Some(ctx.fallback_match)
    } else {
        None
    }
}

/// 根据当前窗口是否已最大化，计算切换目标对应的 Win32 `SW_*` 指令。
#[must_use]
const fn next_maximize_show_cmd(is_zoomed: bool) -> i32 {
    if is_zoomed { SW_RESTORE } else { SW_MAXIMIZE }
}

/// 隐藏指定窗口（最小化到托盘，异步投递避免 GPUI 回调中同步重入 `WndProc`）。
pub fn hide_window(hwnd: isize) {
    if hwnd != 0 {
        // SAFETY: Win32 `ShowWindowAsync` 异步投递窗口状态切换，对无效 HWND 安全返回 0。
        unsafe {
            let _ = ShowWindowAsync(hwnd, SW_HIDE);
        }
    }
}

/// 恢复并激活置前指定窗口（异步投递避免 GPUI 事件回调同步重入 `WM_SIZE`）。
pub fn restore_and_focus_window(hwnd: isize) {
    if hwnd != 0 {
        // SAFETY: 标准 Win32 异步窗口恢复与置前激活调用。
        unsafe {
            let _ = ShowWindowAsync(hwnd, SW_SHOW);
            let _ = ShowWindowAsync(hwnd, SW_RESTORE);
            let _ = SetForegroundWindow(hwnd);
        }
    }
}

/// 切换最大化 / 还原状态（异步投递，杜绝从 GPUI 回调同步重入 `WM_SIZE` 引发借用冲突）。
pub fn toggle_maximize_window(hwnd: isize) {
    if hwnd != 0 {
        // SAFETY: 标准 Win32 状态查询与异步切换调用。
        unsafe {
            let zoomed = IsZoomed(hwnd) != 0;
            let _ = ShowWindowAsync(hwnd, next_maximize_show_cmd(zoomed));
        }
    }
}

/// 设置指定顶层窗口的置顶状态（`SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE`，不改变尺寸位置且不抢焦点）。
pub fn set_window_topmost(hwnd: isize, topmost: bool) {
    if hwnd == 0 {
        return;
    }
    let insert_after = if topmost {
        HWND_TOPMOST
    } else {
        HWND_NOTOPMOST
    };
    // SAFETY: `SetWindowPos` 对非零 HWND 设置 Z 序标志，不改变位置与尺寸且不激活窗口。
    unsafe {
        let _ = SetWindowPos(
            hwnd,
            insert_after,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
        );
    }
}

/// 按当前进程内窗口标题查找并设置置顶状态（用于置顶迷你总控条窗口）。
pub fn set_window_topmost_by_title(title: &str, topmost: bool) -> bool {
    if let Some(hwnd) = find_current_process_window(title) {
        set_window_topmost(hwnd, topmost);
        true
    } else {
        false
    }
}

fn set_window_class_icon(hwnd: isize, index: i32, hicon: isize) {
    if hwnd == 0 || hicon == 0 {
        return;
    }
    #[cfg(target_pointer_width = "64")]
    // SAFETY: `hwnd` 与 `hicon` 均已非零检查，`GCLP_HICON`/`GCLP_HICONSM` 为合法窗口类槽位。
    unsafe {
        let _ = SetClassLongPtrW(hwnd, index, hicon);
    }
    #[cfg(target_pointer_width = "32")]
    // SAFETY: 同上，32 位目标使用 `SetClassLongW`。
    unsafe {
        let _ = SetClassLongW(hwnd, index, hicon as i32);
    }
}

/// 从当前可执行文件内嵌资源（`MAKEINTRESOURCEW(1)`）加载高清大/小品牌图标并挂载至指定 HWND 与窗口类。
///
/// 使用 `LR_SHARED` 复用系统缓存句柄，多次调用不会泄漏 GDI 资源；同时覆写 `WM_SETICON`
/// 与 `GCLP_HICON`/`GCLP_HICONSM`，保证主窗口与后续拆出窗在任务栏、标题栏及 Alt+Tab 均显示统一图标。
pub fn apply_window_icon(hwnd: isize) -> bool {
    if hwnd == 0 {
        return false;
    }

    // SAFETY: `GetModuleHandleW(null())` 返回当前进程可执行模块句柄。
    let hinst = unsafe { GetModuleHandleW(null()) };
    if hinst == 0 {
        return false;
    }

    let res_id = APP_ICON_RESOURCE_ID as *const u16;
    // SAFETY: `GetSystemMetrics` 只读查询当前 DPI 推荐图标尺寸，无副作用。
    let (big_w, big_h, small_w, small_h) = unsafe {
        (
            GetSystemMetrics(SM_CXICON).max(32),
            GetSystemMetrics(SM_CYICON).max(32),
            GetSystemMetrics(SM_CXSMICON).max(16),
            GetSystemMetrics(SM_CYSMICON).max(16),
        )
    };

    // SAFETY: `res_id` 为 Win32 `MAKEINTRESOURCEW(1)` 整数资源标识，`LR_SHARED` 避免重复分配。
    let mut hicon_big = unsafe { LoadImageW(hinst, res_id, IMAGE_ICON, big_w, big_h, LR_SHARED) };
    if hicon_big == 0 {
        // SAFETY: 回退至系统默认尺寸加载。
        hicon_big =
            unsafe { LoadImageW(hinst, res_id, IMAGE_ICON, 0, 0, LR_DEFAULTSIZE | LR_SHARED) };
    }

    // SAFETY: 同步加载小图标规格（任务栏小图标与标题栏左上角）。
    let mut hicon_small =
        unsafe { LoadImageW(hinst, res_id, IMAGE_ICON, small_w, small_h, LR_SHARED) };
    if hicon_small == 0 {
        hicon_small = hicon_big;
    }

    if hicon_big == 0 && hicon_small == 0 {
        return false;
    }

    if hicon_big != 0 {
        // SAFETY: 标准 `WM_SETICON` 设置大图标。
        unsafe {
            let _ = SendMessageW(hwnd, WM_SETICON, ICON_BIG, hicon_big);
        }
        set_window_class_icon(hwnd, GCLP_HICON, hicon_big);
    }
    if hicon_small != 0 {
        // SAFETY: 标准 `WM_SETICON` 设置小图标。
        unsafe {
            let _ = SendMessageW(hwnd, WM_SETICON, ICON_SMALL, hicon_small);
        }
        set_window_class_icon(hwnd, GCLP_HICONSM, hicon_small);
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn show_window_constants_and_maximize_toggle_mapping_are_correct() {
        assert_eq!(SW_HIDE, 0);
        assert_eq!(SW_MAXIMIZE, 3);
        assert_eq!(SW_SHOW, 5);
        assert_eq!(SW_RESTORE, 9);
        assert_eq!(next_maximize_show_cmd(false), SW_MAXIMIZE);
        assert_eq!(next_maximize_show_cmd(true), SW_RESTORE);
    }

    #[test]
    fn async_window_state_helpers_ignore_null_hwnd_safely() {
        hide_window(0);
        restore_and_focus_window(0);
        toggle_maximize_window(0);
        set_window_topmost(0, true);
        set_window_topmost(0, false);
        assert!(!apply_window_icon(0));
    }

    #[test]
    fn windows_platform_layer_never_calls_synchronous_show_window() {
        let src = include_str!("windows.rs");
        let prod: String = src
            .split("#[cfg(test)]")
            .next()
            .unwrap_or(src)
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(prod.contains("fn ShowWindowAsync("));
        assert!(
            !prod.contains("ShowWindow("),
            "platform/windows.rs must use ShowWindowAsync instead of synchronous ShowWindow"
        );
    }
}
