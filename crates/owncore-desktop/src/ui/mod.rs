//! 桌面端 ClashTest 液态玻璃外壳与 12 个精简原生 GPUI 基础原语。

pub mod appearance_studio;
pub mod backdrop;
pub mod command_palette;
pub mod icons;
pub mod log_drawer;
pub mod primitives;
pub mod sidebar;
pub mod text_input;
pub mod titlebar;
pub mod toast;

use std::rc::Rc;

use gpui::{App, Window};

/// 无参 GPUI 界面动作回调。
pub type UiAction = Box<dyn Fn(&mut Window, &mut App)>;
/// 单参 GPUI 界面事件回调。
pub type UiCallback<T> = Box<dyn Fn(T, &mut Window, &mut App)>;
/// 双参 GPUI 界面事件回调。
pub type UiCallback2<A, B> = Box<dyn Fn(A, B, &mut Window, &mut App)>;
/// 三参 GPUI 界面事件回调。
pub type UiCallback3<A, B, C> = Box<dyn Fn(A, B, C, &mut Window, &mut App)>;

/// 可共享克隆的单参 GPUI 界面事件回调。
pub type SharedUiCallback<T> = Rc<UiCallback<T>>;
/// 可共享克隆的双参 GPUI 界面事件回调。
pub type SharedUiCallback2<A, B> = Rc<UiCallback2<A, B>>;
/// 可共享克隆的三参 GPUI 界面事件回调。
pub type SharedUiCallback3<A, B, C> = Rc<UiCallback3<A, B, C>>;
