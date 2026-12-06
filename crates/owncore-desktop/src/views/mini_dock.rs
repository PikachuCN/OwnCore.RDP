//! 置顶迷你总控条窗口（`MiniDockView`）：
//! - 当 1080P 显示器铺满 10 个原生方格微窗时，主窗口一键收拢为 `840x44` 顶部居中置顶悬浮窄条；
//! - 采用 ClashTest 液态玻璃 1px 细线与顶部镜面高光风格，带原生拖拽区（`WindowControlArea::Drag`）；
//! - 集中提供：在线数胶囊、方格微窗 / 1大+N小 / 自适应、铺满/等比切换、紧凑顶栏切换、全最小化 / 全还原、
//!   群控 / 急停、展开主窗（关闭迷你窗并恢复主窗且归零工作区预留高度）。

use gpui::{
    Context, Entity, FontWeight, MouseButton, Render, Subscription, Window, WindowControlArea, div,
    prelude::*, px,
};
use owncore_protocol::{RdpScaleMode, WindowArrangeMode};
use owncore_rdp::BatchDisplayUpdate;
use owncore_skin::{ResolvedTheme, SemanticTone};

use crate::app::OwnCoreApp;
use crate::platform::{MINI_DOCK_WINDOW_TITLE, set_window_topmost_by_title};
use crate::ui::icons::{IconName, icon};
use crate::ui::primitives::{
    ButtonSize, ButtonVariant, FontFallbacksExt, TabularNumsExt, badge, button,
};

/// 迷你总控条默认逻辑宽度（px）。
pub const MINI_DOCK_WIDTH_PX: f32 = 840.0;

/// 迷你总控条默认逻辑高度（px）。
pub const MINI_DOCK_HEIGHT_PX: f32 = 44.0;

/// 打开迷你总控条时为原生 RDP 窗口排列与焦点放大预留的逻辑边缘高度（px）。
pub const MINI_DOCK_RESERVE_PX: i32 = 52;

/// 将迷你总控条逻辑预留高度按显示器缩放系数换算为 Win32 PerMonitorV2 物理像素，防止高 DPI 下遮挡首行微窗顶栏。
#[must_use]
pub fn compute_mini_dock_physical_reserve_px(scale_factor: f32) -> i32 {
    let factor = if scale_factor.is_finite() && scale_factor > 1.0 {
        scale_factor
    } else {
        1.0
    };
    ((MINI_DOCK_RESERVE_PX as f32) * factor).round() as i32
}

/// 迷你总控条展示所需的轻量状态快照（零克隆成本）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MiniDockSnapshot {
    pub active_sessions: usize,
    pub total_sessions: usize,
    pub all_stretch_fill: bool,
    pub all_compact_chrome: bool,
    pub broadcast_active: bool,
}

/// 置顶迷你总控条独立窗口根视图。
pub struct MiniDockView {
    app: Entity<OwnCoreApp>,
    topmost_applied: bool,
    _subscriptions: Vec<Subscription>,
}

impl MiniDockView {
    /// 构造迷你总控条视图并订阅 `OwnCoreApp` 状态变更与窗口关闭事件。
    pub fn new(app: Entity<OwnCoreApp>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut subscriptions = Vec::new();
        subscriptions.push(cx.observe(&app, |_this, _app, cx| {
            cx.notify();
        }));
        let app_scale = app.clone();
        subscriptions.push(cx.observe_window_bounds(window, move |_this, win, cx| {
            let scale = win.scale_factor();
            app_scale.update(cx, |this, cx| {
                this.sync_mini_dock_scale_factor(scale, cx);
            });
        }));

        let app_close = app.clone();
        window.on_window_should_close(cx, move |_window, cx| {
            app_close.update(cx, |this, cx| {
                this.on_mini_dock_closed_externally(cx);
            });
            true
        });

        let topmost_applied = set_window_topmost_by_title(MINI_DOCK_WINDOW_TITLE, true);

        Self {
            app,
            topmost_applied,
            _subscriptions: subscriptions,
        }
    }
}

impl Render for MiniDockView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.topmost_applied {
            self.topmost_applied = set_window_topmost_by_title(MINI_DOCK_WINDOW_TITLE, true);
        }

        let theme = cx.global::<ResolvedTheme>().clone();
        let snap = self.app.read(cx).mini_dock_snapshot();
        let has_sessions = snap.total_sessions > 0;
        let next_scale = if snap.all_stretch_fill {
            RdpScaleMode::FitAspect
        } else {
            RdpScaleMode::StretchFill
        };
        let next_compact = !snap.all_compact_chrome;

        let app_sq = self.app.clone();
        let app_focus_strip = self.app.clone();
        let app_grid = self.app.clone();
        let app_scale = self.app.clone();
        let app_chrome = self.app.clone();
        let app_min = self.app.clone();
        let app_res = self.app.clone();
        let app_bcast = self.app.clone();
        let app_estop = self.app.clone();
        let app_expand = self.app.clone();

        let divider = || {
            div()
                .w(px(1.0))
                .h(px(16.0))
                .mx(px(2.0))
                .flex_shrink_0()
                .bg(theme.border_hairline)
        };

        div()
            .id("mini-dock-root")
            .relative()
            .size_full()
            .px(px(8.0))
            .bg(theme.modal_surface)
            .border_1()
            .border_color(theme.border_strong)
            .font_family(theme.fonts.ui_family.clone())
            .font_fallbacks(theme.fonts.ui_font_fallbacks())
            .text_color(theme.text_primary)
            .flex()
            .items_center()
            .justify_between()
            .gap(px(4.0))
            // 顶部 1px 镜面高光
            .child(
                div()
                    .absolute()
                    .top_0()
                    .left(px(10.0))
                    .right(px(10.0))
                    .h(px(1.0))
                    .bg(theme.specular_top),
            )
            // 左侧：窗口拖拽区 + 品牌标 + 在线数胶囊
            .child(
                div()
                    .id("mini-dock-drag-left")
                    .h_full()
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .window_control_area(WindowControlArea::Drag)
                    .child(
                        div()
                            .w(px(20.0))
                            .h(px(20.0))
                            .rounded(px(6.0))
                            .bg(theme.accent.solid_fill)
                            .flex()
                            .items_center()
                            .justify_center()
                            .flex_shrink_0()
                            .child(icon(IconName::Brand, px(12.5), theme.accent.text_on_solid)),
                    )
                    .child(badge(
                        &theme,
                        format!("{}/{} 在线", snap.active_sessions, snap.total_sessions),
                        if snap.active_sessions > 0 {
                            SemanticTone::Emerald
                        } else {
                            SemanticTone::Neutral
                        },
                        true,
                    )),
            )
            // 中部：高频多窗排布、缩放/微窗、最小化/还原、群控/急停
            .child(
                div()
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .gap(px(3.0))
                    .child(
                        button(
                            "dock-arr-sq",
                            &theme,
                            "方格微窗",
                            Some(IconName::Grid),
                            ButtonVariant::Secondary,
                            ButtonSize::Xs,
                            !has_sessions,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, _w, cx| {
                                cx.stop_propagation();
                                if has_sessions {
                                    app_sq.update(cx, |this, cx| {
                                        this.arrange_native_windows(
                                            WindowArrangeMode::SquareGrid,
                                            cx,
                                        );
                                    });
                                }
                            },
                        ),
                    )
                    .child(
                        button(
                            "dock-arr-focus",
                            &theme,
                            "1大+N小",
                            Some(IconName::Columns),
                            ButtonVariant::Secondary,
                            ButtonSize::Xs,
                            !has_sessions,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, _w, cx| {
                                cx.stop_propagation();
                                if has_sessions {
                                    app_focus_strip.update(cx, |this, cx| {
                                        this.arrange_native_windows(
                                            WindowArrangeMode::FocusAndStrip,
                                            cx,
                                        );
                                    });
                                }
                            },
                        ),
                    )
                    .child(
                        button(
                            "dock-arr-grid",
                            &theme,
                            "自适应",
                            Some(IconName::LayoutGrid),
                            ButtonVariant::Ghost,
                            ButtonSize::Xs,
                            !has_sessions,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, _w, cx| {
                                cx.stop_propagation();
                                if has_sessions {
                                    app_grid.update(cx, |this, cx| {
                                        this.arrange_native_windows(WindowArrangeMode::Grid, cx);
                                    });
                                }
                            },
                        ),
                    )
                    .child(divider())
                    .child(
                        button(
                            "dock-toggle-scale",
                            &theme,
                            if snap.all_stretch_fill {
                                "等比"
                            } else {
                                "铺满"
                            },
                            None,
                            if snap.all_stretch_fill {
                                ButtonVariant::Accent
                            } else {
                                ButtonVariant::Secondary
                            },
                            ButtonSize::Xs,
                            !has_sessions,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, _w, cx| {
                                cx.stop_propagation();
                                if has_sessions {
                                    app_scale.update(cx, |this, cx| {
                                        this.apply_batch_display_to_sessions(
                                            BatchDisplayUpdate {
                                                scale_mode: Some(next_scale),
                                                ..Default::default()
                                            },
                                            true,
                                            cx,
                                        );
                                    });
                                }
                            },
                        ),
                    )
                    .child(
                        button(
                            "dock-toggle-chrome",
                            &theme,
                            "紧凑顶栏",
                            None,
                            if snap.all_compact_chrome {
                                ButtonVariant::Accent
                            } else {
                                ButtonVariant::Secondary
                            },
                            ButtonSize::Xs,
                            !has_sessions,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, _w, cx| {
                                cx.stop_propagation();
                                if has_sessions {
                                    app_chrome.update(cx, |this, cx| {
                                        this.apply_batch_display_to_sessions(
                                            BatchDisplayUpdate {
                                                compact_chrome: Some(next_compact),
                                                ..Default::default()
                                            },
                                            true,
                                            cx,
                                        );
                                    });
                                }
                            },
                        ),
                    )
                    .child(divider())
                    .child(
                        button(
                            "dock-min-all",
                            &theme,
                            "全最小化",
                            Some(IconName::Minus),
                            ButtonVariant::Ghost,
                            ButtonSize::Xs,
                            !has_sessions,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, _w, cx| {
                                cx.stop_propagation();
                                if has_sessions {
                                    app_min.update(cx, |this, cx| {
                                        this.minimize_all_native_windows(cx);
                                    });
                                }
                            },
                        ),
                    )
                    .child(
                        button(
                            "dock-res-all",
                            &theme,
                            "全还原",
                            Some(IconName::Maximize2),
                            ButtonVariant::Ghost,
                            ButtonSize::Xs,
                            !has_sessions,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, _w, cx| {
                                cx.stop_propagation();
                                if has_sessions {
                                    app_res.update(cx, |this, cx| {
                                        this.restore_all_native_windows(cx);
                                    });
                                }
                            },
                        ),
                    )
                    .child(divider())
                    .child(
                        button(
                            "dock-bcast",
                            &theme,
                            if snap.broadcast_active {
                                "群控中"
                            } else {
                                "群控"
                            },
                            Some(IconName::Broadcast),
                            if snap.broadcast_active {
                                ButtonVariant::Danger
                            } else {
                                ButtonVariant::Secondary
                            },
                            ButtonSize::Xs,
                            !has_sessions,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, _w, cx| {
                                cx.stop_propagation();
                                if has_sessions {
                                    app_bcast.update(cx, |this, cx| {
                                        this.toggle_broadcast_from_dock(cx);
                                    });
                                }
                            },
                        ),
                    )
                    .child(
                        button(
                            "dock-estop",
                            &theme,
                            "急停",
                            Some(IconName::ShieldAlert),
                            ButtonVariant::Danger,
                            ButtonSize::Xs,
                            !snap.broadcast_active,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, _w, cx| {
                                cx.stop_propagation();
                                if snap.broadcast_active {
                                    app_estop.update(cx, |this, cx| {
                                        this.trigger_emergency_stop_broadcast();
                                        cx.notify();
                                    });
                                }
                            },
                        ),
                    ),
            )
            // 弹性拖拽留白区
            .child(
                div()
                    .id("mini-dock-drag-spacer")
                    .flex_1()
                    .min_w(px(10.0))
                    .h_full()
                    .window_control_area(WindowControlArea::Drag),
            )
            // 右侧：展开主窗按钮
            .child(
                div()
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .tabular_nums()
                    .font_weight(FontWeight::MEDIUM)
                    .child(
                        button(
                            "dock-expand-main",
                            &theme,
                            "展开主窗",
                            Some(IconName::ExternalLink),
                            ButtonVariant::Accent,
                            ButtonSize::Xs,
                            false,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, w, cx| {
                                cx.stop_propagation();
                                app_expand.update(cx, |this, cx| {
                                    this.finish_closing_mini_dock_from_self(true, cx);
                                });
                                w.remove_window();
                            },
                        ),
                    ),
            )
    }
}
