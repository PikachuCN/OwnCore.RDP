//! 多显示器独立窗口排列算法与自适应实时网格监控墙布局计算。
//!
//! 完整支持：
//! - 独立窗口拆出自动排列：网格（`Grid`）、水平并排（`Horizontal`）、垂直堆叠（`Vertical`）、层叠（`Cascade`）；
//! - `Shift` 跨全部显示器联合排列（将窗口均匀或流式分配至所有接入显示器工作区）；
//! - 监控墙自适应预设：`2x2`、`3x3`、`Auto`（按会话数动态求取最优行列比）。

use owncore_protocol::WindowArrangeMode;

/// 逻辑或物理屏幕矩形区域。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScreenRect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl ScreenRect {
    #[must_use]
    pub const fn new(x: i32, y: i32, width: i32, height: i32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }
}

/// 实时网格监控墙布局预设。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GridWallPreset {
    /// 按当前在线会话数量自动计算最佳行列网格。
    #[default]
    Auto,
    /// 固定 2×2 四宫格监控墙。
    Grid2x2,
    /// 固定 3×3 九宫格监控墙。
    Grid3x3,
}

impl GridWallPreset {
    #[must_use]
    pub const fn label_zh(self) -> &'static str {
        match self {
            Self::Auto => "自动平铺",
            Self::Grid2x2 => "2x2 网格",
            Self::Grid3x3 => "3x3 网格",
        }
    }
}

/// 计算实时网格监控墙的 `(cols, rows)` 布局维度。
#[must_use]
pub fn compute_grid_wall_dims(session_count: usize, preset: GridWallPreset) -> (usize, usize) {
    if session_count == 0 {
        return (1, 1);
    }
    match preset {
        GridWallPreset::Grid2x2 => (2, 2),
        GridWallPreset::Grid3x3 => (3, 3),
        GridWallPreset::Auto => match session_count {
            1 => (1, 1),
            2 => (2, 1),
            3..=4 => (2, 2),
            5..=6 => (3, 2),
            7..=9 => (3, 3),
            10..=12 => (4, 3),
            n => {
                let cols = (n as f64).sqrt().ceil() as usize;
                let rows = n.div_ceil(cols);
                (cols.max(1), rows.max(1))
            }
        },
    }
}

/// 根据排列模式、窗口数量、可用显示器列表与是否跨屏（`span_all_monitors`，对应按住 `Shift`）计算目标窗口矩形列表。
#[must_use]
pub fn compute_window_arrangement(
    mode: WindowArrangeMode,
    window_count: usize,
    monitors: &[ScreenRect],
    span_all_monitors: bool,
) -> Vec<ScreenRect> {
    if window_count == 0 {
        return Vec::new();
    }

    let fallback = [ScreenRect::new(0, 0, 1920, 1080)];
    let available: &[ScreenRect] = if monitors.is_empty() {
        &fallback
    } else if span_all_monitors {
        monitors
    } else {
        &monitors[..1]
    };

    if available.len() == 1 {
        return arrange_on_single_monitor(mode, window_count, available[0]);
    }

    // 跨多显示器均分窗口配额后，在每块显示器上独立应用目标排列策略
    let monitor_count = available.len();
    let base_per = window_count / monitor_count;
    let remainder = window_count % monitor_count;

    let mut result = Vec::with_capacity(window_count);
    for (idx, &mon) in available.iter().enumerate() {
        let count_for_mon = base_per + usize::from(idx < remainder);
        if count_for_mon == 0 {
            continue;
        }
        result.extend(arrange_on_single_monitor(mode, count_for_mon, mon));
    }
    result
}

fn arrange_on_single_monitor(
    mode: WindowArrangeMode,
    count: usize,
    area: ScreenRect,
) -> Vec<ScreenRect> {
    if count == 0 {
        return Vec::new();
    }
    let safe_w = area.width.max(320);
    let safe_h = area.height.max(240);

    match mode {
        WindowArrangeMode::Grid => {
            let (cols, rows) = compute_grid_wall_dims(count, GridWallPreset::Auto);
            let cell_w = (safe_w / cols as i32).max(200);
            let cell_h = (safe_h / rows as i32).max(160);
            let mut out = Vec::with_capacity(count);
            for idx in 0..count {
                let col = (idx % cols) as i32;
                let row = (idx / cols) as i32;
                let x = area.x + col * cell_w;
                let y = area.y + row * cell_h;
                let w = if col == cols as i32 - 1 {
                    (area.x + safe_w) - x
                } else {
                    cell_w
                };
                let h = if row == rows as i32 - 1 {
                    (area.y + safe_h) - y
                } else {
                    cell_h
                };
                out.push(ScreenRect::new(x, y, w.max(200), h.max(160)));
            }
            out
        }
        WindowArrangeMode::Horizontal => {
            let slice_w = (safe_w / count as i32).max(200);
            let mut out = Vec::with_capacity(count);
            for idx in 0..count {
                let x = area.x + (idx as i32) * slice_w;
                let w = if idx + 1 == count {
                    (area.x + safe_w) - x
                } else {
                    slice_w
                };
                out.push(ScreenRect::new(x, area.y, w.max(200), safe_h));
            }
            out
        }
        WindowArrangeMode::Vertical => {
            let slice_h = (safe_h / count as i32).max(160);
            let mut out = Vec::with_capacity(count);
            for idx in 0..count {
                let y = area.y + (idx as i32) * slice_h;
                let h = if idx + 1 == count {
                    (area.y + safe_h) - y
                } else {
                    slice_h
                };
                out.push(ScreenRect::new(area.x, y, safe_w, h.max(160)));
            }
            out
        }
        WindowArrangeMode::Cascade => {
            let step = 36i32;
            let win_w = ((safe_w as f32) * 0.72).round() as i32;
            let win_h = ((safe_h as f32) * 0.72).round() as i32;
            let max_x_off = (safe_w - win_w).max(step);
            let max_y_off = (safe_h - win_h).max(step);
            let mut out = Vec::with_capacity(count);
            for idx in 0..count {
                let off_x = ((idx as i32) * step) % max_x_off;
                let off_y = ((idx as i32) * step) % max_y_off;
                out.push(ScreenRect::new(
                    area.x + off_x,
                    area.y + off_y,
                    win_w.max(320),
                    win_h.max(240),
                ));
            }
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grid_horizontal_vertical_and_cascade_layouts_cover_monitor_bounds() {
        let mon = [ScreenRect::new(0, 0, 1920, 1080)];

        let grid = compute_window_arrangement(WindowArrangeMode::Grid, 4, &mon, false);
        assert_eq!(grid.len(), 4);
        assert_eq!(grid[0], ScreenRect::new(0, 0, 960, 540));
        assert_eq!(grid[1], ScreenRect::new(960, 0, 960, 540));
        assert_eq!(grid[2], ScreenRect::new(0, 540, 960, 540));
        assert_eq!(grid[3], ScreenRect::new(960, 540, 960, 540));

        let horiz = compute_window_arrangement(WindowArrangeMode::Horizontal, 3, &mon, false);
        assert_eq!(horiz.len(), 3);
        assert_eq!(horiz.iter().map(|r| r.width).sum::<i32>(), 1920);
        assert!(horiz.iter().all(|r| r.height == 1080));

        let vert = compute_window_arrangement(WindowArrangeMode::Vertical, 3, &mon, false);
        assert_eq!(vert.len(), 3);
        assert_eq!(vert.iter().map(|r| r.height).sum::<i32>(), 1080);
        assert!(vert.iter().all(|r| r.width == 1920));

        let cascade = compute_window_arrangement(WindowArrangeMode::Cascade, 3, &mon, false);
        assert_eq!(cascade.len(), 3);
        assert_eq!(cascade[1].x - cascade[0].x, 36);
        assert_eq!(cascade[1].y - cascade[0].y, 36);
    }

    #[test]
    fn span_all_monitors_distributes_windows_across_displays() {
        let monitors = [
            ScreenRect::new(0, 0, 1920, 1080),
            ScreenRect::new(1920, 0, 2560, 1440),
        ];
        let single = compute_window_arrangement(WindowArrangeMode::Horizontal, 4, &monitors, false);
        assert!(single.iter().all(|r| r.x < 1920));

        let spanned = compute_window_arrangement(WindowArrangeMode::Horizontal, 4, &monitors, true);
        assert_eq!(spanned.len(), 4);
        assert_eq!(spanned.iter().filter(|r| r.x < 1920).count(), 2);
        assert_eq!(spanned.iter().filter(|r| r.x >= 1920).count(), 2);
    }

    #[test]
    fn grid_wall_dims_handles_presets_and_auto_counts() {
        assert_eq!(compute_grid_wall_dims(0, GridWallPreset::Auto), (1, 1));
        assert_eq!(compute_grid_wall_dims(1, GridWallPreset::Auto), (1, 1));
        assert_eq!(compute_grid_wall_dims(2, GridWallPreset::Auto), (2, 1));
        assert_eq!(compute_grid_wall_dims(4, GridWallPreset::Auto), (2, 2));
        assert_eq!(compute_grid_wall_dims(6, GridWallPreset::Auto), (3, 2));
        assert_eq!(compute_grid_wall_dims(9, GridWallPreset::Auto), (3, 3));
        assert_eq!(compute_grid_wall_dims(1, GridWallPreset::Grid2x2), (2, 2));
        assert_eq!(compute_grid_wall_dims(1, GridWallPreset::Grid3x3), (3, 3));
    }
}
