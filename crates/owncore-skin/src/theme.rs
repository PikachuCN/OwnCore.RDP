//! GPUI 液态玻璃主题令牌、光学透明曲线与 ClashTest 视觉体系实现。
//!
//! 严格遵循 ClashTest 克制中性色板、5 档语义微彩、1px Hairline 描边、
//! 顶部 1px 镜面高光（失焦自动调暗）与 Windows 原生字体栈（零内嵌大字体、零 Emoji）。

use std::sync::OnceLock;

use gpui::{FontFallbacks, Global, Hsla, Rgba, SharedString, rgba};
use serde::{Deserialize, Serialize};

use crate::manifest::{MAX_CARD_RADIUS_PX, MIN_CARD_RADIUS_PX, SkinThemeTokens};

/// 壁纸模糊半径上限（像素）。
pub const MAX_WALLPAPER_BLUR_PX: u8 = 24;
/// 护眼暗角遮罩不透明度上限（百分比）。
pub const MAX_SCRIM_OPACITY: u8 = 85;
/// 玻璃通透度上限（百分比）。
pub const MAX_GLASS_TRANSPARENCY: u8 = 100;
/// 默认无边框自绘标题栏高度（像素）。
pub const DEFAULT_TITLEBAR_HEIGHT_PX: f32 = 40.0;
/// 首次启动默认激活的液态玻璃光学皮肤 ID（确保在 Win10/11 首帧即呈现柔光折射质感）。
pub const DEFAULT_ACTIVE_SKIN_ID: &str = "aurora-glass";
/// 默认卡片圆角半径（像素）。
pub const DEFAULT_CARD_RADIUS_PX: f32 = 14.0;
/// 默认控件圆角半径（像素）。
pub const DEFAULT_CONTROL_RADIUS_PX: f32 = 8.0;

/// Windows 原生界面主字体（GPUI DirectWrite 内置特殊字体族名，通过 Win32 `SystemParametersInfoW` 自动读取系统原生 UI 字体，中文 Windows 即 `Microsoft YaHei UI`）。
pub const UI_FONT_FAMILY: &str = ".SystemUIFont";
/// Windows 原生界面回退字体栈（中文 Windows 原生优先）。
pub const UI_FONT_FALLBACKS: &[&str] =
    &["Microsoft YaHei UI", "Segoe UI", "Segoe UI Variable Text"];
/// Windows 原生等宽主字体。
pub const MONO_FONT_FAMILY: &str = "Cascadia Code";
/// Windows 原生等宽回退字体栈。
pub const MONO_FONT_FALLBACKS: &[&str] = &["Consolas", "Microsoft YaHei UI"];

/// 明暗主题模式（兼容 ClashTest 的 `"auto"` 序列化别名）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    Dark,
    Light,
    #[default]
    #[serde(alias = "auto")]
    System,
}

impl ThemeMode {
    /// 根据系统当前深浅模式解析最终是否为深色模式。
    #[must_use]
    pub const fn resolve_is_dark(self, system_is_dark: bool) -> bool {
        match self {
            Self::Dark => true,
            Self::Light => false,
            Self::System => system_is_dark,
        }
    }

    /// 返回中文展示名称。
    #[must_use]
    pub const fn label_zh(self) -> &'static str {
        match self {
            Self::Dark => "深色",
            Self::Light => "浅色",
            Self::System => "跟随系统",
        }
    }
}

/// Windows 窗体材质类型（Win11 22H2+ 支持 Acrylic/Mica，旧版降级为 Solid）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WindowMaterial {
    #[default]
    Glass,
    Mica,
    Solid,
}

impl WindowMaterial {
    /// 是否启用半透明玻璃/云母材质。
    #[must_use]
    pub const fn is_translucent(self) -> bool {
        matches!(self, Self::Glass | Self::Mica)
    }

    /// 返回中文展示名称。
    #[must_use]
    pub const fn label_zh(self) -> &'static str {
        match self {
            Self::Glass => "液态玻璃",
            Self::Mica => "云母",
            Self::Solid => "纯色",
        }
    }
}

/// 液态玻璃光学预设档位。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GlassPreset {
    Clear,
    #[default]
    Balanced,
    Frosted,
    Custom,
}

impl GlassPreset {
    /// 返回预设对应的标准光学参数（忠实复刻 ClashTest `GLASS_PRESETS`）。
    #[must_use]
    pub const fn tuning(self) -> GlassTuning {
        match self {
            Self::Clear => GlassTuning {
                preset: Self::Clear,
                wallpaper_blur_px: 2,
                scrim_opacity: 20,
                glass_transparency: 72,
                fit: WallpaperFit::Cover,
            },
            Self::Balanced | Self::Custom => GlassTuning {
                preset: Self::Balanced,
                wallpaper_blur_px: 6,
                scrim_opacity: 34,
                glass_transparency: 52,
                fit: WallpaperFit::Cover,
            },
            Self::Frosted => GlassTuning {
                preset: Self::Frosted,
                wallpaper_blur_px: 14,
                scrim_opacity: 50,
                glass_transparency: 32,
                fit: WallpaperFit::Cover,
            },
        }
    }

    /// 返回预设中文名称。
    #[must_use]
    pub const fn label_zh(self) -> &'static str {
        match self {
            Self::Clear => "通透琉璃",
            Self::Balanced => "均衡护眼",
            Self::Frosted => "柔雾沉浸",
            Self::Custom => "自定义",
        }
    }

    /// 返回预设中文说明。
    #[must_use]
    pub const fn hint_zh(self) -> &'static str {
        match self {
            Self::Clear => "更轻的壁纸模糊与高通透液态玻璃，适合简洁壁纸与强氛围表现",
            Self::Balanced => "通透质感与文字对比度兼顾，适合日常长时间使用",
            Self::Frosted => "柔焦壁纸与高可读性磨砂面板，适合色彩丰富的高清摄影图",
            Self::Custom => "用户手动微调的壁纸模糊、护眼遮罩与玻璃通透度组合",
        }
    }
}

/// 壁纸适配铺满方式。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WallpaperFit {
    #[default]
    Cover,
    Contain,
}

/// 液态玻璃光学调节参数。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GlassTuning {
    #[serde(default)]
    pub preset: GlassPreset,
    /// 壁纸模糊半径（0..=24 px）。
    #[serde(default = "default_blur_px")]
    pub wallpaper_blur_px: u8,
    /// 护眼遮罩不透明度（0..=85 %）。
    #[serde(default = "default_scrim_opacity")]
    pub scrim_opacity: u8,
    /// 玻璃通透度（0..=100，数值越高越通透）。
    #[serde(default = "default_glass_transparency")]
    pub glass_transparency: u8,
    #[serde(default)]
    pub fit: WallpaperFit,
}

const fn default_blur_px() -> u8 {
    6
}

const fn default_scrim_opacity() -> u8 {
    34
}

const fn default_glass_transparency() -> u8 {
    52
}

impl Default for GlassTuning {
    fn default() -> Self {
        GlassPreset::Balanced.tuning()
    }
}

impl GlassTuning {
    /// 根据预设名称构建标准参数。
    #[must_use]
    pub const fn for_preset(preset: GlassPreset) -> Self {
        preset.tuning()
    }

    /// 返回钳位与标准化后的光学参数副本。
    #[must_use]
    pub const fn normalized(mut self) -> Self {
        if self.wallpaper_blur_px > MAX_WALLPAPER_BLUR_PX {
            self.wallpaper_blur_px = MAX_WALLPAPER_BLUR_PX;
        }
        if self.scrim_opacity > MAX_SCRIM_OPACITY {
            self.scrim_opacity = MAX_SCRIM_OPACITY;
        }
        if self.glass_transparency > MAX_GLASS_TRANSPARENCY {
            self.glass_transparency = MAX_GLASS_TRANSPARENCY;
        }
        self
    }

    /// 就地执行边界钳位与标准化。
    pub fn normalize_in_place(&mut self) {
        *self = self.normalized();
    }
}

/// 用户自定义托管壁纸槽配置（支持共享槽或深浅分离槽）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomWallpaperConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dark: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub light: Option<String>,
    #[serde(default)]
    pub separate_by_theme: bool,
}

impl CustomWallpaperConfig {
    /// 标准化空字符串为 `None`。
    pub fn normalize(&mut self) {
        self.shared = clean_opt_string(self.shared.take());
        self.dark = clean_opt_string(self.dark.take());
        self.light = clean_opt_string(self.light.take());
    }

    /// 是否至少配置了一张托管壁纸。
    #[must_use]
    pub fn has_any(&self) -> bool {
        self.shared.as_deref().is_some_and(|s| !s.trim().is_empty())
            || self.dark.as_deref().is_some_and(|s| !s.trim().is_empty())
            || self.light.as_deref().is_some_and(|s| !s.trim().is_empty())
    }

    /// 根据当前明暗状态选择生效的自定义壁纸文件名（与 ClashTest 优先级一致）。
    #[must_use]
    pub fn resolve_for_theme(&self, is_dark: bool) -> Option<&str> {
        fn pick(opt: &Option<String>) -> Option<&str> {
            opt.as_deref().map(str::trim).filter(|s| !s.is_empty())
        }
        if self.separate_by_theme {
            if is_dark {
                pick(&self.dark).or_else(|| pick(&self.shared))
            } else {
                pick(&self.light).or_else(|| pick(&self.shared))
            }
        } else {
            pick(&self.shared).or_else(|| {
                if is_dark {
                    pick(&self.dark)
                } else {
                    pick(&self.light)
                }
            })
        }
    }

    /// 收集当前所有被引用的托管壁纸文件名（用于壁纸 GC）。
    #[must_use]
    pub fn referenced_files(&self) -> Vec<&str> {
        let mut refs = Vec::with_capacity(3);
        for slot in [&self.shared, &self.dark, &self.light] {
            if let Some(name) = slot.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                refs.push(name);
            }
        }
        refs
    }
}

/// 持久化外观设置。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppearanceSettings {
    #[serde(default)]
    pub theme_mode: ThemeMode,
    #[serde(default)]
    pub window_material: WindowMaterial,
    #[serde(default = "default_skin_id_string")]
    pub active_skin_id: String,
    #[serde(default)]
    pub custom_wallpaper: CustomWallpaperConfig,
    #[serde(default)]
    pub use_custom_wallpaper: bool,
    #[serde(default)]
    pub glass: GlassTuning,
    /// 辅助功能：降低透明度时自动退化为高对比纯色表面。
    #[serde(default)]
    pub reduced_transparency: bool,
}

fn default_skin_id_string() -> String {
    DEFAULT_ACTIVE_SKIN_ID.to_string()
}

impl Default for AppearanceSettings {
    fn default() -> Self {
        Self {
            theme_mode: ThemeMode::System,
            window_material: WindowMaterial::Glass,
            active_skin_id: DEFAULT_ACTIVE_SKIN_ID.to_string(),
            custom_wallpaper: CustomWallpaperConfig::default(),
            use_custom_wallpaper: false,
            glass: GlassTuning::default(),
            reduced_transparency: false,
        }
    }
}

impl AppearanceSettings {
    /// 校验并规范化设置字段。
    pub fn normalize(&mut self) {
        self.active_skin_id = self.active_skin_id.trim().to_ascii_lowercase();
        if self.active_skin_id.is_empty() {
            self.active_skin_id = DEFAULT_ACTIVE_SKIN_ID.to_string();
        }
        self.custom_wallpaper.normalize();
        if !self.custom_wallpaper.has_any() {
            self.use_custom_wallpaper = false;
        }
        self.glass.normalize_in_place();
    }
}

/// 5 档语义微彩及中性语义枚举。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SemanticTone {
    #[default]
    Neutral,
    Accent,
    Emerald,
    Amber,
    Rose,
    Violet,
}

/// 单一语义色的前景、微彩底色与细描边集合。
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SemanticColorSet {
    pub fg: Hsla,
    pub bg: Hsla,
    pub border: Hsla,
    pub solid_fill: Hsla,
    pub text_on_solid: Hsla,
}

/// Windows 原生字体栈令牌（零内嵌大字体）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FontTokens {
    pub ui_family: SharedString,
    pub ui_fallbacks: &'static [&'static str],
    pub mono_family: SharedString,
    pub mono_fallbacks: &'static [&'static str],
}

impl Default for FontTokens {
    fn default() -> Self {
        Self {
            ui_family: SharedString::from(UI_FONT_FAMILY),
            ui_fallbacks: UI_FONT_FALLBACKS,
            mono_family: SharedString::from(MONO_FONT_FAMILY),
            mono_fallbacks: MONO_FONT_FALLBACKS,
        }
    }
}

impl FontTokens {
    /// 构造主界面 `gpui::FontFallbacks`（默认栈走 `OnceLock` 零分配复用，确保 DirectWrite 精准按序回退）。
    #[must_use]
    pub fn ui_font_fallbacks(&self) -> FontFallbacks {
        if std::ptr::eq(self.ui_fallbacks, UI_FONT_FALLBACKS) {
            static DEFAULT_UI: OnceLock<FontFallbacks> = OnceLock::new();
            return DEFAULT_UI
                .get_or_init(|| {
                    FontFallbacks::from_fonts(
                        UI_FONT_FALLBACKS.iter().map(|s| (*s).to_string()).collect(),
                    )
                })
                .clone();
        }
        FontFallbacks::from_fonts(self.ui_fallbacks.iter().map(|s| (*s).to_string()).collect())
    }

    /// 构造等宽字体 `gpui::FontFallbacks`（确保等宽中文混排按序回退至 `Consolas` / `Microsoft YaHei UI`）。
    #[must_use]
    pub fn mono_font_fallbacks(&self) -> FontFallbacks {
        if std::ptr::eq(self.mono_fallbacks, MONO_FONT_FALLBACKS) {
            static DEFAULT_MONO: OnceLock<FontFallbacks> = OnceLock::new();
            return DEFAULT_MONO
                .get_or_init(|| {
                    FontFallbacks::from_fonts(
                        MONO_FONT_FALLBACKS
                            .iter()
                            .map(|s| (*s).to_string())
                            .collect(),
                    )
                })
                .clone();
        }
        FontFallbacks::from_fonts(
            self.mono_fallbacks
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        )
    }
}

/// 完整移植自 ClashTest `computeGlassCSSVars` 的液态玻璃光学曲线输出。
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GlassOptics {
    pub card_blur_px: u8,
    pub sidebar_blur_px: u8,
    pub titlebar_blur_px: u8,
    pub modal_blur_px: u8,
    pub saturate: f32,
    pub titlebar_alpha: f32,
    pub sidebar_alpha: f32,
    pub card_alpha: f32,
    pub card_subtle_alpha: f32,
    pub modal_alpha: f32,
    pub inset_alpha: f32,
    pub specular_alpha: f32,
    pub specular_alpha_unfocused: f32,
    pub scrim_alpha: f32,
}

impl GlassOptics {
    /// 按 ClashTest `computeGlassCSSVars` 精确曲线计算各层光学不透明度与模糊半径。
    #[must_use]
    pub fn compute(tuning: GlassTuning, is_dark: bool, material: WindowMaterial) -> Self {
        let norm = tuning.normalized();
        let t = f32::from(norm.glass_transparency) / 100.0;
        let is_mica = material == WindowMaterial::Mica;
        let mica_boost = if is_mica { 0.12_f32 } else { 0.0_f32 };

        let card_blur_px = (if is_mica {
            12.0 + (1.0 - t) * 8.0
        } else {
            16.0 + (1.0 - t) * 10.0
        })
        .round() as u8;
        let sidebar_blur_px = (if is_mica {
            15.0 + (1.0 - t) * 8.0
        } else {
            19.0 + (1.0 - t) * 10.0
        })
        .round() as u8;
        let titlebar_blur_px = (if is_mica {
            16.0 + (1.0 - t) * 8.0
        } else {
            21.0 + (1.0 - t) * 10.0
        })
        .round() as u8;
        let modal_blur_px = (if is_mica {
            22.0 + (1.0 - t) * 6.0
        } else {
            26.0 + (1.0 - t) * 8.0
        })
        .round() as u8;
        let saturate = if is_mica {
            1.32 + t * 0.16
        } else {
            1.48 + t * 0.42
        };

        let (
            card_alpha,
            card_subtle_alpha,
            sidebar_alpha,
            titlebar_alpha,
            modal_alpha,
            inset_alpha,
            specular_alpha,
            specular_alpha_unfocused,
        ) = if is_dark {
            // 深邃通透暗琉璃：卡片 0.62..0.78，顶边高光 ~0.14，悬浮菜单/弹窗强制 >= 0.97 杜绝透字
            let spec = (0.11 + t * 0.07).clamp(0.11, 0.18);
            (
                (0.78 - t * 0.16 + mica_boost * 0.45).clamp(0.62, 0.86),
                (0.70 - t * 0.16 + mica_boost * 0.45).clamp(0.54, 0.80),
                (0.74 - t * 0.16 + mica_boost * 0.45).clamp(0.58, 0.84),
                (0.76 - t * 0.16 + mica_boost * 0.45).clamp(0.60, 0.84),
                0.97,
                (0.09 - t * 0.03).clamp(0.055, 0.11),
                spec,
                (spec * 0.42).clamp(0.045, 0.08),
            )
        } else {
            // 纯净亮白磨砂液态玻璃：卡片 0.78..0.88，顶栏 0.72..0.82，顶部纯白镜面高光 ~0.92，浮层强制 >= 0.97
            let spec = (0.88 + t * 0.06).clamp(0.88, 0.94);
            (
                (0.88 - t * 0.10 + mica_boost * 0.25).clamp(0.78, 0.91),
                (0.80 - t * 0.12 + mica_boost * 0.25).clamp(0.68, 0.84),
                (0.82 - t * 0.10 + mica_boost * 0.25).clamp(0.72, 0.86),
                (0.82 - t * 0.10 + mica_boost * 0.25).clamp(0.72, 0.86),
                0.97,
                (0.76 - t * 0.14 + mica_boost * 0.25).clamp(0.62, 0.82),
                spec,
                (spec * 0.54).clamp(0.46, 0.54),
            )
        };

        Self {
            card_blur_px,
            sidebar_blur_px,
            titlebar_blur_px,
            modal_blur_px,
            saturate,
            titlebar_alpha,
            sidebar_alpha,
            card_alpha,
            card_subtle_alpha,
            modal_alpha,
            inset_alpha,
            specular_alpha,
            specular_alpha_unfocused,
            scrim_alpha: f32::from(norm.scrim_opacity) / 100.0,
        }
    }
}

/// 解析后的完整 GPUI 运行时主题令牌（注册为 `gpui::Global`）。
#[derive(Clone, Debug)]
pub struct ResolvedTheme {
    pub is_dark: bool,
    pub window_material: WindowMaterial,
    pub effective_material: WindowMaterial,
    pub has_backdrop: bool,
    pub window_focused: bool,
    pub active_skin_id: String,

    pub card_radius_px: f32,
    pub control_radius_px: f32,
    pub titlebar_height_px: f32,
    pub hairline_px: f32,

    pub fonts: FontTokens,
    pub optics: GlassOptics,

    // 中性画布与分层表面
    pub canvas: Hsla,
    pub canvas_solid: Hsla,
    pub shell_bg: Hsla,
    pub titlebar_bg: Hsla,
    pub sidebar_bg: Hsla,
    pub card_bg: Hsla,
    pub card_bg_hover: Hsla,
    pub card_subtle_bg: Hsla,
    pub inset_bg: Hsla,
    pub inset_bg_hover: Hsla,
    pub row_selected: Hsla,
    pub modal_backdrop: Hsla,
    pub modal_surface: Hsla,
    pub scrim_overlay: Hsla,

    // 1px Hairline 边框与顶部 1px 镜面高光
    pub border_hairline: Hsla,
    pub border_strong: Hsla,
    pub border_subtle: Hsla,
    pub specular_top: Hsla,
    pub specular_titlebar: Hsla,
    pub scrollbar_thumb: Hsla,
    pub scrollbar_thumb_hover: Hsla,

    // 文本层级
    pub text_primary: Hsla,
    pub text_secondary: Hsla,
    pub text_muted: Hsla,

    // 5 档语义微彩 + 中性集合
    pub neutral: SemanticColorSet,
    pub accent: SemanticColorSet,
    pub accent_hover: Hsla,
    pub accent_pressed: Hsla,
    pub emerald: SemanticColorSet,
    pub amber: SemanticColorSet,
    pub rose: SemanticColorSet,
    pub violet: SemanticColorSet,
}

impl Global for ResolvedTheme {}

impl Default for ResolvedTheme {
    fn default() -> Self {
        Self::resolve(&AppearanceSettings::default(), None, true, false, true)
    }
}

impl ResolvedTheme {
    /// 根据外观配置、当前激活皮肤的明暗令牌、系统主题与窗口焦点状态计算完整 `ResolvedTheme`。
    #[must_use]
    pub fn resolve(
        settings: &AppearanceSettings,
        skin_tokens: Option<&SkinThemeTokens>,
        system_is_dark: bool,
        has_backdrop: bool,
        window_focused: bool,
    ) -> Self {
        let is_dark = settings.theme_mode.resolve_is_dark(system_is_dark);
        let effective_material = if settings.reduced_transparency {
            WindowMaterial::Solid
        } else {
            settings.window_material
        };
        let optics = GlassOptics::compute(settings.glass, is_dark, effective_material);

        let card_radius_px = skin_tokens
            .and_then(|t| t.card_radius_px)
            .map(|r| f32::from(r.clamp(MIN_CARD_RADIUS_PX, MAX_CARD_RADIUS_PX)))
            .unwrap_or(DEFAULT_CARD_RADIUS_PX);

        let palette_ov = skin_tokens.and_then(|t| t.palette.as_ref());

        // 基准中性色（Light #FBFBFD / #FFFFFF / #F4F4F6; Dark #09090B / #111114 / #18181C）
        let base_canvas_rgb = if is_dark {
            override_rgb(palette_ov.and_then(|p| p.canvas.as_deref()), (9, 9, 11))
        } else {
            override_rgb(
                palette_ov.and_then(|p| p.canvas.as_deref()),
                (251, 251, 253),
            )
        };
        let base_card_rgb = if is_dark {
            override_rgb(palette_ov.and_then(|p| p.card.as_deref()), (17, 17, 20))
        } else {
            override_rgb(palette_ov.and_then(|p| p.card.as_deref()), (255, 255, 255))
        };
        let base_inset_rgb = if is_dark {
            override_rgb(palette_ov.and_then(|p| p.inset.as_deref()), (24, 24, 28))
        } else {
            override_rgb(palette_ov.and_then(|p| p.inset.as_deref()), (244, 244, 246))
        };

        let canvas_solid = rgba_u8(base_canvas_rgb.0, base_canvas_rgb.1, base_canvas_rgb.2, 1.0);

        // 表面层次颜色：严格区分 Solid / DWM Glass & Mica / 活动壁纸或渐变网格光学层
        let (
            canvas,
            shell_bg,
            titlebar_bg,
            sidebar_bg,
            card_bg,
            card_bg_hover,
            card_subtle_bg,
            inset_bg,
            inset_bg_hover,
            modal_surface,
        ) = match (effective_material, has_backdrop, is_dark) {
            // Solid 模式（含降低透明度降级与 Win10 降级）
            (WindowMaterial::Solid, _, true) => (
                canvas_solid,
                canvas_solid,
                rgba_u8(12, 12, 15, 1.0),
                rgba_u8(12, 12, 15, 1.0),
                rgba_u8(base_card_rgb.0, base_card_rgb.1, base_card_rgb.2, 1.0),
                rgba_u8(24, 24, 29, 1.0),
                rgba_u8(24, 24, 28, 0.92),
                rgba_u8(base_inset_rgb.0, base_inset_rgb.1, base_inset_rgb.2, 1.0),
                rgba_u8(32, 32, 38, 1.0),
                rgba_u8(20, 20, 24, 1.0),
            ),
            (WindowMaterial::Solid, _, false) => (
                canvas_solid,
                canvas_solid,
                rgba_u8(246, 246, 248, 1.0),
                rgba_u8(246, 246, 248, 1.0),
                rgba_u8(base_card_rgb.0, base_card_rgb.1, base_card_rgb.2, 1.0),
                rgba_u8(245, 245, 247, 1.0),
                rgba_u8(244, 244, 246, 0.92),
                rgba_u8(base_inset_rgb.0, base_inset_rgb.1, base_inset_rgb.2, 1.0),
                rgba_u8(234, 234, 238, 1.0),
                rgba_u8(255, 255, 255, 1.0),
            ),
            // 活动壁纸或光学渐变网格（真·液态玻璃：纯净亮白磨砂与深邃通透暗琉璃，悬浮层强制 >= 0.97 零透字）
            (_, true, true) => (
                canvas_solid,
                canvas_solid,
                rgba_u8(16, 20, 32, optics.titlebar_alpha),
                rgba_u8(14, 18, 28, optics.sidebar_alpha),
                rgba_u8(18, 22, 34, optics.card_alpha),
                rgba_u8(28, 34, 52, (optics.card_alpha + 0.08).min(0.90)),
                rgba_u8(16, 20, 32, optics.card_subtle_alpha),
                rgba_u8(255, 255, 255, optics.inset_alpha),
                rgba_u8(255, 255, 255, (optics.inset_alpha + 0.05).min(0.18)),
                rgba_u8(20, 23, 32, optics.modal_alpha.max(0.97)),
            ),
            (_, true, false) => (
                canvas_solid,
                canvas_solid,
                rgba_u8(255, 255, 255, optics.titlebar_alpha),
                rgba_u8(255, 255, 255, optics.sidebar_alpha),
                rgba_u8(255, 255, 255, optics.card_alpha),
                rgba_u8(255, 255, 255, (optics.card_alpha + 0.07).min(0.95)),
                rgba_u8(255, 255, 255, optics.card_subtle_alpha),
                rgba_u8(255, 255, 255, optics.inset_alpha),
                rgba_u8(244, 247, 254, (optics.inset_alpha + 0.16).min(0.94)),
                rgba_u8(255, 255, 255, optics.modal_alpha.max(0.97)),
            ),
            // Win11 原生 DWM Acrylic 无壁纸透出模式（浅色叠加柔亮冷白底釉防预乘发灰，浮层强制 >= 0.97）
            (WindowMaterial::Glass, false, true) => (
                rgba_u8(0, 0, 0, 0.0),
                rgba_u8(10, 13, 22, 0.56),
                rgba_u8(16, 20, 32, 0.68),
                rgba_u8(14, 18, 28, 0.66),
                rgba_u8(18, 22, 34, 0.72),
                rgba_u8(28, 34, 52, 0.80),
                rgba_u8(16, 20, 32, 0.64),
                rgba_u8(255, 255, 255, 0.065),
                rgba_u8(255, 255, 255, 0.11),
                rgba_u8(20, 23, 32, 0.97),
            ),
            (WindowMaterial::Glass, false, false) => (
                rgba_u8(0, 0, 0, 0.0),
                rgba_u8(246, 249, 255, 0.68),
                rgba_u8(255, 255, 255, 0.78),
                rgba_u8(255, 255, 255, 0.78),
                rgba_u8(255, 255, 255, 0.84),
                rgba_u8(255, 255, 255, 0.92),
                rgba_u8(248, 250, 255, 0.78),
                rgba_u8(255, 255, 255, 0.76),
                rgba_u8(242, 246, 254, 0.92),
                rgba_u8(255, 255, 255, 0.97),
            ),
            // Win11 原生 DWM Mica 无壁纸透出模式（浅色叠加柔亮冷白底釉防发灰，浮层强制 >= 0.97）
            (WindowMaterial::Mica, false, true) => (
                rgba_u8(0, 0, 0, 0.0),
                rgba_u8(10, 13, 22, 0.68),
                rgba_u8(16, 20, 32, 0.76),
                rgba_u8(14, 18, 28, 0.74),
                rgba_u8(18, 22, 34, 0.78),
                rgba_u8(28, 34, 52, 0.86),
                rgba_u8(16, 20, 32, 0.72),
                rgba_u8(255, 255, 255, 0.07),
                rgba_u8(255, 255, 255, 0.12),
                rgba_u8(20, 23, 32, 0.97),
            ),
            (WindowMaterial::Mica, false, false) => (
                rgba_u8(0, 0, 0, 0.0),
                rgba_u8(248, 250, 255, 0.76),
                rgba_u8(255, 255, 255, 0.82),
                rgba_u8(255, 255, 255, 0.82),
                rgba_u8(255, 255, 255, 0.88),
                rgba_u8(255, 255, 255, 0.94),
                rgba_u8(248, 250, 255, 0.82),
                rgba_u8(255, 255, 255, 0.80),
                rgba_u8(242, 246, 254, 0.92),
                rgba_u8(255, 255, 255, 0.97),
            ),
        };

        // 1px Hairline 描边（浅色冷灰 rgba(15,23,42,0.08)，深色微白 rgba(255,255,255,0.10)）
        let border_hairline = if let Some(ov) = palette_ov
            .and_then(|p| p.border.as_deref())
            .and_then(parse_hex_color)
        {
            Hsla::from(ov)
        } else if is_dark {
            let alpha = if effective_material.is_translucent() {
                0.10
            } else {
                0.08
            };
            rgba_u8(255, 255, 255, alpha)
        } else if effective_material == WindowMaterial::Solid {
            rgba_u8(228, 228, 231, 0.90)
        } else {
            rgba_u8(15, 23, 42, 0.08)
        };

        let border_strong = if is_dark {
            rgba_u8(255, 255, 255, 0.16)
        } else {
            rgba_u8(15, 23, 42, 0.14)
        };

        let border_subtle = if is_dark {
            rgba_u8(255, 255, 255, 0.06)
        } else {
            rgba_u8(15, 23, 42, 0.055)
        };

        // 顶部 1px 镜面高光（窗口失焦时自动调暗，完全对齐 ClashTest）
        let (specular_top, specular_titlebar) = compute_specular_colors(
            is_dark,
            effective_material,
            has_backdrop,
            window_focused,
            optics,
        );

        // 护眼暗角/浅色遮罩（Layer 1：保持极光与壁纸柔润通透，避免过度冲白发平）
        let scrim_overlay = if has_backdrop {
            if is_dark {
                rgba_u8(6, 9, 18, (optics.scrim_alpha * 0.62).min(0.56))
            } else {
                rgba_u8(250, 252, 255, (optics.scrim_alpha * 0.42).min(0.38))
            }
        } else {
            rgba_u8(0, 0, 0, 0.0)
        };

        // 文本层级
        let text_primary = override_hsla(
            palette_ov.and_then(|p| p.text_primary.as_deref()),
            if is_dark {
                hex_rgb(0xF4F4F5)
            } else {
                hex_rgb(0x18181B)
            },
        );
        let text_secondary = override_hsla(
            palette_ov.and_then(|p| p.text_secondary.as_deref()),
            if is_dark {
                hex_rgb(0xD4D4D8)
            } else {
                hex_rgb(0x3F3F46)
            },
        );
        let text_muted = override_hsla(
            palette_ov.and_then(|p| p.text_muted.as_deref()),
            if is_dark {
                hex_rgb(0x8E8E98)
            } else {
                hex_rgb(0x71717A)
            },
        );

        // Accent 强调色（优先取皮肤声明的 accentColor）
        let custom_accent = skin_tokens
            .and_then(|t| t.accent_color.as_deref())
            .and_then(parse_hex_color);
        let (accent, accent_hover, accent_pressed, row_selected) =
            build_accent_tokens(is_dark, custom_accent);

        // 4 档扩展语义微彩（Emerald / Amber / Rose / Violet）
        let emerald = build_semantic_set(
            is_dark,
            palette_ov
                .and_then(|p| p.emerald.as_deref())
                .and_then(parse_hex_color),
            if is_dark {
                (52, 211, 153)
            } else {
                (5, 150, 105)
            },
            (16, 185, 129),
        );
        let amber = build_semantic_set(
            is_dark,
            palette_ov
                .and_then(|p| p.amber.as_deref())
                .and_then(parse_hex_color),
            if is_dark {
                (251, 191, 36)
            } else {
                (217, 119, 6)
            },
            (245, 158, 11),
        );
        let rose = build_semantic_set(
            is_dark,
            palette_ov
                .and_then(|p| p.rose.as_deref())
                .and_then(parse_hex_color),
            if is_dark {
                (251, 113, 133)
            } else {
                (225, 29, 72)
            },
            (244, 63, 94),
        );
        let violet = build_semantic_set(
            is_dark,
            palette_ov
                .and_then(|p| p.violet.as_deref())
                .and_then(parse_hex_color),
            if is_dark {
                (167, 139, 250)
            } else {
                (124, 58, 237)
            },
            (139, 92, 246),
        );
        let neutral = SemanticColorSet {
            fg: text_secondary,
            bg: if is_dark {
                rgba_u8(255, 255, 255, 0.06)
            } else {
                rgba_u8(24, 24, 27, 0.06)
            },
            border: border_hairline,
            solid_fill: if is_dark {
                hex_rgb(0x27272E)
            } else {
                hex_rgb(0xE4E4E7)
            },
            text_on_solid: text_primary,
        };

        let modal_backdrop = if is_dark {
            rgba_u8(0, 0, 0, 0.56)
        } else {
            rgba_u8(9, 9, 11, 0.35)
        };

        let (scrollbar_thumb, scrollbar_thumb_hover) = if is_dark {
            (rgba_u8(161, 161, 170, 0.22), rgba_u8(161, 161, 170, 0.40))
        } else {
            (rgba_u8(113, 113, 122, 0.26), rgba_u8(113, 113, 122, 0.46))
        };

        Self {
            is_dark,
            window_material: settings.window_material,
            effective_material,
            has_backdrop,
            window_focused,
            active_skin_id: if settings.active_skin_id.trim().is_empty() {
                DEFAULT_ACTIVE_SKIN_ID.to_string()
            } else {
                settings.active_skin_id.clone()
            },
            card_radius_px,
            control_radius_px: DEFAULT_CONTROL_RADIUS_PX,
            titlebar_height_px: DEFAULT_TITLEBAR_HEIGHT_PX,
            hairline_px: 1.0,
            fonts: FontTokens::default(),
            optics,
            canvas,
            canvas_solid,
            shell_bg,
            titlebar_bg,
            sidebar_bg,
            card_bg,
            card_bg_hover,
            card_subtle_bg,
            inset_bg,
            inset_bg_hover,
            row_selected,
            modal_backdrop,
            modal_surface,
            scrim_overlay,
            border_hairline,
            border_strong,
            border_subtle,
            specular_top,
            specular_titlebar,
            scrollbar_thumb,
            scrollbar_thumb_hover,
            text_primary,
            text_secondary,
            text_muted,
            neutral,
            accent,
            accent_hover,
            accent_pressed,
            emerald,
            amber,
            rose,
            violet,
        }
    }

    /// 窗口获得/失去焦点时快速更新镜面高光，避免完整重建全部令牌。
    #[must_use]
    pub fn with_window_focused(&self, focused: bool) -> Self {
        let mut next = self.clone();
        next.window_focused = focused;
        let (spec_top, spec_title) = compute_specular_colors(
            next.is_dark,
            next.effective_material,
            next.has_backdrop,
            focused,
            next.optics,
        );
        next.specular_top = spec_top;
        next.specular_titlebar = spec_title;
        next
    }

    /// 按语义枚举查询完整微彩颜色集合。
    #[must_use]
    pub const fn semantic(&self, tone: SemanticTone) -> SemanticColorSet {
        match tone {
            SemanticTone::Neutral => self.neutral,
            SemanticTone::Accent => self.accent,
            SemanticTone::Emerald => self.emerald,
            SemanticTone::Amber => self.amber,
            SemanticTone::Rose => self.rose,
            SemanticTone::Violet => self.violet,
        }
    }

    /// 为语义卡片（如 `SurfaceCard` 提示卡）提供 `(背景色, 1px 描边色)`。
    #[must_use]
    pub fn tonal_card_surface(&self, tone: SemanticTone) -> (Hsla, Hsla) {
        if tone == SemanticTone::Neutral {
            return (self.card_bg, self.border_hairline);
        }
        let set = self.semantic(tone);
        if self.effective_material == WindowMaterial::Solid {
            let bg = if self.is_dark {
                set.solid_fill.alpha(0.08)
            } else {
                set.bg.alpha(0.85)
            };
            (bg, set.border)
        } else {
            let bg = if self.is_dark {
                set.solid_fill.alpha(0.18)
            } else {
                set.bg.alpha(0.70)
            };
            (bg, set.border)
        }
    }
}

fn compute_specular_colors(
    is_dark: bool,
    material: WindowMaterial,
    has_backdrop: bool,
    window_focused: bool,
    optics: GlassOptics,
) -> (Hsla, Hsla) {
    if material == WindowMaterial::Solid {
        if is_dark {
            let a = if window_focused { 0.04 } else { 0.02 };
            return (rgba_u8(255, 255, 255, a), rgba_u8(255, 255, 255, a));
        }
        return (rgba_u8(255, 255, 255, 0.0), rgba_u8(255, 255, 255, 0.0));
    }

    let card_alpha = if has_backdrop {
        if window_focused {
            optics.specular_alpha
        } else {
            optics.specular_alpha_unfocused
        }
    } else if is_dark {
        if window_focused { 0.14 } else { 0.06 }
    } else if window_focused {
        0.92
    } else {
        0.50
    };

    let titlebar_alpha = if has_backdrop {
        if window_focused {
            optics.specular_alpha
        } else {
            (optics.specular_alpha_unfocused * 0.92).max(0.03)
        }
    } else if is_dark {
        if window_focused { 0.14 } else { 0.055 }
    } else if window_focused {
        0.92
    } else {
        0.48
    };

    (
        rgba_u8(255, 255, 255, card_alpha),
        rgba_u8(255, 255, 255, titlebar_alpha),
    )
}

fn build_accent_tokens(
    is_dark: bool,
    custom_accent: Option<Rgba>,
) -> (SemanticColorSet, Hsla, Hsla, Hsla) {
    if let Some(rgb) = custom_accent {
        let base = Hsla::from(rgb);
        let fg = if is_dark {
            // 深色模式下略提亮前景文字以确保高对比度可读性
            Hsla {
                l: (base.l + 0.10).min(0.76),
                ..base
            }
        } else {
            base
        };
        let bg = base.alpha(if is_dark { 0.18 } else { 0.12 });
        let border = fg.alpha(if is_dark { 0.36 } else { 0.30 });
        let hover = if is_dark {
            Hsla {
                l: (base.l + 0.08).min(0.80),
                ..base
            }
        } else {
            Hsla {
                l: (base.l - 0.06).max(0.22),
                ..base
            }
        };
        let pressed = if is_dark {
            Hsla {
                l: (base.l - 0.08).max(0.20),
                ..base
            }
        } else {
            Hsla {
                l: (base.l - 0.12).max(0.16),
                ..base
            }
        };
        let row_selected = base.alpha(if is_dark { 0.15 } else { 0.10 });
        return (
            SemanticColorSet {
                fg,
                bg,
                border,
                solid_fill: base,
                text_on_solid: hex_rgb(0xFFFFFF),
            },
            hover,
            pressed,
            row_selected,
        );
    }

    if is_dark {
        (
            SemanticColorSet {
                fg: hex_rgb(0x60A5FA),
                bg: rgba_u8(59, 130, 246, 0.16),
                border: rgba_u8(96, 165, 250, 0.36),
                solid_fill: hex_rgb(0x3B82F6),
                text_on_solid: hex_rgb(0xFFFFFF),
            },
            hex_rgb(0x60A5FA),
            hex_rgb(0x2563EB),
            rgba_u8(59, 130, 246, 0.14),
        )
    } else {
        (
            SemanticColorSet {
                fg: hex_rgb(0x2563EB),
                bg: rgba_u8(37, 99, 235, 0.10),
                border: rgba_u8(37, 99, 235, 0.30),
                solid_fill: hex_rgb(0x2563EB),
                text_on_solid: hex_rgb(0xFFFFFF),
            },
            hex_rgb(0x1D4ED8),
            hex_rgb(0x1E40AF),
            rgba_u8(37, 99, 235, 0.10),
        )
    }
}

fn build_semantic_set(
    is_dark: bool,
    override_color: Option<Rgba>,
    default_fg: (u8, u8, u8),
    default_fill: (u8, u8, u8),
) -> SemanticColorSet {
    if let Some(ov) = override_color {
        let fg = Hsla::from(ov);
        return SemanticColorSet {
            fg,
            bg: fg.alpha(if is_dark { 0.15 } else { 0.11 }),
            border: fg.alpha(if is_dark { 0.34 } else { 0.30 }),
            solid_fill: fg,
            text_on_solid: hex_rgb(0xFFFFFF),
        };
    }

    SemanticColorSet {
        fg: rgba_u8(default_fg.0, default_fg.1, default_fg.2, 1.0),
        bg: rgba_u8(
            default_fill.0,
            default_fill.1,
            default_fill.2,
            if is_dark { 0.14 } else { 0.11 },
        ),
        border: rgba_u8(
            default_fg.0,
            default_fg.1,
            default_fg.2,
            if is_dark { 0.33 } else { 0.30 },
        ),
        solid_fill: rgba_u8(default_fill.0, default_fill.1, default_fill.2, 1.0),
        text_on_solid: hex_rgb(0xFFFFFF),
    }
}

fn override_rgb(opt_hex: Option<&str>, fallback: (u8, u8, u8)) -> (u8, u8, u8) {
    opt_hex.and_then(parse_hex_rgb_bytes).unwrap_or(fallback)
}

fn override_hsla(opt_hex: Option<&str>, fallback: Hsla) -> Hsla {
    opt_hex
        .and_then(parse_hex_color)
        .map(Hsla::from)
        .unwrap_or(fallback)
}

fn clean_opt_string(opt: Option<String>) -> Option<String> {
    opt.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

/// 构造 `0xRRGGBB` 对应的 `Hsla`（不透明）。
#[must_use]
pub fn hex_rgb(hex: u32) -> Hsla {
    Hsla::from(gpui::rgb(hex))
}

/// 由 `r, g, b (0..=255)` 与 `alpha (0.0..=1.0)` 构造 `Hsla`。
#[must_use]
pub fn rgba_u8(r: u8, g: u8, b: u8, alpha: f32) -> Hsla {
    let a = (alpha.clamp(0.0, 1.0) * 255.0).round() as u32;
    let packed = (u32::from(r) << 24) | (u32::from(g) << 16) | (u32::from(b) << 8) | a;
    Hsla::from(rgba(packed))
}

/// 严格校验 `#RRGGBB` 十六进制颜色，返回标准化小写 `#rrggbb`。
#[must_use]
pub fn sanitize_hex_rgb(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 7 || bytes[0] != b'#' {
        return None;
    }
    if bytes[1..].iter().all(|b| b.is_ascii_hexdigit()) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

/// 解析 `#RRGGBB` 为 `(r, g, b)` 字节三元组。
#[must_use]
pub fn parse_hex_rgb_bytes(raw: &str) -> Option<(u8, u8, u8)> {
    let trimmed = raw.trim();
    let hex_part = trimmed.strip_prefix('#')?;
    if hex_part.len() != 6 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let r = u8::from_str_radix(&hex_part[0..2], 16).ok()?;
    let g = u8::from_str_radix(&hex_part[2..4], 16).ok()?;
    let b = u8::from_str_radix(&hex_part[4..6], 16).ok()?;
    Some((r, g, b))
}

/// 解析 `#RRGGBB` 或 `#RRGGBBAA` 十六进制颜色为 `gpui::Rgba`。
#[must_use]
pub fn parse_hex_color(raw: &str) -> Option<Rgba> {
    let trimmed = raw.trim();
    let hex_part = trimmed.strip_prefix('#')?;
    if !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    match hex_part.len() {
        6 => {
            let r = u8::from_str_radix(&hex_part[0..2], 16).ok()?;
            let g = u8::from_str_radix(&hex_part[2..4], 16).ok()?;
            let b = u8::from_str_radix(&hex_part[4..6], 16).ok()?;
            Some(Rgba {
                r: f32::from(r) / 255.0,
                g: f32::from(g) / 255.0,
                b: f32::from(b) / 255.0,
                a: 1.0,
            })
        }
        8 => {
            let r = u8::from_str_radix(&hex_part[0..2], 16).ok()?;
            let g = u8::from_str_radix(&hex_part[2..4], 16).ok()?;
            let b = u8::from_str_radix(&hex_part[4..6], 16).ok()?;
            let a = u8::from_str_radix(&hex_part[6..8], 16).ok()?;
            Some(Rgba {
                r: f32::from(r) / 255.0,
                g: f32::from(g) / 255.0,
                b: f32::from(b) / 255.0,
                a: f32::from(a) / 255.0,
            })
        }
        _ => None,
    }
}
