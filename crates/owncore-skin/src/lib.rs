//! OwnCore.RDP GPUI 液态玻璃主题与皮肤插件系统（兼容导入 ClashTest `.zip` 皮肤包）。
//!
//! 职责边界：
//! - `theme`：GPUI 声明式主题令牌 `ResolvedTheme`（`gpui::Global`）、ClashTest 中性色板、
//!   5 档语义微彩、1px Hairline 描边、顶部 1px 镜面高光与光学透明曲线；
//! - `manifest` / `builtins`：声明式 `skin.json`（Schema v1）规范、ID/路径安全校验与 4 套零位图内置光学皮肤；
//! - `clashtest_compat`：直接兼容解析 `ClashTest` 皮肤清单与 `.zip` 包（安全忽略 Web 专用 CSS）；
//! - `archive` / `manager`：托管壁纸 SHA-256 去重与 GC、安全 `.zip` 导入/导出、Staging 原子回滚、示例模板与 `notify` 目录监听；
//! - `backdrop`：`GradientMesh` 光栅化、可分离 3-Pass 箱式模糊、`1.06x` 过扫描防漏色与 `Arc<gpui::RenderImage>` 缓存。

pub mod archive;
pub mod backdrop;
pub mod builtins;
pub mod clashtest_compat;
pub mod manager;
pub mod manifest;
pub mod theme;

use thiserror::Error;

/// 皮肤引擎统一结果类型。
pub type SkinResult<T> = Result<T, SkinError>;

/// 皮肤解析、壁纸校验、安全压缩包导入与目录监听错误类型。
#[derive(Debug, Error)]
pub enum SkinError {
    #[error("皮肤清单格式无效: {0}")]
    InvalidManifest(String),
    #[error("皮肤 ID 不合法: {0}")]
    InvalidSkinId(String),
    #[error("皮肤 ID 冲突: {0}")]
    BuiltinConflict(String),
    #[error("皮肤安全防线拦截: {0}")]
    SecurityViolation(String),
    #[error("图片格式不受支持: {0}")]
    UnsupportedImage(String),
    #[error("图片体积 {size_bytes} 字节超过上限 {max_bytes} 字节")]
    ImageTooLarge { size_bytes: u64, max_bytes: u64 },
    #[error("皮肤或资源不存在: {0}")]
    NotFound(String),
    #[error("皮肤目录监听错误: {0}")]
    Watch(String),
    #[error("压缩包解析错误: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("JSON 解析错误: {0}")]
    Json(#[from] serde_json::Error),
    #[error("图像解码错误: {0}")]
    Image(#[from] image::ImageError),
    #[error("文件读写错误: {0}")]
    Io(#[from] std::io::Error),
}

// 顶层高频导出（便于 owncore-desktop 简洁引入）
pub use archive::{
    ImageKind, MAX_IMAGE_DECODE_ALLOC_BYTES, MAX_IMAGE_DIMENSION, MAX_IMAGE_PIXELS,
    MAX_WALLPAPER_BYTES, MAX_ZIP_ENTRIES, MAX_ZIP_UNCOMPRESSED_BYTES, detect_image_kind_by_magic,
    image_decode_limits, validate_image_bytes,
};
pub use backdrop::{
    BackdropCache, BackdropCacheKey, COVER_OVERSCAN_SCALE, DEFAULT_CACHE_CAPACITY,
    DEFAULT_MESH_HEIGHT, DEFAULT_MESH_WIDTH, MAX_BACKDROP_EDGE_PX, apply_cover_overscan_crop,
    blur_rgba_image, load_wallpaper_rgba_from_path, overscan_scale_for_fit, prepare_wallpaper_rgba,
    rasterize_gradient_mesh, rasterize_gradient_mesh_default, rgba_image_to_render_image,
};
pub use builtins::{builtin_skin_packages, get_builtin_skin};
pub use clashtest_compat::{
    ParsedManifest, looks_like_clashtest_manifest, parse_clashtest_manifest_str,
    parse_manifest_auto,
};
pub use manager::{
    DEFAULT_SKINS_DIR, DEFAULT_WALLPAPERS_DIR, SAMPLE_SKIN_ID, SkinDirWatcher, SkinManager,
    SkinWatchEvent, validate_managed_wallpaper_name,
};
pub use manifest::{
    BUILTIN_SKIN_IDS, BackdropSource, BackdropSpec, DEFAULT_SKIN_ID, EffectiveBackdrop,
    GradientMeshSpec, LinearStop, MAX_CARD_RADIUS_PX, MAX_SKIN_ID_LEN, MIN_CARD_RADIUS_PX,
    PaletteOverrides, RadialOrb, SKIN_MANIFEST_SCHEMA_VERSION, SUPPORTED_IMAGE_EXTENSIONS,
    SkinExportRequest, SkinManifest, SkinPackage, SkinSummary, SkinThemeTokens,
    clean_relative_image_path, is_builtin_skin_id, is_valid_skin_id, slugify_skin_id,
};
pub use theme::{
    AppearanceSettings, CustomWallpaperConfig, DEFAULT_CARD_RADIUS_PX, DEFAULT_CONTROL_RADIUS_PX,
    DEFAULT_TITLEBAR_HEIGHT_PX, FontTokens, GlassOptics, GlassPreset, GlassTuning,
    MAX_GLASS_TRANSPARENCY, MAX_SCRIM_OPACITY, MAX_WALLPAPER_BLUR_PX, MONO_FONT_FALLBACKS,
    MONO_FONT_FAMILY, ResolvedTheme, SemanticColorSet, SemanticTone, ThemeMode, UI_FONT_FALLBACKS,
    UI_FONT_FAMILY, WallpaperFit, WindowMaterial, hex_rgb, parse_hex_color, parse_hex_rgb_bytes,
    rgba_u8, sanitize_hex_rgb,
};
