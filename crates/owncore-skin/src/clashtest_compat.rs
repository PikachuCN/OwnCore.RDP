//! ClashTest 皮肤清单与 `.zip` 皮肤包兼容解析器。
//!
//! 自动识别 ClashTest 的 `skin.json` 结构，提取 `accentColor`、深浅 `wallpaper`、
//! `cardRadiusPx`、`preferredTheme`、`preferredMaterial` 与 `glass` 参数；
//! 安全忽略 Web 专用 `theme.css` / `customCssFile` / `backdropCss`，并输出明确中文 `compat_notes` 提示。

use serde::Deserialize;
use serde_json::Value;

use crate::manifest::{
    BackdropSpec, MAX_CARD_RADIUS_PX, MIN_CARD_RADIUS_PX, SKIN_MANIFEST_SCHEMA_VERSION,
    SkinManifest, SkinThemeTokens, clean_relative_image_path,
};
use crate::theme::{
    GlassPreset, GlassTuning, MAX_GLASS_TRANSPARENCY, MAX_SCRIM_OPACITY, MAX_WALLPAPER_BLUR_PX,
    ThemeMode, WallpaperFit, WindowMaterial, sanitize_hex_rgb,
};
use crate::{SkinError, SkinResult};

/// 皮肤清单解析结果（包含是否经由 ClashTest 兼容模式转换及中文提示列表）。
#[derive(Clone, Debug, PartialEq)]
pub struct ParsedManifest {
    pub manifest: SkinManifest,
    pub imported_from_clashtest: bool,
    pub compat_notes: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClashTestGlassTuningRaw {
    #[serde(default)]
    preset: Option<String>,
    #[serde(default)]
    wallpaper_blur_px: Option<i32>,
    #[serde(default)]
    scrim_opacity: Option<i32>,
    #[serde(default)]
    glass_transparency: Option<i32>,
    #[serde(default)]
    fit: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClashTestThemeTokensRaw {
    #[serde(default)]
    accent_color: Option<String>,
    #[serde(default)]
    wallpaper: Option<String>,
    #[serde(default)]
    backdrop_css: Option<String>,
    #[serde(default)]
    card_radius_px: Option<i32>,
    #[serde(default)]
    glass: Option<ClashTestGlassTuningRaw>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClashTestManifestRaw {
    #[serde(default)]
    schema_version: i32,
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    author: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    preview: Option<String>,
    #[serde(default)]
    preferred_theme: Option<String>,
    #[serde(default)]
    preferred_material: Option<String>,
    #[serde(default)]
    custom_css_file: Option<String>,
    #[serde(default)]
    dark: ClashTestThemeTokensRaw,
    #[serde(default)]
    light: ClashTestThemeTokensRaw,
}

/// 自动识别并解析 OwnCore 原生 `skin.json` 或 ClashTest 兼容 `skin.json`。
pub fn parse_manifest_auto(raw_json: &str, allow_builtin_id: bool) -> SkinResult<ParsedManifest> {
    let value: Value = serde_json::from_str(raw_json)?;
    if looks_like_clashtest_manifest(&value) {
        return parse_clashtest_manifest_value(value, allow_builtin_id);
    }

    let mut manifest: SkinManifest = serde_json::from_value(value)?;
    manifest.validate_and_normalize(allow_builtin_id)?;
    Ok(ParsedManifest {
        manifest,
        imported_from_clashtest: false,
        compat_notes: Vec::new(),
    })
}

/// 显式按 ClashTest `skin.json` 规范解析并转换为 OwnCore `SkinManifest`。
pub fn parse_clashtest_manifest_str(
    raw_json: &str,
    allow_builtin_id: bool,
) -> SkinResult<ParsedManifest> {
    let value: Value = serde_json::from_str(raw_json)?;
    parse_clashtest_manifest_value(value, allow_builtin_id)
}

/// 判断 JSON 对象是否包含 ClashTest 皮肤清单特征字段。
#[must_use]
pub fn looks_like_clashtest_manifest(value: &Value) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };

    if obj
        .get("customCssFile")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
    {
        return true;
    }

    if obj
        .get("preferredTheme")
        .and_then(Value::as_str)
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("auto"))
    {
        return true;
    }

    for side in ["dark", "light"] {
        if let Some(tokens) = obj.get(side).and_then(Value::as_object) {
            if tokens.contains_key("wallpaper") || tokens.contains_key("backdropCss") {
                return true;
            }
            if tokens
                .get("cardRadiusPx")
                .and_then(Value::as_i64)
                .is_some_and(|v| v <= 0)
            {
                return true;
            }
            if tokens
                .get("accentColor")
                .and_then(Value::as_str)
                .is_some_and(|s| s.trim().is_empty())
            {
                return true;
            }
        }
    }

    false
}

fn parse_clashtest_manifest_value(
    value: Value,
    allow_builtin_id: bool,
) -> SkinResult<ParsedManifest> {
    let raw: ClashTestManifestRaw = serde_json::from_value(value)?;
    let mut compat_notes = Vec::new();

    let schema_version = match raw.schema_version {
        0 | 1 => SKIN_MANIFEST_SCHEMA_VERSION,
        other => {
            return Err(SkinError::InvalidManifest(format!(
                "不支持的 ClashTest 皮肤清单版本 schemaVersion={other}（仅支持 1）"
            )));
        }
    };

    if let Some(css_file) = raw
        .custom_css_file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        compat_notes.push(format!(
            "兼容模式提示：已安全忽略 ClashTest Web 专用样式文件 '{css_file}'，仅应用声明式外观参数。"
        ));
    }

    let preferred_theme = parse_clashtest_theme_mode(raw.preferred_theme.as_deref());
    let preferred_material = parse_clashtest_material(raw.preferred_material.as_deref());

    let mut ignored_backdrop_sides = Vec::new();
    let dark = convert_clashtest_tokens(&raw.dark, "深色主题", &mut ignored_backdrop_sides)?;
    let light = convert_clashtest_tokens(&raw.light, "浅色主题", &mut ignored_backdrop_sides)?;

    if !ignored_backdrop_sides.is_empty() {
        compat_notes.push(format!(
            "兼容模式提示：已安全忽略 ClashTest {} 中的 Web 专用 CSS 背景表达式（backdropCss）；如需原生光学背景请使用壁纸或声明式 GradientMesh。",
            ignored_backdrop_sides.join("与")
        ));
    }

    if compat_notes.is_empty() {
        compat_notes
            .push("兼容模式提示：已自动识别并导入 ClashTest 皮肤清单参数与壁纸资源。".to_string());
    }

    let mut manifest = SkinManifest {
        schema_version,
        id: raw.id,
        name: raw.name,
        version: raw.version.unwrap_or_else(|| "1.0.0".to_string()),
        author: raw.author,
        description: raw.description,
        preview: raw.preview,
        preferred_theme,
        preferred_material,
        dark,
        light,
    };

    manifest.validate_and_normalize(allow_builtin_id)?;

    Ok(ParsedManifest {
        manifest,
        imported_from_clashtest: true,
        compat_notes,
    })
}

fn parse_clashtest_theme_mode(raw: Option<&str>) -> ThemeMode {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("dark") => ThemeMode::Dark,
        Some("light") => ThemeMode::Light,
        _ => ThemeMode::System,
    }
}

fn parse_clashtest_material(raw: Option<&str>) -> WindowMaterial {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("mica") => WindowMaterial::Mica,
        Some("solid") => WindowMaterial::Solid,
        _ => WindowMaterial::Glass,
    }
}

fn convert_clashtest_tokens(
    raw: &ClashTestThemeTokensRaw,
    side_label: &'static str,
    ignored_backdrop_sides: &mut Vec<&'static str>,
) -> SkinResult<SkinThemeTokens> {
    let accent_color = raw.accent_color.as_deref().and_then(sanitize_hex_rgb);

    if raw
        .backdrop_css
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        ignored_backdrop_sides.push(side_label);
    }

    let backdrop = match raw
        .wallpaper
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(path) => BackdropSpec::Wallpaper(clean_relative_image_path(path)?),
        None => BackdropSpec::None,
    };

    let card_radius_px = raw.card_radius_px.and_then(|v| {
        if v <= 0 {
            None
        } else {
            let clamped = v.clamp(i32::from(MIN_CARD_RADIUS_PX), i32::from(MAX_CARD_RADIUS_PX));
            Some(clamped as u16)
        }
    });

    let glass = raw.glass.as_ref().map(convert_clashtest_glass);

    Ok(SkinThemeTokens {
        accent_color,
        backdrop,
        palette: None,
        card_radius_px,
        glass,
    })
}

fn convert_clashtest_glass(raw: &ClashTestGlassTuningRaw) -> GlassTuning {
    let all_empty = raw.preset.as_deref().is_none_or(|s| s.trim().is_empty())
        && raw.wallpaper_blur_px.unwrap_or(0) == 0
        && raw.scrim_opacity.unwrap_or(0) == 0
        && raw.glass_transparency.unwrap_or(0) == 0
        && raw.fit.as_deref().is_none_or(|s| s.trim().is_empty());

    if all_empty {
        return GlassTuning::default();
    }

    let preset = match raw
        .preset
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("clear") => GlassPreset::Clear,
        Some("balanced") => GlassPreset::Balanced,
        Some("frosted") => GlassPreset::Frosted,
        _ => GlassPreset::Custom,
    };

    let base = preset.tuning();
    let wallpaper_blur_px = raw.wallpaper_blur_px.map_or(base.wallpaper_blur_px, |v| {
        v.clamp(0, i32::from(MAX_WALLPAPER_BLUR_PX)) as u8
    });
    let scrim_opacity = raw.scrim_opacity.map_or(base.scrim_opacity, |v| {
        v.clamp(0, i32::from(MAX_SCRIM_OPACITY)) as u8
    });
    let glass_transparency = raw.glass_transparency.map_or(base.glass_transparency, |v| {
        v.clamp(0, i32::from(MAX_GLASS_TRANSPARENCY)) as u8
    });
    let fit = match raw
        .fit
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("contain") => WallpaperFit::Contain,
        _ => WallpaperFit::Cover,
    };

    GlassTuning {
        preset,
        wallpaper_blur_px,
        scrim_opacity,
        glass_transparency,
        fit,
    }
    .normalized()
}

/// 当压缩包或皮肤目录中包含未在 `customCssFile` 中声明的 `.css` 文件时追加中文兼容提示。
pub fn append_ignored_css_note(notes: &mut Vec<String>, ignored_css_files: &[String]) {
    if ignored_css_files.is_empty() {
        return;
    }
    let joined = ignored_css_files.join("、");
    let already_noted = notes
        .iter()
        .any(|n| ignored_css_files.iter().any(|f| n.contains(f)));
    if !already_noted {
        notes.push(format!(
            "兼容模式提示：检测到 Web 专用样式文件（{joined}），GPUI 原生皮肤引擎已安全忽略。"
        ));
    }
}
