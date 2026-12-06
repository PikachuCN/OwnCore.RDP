//! 声明式 `skin.json`（Schema v1）清单模型、ID/路径安全校验与背景规格定义。

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::SkinError;
use crate::SkinResult;
use crate::theme::{GlassTuning, ThemeMode, WindowMaterial, sanitize_hex_rgb};

/// 当前声明式皮肤清单协议版本。
pub const SKIN_MANIFEST_SCHEMA_VERSION: u32 = 1;
/// 默认原生零壁纸内置皮肤 ID。
pub const DEFAULT_SKIN_ID: &str = "default";
/// 4 套零位图内置光学皮肤标识（禁止外部皮肤覆盖）。
pub const BUILTIN_SKIN_IDS: [&str; 4] = ["default", "aurora-glass", "amber-mist", "emerald-depth"];
/// 皮肤 ID 最大长度。
pub const MAX_SKIN_ID_LEN: usize = 48;
/// 卡片圆角半径最小值（像素）。
pub const MIN_CARD_RADIUS_PX: u16 = 8;
/// 卡片圆角半径最大值（像素）。
pub const MAX_CARD_RADIUS_PX: u16 = 24;

/// 允许作为皮肤/壁纸图片引用的扩展名白名单（严格对齐精简 `image` 解码特性）。
pub const SUPPORTED_IMAGE_EXTENSIONS: [&str; 4] = ["png", "jpg", "jpeg", "webp"];

/// 严格校验皮肤 ID 是否满足 `^[a-z0-9][a-z0-9_-]{0,47}$`。
#[must_use]
pub fn is_valid_skin_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SKIN_ID_LEN {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// 检查皮肤 ID 是否与 4 套内置皮肤冲突。
#[must_use]
pub fn is_builtin_skin_id(id: &str) -> bool {
    BUILTIN_SKIN_IDS.contains(&id)
}

/// 将任意名称或候选 ID 规范化为合法外部皮肤 ID（自动避让内置 ID）。
#[must_use]
pub fn slugify_skin_id(raw_id: Option<&str>, fallback_name: &str) -> String {
    let source = raw_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback_name.trim());

    let mut slug = String::with_capacity(source.len().min(40));
    let mut prev_dash = false;
    for ch in source.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() || lower == '_' || lower == '-' {
            slug.push(lower);
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
    }

    let trimmed = slug.trim_matches(|c| c == '-' || c == '_');
    let truncated = if trimmed.len() > 40 {
        trimmed[..40].trim_matches(|c| c == '-' || c == '_')
    } else {
        trimmed
    };

    let mut candidate = if is_valid_skin_id(truncated) {
        truncated.to_string()
    } else {
        "custom-skin".to_string()
    };

    if is_builtin_skin_id(&candidate) {
        candidate = format!("custom-{candidate}");
    }
    candidate
}

/// 校验并规范化皮肤目录内相对图片路径（阻止绝对路径、盘符、协议与 `..` 穿越）。
pub fn clean_relative_image_path(raw: &str) -> SkinResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SkinError::InvalidManifest(
            "皮肤资源路径不能为空".to_string(),
        ));
    }
    if trimmed.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(SkinError::SecurityViolation(
            "皮肤资源路径包含非法控制字符".to_string(),
        ));
    }

    // 剔除可选查询串或片段标识
    let without_query = trimmed
        .split_once(['?', '#'])
        .map_or(trimmed, |(path_part, _)| path_part);

    let slashed = without_query.replace('\\', "/");
    if slashed.starts_with('/') || slashed.contains(':') {
        return Err(SkinError::SecurityViolation(format!(
            "禁止使用绝对路径或协议路径: {raw}"
        )));
    }

    let mut clean_parts: Vec<&str> = Vec::new();
    for segment in slashed.split('/') {
        match segment {
            "" | "." => continue,
            ".." => {
                return Err(SkinError::SecurityViolation(format!(
                    "检测到路径穿越片段: {raw}"
                )));
            }
            seg => clean_parts.push(seg),
        }
    }

    if clean_parts.is_empty() {
        return Err(SkinError::InvalidManifest(format!(
            "无效的皮肤资源路径: {raw}"
        )));
    }

    let cleaned = clean_parts.join("/");
    let ext = cleaned
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();

    if !SUPPORTED_IMAGE_EXTENSIONS.contains(&ext.as_str()) {
        return Err(SkinError::UnsupportedImage(format!(
            "不支持的皮肤图片扩展名 '.{ext}'（仅支持 PNG / JPEG / WebP）"
        )));
    }

    Ok(cleaned)
}

/// 线性渐变色标（位置 `0.0..=1.0` + 颜色 `#RRGGBB`）。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinearStop {
    pub position: f32,
    pub color: String,
}

impl LinearStop {
    #[must_use]
    pub fn new(position: f32, color: impl Into<String>) -> Self {
        Self {
            position: position.clamp(0.0, 1.0),
            color: color.into(),
        }
    }
}

/// 径向椭圆光团规格（用于轻量零位图光学渐变网格）。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RadialOrb {
    /// 中心点 X 坐标（归一化 `0.0..=1.0`）。
    pub center_x: f32,
    /// 中心点 Y 坐标（归一化 `0.0..=1.0`）。
    pub center_y: f32,
    /// 椭圆水平半径（相对画布宽度的比例，如 `0.68`）。
    pub radius_x: f32,
    /// 椭圆垂直半径（相对画布高度的比例，如 `0.58`）。
    pub radius_y: f32,
    /// 光团峰值颜色 `#RRGGBB`。
    pub color: String,
    /// 光团中心峰值不透明度（`0.0..=1.0`）。
    pub opacity: f32,
    /// 衰减至完全透明的归一化半径比例（默认 `0.70`）。
    #[serde(default = "default_falloff_stop")]
    pub falloff_stop: f32,
}

const fn default_falloff_stop() -> f32 {
    0.70
}

impl RadialOrb {
    #[must_use]
    pub fn new(
        center_x: f32,
        center_y: f32,
        radius_x: f32,
        radius_y: f32,
        color: impl Into<String>,
        opacity: f32,
        falloff_stop: f32,
    ) -> Self {
        Self {
            center_x,
            center_y,
            radius_x: radius_x.max(0.01),
            radius_y: radius_y.max(0.01),
            color: color.into(),
            opacity: opacity.clamp(0.0, 1.0),
            falloff_stop: falloff_stop.clamp(0.05, 1.5),
        }
    }
}

/// 声明式多层径向 + 线性光学渐变网格规格。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GradientMeshSpec {
    /// 底层线性渐变角度（遵循 CSS 角度约定：`0deg` 向上、`180deg` 向下）。
    #[serde(default = "default_gradient_angle")]
    pub angle_deg: f32,
    /// 底层线性渐变色标（至少 1 个）。
    pub linear_stops: Vec<LinearStop>,
    /// 叠加在底层线性渐变之上的径向椭圆光团列表。
    #[serde(default)]
    pub radials: Vec<RadialOrb>,
}

const fn default_gradient_angle() -> f32 {
    160.0
}

impl GradientMeshSpec {
    /// 校验并规范化渐变网格色标与参数边界。
    pub fn validate_and_normalize(&mut self) -> SkinResult<()> {
        if self.linear_stops.is_empty() {
            return Err(SkinError::InvalidManifest(
                "GradientMesh 至少需要包含一个 linearStops 色标".to_string(),
            ));
        }
        for stop in &mut self.linear_stops {
            stop.position = stop.position.clamp(0.0, 1.0);
            stop.color = sanitize_hex_rgb(&stop.color).ok_or_else(|| {
                SkinError::InvalidManifest(format!("无效的渐变色标颜色: {}", stop.color))
            })?;
        }
        self.linear_stops.sort_by(|a, b| {
            a.position
                .partial_cmp(&b.position)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        for orb in &mut self.radials {
            orb.color = sanitize_hex_rgb(&orb.color).ok_or_else(|| {
                SkinError::InvalidManifest(format!("无效的径向光团颜色: {}", orb.color))
            })?;
            orb.radius_x = orb.radius_x.clamp(0.02, 4.0);
            orb.radius_y = orb.radius_y.clamp(0.02, 4.0);
            orb.opacity = orb.opacity.clamp(0.0, 1.0);
            orb.falloff_stop = orb.falloff_stop.clamp(0.05, 1.5);
        }
        Ok(())
    }
}

/// 皮肤单主题背景规格。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "camelCase")]
pub enum BackdropSpec {
    #[default]
    None,
    /// 皮肤包内相对路径壁纸（如 `"assets/bg-dark.webp"`）。
    Wallpaper(String),
    /// 零位图声明式光学渐变网格。
    GradientMesh(GradientMeshSpec),
}

impl BackdropSpec {
    /// 是否定义了有效背景。
    #[must_use]
    pub const fn is_some(&self) -> bool {
        !matches!(self, Self::None)
    }

    /// 若为壁纸背景，返回相对路径。
    #[must_use]
    pub fn wallpaper_path(&self) -> Option<&str> {
        match self {
            Self::Wallpaper(path) => Some(path.as_str()),
            _ => None,
        }
    }

    /// 若为渐变网格背景，返回规格引用。
    #[must_use]
    pub fn gradient_mesh(&self) -> Option<&GradientMeshSpec> {
        match self {
            Self::GradientMesh(spec) => Some(spec),
            _ => None,
        }
    }
}

/// 可选声明式色板微调（全部校验为 `#RRGGBB`）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaletteOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canvas: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub border: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_primary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_secondary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_muted: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emerald: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amber: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rose: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub violet: Option<String>,
}

impl PaletteOverrides {
    /// 清洗并标准化所有可选颜色，忽略非法值。
    pub fn normalize(&mut self) {
        self.canvas = self.canvas.as_deref().and_then(sanitize_hex_rgb);
        self.card = self.card.as_deref().and_then(sanitize_hex_rgb);
        self.inset = self.inset.as_deref().and_then(sanitize_hex_rgb);
        self.border = self.border.as_deref().and_then(sanitize_hex_rgb);
        self.text_primary = self.text_primary.as_deref().and_then(sanitize_hex_rgb);
        self.text_secondary = self.text_secondary.as_deref().and_then(sanitize_hex_rgb);
        self.text_muted = self.text_muted.as_deref().and_then(sanitize_hex_rgb);
        self.emerald = self.emerald.as_deref().and_then(sanitize_hex_rgb);
        self.amber = self.amber.as_deref().and_then(sanitize_hex_rgb);
        self.rose = self.rose.as_deref().and_then(sanitize_hex_rgb);
        self.violet = self.violet.as_deref().and_then(sanitize_hex_rgb);
    }

    /// 是否全部字段均为空。
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.canvas.is_none()
            && self.card.is_none()
            && self.inset.is_none()
            && self.border.is_none()
            && self.text_primary.is_none()
            && self.text_secondary.is_none()
            && self.text_muted.is_none()
            && self.emerald.is_none()
            && self.amber.is_none()
            && self.rose.is_none()
            && self.violet.is_none()
    }
}

/// 皮肤在深色或浅色模式下的完整声明式令牌。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkinThemeTokens {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accent_color: Option<String>,
    #[serde(default)]
    pub backdrop: BackdropSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub palette: Option<PaletteOverrides>,
    /// 卡片圆角半径（限制在 `8..=24` px）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_radius_px: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub glass: Option<GlassTuning>,
}

impl SkinThemeTokens {
    /// 校验并规范化单主题令牌。
    pub fn validate_and_normalize(&mut self) -> SkinResult<()> {
        if let Some(raw_accent) = self.accent_color.take() {
            let trimmed = raw_accent.trim();
            if !trimmed.is_empty() {
                self.accent_color = sanitize_hex_rgb(trimmed);
            }
        }

        match &mut self.backdrop {
            BackdropSpec::None => {}
            BackdropSpec::Wallpaper(path) => {
                if path.trim().is_empty() {
                    self.backdrop = BackdropSpec::None;
                } else {
                    let clean = clean_relative_image_path(path)?;
                    *path = clean;
                }
            }
            BackdropSpec::GradientMesh(spec) => {
                spec.validate_and_normalize()?;
            }
        }

        if let Some(palette) = &mut self.palette {
            palette.normalize();
            if palette.is_empty() {
                self.palette = None;
            }
        }

        if let Some(radius) = self.card_radius_px {
            if radius == 0 {
                self.card_radius_px = None;
            } else {
                self.card_radius_px = Some(radius.clamp(MIN_CARD_RADIUS_PX, MAX_CARD_RADIUS_PX));
            }
        }

        if let Some(glass) = &mut self.glass {
            glass.normalize_in_place();
        }

        Ok(())
    }

    /// 是否包含背景定义。
    #[must_use]
    pub const fn has_backdrop(&self) -> bool {
        self.backdrop.is_some()
    }
}

/// OwnCore.RDP 声明式皮肤清单（`skin.json`, Schema v1）。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkinManifest {
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
    #[serde(default)]
    pub preferred_theme: ThemeMode,
    #[serde(default)]
    pub preferred_material: WindowMaterial,
    #[serde(default)]
    pub dark: SkinThemeTokens,
    #[serde(default)]
    pub light: SkinThemeTokens,
}

fn default_version() -> String {
    "1.0.0".to_string()
}

impl SkinManifest {
    /// 严格校验并标准化清单字段。
    ///
    /// 当 `allow_builtin_id` 为 `false` 时，若 `id` 与内置 4 套皮肤冲突则返回 `SkinError::BuiltinConflict`。
    pub fn validate_and_normalize(&mut self, allow_builtin_id: bool) -> SkinResult<()> {
        if self.schema_version != SKIN_MANIFEST_SCHEMA_VERSION {
            return Err(SkinError::InvalidManifest(format!(
                "不支持的皮肤清单协议版本 schemaVersion={}（仅支持 {}）",
                self.schema_version, SKIN_MANIFEST_SCHEMA_VERSION
            )));
        }

        self.id = self.id.trim().to_ascii_lowercase();
        if !is_valid_skin_id(&self.id) {
            return Err(SkinError::InvalidSkinId(format!(
                "皮肤 ID '{}' 不合法，仅允许小写字母、数字、连字符与下划线，以字母或数字开头且不超过 {} 字符",
                self.id, MAX_SKIN_ID_LEN
            )));
        }
        if !allow_builtin_id && is_builtin_skin_id(&self.id) {
            return Err(SkinError::BuiltinConflict(format!(
                "皮肤 ID '{}' 与内置皮肤冲突，请更换唯一 ID",
                self.id
            )));
        }

        self.name = self.name.trim().to_string();
        if self.name.is_empty() {
            return Err(SkinError::InvalidManifest(
                "皮肤展示名称 (name) 不能为空".to_string(),
            ));
        }

        self.version = self.version.trim().to_string();
        if self.version.is_empty() {
            self.version = default_version();
        }

        self.author = normalize_opt_text(self.author.take());
        self.description = normalize_opt_text(self.description.take());

        if let Some(preview_raw) = self.preview.take() {
            let trimmed = preview_raw.trim();
            if !trimmed.is_empty() {
                self.preview = Some(clean_relative_image_path(trimmed)?);
            }
        }

        self.dark.validate_and_normalize()?;
        self.light.validate_and_normalize()?;
        Ok(())
    }

    /// 按当前深浅模式返回对应的主题令牌。
    #[must_use]
    pub const fn tokens_for_theme(&self, is_dark: bool) -> &SkinThemeTokens {
        if is_dark { &self.dark } else { &self.light }
    }
}

fn normalize_opt_text(opt: Option<String>) -> Option<String> {
    opt.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

/// 已加载的完整皮肤包描述（内置或外部目录）。
#[derive(Clone, Debug, PartialEq)]
pub struct SkinPackage {
    pub manifest: SkinManifest,
    pub builtin: bool,
    pub dir_path: Option<PathBuf>,
    pub preview_path: Option<PathBuf>,
    pub dark_wallpaper_path: Option<PathBuf>,
    pub light_wallpaper_path: Option<PathBuf>,
    pub imported_from_clashtest: bool,
    pub compat_notes: Vec<String>,
    pub installed_at_unix: Option<i64>,
}

impl SkinPackage {
    /// 生成供外观工坊列表与命令面板展示的轻量目录摘要。
    #[must_use]
    pub fn to_summary(&self) -> SkinSummary {
        SkinSummary {
            id: self.manifest.id.clone(),
            name: self.manifest.name.clone(),
            version: self.manifest.version.clone(),
            author: self.manifest.author.clone(),
            description: self.manifest.description.clone(),
            builtin: self.builtin,
            preferred_theme: self.manifest.preferred_theme,
            preferred_material: self.manifest.preferred_material,
            preview_path: self.preview_path.clone(),
            dark_accent_color: self.manifest.dark.accent_color.clone(),
            light_accent_color: self.manifest.light.accent_color.clone(),
            has_dark_backdrop: self.dark_wallpaper_path.is_some()
                || self.manifest.dark.has_backdrop(),
            has_light_backdrop: self.light_wallpaper_path.is_some()
                || self.manifest.light.has_backdrop(),
            imported_from_clashtest: self.imported_from_clashtest,
            compat_notes: self.compat_notes.clone(),
            installed_at_unix: self.installed_at_unix,
        }
    }
}

/// 皮肤目录列表轻量摘要项。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkinSummary {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub builtin: bool,
    pub preferred_theme: ThemeMode,
    pub preferred_material: WindowMaterial,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dark_accent_color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub light_accent_color: Option<String>,
    pub has_dark_backdrop: bool,
    pub has_light_backdrop: bool,
    pub imported_from_clashtest: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compat_notes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_at_unix: Option<i64>,
}

/// 导出当前外观配置为 `.zip` 皮肤包的元数据请求。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkinExportRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// 当前生效背景的来源类型。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BackdropSource {
    Custom,
    Skin,
    None,
}

/// 根据外观设置与当前明暗状态解析出的最终背景。
#[derive(Clone, Debug, PartialEq)]
pub enum EffectiveBackdrop {
    None,
    Wallpaper {
        source: BackdropSource,
        path: PathBuf,
    },
    GradientMesh {
        source: BackdropSource,
        skin_id: String,
        spec: GradientMeshSpec,
    },
}

impl EffectiveBackdrop {
    /// 是否存在生效的应用内壁纸或光学渐变背景。
    #[must_use]
    pub const fn is_active(&self) -> bool {
        !matches!(self, Self::None)
    }

    /// 返回来源分类。
    #[must_use]
    pub const fn source(&self) -> BackdropSource {
        match self {
            Self::None => BackdropSource::None,
            Self::Wallpaper { source, .. } | Self::GradientMesh { source, .. } => *source,
        }
    }
}
