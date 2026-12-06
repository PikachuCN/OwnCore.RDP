//! 4 套零位图内置光学皮肤定义（忠实复现 ClashTest 深浅渐变网格、强调色与玻璃预设）。
//!
//! 严禁在二进制中内嵌任何位图壁纸，全部背景均由轻量声明式 `GradientMeshSpec` 实时光栅化生成。

use crate::manifest::{
    BackdropSpec, DEFAULT_SKIN_ID, GradientMeshSpec, LinearStop, RadialOrb, SkinManifest,
    SkinPackage, SkinThemeTokens,
};
use crate::theme::{GlassPreset, GlassTuning, ThemeMode, WindowMaterial};

/// 返回 4 套内置零位图光学皮肤的完整列表（按规范固定顺序排列）。
#[must_use]
pub fn builtin_skin_packages() -> Vec<SkinPackage> {
    vec![
        builtin_default_skin(),
        builtin_aurora_glass_skin(),
        builtin_amber_mist_skin(),
        builtin_emerald_depth_skin(),
    ]
}

/// 按 ID 查找内置皮肤包。
#[must_use]
pub fn get_builtin_skin(id: &str) -> Option<SkinPackage> {
    match id.trim().to_ascii_lowercase().as_str() {
        DEFAULT_SKIN_ID => Some(builtin_default_skin()),
        "aurora-glass" => Some(builtin_aurora_glass_skin()),
        "amber-mist" => Some(builtin_amber_mist_skin()),
        "emerald-depth" => Some(builtin_emerald_depth_skin()),
        _ => None,
    }
}

fn make_builtin_pkg(manifest: SkinManifest) -> SkinPackage {
    SkinPackage {
        manifest,
        builtin: true,
        dir_path: None,
        preview_path: None,
        dark_wallpaper_path: None,
        light_wallpaper_path: None,
        imported_from_clashtest: false,
        compat_notes: Vec::new(),
        installed_at_unix: None,
    }
}

/// 1. `default`：原生默认，无壁纸无覆写，透出 Win11 原生 DWM Acrylic / Mica。
fn builtin_default_skin() -> SkinPackage {
    make_builtin_pkg(SkinManifest {
        schema_version: 1,
        id: DEFAULT_SKIN_ID.to_string(),
        name: "原生默认".to_string(),
        version: "1.0.0".to_string(),
        author: Some("OwnCore.RDP".to_string()),
        description: Some(
            "默认无壁纸与零样式覆写，完整保留 Windows 11 原生 DWM 液态玻璃与云母质感。".to_string(),
        ),
        preview: None,
        preferred_theme: ThemeMode::System,
        preferred_material: WindowMaterial::Glass,
        dark: SkinThemeTokens::default(),
        light: SkinThemeTokens::default(),
    })
}

/// 2. `aurora-glass`：极光琉璃，冷色调蓝靛青多层径向极光氛围 + 通透琉璃（Clear）预设。
fn builtin_aurora_glass_skin() -> SkinPackage {
    let clear = GlassTuning::for_preset(GlassPreset::Clear);

    let dark_mesh = GradientMeshSpec {
        angle_deg: 155.0,
        linear_stops: vec![
            LinearStop::new(0.00, "#070b16"),
            LinearStop::new(0.52, "#0b1122"),
            LinearStop::new(1.00, "#090d1a"),
        ],
        radials: vec![
            RadialOrb::new(0.14, 0.12, 0.68, 0.58, "#3b82f6", 0.44, 0.70),
            RadialOrb::new(0.86, 0.18, 0.60, 0.52, "#38bdf8", 0.34, 0.68),
            RadialOrb::new(0.52, 0.90, 0.64, 0.56, "#6366f1", 0.38, 0.72),
            RadialOrb::new(0.88, 0.82, 0.46, 0.42, "#14b8a6", 0.24, 0.70),
        ],
    };

    let light_mesh = GradientMeshSpec {
        angle_deg: 160.0,
        linear_stops: vec![
            LinearStop::new(0.00, "#eef4ff"),
            LinearStop::new(0.50, "#e6f0ff"),
            LinearStop::new(1.00, "#edf4fb"),
        ],
        radials: vec![
            RadialOrb::new(0.14, 0.12, 0.68, 0.58, "#60a5fa", 0.46, 0.70),
            RadialOrb::new(0.86, 0.16, 0.58, 0.50, "#7dd3fc", 0.44, 0.68),
            RadialOrb::new(0.54, 0.90, 0.62, 0.54, "#a5b4fc", 0.42, 0.72),
            RadialOrb::new(0.16, 0.84, 0.46, 0.42, "#99f6e4", 0.32, 0.70),
        ],
    };

    make_builtin_pkg(SkinManifest {
        schema_version: 1,
        id: "aurora-glass".to_string(),
        name: "极光琉璃".to_string(),
        version: "1.0.0".to_string(),
        author: Some("OwnCore.RDP".to_string()),
        description: Some(
            "冷色调蓝靛青多层径向极光氛围，配合通透琉璃折射质感，清澈克制。".to_string(),
        ),
        preview: None,
        preferred_theme: ThemeMode::System,
        preferred_material: WindowMaterial::Glass,
        dark: SkinThemeTokens {
            accent_color: Some("#3b82f6".to_string()),
            backdrop: BackdropSpec::GradientMesh(dark_mesh),
            palette: None,
            card_radius_px: None,
            glass: Some(clear),
        },
        light: SkinThemeTokens {
            accent_color: Some("#2563eb".to_string()),
            backdrop: BackdropSpec::GradientMesh(light_mesh),
            palette: None,
            card_radius_px: None,
            glass: Some(clear),
        },
    })
}

/// 3. `amber-mist`：琥珀暖雾，深色暖琥珀红铜暮光与浅色象牙杏雾 + 均衡护眼（Balanced）预设。
fn builtin_amber_mist_skin() -> SkinPackage {
    let balanced = GlassTuning::for_preset(GlassPreset::Balanced);

    let dark_mesh = GradientMeshSpec {
        angle_deg: 160.0,
        linear_stops: vec![
            LinearStop::new(0.00, "#120d0a"),
            LinearStop::new(0.50, "#19120d"),
            LinearStop::new(1.00, "#110c0b"),
        ],
        radials: vec![
            RadialOrb::new(0.16, 0.14, 0.66, 0.56, "#f59e0b", 0.36, 0.70),
            RadialOrb::new(0.86, 0.20, 0.58, 0.50, "#f97316", 0.28, 0.68),
            RadialOrb::new(0.54, 0.88, 0.62, 0.54, "#e11d48", 0.22, 0.72),
            RadialOrb::new(0.14, 0.84, 0.44, 0.40, "#d97706", 0.22, 0.70),
        ],
    };

    let light_mesh = GradientMeshSpec {
        angle_deg: 160.0,
        linear_stops: vec![
            LinearStop::new(0.00, "#fdf8f1"),
            LinearStop::new(0.52, "#faf1e4"),
            LinearStop::new(1.00, "#f8f2ec"),
        ],
        radials: vec![
            RadialOrb::new(0.16, 0.12, 0.66, 0.56, "#fbbf24", 0.38, 0.70),
            RadialOrb::new(0.86, 0.18, 0.58, 0.50, "#fdba74", 0.42, 0.68),
            RadialOrb::new(0.50, 0.90, 0.60, 0.54, "#fda4af", 0.30, 0.72),
        ],
    };

    make_builtin_pkg(SkinManifest {
        schema_version: 1,
        id: "amber-mist".to_string(),
        name: "琥珀暖雾".to_string(),
        version: "1.0.0".to_string(),
        author: Some("OwnCore.RDP".to_string()),
        description: Some(
            "深色暖琥珀红铜暮光与浅色象牙杏雾双主题氛围，柔和护眼、长时间阅读舒适。".to_string(),
        ),
        preview: None,
        preferred_theme: ThemeMode::System,
        preferred_material: WindowMaterial::Glass,
        dark: SkinThemeTokens {
            accent_color: Some("#f59e0b".to_string()),
            backdrop: BackdropSpec::GradientMesh(dark_mesh),
            palette: None,
            card_radius_px: None,
            glass: Some(balanced),
        },
        light: SkinThemeTokens {
            accent_color: Some("#d97706".to_string()),
            backdrop: BackdropSpec::GradientMesh(light_mesh),
            palette: None,
            card_radius_px: None,
            glass: Some(balanced),
        },
    })
}

/// 4. `emerald-depth`：翡翠深海，深海青翠与玉雾薄荷渐变光场 + 柔雾沉浸（Frosted）预设。
fn builtin_emerald_depth_skin() -> SkinPackage {
    let frosted = GlassTuning::for_preset(GlassPreset::Frosted);

    let dark_mesh = GradientMeshSpec {
        angle_deg: 160.0,
        linear_stops: vec![
            LinearStop::new(0.00, "#061210"),
            LinearStop::new(0.52, "#091819"),
            LinearStop::new(1.00, "#071115"),
        ],
        radials: vec![
            RadialOrb::new(0.14, 0.14, 0.66, 0.56, "#10b981", 0.36, 0.70),
            RadialOrb::new(0.86, 0.18, 0.60, 0.52, "#14b8a6", 0.30, 0.68),
            RadialOrb::new(0.54, 0.90, 0.64, 0.56, "#0ea5e9", 0.28, 0.72),
        ],
    };

    let light_mesh = GradientMeshSpec {
        angle_deg: 160.0,
        linear_stops: vec![
            LinearStop::new(0.00, "#edfbf5"),
            LinearStop::new(0.52, "#e8f8f5"),
            LinearStop::new(1.00, "#edf6fa"),
        ],
        radials: vec![
            RadialOrb::new(0.14, 0.12, 0.66, 0.56, "#34d399", 0.36, 0.70),
            RadialOrb::new(0.86, 0.18, 0.58, 0.50, "#2dd4bf", 0.34, 0.68),
            RadialOrb::new(0.52, 0.90, 0.60, 0.54, "#7dd3fc", 0.34, 0.72),
        ],
    };

    make_builtin_pkg(SkinManifest {
        schema_version: 1,
        id: "emerald-depth".to_string(),
        name: "翡翠深海".to_string(),
        version: "1.0.0".to_string(),
        author: Some("OwnCore.RDP".to_string()),
        description: Some(
            "深海青翠与玉雾薄荷渐变光场，搭配柔雾沉浸磨砂卡片，沉静专注。".to_string(),
        ),
        preview: None,
        preferred_theme: ThemeMode::System,
        preferred_material: WindowMaterial::Glass,
        dark: SkinThemeTokens {
            accent_color: Some("#10b981".to_string()),
            backdrop: BackdropSpec::GradientMesh(dark_mesh),
            palette: None,
            card_radius_px: None,
            glass: Some(frosted),
        },
        light: SkinThemeTokens {
            accent_color: Some("#059669".to_string()),
            backdrop: BackdropSpec::GradientMesh(light_mesh),
            palette: None,
            card_radius_px: None,
            glass: Some(frosted),
        },
    })
}
