//! OwnCore.RDP GPUI 液态玻璃主题与皮肤插件系统（兼容导入 ClashTest `.zip` 皮肤包）。

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// 内置 4 套零位图光学皮肤标识。
pub const BUILTIN_SKIN_IDS: [&str; 4] = [
    "default",
    "aurora-glass",
    "amber-mist",
    "emerald-depth",
];

/// Windows 窗体材质类型（Win11 22H2+ 原生 DWM 材质，旧版本降级为 Solid）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WindowMaterial {
    #[default]
    Glass,
    Mica,
    Solid,
}

/// 声明式皮肤清单基础结构（与 ClashTest `skin.json` Schema v1 兼容）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkinManifest {
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default)]
    pub preferred_material: WindowMaterial,
}

fn default_version() -> String {
    "1.0.0".to_string()
}

/// 皮肤解析与包安全校验错误类型。
#[derive(Debug, Error)]
pub enum SkinError {
    #[error("皮肤清单格式无效: {0}")]
    InvalidManifest(String),
    #[error("皮肤压缩包触发安全防线拦截: {0}")]
    SecurityViolation(String),
    #[error("文件读写错误: {0}")]
    Io(#[from] std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_skin_count_matches_spec() {
        assert_eq!(BUILTIN_SKIN_IDS.len(), 4);
        assert_eq!(BUILTIN_SKIN_IDS[0], "default");
    }
}
