//! 皮肤目录与托管壁纸管理器、示例模板生成、热重载及 `notify` 文件系统监听封装。

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::UNIX_EPOCH;

use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use sha2::{Digest, Sha256};

use crate::archive::{
    atomic_replace_file, export_skin_zip, import_skin_zip, tmp_sibling_path, validate_image_bytes,
};
use crate::builtins::builtin_skin_packages;
use crate::clashtest_compat::{append_ignored_css_note, parse_manifest_auto};
use crate::manifest::{
    BackdropSource, BackdropSpec, DEFAULT_SKIN_ID, EffectiveBackdrop, GradientMeshSpec, LinearStop,
    RadialOrb, SKIN_MANIFEST_SCHEMA_VERSION, SkinExportRequest, SkinManifest, SkinPackage,
    SkinSummary, SkinThemeTokens, clean_relative_image_path, is_builtin_skin_id, is_valid_skin_id,
};
use crate::theme::{
    AppearanceSettings, GlassPreset, GlassTuning, ResolvedTheme, ThemeMode, WindowMaterial,
};
use crate::{SkinError, SkinResult};

/// 默认外部皮肤目录。
pub const DEFAULT_SKINS_DIR: &str = "./data/skins";
/// 默认托管自定义壁纸目录。
pub const DEFAULT_WALLPAPERS_DIR: &str = "./data/wallpapers";
/// 示例皮肤模板固定 ID。
pub const SAMPLE_SKIN_ID: &str = "sample-liquid-skin";

/// 目录监听事件载荷（过滤了临时 `.stage-skin-*` / `.bak` / `.tmp` 噪声）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkinWatchEvent {
    pub paths: Vec<PathBuf>,
}

/// 基于 `notify` 的皮肤目录热重载监听器（Drop 时自动停止监听）。
pub struct SkinDirWatcher {
    _watcher: RecommendedWatcher,
    watched_dir: PathBuf,
}

impl SkinDirWatcher {
    /// 启动对指定皮肤目录的递归变更监听。
    pub fn start<F>(skins_dir: impl AsRef<Path>, on_change: F) -> SkinResult<Self>
    where
        F: Fn(SkinWatchEvent) + Send + 'static,
    {
        let dir = skins_dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let mut watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
            let Ok(event) = res else {
                return;
            };
            if matches!(event.kind, EventKind::Access(_)) {
                return;
            }
            let meaningful: Vec<PathBuf> = event
                .paths
                .into_iter()
                .filter(|p| !is_transient_skin_path(p))
                .collect();
            if !meaningful.is_empty() {
                on_change(SkinWatchEvent { paths: meaningful });
            }
        })
        .map_err(|err| SkinError::Watch(format!("创建皮肤目录监听器失败: {err}")))?;

        watcher
            .watch(&dir, RecursiveMode::Recursive)
            .map_err(|err| SkinError::Watch(format!("监听皮肤目录失败: {err}")))?;

        Ok(Self {
            _watcher: watcher,
            watched_dir: dir,
        })
    }

    /// 返回当前正在监听的目录路径。
    #[must_use]
    pub fn watched_dir(&self) -> &Path {
        &self.watched_dir
    }
}

/// 皮肤插件与托管壁纸总控管理器（线程安全，支持热重载、导入/导出与壁纸去重 GC）。
pub struct SkinManager {
    skins_dir: PathBuf,
    wallpapers_dir: PathBuf,
    catalog: RwLock<SkinCatalog>,
}

#[derive(Default)]
struct SkinCatalog {
    skins: HashMap<String, SkinPackage>,
    order: Vec<String>,
}

impl SkinManager {
    /// 初始化皮肤管理器并执行首次扫描加载（始终内置 4 套零位图光学皮肤）。
    pub fn new(skins_dir: impl Into<PathBuf>, wallpapers_dir: impl Into<PathBuf>) -> Self {
        let mut skins_dir = skins_dir.into();
        if skins_dir.as_os_str().is_empty() {
            skins_dir = PathBuf::from(DEFAULT_SKINS_DIR);
        }
        let mut wallpapers_dir = wallpapers_dir.into();
        if wallpapers_dir.as_os_str().is_empty() {
            wallpapers_dir = PathBuf::from(DEFAULT_WALLPAPERS_DIR);
        }

        let manager = Self {
            skins_dir,
            wallpapers_dir,
            catalog: RwLock::new(SkinCatalog::default()),
        };
        let _ = manager.reload_skins();
        manager
    }

    /// 使用默认相对路径 `./data/skins` 与 `./data/wallpapers` 初始化管理器。
    #[must_use]
    pub fn with_default_dirs() -> Self {
        Self::new(DEFAULT_SKINS_DIR, DEFAULT_WALLPAPERS_DIR)
    }

    /// 返回外部皮肤目录路径。
    #[must_use]
    pub fn skins_dir(&self) -> &Path {
        &self.skins_dir
    }

    /// 返回托管自定义壁纸目录路径。
    #[must_use]
    pub fn wallpapers_dir(&self) -> &Path {
        &self.wallpapers_dir
    }

    /// 热重载外部皮肤目录，重建内存中的完整皮肤目录（内置 4 套在前，外部皮肤按名称排序）。
    pub fn reload_skins(&self) -> SkinResult<Vec<SkinSummary>> {
        let mut next_skins: HashMap<String, SkinPackage> = HashMap::new();
        let mut builtin_order: Vec<String> = Vec::with_capacity(4);

        for pkg in builtin_skin_packages() {
            builtin_order.push(pkg.manifest.id.clone());
            next_skins.insert(pkg.manifest.id.clone(), pkg);
        }

        let mut external_ids: Vec<String> = Vec::new();
        match fs::read_dir(&self.skins_dir) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if !path.is_dir() {
                        continue;
                    }
                    let Some(dir_name) = path.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if dir_name.starts_with('.') || dir_name.ends_with(".bak") {
                        continue;
                    }

                    match load_external_skin_dir(&path) {
                        Ok(pkg) => {
                            let id = pkg.manifest.id.clone();
                            if is_builtin_skin_id(&id) || next_skins.contains_key(&id) {
                                tracing::warn!(
                                    skin_id = %id,
                                    dir = %path.display(),
                                    "忽略与内置或已加载皮肤 ID 冲突的外部目录"
                                );
                                continue;
                            }
                            external_ids.push(id.clone());
                            next_skins.insert(id, pkg);
                        }
                        Err(err) => {
                            tracing::warn!(
                                dir = %path.display(),
                                error = %err,
                                "跳过无效的外部皮肤目录"
                            );
                        }
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }

        external_ids.sort_by(|a, b| {
            let name_a = next_skins
                .get(a)
                .map(|p| p.manifest.name.to_lowercase())
                .unwrap_or_default();
            let name_b = next_skins
                .get(b)
                .map(|p| p.manifest.name.to_lowercase())
                .unwrap_or_default();
            name_a.cmp(&name_b).then_with(|| a.cmp(b))
        });

        let mut order = builtin_order;
        order.extend(external_ids);

        let summaries = order
            .iter()
            .filter_map(|id| next_skins.get(id).map(SkinPackage::to_summary))
            .collect::<Vec<_>>();

        let mut guard = self.catalog.write().unwrap_or_else(|e| e.into_inner());
        guard.skins = next_skins;
        guard.order = order;

        Ok(summaries)
    }

    /// 列出所有已加载皮肤（内置 + 外部）的轻量目录摘要。
    #[must_use]
    pub fn list_summaries(&self) -> Vec<SkinSummary> {
        let guard = self.catalog.read().unwrap_or_else(|e| e.into_inner());
        guard
            .order
            .iter()
            .filter_map(|id| guard.skins.get(id).map(SkinPackage::to_summary))
            .collect()
    }

    /// 按 ID 获取完整皮肤包副本。
    #[must_use]
    pub fn get_skin(&self, id: &str) -> Option<SkinPackage> {
        let clean = id.trim().to_ascii_lowercase();
        let guard = self.catalog.read().unwrap_or_else(|e| e.into_inner());
        guard.skins.get(&clean).cloned()
    }

    /// 获取当前生效皮肤包（若设置的 ID 不存在则安全回退至 `default`）。
    #[must_use]
    pub fn resolve_active_skin(&self, settings: &AppearanceSettings) -> SkinPackage {
        let clean = settings.active_skin_id.trim().to_ascii_lowercase();
        let guard = self.catalog.read().unwrap_or_else(|e| e.into_inner());
        guard
            .skins
            .get(&clean)
            .or_else(|| guard.skins.get(DEFAULT_SKIN_ID))
            .cloned()
            .unwrap_or_else(|| {
                builtin_skin_packages()
                    .into_iter()
                    .next()
                    .expect("内置默认皮肤必定存在")
            })
    }

    /// 根据外观配置、明暗模式与托管壁纸槽解析最终生效背景。
    #[must_use]
    pub fn resolve_effective_backdrop(
        &self,
        settings: &AppearanceSettings,
        is_dark: bool,
    ) -> EffectiveBackdrop {
        if settings.use_custom_wallpaper
            && let Some(managed_name) = settings.custom_wallpaper.resolve_for_theme(is_dark)
            && let Some(path) = self.resolve_wallpaper_path(managed_name)
        {
            return EffectiveBackdrop::Wallpaper {
                source: BackdropSource::Custom,
                path,
            };
        }

        let active = self.resolve_active_skin(settings);
        if active.manifest.id == DEFAULT_SKIN_ID {
            return EffectiveBackdrop::None;
        }

        // 先检查皮肤壁纸路径（优先当前明暗侧，空则回退另一侧）
        let skin_wp = if is_dark {
            active
                .dark_wallpaper_path
                .as_ref()
                .or(active.light_wallpaper_path.as_ref())
        } else {
            active
                .light_wallpaper_path
                .as_ref()
                .or(active.dark_wallpaper_path.as_ref())
        };
        if let Some(path) = skin_wp {
            return EffectiveBackdrop::Wallpaper {
                source: BackdropSource::Skin,
                path: path.clone(),
            };
        }

        // 再检查声明式光学渐变网格
        let primary = active.manifest.tokens_for_theme(is_dark);
        let fallback = active.manifest.tokens_for_theme(!is_dark);
        if let Some(spec) = primary
            .backdrop
            .gradient_mesh()
            .or_else(|| fallback.backdrop.gradient_mesh())
        {
            return EffectiveBackdrop::GradientMesh {
                source: BackdropSource::Skin,
                skin_id: active.manifest.id.clone(),
                spec: spec.clone(),
            };
        }

        EffectiveBackdrop::None
    }

    /// 一站式构建当前 GPUI `ResolvedTheme`（自动结合激活皮肤令牌与背景激活态）。
    #[must_use]
    pub fn resolve_theme(
        &self,
        settings: &AppearanceSettings,
        system_is_dark: bool,
        window_focused: bool,
    ) -> ResolvedTheme {
        let is_dark = settings.theme_mode.resolve_is_dark(system_is_dark);
        let active = self.resolve_active_skin(settings);
        let backdrop = self.resolve_effective_backdrop(settings, is_dark);
        let tokens = active.manifest.tokens_for_theme(is_dark);
        ResolvedTheme::resolve(
            settings,
            Some(tokens),
            system_is_dark,
            backdrop.is_active(),
            window_focused,
        )
    }

    /// 校验并导入用户选择的本机壁纸到 `./data/wallpapers/wp-<sha256[:16]>.<ext>`。
    ///
    /// 按文件魔数与图像头校验真实 PNG / JPEG / WebP（<= 25 MB），相同内容自动 SHA-256 去重，
    /// 采用临时 `.tmp` 文件原子写入防止半写损坏。
    pub fn import_wallpaper_file(&self, src_path: impl AsRef<Path>) -> SkinResult<String> {
        let path = src_path.as_ref();
        if path.as_os_str().is_empty() {
            return Err(SkinError::UnsupportedImage("未选择壁纸文件".to_string()));
        }
        let meta = fs::metadata(path)?;
        if meta.is_dir() {
            return Err(SkinError::UnsupportedImage(
                "所选路径是目录而非图片文件".to_string(),
            ));
        }
        if meta.len() == 0 {
            return Err(SkinError::UnsupportedImage("壁纸文件为空".to_string()));
        }
        if meta.len() > crate::archive::MAX_WALLPAPER_BYTES {
            return Err(SkinError::ImageTooLarge {
                size_bytes: meta.len(),
                max_bytes: crate::archive::MAX_WALLPAPER_BYTES,
            });
        }

        let raw = fs::read(path)?;
        let declared_ext = path.extension().and_then(|e| e.to_str());
        self.import_wallpaper_bytes(&raw, declared_ext)
    }

    /// 直接校验内存图片字节并托管至壁纸目录（支持内容 SHA-256 去重与原子写入）。
    pub fn import_wallpaper_bytes(
        &self,
        raw: &[u8],
        declared_ext: Option<&str>,
    ) -> SkinResult<String> {
        let kind = validate_image_bytes(raw, declared_ext)?;

        let digest = Sha256::digest(raw);
        let hash_hex = hex::encode(digest);
        let short_hash = &hash_hex[..16];
        let filename = format!("wp-{short_hash}.{}", kind.extension());

        fs::create_dir_all(&self.wallpapers_dir)?;
        let dest_path = self.wallpapers_dir.join(&filename);

        // 内容哈希去重：同哈希文件已存在且字节长度一致时直接复用
        if let Ok(existing) = fs::metadata(&dest_path)
            && existing.is_file()
            && existing.len() == raw.len() as u64
        {
            return Ok(filename);
        }

        write_file_atomic(&dest_path, raw)?;

        Ok(filename)
    }

    /// 安全解析托管壁纸文件名对应的绝对/磁盘路径（拦截路径穿越与非法后缀）。
    #[must_use]
    pub fn resolve_wallpaper_path(&self, managed_name: &str) -> Option<PathBuf> {
        let clean = validate_managed_wallpaper_name(managed_name).ok()?;
        let full = self.wallpapers_dir.join(&clean);
        if full.is_file() { Some(full) } else { None }
    }

    /// 清理壁纸目录中不再被任何槽位引用的 `wp-*` 托管壁纸，返回已回收文件数。
    pub fn prune_unused_wallpapers<S: AsRef<str>>(&self, referenced: &[S]) -> SkinResult<usize> {
        let mut keep: HashSet<String> = HashSet::with_capacity(referenced.len());
        for item in referenced {
            if let Ok(clean) = validate_managed_wallpaper_name(item.as_ref()) {
                keep.insert(clean);
            }
        }

        let entries = match fs::read_dir(&self.wallpapers_dir) {
            Ok(rd) => rd,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(err) => return Err(err.into()),
        };

        let mut pruned = 0usize;
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.starts_with("wp-") {
                continue;
            }
            if !keep.contains(name) && fs::remove_file(&path).is_ok() {
                pruned += 1;
            }
        }

        Ok(pruned)
    }

    /// 按当前外观设置自动回收未引用壁纸。
    pub fn prune_unused_wallpapers_for_settings(
        &self,
        settings: &AppearanceSettings,
    ) -> SkinResult<usize> {
        let refs = settings.custom_wallpaper.referenced_files();
        self.prune_unused_wallpapers(&refs)
    }

    /// 安全导入 `.zip` 皮肤包（兼容 OwnCore 原生包与 ClashTest 皮肤包）。
    pub fn import_zip(&self, zip_path: impl AsRef<Path>) -> SkinResult<SkinPackage> {
        import_skin_zip(self, zip_path.as_ref())
    }

    /// 导出当前外观配置为可分享的标准 `.zip` 皮肤包。
    pub fn export_zip(
        &self,
        dest_zip_path: impl AsRef<Path>,
        req: &SkinExportRequest,
        settings: &AppearanceSettings,
    ) -> SkinResult<PathBuf> {
        export_skin_zip(self, dest_zip_path.as_ref(), req, settings)
    }

    /// 在 `./data/skins/sample-liquid-skin/` 生成可编辑的声明式示例皮肤插件模板并立即加载。
    pub fn create_sample_template(&self) -> SkinResult<SkinPackage> {
        let dir = self.skins_dir.join(SAMPLE_SKIN_ID);
        fs::create_dir_all(&dir)?;

        let balanced = GlassTuning::for_preset(GlassPreset::Balanced);
        let manifest = SkinManifest {
            schema_version: SKIN_MANIFEST_SCHEMA_VERSION,
            id: SAMPLE_SKIN_ID.to_string(),
            name: "示例插件皮肤".to_string(),
            version: "1.0.0".to_string(),
            author: Some("OwnCore.RDP".to_string()),
            description: Some(
                "可编辑的外部声明式皮肤模板：可直接修改 skin.json、放入 PNG/JPG/WebP 壁纸或调整渐变网格，保存后热重载立即生效。"
                    .to_string(),
            ),
            preview: None,
            preferred_theme: ThemeMode::System,
            preferred_material: WindowMaterial::Glass,
            dark: SkinThemeTokens {
                accent_color: Some("#8b5cf6".to_string()),
                backdrop: BackdropSpec::GradientMesh(GradientMeshSpec {
                    angle_deg: 155.0,
                    linear_stops: vec![
                        LinearStop::new(0.00, "#0b0816"),
                        LinearStop::new(0.52, "#130e24"),
                        LinearStop::new(1.00, "#0a0b17"),
                    ],
                    radials: vec![
                        RadialOrb::new(0.18, 0.14, 0.66, 0.54, "#8b5cf6", 0.42, 0.70),
                        RadialOrb::new(0.84, 0.20, 0.58, 0.50, "#ec4899", 0.28, 0.68),
                        RadialOrb::new(0.52, 0.90, 0.62, 0.54, "#3b82f6", 0.30, 0.72),
                    ],
                }),
                palette: None,
                card_radius_px: Some(18),
                glass: Some(balanced),
            },
            light: SkinThemeTokens {
                accent_color: Some("#7c3aed".to_string()),
                backdrop: BackdropSpec::GradientMesh(GradientMeshSpec {
                    angle_deg: 155.0,
                    linear_stops: vec![
                        LinearStop::new(0.00, "#f5f2ff"),
                        LinearStop::new(0.52, "#f8f1fb"),
                        LinearStop::new(1.00, "#eef4ff"),
                    ],
                    radials: vec![
                        RadialOrb::new(0.18, 0.14, 0.66, 0.54, "#a78bfa", 0.42, 0.70),
                        RadialOrb::new(0.84, 0.20, 0.58, 0.50, "#f9a8d4", 0.36, 0.68),
                        RadialOrb::new(0.52, 0.90, 0.62, 0.54, "#93c5fd", 0.36, 0.72),
                    ],
                }),
                palette: None,
                card_radius_px: Some(18),
                glass: Some(balanced),
            },
        };

        let mut raw_manifest = serde_json::to_vec_pretty(&manifest)?;
        raw_manifest.push(b'\n');
        write_file_atomic(&dir.join("skin.json"), &raw_manifest)?;

        let readme = "\
OwnCore.RDP 声明式皮肤插件模板说明
====================================

1. 目录结构
   - skin.json : 声明式皮肤清单（Schema v1），定义深浅两套强调色、壁纸或光学渐变网格、圆角（8..24 px）与默认液态玻璃参数。
   - assets/   : 可选图片目录，可放入 PNG / JPEG / WebP 壁纸，并在 skin.json 的 dark/light.backdrop 中配置 {\"type\": \"wallpaper\", \"value\": \"assets/bg.webp\"}。

2. 快速调试
   修改本目录中的文件后，客户端监听器会自动触发热重载，或在外观工坊中点击刷新目录立即生效。

3. 兼容提示
   OwnCore.RDP 同时支持直接导入 ClashTest 导出的 .zip 皮肤包，自动提取外观参数与深浅壁纸并安全忽略 Web 专用 theme.css。
";
        write_file_atomic(&dir.join("README.txt"), readme.as_bytes())?;

        self.reload_skins()?;
        self.get_skin(SAMPLE_SKIN_ID)
            .ok_or_else(|| SkinError::InvalidManifest("示例皮肤模板生成后加载失败".to_string()))
    }

    /// 卸载外部已安装皮肤（拒绝删除内置皮肤或目录外路径）。
    pub fn delete_skin(&self, skin_id: &str) -> SkinResult<()> {
        let id = skin_id.trim().to_ascii_lowercase();
        if !is_valid_skin_id(&id) {
            return Err(SkinError::InvalidSkinId(format!(
                "无效的皮肤 ID: '{skin_id}'"
            )));
        }
        if is_builtin_skin_id(&id) {
            return Err(SkinError::BuiltinConflict(format!(
                "内置皮肤 '{id}' 不可卸载"
            )));
        }

        let pkg = self
            .get_skin(&id)
            .ok_or_else(|| SkinError::NotFound(format!("未找到已安装的外部皮肤 '{id}'")))?;
        let dir_path = pkg
            .dir_path
            .ok_or_else(|| SkinError::NotFound(format!("皮肤 '{id}' 缺少目录信息")))?;

        let abs_skins = fs::canonicalize(&self.skins_dir)?;
        let abs_target = fs::canonicalize(&dir_path)?;
        if !is_strict_subpath(&abs_skins, &abs_target) {
            return Err(SkinError::SecurityViolation(
                "拒绝删除皮肤目录以外的路径".to_string(),
            ));
        }

        fs::remove_dir_all(&abs_target)?;
        self.reload_skins()?;
        Ok(())
    }

    /// 启动对当前 `skins_dir` 的 `notify` 热重载监听。
    pub fn watch_skins_dir<F>(&self, on_change: F) -> SkinResult<SkinDirWatcher>
    where
        F: Fn(SkinWatchEvent) + Send + 'static,
    {
        SkinDirWatcher::start(&self.skins_dir, on_change)
    }

    /// 启动目录监听并在检测到变更时自动调用 `reload_skins()`，再将最新目录列表回调给调用方。
    pub fn watch_and_reload<F>(self: &Arc<Self>, on_reloaded: F) -> SkinResult<SkinDirWatcher>
    where
        F: Fn(SkinResult<Vec<SkinSummary>>) + Send + 'static,
    {
        let mgr = Arc::clone(self);
        self.watch_skins_dir(move |_event| {
            let res = mgr.reload_skins();
            on_reloaded(res);
        })
    }

    pub(crate) fn merge_compat_notes(
        &self,
        skin_id: &str,
        notes: &[String],
        imported_from_clashtest: bool,
    ) {
        let mut guard = self.catalog.write().unwrap_or_else(|e| e.into_inner());
        if let Some(pkg) = guard.skins.get_mut(skin_id) {
            if imported_from_clashtest {
                pkg.imported_from_clashtest = true;
            }
            for note in notes {
                if !pkg.compat_notes.contains(note) {
                    pkg.compat_notes.push(note.clone());
                }
            }
        }
    }
}

/// 从磁盘目录加载并校验单个外部皮肤（自动兼容 OwnCore 与 ClashTest `skin.json`）。
pub(crate) fn load_external_skin_dir(dir_path: &Path) -> SkinResult<SkinPackage> {
    let manifest_path = dir_path.join("skin.json");
    let raw_manifest = fs::read_to_string(&manifest_path)?;
    let mut parsed = parse_manifest_auto(&raw_manifest, false)?;

    // 若目录内直接存在 .css 文件（例如手工解压 ClashTest 皮肤包），记录忽略提示
    let mut loose_css_files = Vec::new();
    if let Ok(entries) = fs::read_dir(dir_path) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file()
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("css"))
                && let Some(name) = path.file_name().and_then(|n| n.to_str())
            {
                loose_css_files.push(name.to_string());
            }
        }
    }
    if !loose_css_files.is_empty() {
        loose_css_files.sort();
        parsed.imported_from_clashtest = true;
        append_ignored_css_note(&mut parsed.compat_notes, &loose_css_files);
    }

    let abs_dir = fs::canonicalize(dir_path).unwrap_or_else(|_| dir_path.to_path_buf());
    let resolve_img = |rel: Option<&str>| -> Option<PathBuf> {
        let raw_rel = rel?;
        let clean = clean_relative_image_path(raw_rel).ok()?;
        let candidate = abs_dir.join(&clean);
        let abs_candidate = fs::canonicalize(&candidate).ok()?;
        if !abs_candidate.is_file() || !is_strict_subpath(&abs_dir, &abs_candidate) {
            return None;
        }
        Some(abs_candidate)
    };

    let preview_path = resolve_img(parsed.manifest.preview.as_deref());
    let dark_wallpaper_path = resolve_img(parsed.manifest.dark.backdrop.wallpaper_path());
    let light_wallpaper_path = resolve_img(parsed.manifest.light.backdrop.wallpaper_path());

    let installed_at_unix = fs::metadata(&manifest_path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64);

    Ok(SkinPackage {
        manifest: parsed.manifest,
        builtin: false,
        dir_path: Some(abs_dir),
        preview_path,
        dark_wallpaper_path,
        light_wallpaper_path,
        imported_from_clashtest: parsed.imported_from_clashtest,
        compat_notes: parsed.compat_notes,
        installed_at_unix,
    })
}

/// 严格校验托管壁纸文件名（防止路径分隔符与非法后缀）。
pub fn validate_managed_wallpaper_name(name: &str) -> SkinResult<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return Err(SkinError::SecurityViolation(
            "托管壁纸文件名为空或非法".to_string(),
        ));
    }
    if trimmed
        .chars()
        .any(|c| matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
    {
        return Err(SkinError::SecurityViolation(format!(
            "托管壁纸文件名包含非法字符: {name}"
        )));
    }
    let ext = trimmed
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    if !matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp") {
        return Err(SkinError::UnsupportedImage(format!(
            "托管壁纸扩展名不受支持: '.{ext}'"
        )));
    }
    Ok(trimmed.to_string())
}

/// 判断 `target` 是否严格位于 `base` 目录内部（排除相等与父级穿越）。
pub(crate) fn is_strict_subpath(base: &Path, target: &Path) -> bool {
    let Ok(rel) = target.strip_prefix(base) else {
        return false;
    };
    !rel.as_os_str().is_empty()
}

fn write_file_atomic(dest_path: &Path, content: &[u8]) -> SkinResult<()> {
    let tmp_path = tmp_sibling_path(dest_path);
    if let Err(err) = fs::write(&tmp_path, content) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    if let Err(err) = atomic_replace_file(&tmp_path, dest_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

fn is_transient_skin_path(path: &Path) -> bool {
    path.components().any(|comp| {
        let Some(name) = comp.as_os_str().to_str() else {
            return false;
        };
        name.starts_with(".stage-skin-") || name.ends_with(".bak") || name.ends_with(".tmp")
    })
}
