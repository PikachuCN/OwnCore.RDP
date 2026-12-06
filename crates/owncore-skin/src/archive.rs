//! 皮肤 `.zip` 安全导入/导出管线、图片魔数校验与原子 Staging 回滚安装器。
//!
//! 安全防线：
//! - 压缩包条目数上限 100、总解压体积上限 50 MB、单张图片上限 25 MB；
//! - 严格拦截 Zip-Slip 路径穿越、符号链接、`__MACOSX` 杂项与伪造扩展名；
//! - 按文件魔数与图像头校验真实 PNG / JPEG / WebP；
//! - 使用临时 `.stage-skin-*` 目录 + `.bak` 备份原子替换，失败自动回滚；
//! - 自动识别并兼容导入 `ClashTest` `.zip` 皮肤包（安全忽略 `theme.css` / `backdropCss`）。

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use image::codecs::jpeg::JpegDecoder;
use image::codecs::png::PngDecoder;
use image::codecs::webp::WebPDecoder;
use image::{DynamicImage, ImageDecoder, ImageFormat, Limits, RgbaImage};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::clashtest_compat::append_ignored_css_note;
use crate::manager::{SkinManager, is_strict_subpath, load_external_skin_dir};
use crate::manifest::{
    BackdropSpec, SKIN_MANIFEST_SCHEMA_VERSION, SkinExportRequest, SkinManifest, SkinPackage,
    clean_relative_image_path, is_builtin_skin_id, slugify_skin_id,
};
use crate::theme::AppearanceSettings;
use crate::{SkinError, SkinResult};

/// 压缩包允许的最大文件/目录条目总数。
pub const MAX_ZIP_ENTRIES: usize = 100;
/// 压缩包允许的最大解压后总字节数（50 MiB）。
pub const MAX_ZIP_UNCOMPRESSED_BYTES: u64 = 50 * 1024 * 1024;
/// 单张壁纸或皮肤图片允许的最大字节数（25 MiB）。
pub const MAX_WALLPAPER_BYTES: u64 = 25 * 1024 * 1024;
/// 图片单边最大允许尺寸（像素），防范低体积高像素图像解压炸弹。
pub const MAX_IMAGE_DIMENSION: u32 = 8192;
/// 图片总像素上限（40 MP），防范解码与模糊管线峰值内存膨胀。
pub const MAX_IMAGE_PIXELS: u64 = 40_000_000;
/// 图像解码器单次分配内存上限（256 MiB）。
pub const MAX_IMAGE_DECODE_ALLOC_BYTES: u64 = 256 * 1024 * 1024;

/// 构造统一的图像安全解码上限（限制单边 8192 px 与解码内存 256 MiB）。
#[must_use]
pub fn image_decode_limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_DIMENSION);
    limits.max_image_height = Some(MAX_IMAGE_DIMENSION);
    limits.max_alloc = Some(MAX_IMAGE_DECODE_ALLOC_BYTES);
    limits
}

static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

/// 经过魔数与图像头验证的受支持图片格式（严格对齐精简 `image` 特性集）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ImageKind {
    Png,
    Jpeg,
    Webp,
}

impl ImageKind {
    /// 返回规范小写扩展名（不含前导点）。
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Jpeg => "jpg",
            Self::Webp => "webp",
        }
    }

    /// 返回可读格式名称。
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Png => "PNG",
            Self::Jpeg => "JPEG",
            Self::Webp => "WebP",
        }
    }

    /// 转换为 `image::ImageFormat`。
    #[must_use]
    pub const fn image_format(self) -> ImageFormat {
        match self {
            Self::Png => ImageFormat::Png,
            Self::Jpeg => ImageFormat::Jpeg,
            Self::Webp => ImageFormat::WebP,
        }
    }

    /// 检查给定小写扩展名（不含前导点）是否与真实格式一致。
    #[must_use]
    pub fn matches_ext(self, ext_lower: &str) -> bool {
        match self {
            Self::Png => ext_lower == "png",
            Self::Jpeg => matches!(ext_lower, "jpg" | "jpeg"),
            Self::Webp => ext_lower == "webp",
        }
    }
}

/// 严格按文件头魔数检测图片类型（PNG / JPEG / WebP）。
pub fn detect_image_kind_by_magic(data: &[u8]) -> SkinResult<ImageKind> {
    if data.len() >= 8 && &data[0..8] == b"\x89PNG\r\n\x1a\n" {
        return Ok(ImageKind::Png);
    }
    if data.len() >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF {
        return Ok(ImageKind::Jpeg);
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        return Ok(ImageKind::Webp);
    }
    Err(SkinError::UnsupportedImage(
        "文件魔数校验失败：仅支持真实 PNG、JPEG 或 WebP 图片".to_string(),
    ))
}

/// 完整校验图片体积、文件魔数、扩展名一致性与图像尺寸头（拦截伪造扩展名与损坏图片）。
pub fn validate_image_bytes(data: &[u8], declared_ext: Option<&str>) -> SkinResult<ImageKind> {
    if data.is_empty() {
        return Err(SkinError::UnsupportedImage("图片文件为空".to_string()));
    }
    let size = data.len() as u64;
    if size > MAX_WALLPAPER_BYTES {
        return Err(SkinError::ImageTooLarge {
            size_bytes: size,
            max_bytes: MAX_WALLPAPER_BYTES,
        });
    }

    let kind = detect_image_kind_by_magic(data)?;

    if let Some(ext) = declared_ext
        .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|e| !e.is_empty())
        && !kind.matches_ext(&ext)
    {
        return Err(SkinError::SecurityViolation(format!(
            "检测到伪造图片扩展名：声明为 '.{ext}'，但文件魔数为 {}",
            kind.label()
        )));
    }

    // 读取真实图像头尺寸（挂载解码器上限），拦截伪造魔数前缀与超大尺寸解压炸弹
    let (w, h) = decode_supported_image_dimensions(kind, data)?;
    if w == 0 || h == 0 {
        return Err(SkinError::UnsupportedImage(
            "图片尺寸无效（宽或高为 0）".to_string(),
        ));
    }
    if w > MAX_IMAGE_DIMENSION || h > MAX_IMAGE_DIMENSION {
        return Err(SkinError::UnsupportedImage(format!(
            "图片尺寸 {w}x{h} 超过单边安全上限 {MAX_IMAGE_DIMENSION} px"
        )));
    }
    let total_pixels = u64::from(w) * u64::from(h);
    if total_pixels > MAX_IMAGE_PIXELS {
        return Err(SkinError::UnsupportedImage(format!(
            "图片总像素 {total_pixels}（{w}x{h}）超过安全上限 {MAX_IMAGE_PIXELS}（40 MP）"
        )));
    }

    Ok(kind)
}

/// 按已识别的受支持图片格式直接实例化对应解码器并施加安全上限，读取图像尺寸（避免拉入 `image` 全格式分发跳转表）。
pub fn decode_supported_image_dimensions(kind: ImageKind, data: &[u8]) -> SkinResult<(u32, u32)> {
    let limits = image_decode_limits();
    let map_err = |err: image::ImageError| {
        SkinError::UnsupportedImage(format!(
            "{} 图像头解析失败或尺寸超限: {err}",
            kind.label()
        ))
    };
    match kind {
        ImageKind::Png => {
            let mut decoder =
                PngDecoder::with_limits(Cursor::new(data), limits.clone()).map_err(map_err)?;
            decoder.set_limits(limits).map_err(map_err)?;
            Ok(decoder.dimensions())
        }
        ImageKind::Jpeg => {
            let mut decoder = JpegDecoder::new(Cursor::new(data)).map_err(map_err)?;
            decoder.set_limits(limits).map_err(map_err)?;
            Ok(decoder.dimensions())
        }
        ImageKind::Webp => {
            let mut decoder = WebPDecoder::new(Cursor::new(data)).map_err(map_err)?;
            decoder.set_limits(limits).map_err(map_err)?;
            Ok(decoder.dimensions())
        }
    }
}

/// 按已识别的受支持图片格式直接实例化对应解码器并施加安全上限，解码为 `RgbaImage`（避免 `ImageReader` 全格式分发）。
pub fn decode_supported_image_rgba(kind: ImageKind, data: &[u8]) -> SkinResult<RgbaImage> {
    let limits = image_decode_limits();
    let dyn_img = match kind {
        ImageKind::Png => {
            let mut decoder = PngDecoder::with_limits(Cursor::new(data), limits.clone())?;
            decoder.set_limits(limits)?;
            DynamicImage::from_decoder(decoder)?
        }
        ImageKind::Jpeg => {
            let mut decoder = JpegDecoder::new(Cursor::new(data))?;
            decoder.set_limits(limits)?;
            DynamicImage::from_decoder(decoder)?
        }
        ImageKind::Webp => {
            let mut decoder = WebPDecoder::new(Cursor::new(data))?;
            decoder.set_limits(limits)?;
            DynamicImage::from_decoder(decoder)?
        }
    };
    Ok(dyn_img.to_rgba8())
}

/// RAII 临时 Staging 目录守卫：出错或提前返回时自动清理，安装成功后 `disarm`。
struct StageDirGuard {
    path: PathBuf,
    armed: bool,
}

impl StageDirGuard {
    fn create_in(parent: &Path) -> SkinResult<Self> {
        fs::create_dir_all(parent)?;
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(".stage-skin-{pid}-{seq}"));
            match fs::create_dir(&candidate) {
                Ok(()) => {
                    return Ok(Self {
                        path: candidate,
                        armed: true,
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err.into()),
            }
        }
        Err(SkinError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "无法创建唯一的皮肤临时解压目录",
        )))
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StageDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// 安全校验并安装 `.zip` 皮肤包（兼容 OwnCore 原生包与 ClashTest 皮肤包）。
pub fn import_skin_zip(manager: &SkinManager, zip_path: &Path) -> SkinResult<SkinPackage> {
    if zip_path.as_os_str().is_empty() {
        return Err(SkinError::InvalidManifest(
            "未指定皮肤压缩包路径".to_string(),
        ));
    }

    let file = File::open(zip_path)?;
    let mut archive = ZipArchive::new(file)?;

    let entry_count = archive.len();
    if entry_count == 0 {
        return Err(SkinError::InvalidManifest("皮肤压缩包为空".to_string()));
    }
    if entry_count > MAX_ZIP_ENTRIES {
        return Err(SkinError::SecurityViolation(format!(
            "皮肤包内条目数量（{entry_count}）超过安全上限（最多 {MAX_ZIP_ENTRIES} 个）"
        )));
    }

    // 第一遍扫描：全面拦截符号链接、Zip-Slip 路径穿越，并定位 skin.json 布局（扁平或单层目录）
    let mut root_manifest_found = false;
    let mut single_dir_manifest_prefixes: Vec<String> = Vec::new();

    for idx in 0..entry_count {
        let entry = archive.by_index(idx)?;
        let raw_name = entry.name()?.into_owned();

        validate_zip_entry_safety(&entry, &raw_name)?;

        if entry.is_dir() {
            continue;
        }

        let norm = normalize_zip_rel_path(&raw_name)?;
        if is_ignored_macos_entry(&norm) {
            continue;
        }

        if norm == "skin.json" {
            root_manifest_found = true;
        } else if let Some(prefix) = norm.strip_suffix("/skin.json")
            && !prefix.contains('/')
            && !prefix.is_empty()
        {
            single_dir_manifest_prefixes.push(format!("{prefix}/"));
        }
    }

    let strip_prefix = if root_manifest_found {
        String::new()
    } else if single_dir_manifest_prefixes.len() == 1 {
        single_dir_manifest_prefixes.remove(0)
    } else {
        return Err(SkinError::InvalidManifest(
            "皮肤包缺少有效的 skin.json 清单文件（必须位于根目录或唯一顶层文件夹下）".to_string(),
        ));
    };

    // 第二遍解压到独立临时 Staging 目录（严格限制总解压字节、文件白名单与图片魔数）
    let mut stage = StageDirGuard::create_in(manager.skins_dir())?;
    let abs_stage = fs::canonicalize(stage.path())?;
    let mut total_extracted: u64 = 0;
    let mut ignored_css_files: Vec<String> = Vec::new();

    for idx in 0..entry_count {
        let mut entry = archive.by_index(idx)?;
        let raw_name = entry.name()?.into_owned();

        if entry.is_dir() {
            continue;
        }

        let mut norm = normalize_zip_rel_path(&raw_name)?;
        if is_ignored_macos_entry(&norm) {
            continue;
        }

        if !strip_prefix.is_empty() {
            let Some(stripped) = norm.strip_prefix(&strip_prefix) else {
                // 拒绝顶层目录外的杂项或逃逸文件
                return Err(SkinError::SecurityViolation(format!(
                    "皮肤包包含位于主目录外的非法条目: {raw_name}"
                )));
            };
            norm = stripped.to_string();
        }

        if norm.is_empty() || is_ignored_macos_entry(&norm) {
            continue;
        }

        // 二次检查剥离前缀后的相对路径安全性
        let rel_path = safe_relative_path(&norm)?;
        let ext = rel_path
            .extension()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();

        // 限制读取字节数，防止伪造中央目录大小的 Zip 炸弹
        let remaining = MAX_ZIP_UNCOMPRESSED_BYTES.saturating_sub(total_extracted);
        if entry.size() > remaining {
            return Err(SkinError::SecurityViolation(
                "皮肤包解压后体积超过 50 MB 安全上限".to_string(),
            ));
        }

        let mut data = Vec::new();
        let read_limit = remaining.saturating_add(1);
        (&mut entry).take(read_limit).read_to_end(&mut data)?;
        total_extracted = total_extracted.saturating_add(data.len() as u64);
        if total_extracted > MAX_ZIP_UNCOMPRESSED_BYTES {
            return Err(SkinError::SecurityViolation(
                "皮肤包解压后体积超过 50 MB 安全上限".to_string(),
            ));
        }

        match ext.as_str() {
            "css" => {
                // ClashTest 兼容模式：安全忽略 Web 专用 CSS 文件，绝不落盘执行
                ignored_css_files.push(norm);
                continue;
            }
            "png" | "jpg" | "jpeg" | "webp" => {
                validate_image_bytes(&data, Some(&ext))?;
            }
            "json" | "txt" | "md" => {}
            _ => {
                return Err(SkinError::SecurityViolation(format!(
                    "皮肤包包含不受支持或高风险的文件类型: {norm}"
                )));
            }
        }

        let dest_path = abs_stage.join(&rel_path);
        if !is_strict_subpath(&abs_stage, &dest_path) {
            return Err(SkinError::SecurityViolation(format!(
                "检测到路径穿越风险: {raw_name}"
            )));
        }

        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dest_path, &data)?;
    }

    // 在 Staging 目录内解析并校验 skin.json（自动触发 ClashTest 兼容解析）
    let staged_pkg = load_external_skin_dir(stage.path())?;
    let skin_id = staged_pkg.manifest.id.clone();
    if is_builtin_skin_id(&skin_id) {
        return Err(SkinError::BuiltinConflict(format!(
            "皮肤 ID '{skin_id}' 与内置皮肤冲突，拒绝覆盖"
        )));
    }

    // 使用 .bak 原子替换已有目录，并在失败时自动回滚
    let final_dir = manager.skins_dir().join(&skin_id);
    let backup_dir = manager.skins_dir().join(format!("{skin_id}.bak"));
    if backup_dir.exists() {
        let _ = fs::remove_dir_all(&backup_dir);
    }

    let had_old = if final_dir.exists() {
        fs::rename(&final_dir, &backup_dir)?;
        true
    } else {
        false
    };

    if let Err(err) = fs::rename(stage.path(), &final_dir) {
        if had_old {
            let _ = fs::rename(&backup_dir, &final_dir);
        }
        return Err(err.into());
    }

    stage.disarm();
    if had_old {
        let _ = fs::remove_dir_all(&backup_dir);
    }

    manager.reload_skins()?;

    let mut installed = manager.get_skin(&skin_id).ok_or_else(|| {
        SkinError::InvalidManifest(format!("皮肤 '{skin_id}' 安装后未能成功加载"))
    })?;

    if !ignored_css_files.is_empty() {
        installed.imported_from_clashtest = true;
        append_ignored_css_note(&mut installed.compat_notes, &ignored_css_files);
        manager.merge_compat_notes(&skin_id, &installed.compat_notes, true);
    }

    Ok(installed)
}

/// 将当前外观配置（含活动皮肤令牌、自定义壁纸与液态玻璃参数）导出为标准 `.zip` 皮肤包。
pub fn export_skin_zip(
    manager: &SkinManager,
    dest_zip_path: &Path,
    req: &SkinExportRequest,
    settings: &AppearanceSettings,
) -> SkinResult<PathBuf> {
    if dest_zip_path.as_os_str().is_empty() {
        return Err(SkinError::InvalidManifest("导出路径不能为空".to_string()));
    }
    let name = req.name.trim();
    if name.is_empty() {
        return Err(SkinError::InvalidManifest("请填写皮肤名称".to_string()));
    }

    let id = slugify_skin_id(req.id.as_deref(), name);
    let version = req
        .version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("1.0.0")
        .to_string();
    let author = req
        .author
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("OwnCore.RDP User")
        .to_string();
    let description = req
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("由 OwnCore.RDP 外观工坊导出的声明式液态玻璃皮肤包")
        .to_string();

    let mut normalized = settings.clone();
    normalized.normalize();

    let active_pkg = manager.get_skin(&normalized.active_skin_id);
    let mut manifest = SkinManifest {
        schema_version: SKIN_MANIFEST_SCHEMA_VERSION,
        id,
        name: name.to_string(),
        version,
        author: Some(author),
        description: Some(description),
        preview: None,
        preferred_theme: normalized.theme_mode,
        preferred_material: normalized.window_material,
        dark: active_pkg
            .as_ref()
            .map(|p| p.manifest.dark.clone())
            .unwrap_or_default(),
        light: active_pkg
            .as_ref()
            .map(|p| p.manifest.light.clone())
            .unwrap_or_default(),
    };

    manifest.dark.glass = Some(normalized.glass);
    manifest.light.glass = Some(normalized.glass);

    // 收集需要打包进 assets/ 的图片文件：zip 相对路径 -> 磁盘源路径
    let mut bundled_assets: BTreeMap<String, PathBuf> = BTreeMap::new();

    let mut queue_image = |src_path: Option<PathBuf>, base_name: &str| -> Option<String> {
        let src = src_path?;
        if !src.is_file() {
            return None;
        }
        let ext = src
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)?;
        if !matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp") {
            return None;
        }
        let rel = format!("assets/{base_name}.{ext}");
        bundled_assets.insert(rel.clone(), src);
        Some(rel)
    };

    if normalized.use_custom_wallpaper {
        manifest.dark.backdrop = BackdropSpec::None;
        manifest.light.backdrop = BackdropSpec::None;

        if normalized.custom_wallpaper.separate_by_theme {
            if let Some(dark_name) = normalized.custom_wallpaper.dark.as_deref()
                && let Some(rel) =
                    queue_image(manager.resolve_wallpaper_path(dark_name), "wallpaper-dark")
            {
                manifest.dark.backdrop = BackdropSpec::Wallpaper(rel);
            }
            if let Some(light_name) = normalized.custom_wallpaper.light.as_deref()
                && let Some(rel) = queue_image(
                    manager.resolve_wallpaper_path(light_name),
                    "wallpaper-light",
                )
            {
                manifest.light.backdrop = BackdropSpec::Wallpaper(rel);
            }
            if let Some(shared_name) = normalized.custom_wallpaper.shared.as_deref() {
                if !manifest.dark.has_backdrop()
                    && let Some(rel) = queue_image(
                        manager.resolve_wallpaper_path(shared_name),
                        "wallpaper-shared",
                    )
                {
                    manifest.dark.backdrop = BackdropSpec::Wallpaper(rel);
                }
                if !manifest.light.has_backdrop()
                    && let Some(rel) = queue_image(
                        manager.resolve_wallpaper_path(shared_name),
                        "wallpaper-shared",
                    )
                {
                    manifest.light.backdrop = BackdropSpec::Wallpaper(rel);
                }
            }
        } else if let Some(shared_name) = normalized.custom_wallpaper.shared.as_deref()
            && let Some(rel) = queue_image(manager.resolve_wallpaper_path(shared_name), "wallpaper")
        {
            manifest.dark.backdrop = BackdropSpec::Wallpaper(rel.clone());
            manifest.light.backdrop = BackdropSpec::Wallpaper(rel);
        }
    } else if let Some(pkg) = active_pkg.as_ref()
        && !pkg.builtin
        && let Some(dir) = pkg.dir_path.as_ref()
    {
        if let Some(rel) = pkg.manifest.dark.backdrop.wallpaper_path()
            && let Ok(clean) = clean_relative_image_path(rel)
            && let Some(bundled) = queue_image(Some(dir.join(&clean)), "wallpaper-dark")
        {
            manifest.dark.backdrop = BackdropSpec::Wallpaper(bundled);
        }
        if let Some(rel) = pkg.manifest.light.backdrop.wallpaper_path()
            && let Ok(clean) = clean_relative_image_path(rel)
            && let Some(bundled) = queue_image(Some(dir.join(&clean)), "wallpaper-light")
        {
            manifest.light.backdrop = BackdropSpec::Wallpaper(bundled);
        }
    }

    manifest.preview = manifest
        .dark
        .backdrop
        .wallpaper_path()
        .or_else(|| manifest.light.backdrop.wallpaper_path())
        .map(ToString::to_string);

    manifest.validate_and_normalize(false)?;

    if let Some(parent) = dest_zip_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    // 原子写入 .tmp 并在关闭 ZIP 后重命名至目标文件
    let tmp_path = tmp_sibling_path(dest_zip_path);
    let write_res = (|| -> SkinResult<()> {
        let out_file = File::create(&tmp_path)?;
        let mut zw = ZipWriter::new(out_file);
        let options = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .unix_permissions(0o644);

        let mut manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        manifest_bytes.push(b'\n');

        zw.start_file("skin.json", options)?;
        zw.write_all(&manifest_bytes)?;

        for (rel, src_path) in &bundled_assets {
            let raw = fs::read(src_path)?;
            let ext = src_path
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase);
            validate_image_bytes(&raw, ext.as_deref())?;
            zw.start_file(rel.as_str(), options)?;
            zw.write_all(&raw)?;
        }

        let out_file = zw.finish()?;
        out_file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    atomic_replace_file(&tmp_path, dest_zip_path)?;
    Ok(dest_zip_path.to_path_buf())
}

fn validate_zip_entry_safety<R: Read>(
    entry: &zip::read::ZipFile<'_, R>,
    raw_name: &str,
) -> SkinResult<()> {
    if raw_name.bytes().any(|b| b == 0) {
        return Err(SkinError::SecurityViolation(
            "皮肤包条目名称包含非法 NUL 字节".to_string(),
        ));
    }

    // 拦截符号链接（支持显式 is_symlink 与 Unix mode S_IFLNK 检测）
    let unix_is_symlink = entry
        .unix_mode()
        .is_some_and(|mode| (mode & 0o170000) == 0o120000);
    if entry.is_symlink() || unix_is_symlink {
        return Err(SkinError::SecurityViolation(format!(
            "皮肤包包含不安全的符号链接: {raw_name}"
        )));
    }

    // 拦截绝对路径、Windows 盘符前缀与任何 `..` 路径穿越段
    let replaced = raw_name.replace('\\', "/");
    if replaced.starts_with('/') || replaced.contains(':') {
        return Err(SkinError::SecurityViolation(format!(
            "皮肤包包含非法绝对路径或盘符路径: {raw_name}"
        )));
    }
    if replaced.split('/').any(|seg| seg == "..") {
        return Err(SkinError::SecurityViolation(format!(
            "皮肤包检测到 Zip-Slip 路径穿越: {raw_name}"
        )));
    }

    if !raw_name.is_empty() && entry.enclosed_name().is_none() {
        return Err(SkinError::SecurityViolation(format!(
            "皮肤包包含不安全路径条目: {raw_name}"
        )));
    }

    Ok(())
}

fn normalize_zip_rel_path(raw: &str) -> SkinResult<String> {
    let trimmed = raw.trim().replace('\\', "/");
    let stripped = trimmed.trim_start_matches("./");
    if stripped.starts_with('/') || stripped.contains(':') {
        return Err(SkinError::SecurityViolation(format!(
            "皮肤包包含非法路径: {raw}"
        )));
    }
    let mut parts = Vec::new();
    for seg in stripped.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                return Err(SkinError::SecurityViolation(format!(
                    "皮肤包检测到路径穿越: {raw}"
                )));
            }
            other => parts.push(other),
        }
    }
    Ok(parts.join("/"))
}

fn is_ignored_macos_entry(norm_slash: &str) -> bool {
    norm_slash == "__MACOSX"
        || norm_slash.starts_with("__MACOSX/")
        || norm_slash.ends_with("/.DS_Store")
        || norm_slash == ".DS_Store"
}

fn safe_relative_path(norm_slash: &str) -> SkinResult<PathBuf> {
    let mut pb = PathBuf::new();
    for part in norm_slash.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        let candidate = Path::new(part);
        let mut comps = candidate.components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(os)), None) => pb.push(os),
            _ => {
                return Err(SkinError::SecurityViolation(format!(
                    "检测到非法路径片段: {norm_slash}"
                )));
            }
        }
    }
    if pb.as_os_str().is_empty() {
        return Err(SkinError::SecurityViolation("文件路径为空".to_string()));
    }
    Ok(pb)
}

pub(crate) fn tmp_sibling_path(dest: &Path) -> PathBuf {
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    let tmp_name = format!(".{file_name}.{pid}-{seq}.tmp");
    dest.with_file_name(tmp_name)
}

pub(crate) fn atomic_replace_file(tmp_path: &Path, dest_path: &Path) -> SkinResult<()> {
    match fs::rename(tmp_path, dest_path) {
        Ok(()) => Ok(()),
        Err(_first_err) => {
            // Windows 上若目标文件已存在，`rename` 可能返回 AlreadyExists/PermissionDenied，先移除旧文件后替换
            if dest_path.exists() {
                fs::remove_file(dest_path)?;
            }
            fs::rename(tmp_path, dest_path).map_err(SkinError::from)
        }
    }
}
