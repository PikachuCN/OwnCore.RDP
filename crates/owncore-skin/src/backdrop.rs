//! 背景光栅化与模糊渲染管线：`GradientMesh` 轻量光栅化、高速可分离 3-Pass 箱式模糊、
//! `Cover` 模式 `1.06x` 过扫描防边缘漏色，以及产出 `Arc<gpui::RenderImage>` 的内存缓存 `BackdropCache`。

use std::collections::HashMap;
use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::sync::{Arc, RwLock};

use gpui::RenderImage;
use image::imageops::{self, FilterType};
use image::{Frame, ImageReader, RgbaImage};

use crate::archive::{image_decode_limits, validate_image_bytes};
use crate::manifest::GradientMeshSpec;
use crate::theme::{MAX_WALLPAPER_BLUR_PX, WallpaperFit, parse_hex_rgb_bytes};
use crate::{SkinError, SkinResult};

/// 声明式渐变网格默认光栅化宽度（像素）。
pub const DEFAULT_MESH_WIDTH: u32 = 512;
/// 声明式渐变网格默认光栅化高度（像素）。
pub const DEFAULT_MESH_HEIGHT: u32 = 320;
/// 壁纸模糊前允许的最大长边尺寸（像素），避免超高分辨率原图拖慢实时滑块交互。
pub const MAX_BACKDROP_EDGE_PX: u32 = 1920;
/// `Cover` 模式下用于消除边缘模糊漏色的过扫描倍率（1.06x）。
pub const COVER_OVERSCAN_SCALE: f32 = 1.06;
/// `BackdropCache` 默认最大缓存条目数。
pub const DEFAULT_CACHE_CAPACITY: usize = 16;

/// 4x4 有序 Bayer 抖动矩阵（消除深色 8-bit 渐变色带断层）。
const BAYER_4X4: [[u8; 4]; 4] = [[0, 8, 2, 10], [12, 4, 14, 6], [3, 11, 1, 9], [15, 7, 13, 5]];

/// 按铺满模式返回建议过扫描缩放倍率（`Cover` 为 `1.06`，`Contain` 为 `1.0`）。
#[must_use]
pub const fn overscan_scale_for_fit(fit: WallpaperFit) -> f32 {
    match fit {
        WallpaperFit::Cover => COVER_OVERSCAN_SCALE,
        WallpaperFit::Contain => 1.0,
    }
}

/// 按默认 `512x320` 分辨率将 `GradientMeshSpec` 光栅化为 RGBA 缓冲。
#[must_use]
pub fn rasterize_gradient_mesh_default(spec: &GradientMeshSpec) -> RgbaImage {
    rasterize_gradient_mesh(spec, DEFAULT_MESH_WIDTH, DEFAULT_MESH_HEIGHT)
}

/// 将 `GradientMeshSpec` 光栅化为指定尺寸的平滑 RGBA 图像缓冲（底层线性渐变 + 多层径向椭圆叠加）。
#[must_use]
pub fn rasterize_gradient_mesh(spec: &GradientMeshSpec, width: u32, height: u32) -> RgbaImage {
    let w = width.max(1);
    let h = height.max(1);

    let mut stops: Vec<(f32, [f32; 3])> = spec
        .linear_stops
        .iter()
        .filter_map(|s| {
            let (r, g, b) = parse_hex_rgb_bytes(&s.color)?;
            Some((
                s.position.clamp(0.0, 1.0),
                [f32::from(r), f32::from(g), f32::from(b)],
            ))
        })
        .collect();
    if stops.is_empty() {
        stops.push((0.0, [9.0, 9.0, 11.0]));
    }
    stops.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));

    struct PreparedOrb {
        cx: f32,
        cy: f32,
        inv_rx: f32,
        inv_ry: f32,
        rgb: [f32; 3],
        opacity: f32,
        inv_falloff: f32,
    }

    let orbs: Vec<PreparedOrb> = spec
        .radials
        .iter()
        .filter_map(|o| {
            let (r, g, b) = parse_hex_rgb_bytes(&o.color)?;
            let opacity = o.opacity.clamp(0.0, 1.0);
            if opacity <= 0.0001 {
                return None;
            }
            Some(PreparedOrb {
                cx: o.center_x,
                cy: o.center_y,
                inv_rx: 1.0 / o.radius_x.max(0.01),
                inv_ry: 1.0 / o.radius_y.max(0.01),
                rgb: [f32::from(r), f32::from(g), f32::from(b)],
                opacity,
                inv_falloff: 1.0 / o.falloff_stop.clamp(0.05, 1.5),
            })
        })
        .collect();

    // CSS 线性渐变方向向量：0deg 向上 (0, -1)，90deg 向右 (1, 0)，180deg 向下 (0, 1)
    let rad = spec.angle_deg.to_radians();
    let dx = rad.sin();
    let dy = -rad.cos();
    let inv_span = 1.0 / (dx.abs() + dy.abs()).max(1e-5);

    let inv_w = 1.0 / (w as f32);
    let inv_h = 1.0 / (h as f32);
    let mut raw = vec![0u8; (w as usize) * (h as usize) * 4];

    for y in 0..h {
        let v = (y as f32 + 0.5) * inv_h;
        let dv = v - 0.5;
        let bayer_row = &BAYER_4X4[(y & 3) as usize];
        let row_offset = (y as usize) * (w as usize) * 4;

        for x in 0..w {
            let u = (x as f32 + 0.5) * inv_w;
            let t = (((u - 0.5) * dx + dv * dy) * inv_span + 0.5).clamp(0.0, 1.0);
            let mut rgb = sample_linear_stops(&stops, t);

            for orb in &orbs {
                let nx = (u - orb.cx) * orb.inv_rx;
                let ny = (v - orb.cy) * orb.inv_ry;
                let dist_sq = nx * nx + ny * ny;
                let falloff_limit = 1.0 / orb.inv_falloff;
                if dist_sq >= falloff_limit * falloff_limit {
                    continue;
                }
                let dist = dist_sq.sqrt();
                let fade = (1.0 - dist * orb.inv_falloff).clamp(0.0, 1.0);
                // 平滑 Hermite 衰减，消除径向光晕边缘折痕
                let smooth = fade * fade * (3.0 - 2.0 * fade);
                let alpha = orb.opacity * smooth;
                let inv_alpha = 1.0 - alpha;
                rgb[0] = orb.rgb[0] * alpha + rgb[0] * inv_alpha;
                rgb[1] = orb.rgb[1] * alpha + rgb[1] * inv_alpha;
                rgb[2] = orb.rgb[2] * alpha + rgb[2] * inv_alpha;
            }

            let bayer = (f32::from(bayer_row[(x & 3) as usize]) / 16.0) - 0.5;
            let dither = bayer * 0.9;
            let idx = row_offset + (x as usize) * 4;
            raw[idx] = (rgb[0] + dither).round().clamp(0.0, 255.0) as u8;
            raw[idx + 1] = (rgb[1] + dither).round().clamp(0.0, 255.0) as u8;
            raw[idx + 2] = (rgb[2] + dither).round().clamp(0.0, 255.0) as u8;
            raw[idx + 3] = 255;
        }
    }

    RgbaImage::from_raw(w, h, raw).expect("光栅化 RGBA 缓冲尺寸严格匹配")
}

fn sample_linear_stops(stops: &[(f32, [f32; 3])], t: f32) -> [f32; 3] {
    if stops.len() == 1 || t <= stops[0].0 {
        return stops[0].1;
    }
    let last = stops.len() - 1;
    if t >= stops[last].0 {
        return stops[last].1;
    }
    for pair in stops.windows(2) {
        let (p0, c0) = pair[0];
        let (p1, c1) = pair[1];
        if t <= p1 {
            let span = (p1 - p0).max(1e-6);
            let k = ((t - p0) / span).clamp(0.0, 1.0);
            return [
                c0[0] + (c1[0] - c0[0]) * k,
                c0[1] + (c1[1] - c0[1]) * k,
                c0[2] + (c1[2] - c0[2]) * k,
            ];
        }
    }
    stops[last].1
}

/// 高速 O(W * H) 可分离 3-Pass 箱式模糊（逼近高斯模糊，耗时与模糊半径无关）。
#[must_use]
pub fn blur_rgba_image(src: &RgbaImage, blur_px: u8) -> RgbaImage {
    let radius = blur_px.min(MAX_WALLPAPER_BLUR_PX);
    let (w, h) = src.dimensions();
    if radius == 0 || (w <= 1 && h <= 1) {
        return src.clone();
    }

    let w_usize = w as usize;
    let h_usize = h as usize;
    let mut buf_a = src.as_raw().clone();
    let mut buf_b = vec![0u8; buf_a.len()];

    let boxes = boxes_for_gauss_3(f32::from(radius));
    for box_w in boxes {
        let r = (box_w.saturating_sub(1)) / 2;
        if r == 0 {
            continue;
        }
        box_blur_horizontal(&buf_a, &mut buf_b, w_usize, h_usize, r);
        box_blur_vertical(&buf_b, &mut buf_a, w_usize, h_usize, r);
    }

    RgbaImage::from_raw(w, h, buf_a).expect("模糊输出 RGBA 缓冲尺寸严格匹配")
}

/// Peter Kovesi 3 趟等效高斯盒宽度推导。
fn boxes_for_gauss_3(sigma: f32) -> [usize; 3] {
    let w_ideal = ((12.0 * sigma * sigma / 3.0) + 1.0).sqrt();
    let mut wl = w_ideal.floor() as usize;
    if wl.is_multiple_of(2) {
        wl = wl.saturating_sub(1);
    }
    if wl < 1 {
        wl = 1;
    }
    let wu = wl + 2;
    let wl_f = wl as f32;
    let m_ideal =
        (12.0 * sigma * sigma - 3.0 * wl_f * wl_f - 12.0 * wl_f - 9.0) / (-4.0 * wl_f - 4.0);
    let m = m_ideal.round().clamp(0.0, 3.0) as usize;

    let mut out = [wl; 3];
    for (idx, slot) in out.iter_mut().enumerate() {
        *slot = if idx < m { wl } else { wu };
    }
    // 确保 blur_px >= 1 时至少有一趟执行 >= 3px 窗口模糊
    if sigma >= 1.0 && out.iter().all(|&bw| bw < 3) {
        out[0] = 3;
    }
    out
}

fn box_blur_horizontal(src: &[u8], dst: &mut [u8], w: usize, h: usize, radius: usize) {
    let diameter = 2 * radius + 1;
    let inv_d = 1.0 / (diameter as f32);

    for y in 0..h {
        let row = y * w * 4;
        let first = row;
        let last = row + (w - 1) * 4;

        let mut acc_r = u32::from(src[first]) * (radius as u32 + 1);
        let mut acc_g = u32::from(src[first + 1]) * (radius as u32 + 1);
        let mut acc_b = u32::from(src[first + 2]) * (radius as u32 + 1);
        let mut acc_a = u32::from(src[first + 3]) * (radius as u32 + 1);

        for j in 1..=radius {
            let idx = row + j.min(w - 1) * 4;
            acc_r += u32::from(src[idx]);
            acc_g += u32::from(src[idx + 1]);
            acc_b += u32::from(src[idx + 2]);
            acc_a += u32::from(src[idx + 3]);
        }

        for x in 0..w {
            let right_idx = if x + radius < w {
                row + (x + radius) * 4
            } else {
                last
            };
            let left_idx = if x > radius {
                row + (x - radius - 1) * 4
            } else {
                first
            };

            if x > 0 {
                acc_r = acc_r + u32::from(src[right_idx]) - u32::from(src[left_idx]);
                acc_g = acc_g + u32::from(src[right_idx + 1]) - u32::from(src[left_idx + 1]);
                acc_b = acc_b + u32::from(src[right_idx + 2]) - u32::from(src[left_idx + 2]);
                acc_a = acc_a + u32::from(src[right_idx + 3]) - u32::from(src[left_idx + 3]);
            }

            let out = row + x * 4;
            dst[out] = ((acc_r as f32) * inv_d).round().min(255.0) as u8;
            dst[out + 1] = ((acc_g as f32) * inv_d).round().min(255.0) as u8;
            dst[out + 2] = ((acc_b as f32) * inv_d).round().min(255.0) as u8;
            dst[out + 3] = ((acc_a as f32) * inv_d).round().min(255.0) as u8;
        }
    }
}

fn box_blur_vertical(src: &[u8], dst: &mut [u8], w: usize, h: usize, radius: usize) {
    let diameter = 2 * radius + 1;
    let inv_d = 1.0 / (diameter as f32);
    let stride = w * 4;

    for x in 0..w {
        let col = x * 4;
        let first = col;
        let last = (h - 1) * stride + col;

        let mut acc_r = u32::from(src[first]) * (radius as u32 + 1);
        let mut acc_g = u32::from(src[first + 1]) * (radius as u32 + 1);
        let mut acc_b = u32::from(src[first + 2]) * (radius as u32 + 1);
        let mut acc_a = u32::from(src[first + 3]) * (radius as u32 + 1);

        for j in 1..=radius {
            let idx = j.min(h - 1) * stride + col;
            acc_r += u32::from(src[idx]);
            acc_g += u32::from(src[idx + 1]);
            acc_b += u32::from(src[idx + 2]);
            acc_a += u32::from(src[idx + 3]);
        }

        for y in 0..h {
            let bottom_idx = if y + radius < h {
                (y + radius) * stride + col
            } else {
                last
            };
            let top_idx = if y > radius {
                (y - radius - 1) * stride + col
            } else {
                first
            };

            if y > 0 {
                acc_r = acc_r + u32::from(src[bottom_idx]) - u32::from(src[top_idx]);
                acc_g = acc_g + u32::from(src[bottom_idx + 1]) - u32::from(src[top_idx + 1]);
                acc_b = acc_b + u32::from(src[bottom_idx + 2]) - u32::from(src[top_idx + 2]);
                acc_a = acc_a + u32::from(src[bottom_idx + 3]) - u32::from(src[top_idx + 3]);
            }

            let out = y * stride + col;
            dst[out] = ((acc_r as f32) * inv_d).round().min(255.0) as u8;
            dst[out + 1] = ((acc_g as f32) * inv_d).round().min(255.0) as u8;
            dst[out + 2] = ((acc_b as f32) * inv_d).round().min(255.0) as u8;
            dst[out + 3] = ((acc_a as f32) * inv_d).round().min(255.0) as u8;
        }
    }
}

/// 在 `Cover` 模式下按 `1.06x` 过扫描裁剪内框，彻底消除高半径模糊带来的画布边缘漏色。
#[must_use]
pub fn apply_cover_overscan_crop(img: &RgbaImage, overscan_scale: f32) -> RgbaImage {
    let (w, h) = img.dimensions();
    if overscan_scale <= 1.0 || w < 32 || h < 32 {
        return img.clone();
    }
    let crop_w = ((w as f32) / overscan_scale).round().clamp(1.0, w as f32) as u32;
    let crop_h = ((h as f32) / overscan_scale).round().clamp(1.0, h as f32) as u32;
    let offset_x = (w.saturating_sub(crop_w)) / 2;
    let offset_y = (h.saturating_sub(crop_h)) / 2;
    imageops::crop_imm(img, offset_x, offset_y, crop_w, crop_h).to_image()
}

/// 壁纸完整预处理管线：按需降采样至 1920px 上限 -> 可分离箱式模糊 -> `Cover` 模式下 `1.06x` 过扫描裁边。
#[must_use]
pub fn prepare_wallpaper_rgba(src: &RgbaImage, blur_px: u8, fit: WallpaperFit) -> RgbaImage {
    let (w, h) = src.dimensions();
    let working = if w > MAX_BACKDROP_EDGE_PX || h > MAX_BACKDROP_EDGE_PX {
        let scale = (MAX_BACKDROP_EDGE_PX as f32) / (w.max(h) as f32);
        let target_w = ((w as f32) * scale).round().max(1.0) as u32;
        let target_h = ((h as f32) * scale).round().max(1.0) as u32;
        imageops::resize(src, target_w, target_h, FilterType::Triangle)
    } else {
        src.clone()
    };

    let blurred = blur_rgba_image(&working, blur_px);
    if fit == WallpaperFit::Cover && blur_px > 0 {
        apply_cover_overscan_crop(&blurred, COVER_OVERSCAN_SCALE)
    } else {
        blurred
    }
}

/// 从磁盘路径安全校验并解码受支持的壁纸图片（PNG / JPEG / WebP，强制施加解码尺寸与内存上限）。
pub fn load_wallpaper_rgba_from_path(path: &Path) -> SkinResult<RgbaImage> {
    let raw = fs::read(path)?;
    let declared_ext = path.extension().and_then(|e| e.to_str());
    let kind = validate_image_bytes(&raw, declared_ext)?;
    let mut reader = ImageReader::with_format(Cursor::new(&raw), kind.image_format());
    reader.limits(image_decode_limits());
    let dyn_img = reader.decode().map_err(SkinError::Image)?;
    Ok(dyn_img.to_rgba8())
}

/// 将标准 `RgbaImage` 转换为 GPUI 原生 BGRA 像素顺序的 `Arc<gpui::RenderImage>`。
#[must_use]
pub fn rgba_image_to_render_image(rgba: &RgbaImage) -> Arc<RenderImage> {
    let mut bgra = rgba.clone();
    // GPUI 纹理管线要求 Frame 内部字节按 BGRA 排布（与 gpui::platform 保持一致）
    for pixel in bgra.pixels_mut() {
        pixel.0.swap(0, 2);
    }
    Arc::new(RenderImage::new(vec![Frame::new(bgra)]))
}

/// `BackdropCache` 缓存键：按 `(key, blur_px, is_dark)` 精确区分不同主题与模糊级别。
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BackdropCacheKey {
    pub key: String,
    pub blur_px: u8,
    pub is_dark: bool,
}

impl BackdropCacheKey {
    #[must_use]
    pub fn new(key: impl Into<String>, blur_px: u8, is_dark: bool) -> Self {
        Self {
            key: key.into(),
            blur_px: blur_px.min(MAX_WALLPAPER_BLUR_PX),
            is_dark,
        }
    }
}

struct BackdropCacheInner {
    capacity: usize,
    entries: HashMap<BackdropCacheKey, Arc<RenderImage>>,
    usage_order: Vec<BackdropCacheKey>,
}

/// 线程安全背景 GPU 图像缓存（支持 LRU 容量淘汰，避免实时拖拽模糊滑块导致内存膨胀）。
pub struct BackdropCache {
    inner: RwLock<BackdropCacheInner>,
}

impl Default for BackdropCache {
    fn default() -> Self {
        Self::new(DEFAULT_CACHE_CAPACITY)
    }
}

impl BackdropCache {
    /// 创建指定最大容量的背景渲染图像缓存。
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: RwLock::new(BackdropCacheInner {
                capacity: capacity.max(1),
                entries: HashMap::new(),
                usage_order: Vec::new(),
            }),
        }
    }

    /// 读取缓存中的 `Arc<RenderImage>`。
    #[must_use]
    pub fn get(&self, key: &BackdropCacheKey) -> Option<Arc<RenderImage>> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let found = guard.entries.get(key).cloned()?;
        touch_lru(&mut guard.usage_order, key);
        Some(found)
    }

    /// 写入或刷新缓存条目（超容量时淘汰最久未使用的条目）。
    pub fn insert(&self, key: BackdropCacheKey, image: Arc<RenderImage>) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if !guard.entries.contains_key(&key)
            && guard.entries.len() >= guard.capacity
            && let Some(evicted) = guard.usage_order.first().cloned()
        {
            guard.usage_order.remove(0);
            guard.entries.remove(&evicted);
        }
        guard.entries.insert(key.clone(), image);
        touch_lru(&mut guard.usage_order, &key);
    }

    /// 获取或光栅化缓存内置/外部皮肤的 `GradientMesh` 背景。
    #[must_use]
    pub fn get_or_render_mesh(
        &self,
        skin_id: &str,
        spec: &GradientMeshSpec,
        blur_px: u8,
        is_dark: bool,
    ) -> Arc<RenderImage> {
        let cache_key = BackdropCacheKey::new(format!("mesh:{skin_id}"), blur_px, is_dark);
        if let Some(cached) = self.get(&cache_key) {
            return cached;
        }
        let mesh_rgba = rasterize_gradient_mesh_default(spec);
        let processed = if blur_px > 0 {
            blur_rgba_image(&mesh_rgba, blur_px)
        } else {
            mesh_rgba
        };
        let render_img = rgba_image_to_render_image(&processed);
        self.insert(cache_key, Arc::clone(&render_img));
        render_img
    }

    /// 获取或从磁盘解码并模糊缓存壁纸图像（按 `(path+fit, blur_px, is_dark)` 缓存）。
    pub fn get_or_load_wallpaper(
        &self,
        path: &Path,
        blur_px: u8,
        is_dark: bool,
        fit: WallpaperFit,
    ) -> SkinResult<Arc<RenderImage>> {
        let fit_tag = match fit {
            WallpaperFit::Cover => "cover",
            WallpaperFit::Contain => "contain",
        };
        let key_str = format!("wp:{fit_tag}:{}", path.display());
        let cache_key = BackdropCacheKey::new(key_str, blur_px, is_dark);
        if let Some(cached) = self.get(&cache_key) {
            return Ok(cached);
        }

        let rgba = load_wallpaper_rgba_from_path(path)?;
        let processed = prepare_wallpaper_rgba(&rgba, blur_px, fit);
        let render_img = rgba_image_to_render_image(&processed);
        self.insert(cache_key, Arc::clone(&render_img));
        Ok(render_img)
    }

    /// 使匹配前缀的缓存失效（例如皮肤热重载或替换壁纸后）。
    pub fn invalidate_prefix(&self, key_prefix: &str) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.entries.retain(|k, _| !k.key.starts_with(key_prefix));
        guard.usage_order.retain(|k| !k.key.starts_with(key_prefix));
    }

    /// 清空全部缓存。
    pub fn clear(&self) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.entries.clear();
        guard.usage_order.clear();
    }

    /// 返回当前已缓存条目数。
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    /// 缓存是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn touch_lru(order: &mut Vec<BackdropCacheKey>, key: &BackdropCacheKey) {
    if let Some(pos) = order.iter().position(|k| k == key) {
        order.remove(pos);
    }
    order.push(key.clone());
}
