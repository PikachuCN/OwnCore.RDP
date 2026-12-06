//! 线程安全双缓冲帧容器（`Arc<parking_lot::RwLock<FrameSnapshot>>` + `AtomicU64` 版本号）。
//!
//! 专为 GPUI GPU `RenderImage` 低开销消费设计：
//! - 支持 RGBA8888 与 BGRA8888 像素格式（Windows/GPUI 原生 BGRA8888 免逐帧通道翻转）；
//! - 渲染线程可先通过无锁 [`FrameBuffer::version`] 判定是否发生帧变更，再借用快照零拷贝读取；
//! - 支持局部脏矩形更新 [`FrameBuffer::apply_rect_update`] 与分辨率动态重置 [`FrameBuffer::resize`]。

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_pdu::geometry::{InclusiveRectangle, Rectangle as _};
use ironrdp_session::image::DecodedImage;
use parking_lot::RwLock;

use crate::RdpError;

/// 每像素固定 4 字节（32-bit 色彩布局）。
pub const BYTES_PER_PIXEL: usize = 4;

/// 帧缓冲像素通道排列格式。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FramePixelFormat {
    /// 内存字节序 `[R, G, B, A]`（通用标准格式）。
    #[default]
    Rgba8888,
    /// 内存字节序 `[B, G, R, A]`（GPUI `RenderImage` / Windows Direct2D 原生格式）。
    Bgra8888,
}

impl FramePixelFormat {
    /// 转换为对应的 IronRDP [`PixelFormat`]。
    #[must_use]
    pub const fn to_ironrdp_pixel_format(self) -> PixelFormat {
        match self {
            Self::Rgba8888 => PixelFormat::RgbA32,
            Self::Bgra8888 => PixelFormat::BgrA32,
        }
    }

    /// 从 IronRDP [`PixelFormat`] 映射回帧缓冲格式。
    #[must_use]
    pub const fn from_ironrdp_pixel_format(format: PixelFormat) -> Option<Self> {
        match format {
            PixelFormat::RgbA32 | PixelFormat::RgbX32 => Some(Self::Rgba8888),
            PixelFormat::BgrA32 | PixelFormat::BgrX32 => Some(Self::Bgra8888),
            _ => None,
        }
    }
}

/// 局部脏矩形区域（左上坐标与宽高，单位像素）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DirtyRect {
    pub left: u16,
    pub top: u16,
    pub width: u16,
    pub height: u16,
}

impl DirtyRect {
    /// 从整帧宽高构造全屏脏矩形。
    #[must_use]
    pub const fn full(width: u16, height: u16) -> Self {
        Self {
            left: 0,
            top: 0,
            width,
            height,
        }
    }

    /// 从 IronRDP [`InclusiveRectangle`] 构造脏矩形。
    #[must_use]
    pub fn from_inclusive(rect: &InclusiveRectangle) -> Self {
        Self {
            left: rect.left,
            top: rect.top,
            width: rect.width(),
            height: rect.height(),
        }
    }

    /// 计算与另一脏矩形的最小包围并集。
    #[must_use]
    pub fn union(self, other: Self) -> Self {
        if self.width == 0 || self.height == 0 {
            return other;
        }
        if other.width == 0 || other.height == 0 {
            return self;
        }
        let left = self.left.min(other.left);
        let top = self.top.min(other.top);
        let right = self
            .left
            .saturating_add(self.width)
            .max(other.left.saturating_add(other.width));
        let bottom = self
            .top
            .saturating_add(self.height)
            .max(other.top.saturating_add(other.height));
        Self {
            left,
            top,
            width: right.saturating_sub(left),
            height: bottom.saturating_sub(top),
        }
    }
}

/// 单帧只读快照数据。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameSnapshot {
    pub width: u16,
    pub height: u16,
    pub format: FramePixelFormat,
    pub pixels: Vec<u8>,
    pub version: u64,
    pub last_dirty: Option<DirtyRect>,
}

impl FrameSnapshot {
    /// 创建初始化为全黑不透明像素的空白帧快照。
    #[must_use]
    pub fn new(width: u16, height: u16, format: FramePixelFormat) -> Self {
        let len = usize::from(width)
            .saturating_mul(usize::from(height))
            .saturating_mul(BYTES_PER_PIXEL);
        Self {
            width,
            height,
            format,
            pixels: vec![0u8; len],
            version: 0,
            last_dirty: None,
        }
    }

    /// 返回每行像素跨距（字节数）。
    #[must_use]
    pub const fn stride(&self) -> usize {
        (self.width as usize) * BYTES_PER_PIXEL
    }

    /// 返回底层紧密排列像素字节切片。
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.pixels
    }

    /// 读取 `(x, y)` 处 4 字节原始像素值。
    #[must_use]
    pub fn pixel_at(&self, x: u16, y: u16) -> Option<[u8; 4]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let offset = usize::from(y) * self.stride() + usize::from(x) * BYTES_PER_PIXEL;
        let slice = self.pixels.get(offset..offset + 4)?;
        Some([slice[0], slice[1], slice[2], slice[3]])
    }

    /// 按目标格式导出像素副本（若格式一致则直接克隆，否则原地完成 R/B 通道交换）。
    #[must_use]
    pub fn pixels_as_format(&self, target: FramePixelFormat) -> Vec<u8> {
        let mut out = self.pixels.clone();
        if self.format != target {
            swap_rb_channels(&mut out);
        }
        out
    }
}

struct FrameBufferInner {
    snapshot: RwLock<FrameSnapshot>,
    version: AtomicU64,
}

/// 线程安全双缓冲帧容器句柄（低开销 `Arc` 克隆，供解码线程写与 GPUI 渲染线程读）。
#[derive(Clone)]
pub struct FrameBuffer {
    inner: Arc<FrameBufferInner>,
}

impl std::fmt::Debug for FrameBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (w, h, fmt) = {
            let guard = self.inner.snapshot.read();
            (guard.width, guard.height, guard.format)
        };
        f.debug_struct("FrameBuffer")
            .field("width", &w)
            .field("height", &h)
            .field("format", &fmt)
            .field("version", &self.version())
            .finish()
    }
}

impl FrameBuffer {
    /// 构造指定分辨率与像素格式的线程安全帧缓冲。
    #[must_use]
    pub fn new(width: u16, height: u16, format: FramePixelFormat) -> Self {
        Self {
            inner: Arc::new(FrameBufferInner {
                snapshot: RwLock::new(FrameSnapshot::new(width, height, format)),
                version: AtomicU64::new(0),
            }),
        }
    }

    /// 无锁获取当前帧递增版本号（渲染线程据此快速跳过未变化的帧）。
    #[must_use]
    pub fn version(&self) -> u64 {
        self.inner.version.load(Ordering::Acquire)
    }

    /// 返回当前帧缓冲宽高 `(width, height)`。
    #[must_use]
    pub fn dimensions(&self) -> (u16, u16) {
        let guard = self.inner.snapshot.read();
        (guard.width, guard.height)
    }

    /// 返回当前帧缓冲像素格式。
    #[must_use]
    pub fn pixel_format(&self) -> FramePixelFormat {
        self.inner.snapshot.read().format
    }

    /// 重置帧缓冲分辨率（清空旧像素、更新全屏脏矩形并递增版本号）。
    pub fn resize(&self, width: u16, height: u16) -> u64 {
        let mut guard = self.inner.snapshot.write();
        let len = usize::from(width)
            .saturating_mul(usize::from(height))
            .saturating_mul(BYTES_PER_PIXEL);
        guard.width = width;
        guard.height = height;
        guard.pixels.clear();
        guard.pixels.resize(len, 0);
        let next_ver = self.inner.version.fetch_add(1, Ordering::AcqRel) + 1;
        guard.version = next_ver;
        guard.last_dirty = Some(DirtyRect::full(width, height));
        next_ver
    }

    /// 应用局部脏矩形像素更新（输入像素须与帧缓冲格式一致，按行跨距 `src_stride` 拷贝）。
    pub fn apply_rect_update(
        &self,
        left: u16,
        top: u16,
        width: u16,
        height: u16,
        src_pixels: &[u8],
        src_stride: usize,
    ) -> Result<u64, RdpError> {
        self.apply_rect_update_with_format(left, top, width, height, src_pixels, src_stride, None)
    }

    /// 应用局部脏矩形像素更新，若 `src_format` 与帧缓冲目标格式不同则同步执行 R/B 通道转换。
    #[allow(clippy::too_many_arguments)]
    pub fn apply_rect_update_with_format(
        &self,
        left: u16,
        top: u16,
        width: u16,
        height: u16,
        src_pixels: &[u8],
        src_stride: usize,
        src_format: Option<FramePixelFormat>,
    ) -> Result<u64, RdpError> {
        if width == 0 || height == 0 {
            return Ok(self.version());
        }

        let row_bytes = usize::from(width) * BYTES_PER_PIXEL;
        if src_stride < row_bytes {
            return Err(RdpError::Protocol(format!(
                "脏矩形更新源行跨距不足: stride={src_stride} < row_bytes={row_bytes}"
            )));
        }
        let required_src_len = usize::from(height - 1)
            .saturating_mul(src_stride)
            .saturating_add(row_bytes);
        if src_pixels.len() < required_src_len {
            return Err(RdpError::Protocol(format!(
                "脏矩形源像素缓冲区过短: actual={} < required={required_src_len}",
                src_pixels.len()
            )));
        }

        let mut guard = self.inner.snapshot.write();
        let right = u32::from(left) + u32::from(width);
        let bottom = u32::from(top) + u32::from(height);
        if right > u32::from(guard.width) || bottom > u32::from(guard.height) {
            return Err(RdpError::Protocol(format!(
                "脏矩形 ({left},{top} {width}x{height}) 超出帧缓冲范围 ({}x{})",
                guard.width, guard.height
            )));
        }

        let dst_stride = guard.stride();
        let need_swap = src_format.is_some_and(|fmt| fmt != guard.format);

        for row in 0..usize::from(height) {
            let src_start = row * src_stride;
            let dst_start =
                (usize::from(top) + row) * dst_stride + usize::from(left) * BYTES_PER_PIXEL;
            let src_row = &src_pixels[src_start..src_start + row_bytes];
            let dst_row = &mut guard.pixels[dst_start..dst_start + row_bytes];
            if need_swap {
                copy_swap_rb(src_row, dst_row);
            } else {
                dst_row.copy_from_slice(src_row);
            }
        }

        let next_ver = self.inner.version.fetch_add(1, Ordering::AcqRel) + 1;
        guard.version = next_ver;
        guard.last_dirty = Some(DirtyRect {
            left,
            top,
            width,
            height,
        });
        Ok(next_ver)
    }

    /// 直接从 IronRDP [`DecodedImage`] 同步指定脏矩形到双缓冲帧快照（分辨率变化时自动调整）。
    pub fn apply_decoded_image_region(
        &self,
        image: &DecodedImage,
        rect: &InclusiveRectangle,
    ) -> Result<u64, RdpError> {
        let img_w = image.width();
        let img_h = image.height();
        let src_fmt = FramePixelFormat::from_ironrdp_pixel_format(image.pixel_format())
            .ok_or_else(|| {
                RdpError::Protocol(format!(
                    "不支持的 IronRDP 像素格式: {:?}",
                    image.pixel_format()
                ))
            })?;

        let mut guard = self.inner.snapshot.write();
        let need_swap = src_fmt != guard.format;
        let img_stride = image.stride();
        let img_data = image.data();

        // 若远端桌面分辨率发生变化，整帧重建并全量拷贝
        if guard.width != img_w || guard.height != img_h {
            let len = usize::from(img_w)
                .saturating_mul(usize::from(img_h))
                .saturating_mul(BYTES_PER_PIXEL);
            guard.width = img_w;
            guard.height = img_h;
            guard.pixels.clear();
            guard.pixels.resize(len, 0);
            if img_data.len() == len {
                if need_swap {
                    copy_swap_rb(img_data, &mut guard.pixels);
                } else {
                    guard.pixels.copy_from_slice(img_data);
                }
            }
            let next_ver = self.inner.version.fetch_add(1, Ordering::AcqRel) + 1;
            guard.version = next_ver;
            guard.last_dirty = Some(DirtyRect::full(img_w, img_h));
            return Ok(next_ver);
        }

        if rect.width() == 0 || rect.height() == 0 || img_w == 0 || img_h == 0 {
            return Ok(guard.version);
        }

        let left = rect.left.min(img_w.saturating_sub(1));
        let top = rect.top.min(img_h.saturating_sub(1));
        let right = rect.right.min(img_w.saturating_sub(1));
        let bottom = rect.bottom.min(img_h.saturating_sub(1));
        if left > right || top > bottom {
            return Ok(guard.version);
        }

        let dirty_w = right - left + 1;
        let dirty_h = bottom - top + 1;
        let row_bytes = usize::from(dirty_w) * BYTES_PER_PIXEL;
        let dst_stride = guard.stride();

        for row_idx in 0..usize::from(dirty_h) {
            let y = usize::from(top) + row_idx;
            let src_start = y * img_stride + usize::from(left) * BYTES_PER_PIXEL;
            let dst_start = y * dst_stride + usize::from(left) * BYTES_PER_PIXEL;
            let src_row = &img_data[src_start..src_start + row_bytes];
            let dst_row = &mut guard.pixels[dst_start..dst_start + row_bytes];
            if need_swap {
                copy_swap_rb(src_row, dst_row);
            } else {
                dst_row.copy_from_slice(src_row);
            }
        }

        let next_ver = self.inner.version.fetch_add(1, Ordering::AcqRel) + 1;
        guard.version = next_ver;
        guard.last_dirty = Some(DirtyRect {
            left,
            top,
            width: dirty_w,
            height: dirty_h,
        });
        Ok(next_ver)
    }

    /// 零拷贝只读访问底层帧快照（在短临界区内直接上传 GPU 纹理或生成 `RenderImage`）。
    pub fn read_snapshot<R>(&self, f: impl FnOnce(&FrameSnapshot) -> R) -> R {
        let guard = self.inner.snapshot.read();
        f(&guard)
    }

    /// 克隆完整帧快照副本。
    #[must_use]
    pub fn clone_snapshot(&self) -> FrameSnapshot {
        self.inner.snapshot.read().clone()
    }
}

fn copy_swap_rb(src: &[u8], dst: &mut [u8]) {
    for (s, d) in src.chunks_exact(4).zip(dst.chunks_exact_mut(4)) {
        d[0] = s[2];
        d[1] = s[1];
        d[2] = s[0];
        d[3] = s[3];
    }
}

fn swap_rb_channels(pixels: &mut [u8]) {
    for px in pixels.chunks_exact_mut(4) {
        px.swap(0, 2);
    }
}
