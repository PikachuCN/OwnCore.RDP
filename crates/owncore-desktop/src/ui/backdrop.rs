//! 3 层液态玻璃合成底图层（Layer 0 预模糊壁纸/光学渐变网格 -> Layer 1 护眼暗角遮罩 -> Layer 2 玻璃外壳）。

use std::sync::Arc;

use gpui::{Div, ObjectFit, RenderImage, div, img, prelude::*};
use owncore_skin::{ResolvedTheme, WallpaperFit};

/// 渲染 Layer 0（壁纸或内置光学渐变网格）与 Layer 1（自适应护眼遮罩）。
pub fn render_backdrop_layers(
    theme: &ResolvedTheme,
    backdrop_image: Option<Arc<RenderImage>>,
    fit: WallpaperFit,
) -> Div {
    let object_fit = match fit {
        WallpaperFit::Cover => ObjectFit::Cover,
        WallpaperFit::Contain => ObjectFit::Contain,
    };

    div()
        .absolute()
        .inset_0()
        .size_full()
        .bg(theme.canvas)
        .overflow_hidden()
        .when_some(backdrop_image, |el, image| {
            el.child(img(image).size_full().object_fit(object_fit))
        })
        // Layer 1: 护眼暗角/浅色遮罩（scrimOpacity）或无壁纸透出模式下的冷白/深暗底釉（防止浅色发灰）
        .when(theme.has_backdrop, |el| {
            el.child(
                div()
                    .absolute()
                    .inset_0()
                    .size_full()
                    .bg(theme.scrim_overlay),
            )
        })
        .when(
            !theme.has_backdrop && theme.effective_material.is_translucent(),
            |el| el.child(div().absolute().inset_0().size_full().bg(theme.shell_bg)),
        )
}
