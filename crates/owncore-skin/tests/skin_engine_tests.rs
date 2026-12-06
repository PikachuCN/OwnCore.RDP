//! `owncore-skin` 全面单元与集成测试：
//! 覆盖光学曲线与边界、4 套内置皮肤、ClashTest `.zip` 兼容导入、安全防线、
//! 壁纸 SHA-256 去重与 GC、渐变网格光栅化、箱式模糊、1.06x 过扫描与 `BackdropCache`。

use std::fs::{self, File};
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use image::{DynamicImage, ImageFormat, Rgba, RgbaImage};
use owncore_skin::*;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let root = std::env::temp_dir().join(format!("owncore-skin-test-{tag}-{pid}-{seq}"));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("创建临时测试目录失败");
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn skins_dir(&self) -> PathBuf {
        self.root.join("skins")
    }

    fn wallpapers_dir(&self) -> PathBuf {
        self.root.join("wallpapers")
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn encode_test_image(width: u32, height: u32, format: ImageFormat, color: [u8; 4]) -> Vec<u8> {
    let mut img = RgbaImage::new(width, height);
    for px in img.pixels_mut() {
        *px = Rgba(color);
    }
    let mut buf = Cursor::new(Vec::new());
    if format == ImageFormat::Jpeg {
        DynamicImage::ImageRgba8(img)
            .to_rgb8()
            .write_to(&mut buf, format)
            .expect("编码测试 JPEG 图片失败");
    } else {
        img.write_to(&mut buf, format).expect("编码测试图片失败");
    }
    buf.into_inner()
}

fn create_zip_with_entries(path: &Path, entries: &[(&str, &[u8], Option<u32>)]) {
    let file = File::create(path).expect("创建测试 zip 失败");
    let mut zw = ZipWriter::new(file);
    for (name, content, unix_mode) in entries {
        let mut opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        if let Some(mode) = unix_mode {
            opts = opts.unix_permissions(*mode);
        }
        zw.start_file(*name, opts).expect("写入 zip 条目头失败");
        zw.write_all(content).expect("写入 zip 条目数据失败");
    }
    zw.finish().expect("结束 zip 写入失败");
}

#[test]
fn glass_tuning_presets_bounds_and_optics_curves() {
    // 校验 3 档 ClashTest 光学预设精确数值
    let clear = GlassPreset::Clear.tuning();
    assert_eq!(
        (
            clear.wallpaper_blur_px,
            clear.scrim_opacity,
            clear.glass_transparency
        ),
        (2, 20, 72)
    );
    let balanced = GlassPreset::Balanced.tuning();
    assert_eq!(
        (
            balanced.wallpaper_blur_px,
            balanced.scrim_opacity,
            balanced.glass_transparency
        ),
        (6, 34, 52)
    );
    let frosted = GlassPreset::Frosted.tuning();
    assert_eq!(
        (
            frosted.wallpaper_blur_px,
            frosted.scrim_opacity,
            frosted.glass_transparency
        ),
        (14, 50, 32)
    );

    // 越界参数严格钳位
    let clamped = GlassTuning {
        preset: GlassPreset::Custom,
        wallpaper_blur_px: 99,
        scrim_opacity: 200,
        glass_transparency: 255,
        fit: WallpaperFit::Contain,
    }
    .normalized();
    assert_eq!(clamped.wallpaper_blur_px, MAX_WALLPAPER_BLUR_PX);
    assert_eq!(clamped.scrim_opacity, MAX_SCRIM_OPACITY);
    assert_eq!(clamped.glass_transparency, MAX_GLASS_TRANSPARENCY);
    assert_eq!(clamped.fit, WallpaperFit::Contain);

    // 校验通透度单调性及 Mica 抬升曲线（复刻 computeGlassCSSVars）
    let low_t = GlassTuning {
        glass_transparency: 10,
        ..GlassTuning::default()
    };
    let high_t = GlassTuning {
        glass_transparency: 90,
        ..GlassTuning::default()
    };
    let optics_low_dark = GlassOptics::compute(low_t, true, WindowMaterial::Glass);
    let optics_high_dark = GlassOptics::compute(high_t, true, WindowMaterial::Glass);
    assert!(optics_high_dark.card_alpha < optics_low_dark.card_alpha);
    assert!(optics_high_dark.specular_alpha > optics_low_dark.specular_alpha);
    assert!(optics_high_dark.specular_alpha_unfocused < optics_high_dark.specular_alpha);

    let optics_mica = GlassOptics::compute(balanced, true, WindowMaterial::Mica);
    let optics_glass = GlassOptics::compute(balanced, true, WindowMaterial::Glass);
    assert!(optics_mica.card_alpha > optics_glass.card_alpha);
    assert!(optics_mica.card_blur_px < optics_glass.card_blur_px);
}

#[test]
fn resolved_theme_tokens_focus_dimming_and_fonts() {
    fn assert_is_gpui_global<T: gpui::Global>() {}
    assert_is_gpui_global::<ResolvedTheme>();

    // 验证浅色与深色 Solid 中性色板精确值
    let mut light_settings = AppearanceSettings {
        theme_mode: ThemeMode::Light,
        window_material: WindowMaterial::Solid,
        ..AppearanceSettings::default()
    };
    let light_theme = ResolvedTheme::resolve(&light_settings, None, true, false, true);
    assert!(!light_theme.is_dark);
    assert_eq!(light_theme.canvas_solid, hex_rgb(0xFBFBFD));
    assert_eq!(light_theme.card_bg, hex_rgb(0xFFFFFF));
    assert_eq!(light_theme.inset_bg, hex_rgb(0xF4F4F6));

    light_settings.theme_mode = ThemeMode::Dark;
    let dark_theme = ResolvedTheme::resolve(&light_settings, None, false, false, true);
    assert!(dark_theme.is_dark);
    assert_eq!(dark_theme.canvas_solid, hex_rgb(0x09090B));
    assert_eq!(dark_theme.card_bg, hex_rgb(0x111114));
    assert_eq!(dark_theme.inset_bg, hex_rgb(0x18181C));

    // 验证窗口失焦时顶部 1px 镜面高光自动调暗
    let glass_settings = AppearanceSettings {
        theme_mode: ThemeMode::Dark,
        window_material: WindowMaterial::Glass,
        ..AppearanceSettings::default()
    };
    let focused = ResolvedTheme::resolve(&glass_settings, None, true, true, true);
    let unfocused = focused.with_window_focused(false);
    assert!(unfocused.specular_top.a < focused.specular_top.a);
    assert!(unfocused.specular_titlebar.a < focused.specular_titlebar.a);

    // 验证 5 档语义微彩全部非透明且 Windows 原生字体栈锁定
    for tone in [
        SemanticTone::Neutral,
        SemanticTone::Accent,
        SemanticTone::Emerald,
        SemanticTone::Amber,
        SemanticTone::Rose,
        SemanticTone::Violet,
    ] {
        let set = focused.semantic(tone);
        assert!(set.fg.a > 0.9);
        assert!(set.border.a > 0.0);
    }
    assert_eq!(focused.fonts.ui_family.as_ref(), ".SystemUIFont");
    assert_eq!(
        focused.fonts.ui_fallbacks,
        &["Microsoft YaHei UI", "Segoe UI", "Segoe UI Variable Text"]
    );
    assert_eq!(
        focused.fonts.ui_font_fallbacks().fallback_list(),
        &["Microsoft YaHei UI", "Segoe UI", "Segoe UI Variable Text"]
    );
    assert_eq!(focused.fonts.mono_family.as_ref(), "Cascadia Code");
    assert_eq!(
        focused.fonts.mono_fallbacks,
        &["Consolas", "Microsoft YaHei UI"]
    );
    assert_eq!(
        focused.fonts.mono_font_fallbacks().fallback_list(),
        &["Consolas", "Microsoft YaHei UI"]
    );

    // 验证默认激活皮肤为 aurora-glass（首帧即呈现液态玻璃光学渐变），
    // 且所有模式下 modal_surface 不透明度强制 >= 0.95 彻底杜绝底层透字叠影
    let default_settings = AppearanceSettings::default();
    assert_eq!(default_settings.active_skin_id, "aurora-glass");
    for mode in [ThemeMode::Light, ThemeMode::Dark] {
        for mat in [
            WindowMaterial::Glass,
            WindowMaterial::Mica,
            WindowMaterial::Solid,
        ] {
            for has_backdrop in [false, true] {
                for trans in [0u8, 52, 100] {
                    let s = AppearanceSettings {
                        theme_mode: mode,
                        window_material: mat,
                        glass: GlassTuning {
                            glass_transparency: trans,
                            ..GlassTuning::default()
                        },
                        ..AppearanceSettings::default()
                    };
                    let t = ResolvedTheme::resolve(&s, None, false, has_backdrop, true);
                    assert!(
                        t.modal_surface.a >= 0.95,
                        "modal_surface 必须 >= 0.95 防止浮层透字，实际 {} ({mode:?}, {mat:?}, backdrop={has_backdrop}, t={trans})",
                        t.modal_surface.a
                    );
                }
            }
        }
    }

    // 验证浅色液态玻璃卡片亮白磨砂（alpha 0.78..0.91）且亮度高于背景绝不发灰
    let light_glass = ResolvedTheme::resolve(
        &AppearanceSettings {
            theme_mode: ThemeMode::Light,
            window_material: WindowMaterial::Glass,
            ..AppearanceSettings::default()
        },
        None,
        false,
        true,
        true,
    );
    assert!(light_glass.card_bg.a >= 0.78 && light_glass.card_bg.a <= 0.91);
    assert!(light_glass.card_bg.l >= 0.95);
    assert!(light_glass.titlebar_bg.a >= 0.72 && light_glass.titlebar_bg.a <= 0.86);
    assert!(light_glass.specular_top.a >= 0.88);

    // 验证深色液态玻璃卡片通透暗琉璃（alpha 0.62..0.86）
    let dark_glass = ResolvedTheme::resolve(
        &AppearanceSettings {
            theme_mode: ThemeMode::Dark,
            window_material: WindowMaterial::Glass,
            ..AppearanceSettings::default()
        },
        None,
        true,
        true,
        true,
    );
    assert!(dark_glass.card_bg.a >= 0.62 && dark_glass.card_bg.a <= 0.86);
    assert!(dark_glass.specular_top.a >= 0.11);

    // 验证皮肤自定义圆角与 ThemeMode "auto" 兼容反序列化
    let custom_tokens = SkinThemeTokens {
        accent_color: Some("#f59e0b".to_string()),
        card_radius_px: Some(40), // 应被钳位到 24
        ..SkinThemeTokens::default()
    };
    let themed = ResolvedTheme::resolve(&glass_settings, Some(&custom_tokens), true, true, true);
    assert_eq!(themed.card_radius_px, 24.0);
    let auto_mode: ThemeMode = serde_json::from_str("\"auto\"").expect("auto 别名应解析成功");
    assert_eq!(auto_mode, ThemeMode::System);
}

#[test]
fn builtin_skins_and_id_validation() {
    let builtins = builtin_skin_packages();
    assert_eq!(builtins.len(), 4);
    assert_eq!(
        builtins
            .iter()
            .map(|p| p.manifest.id.as_str())
            .collect::<Vec<_>>(),
        BUILTIN_SKIN_IDS
    );

    // default 零壁纸零渐变
    let default_pkg = &builtins[0];
    assert!(default_pkg.builtin);
    assert_eq!(default_pkg.manifest.dark.backdrop, BackdropSpec::None);
    assert_eq!(default_pkg.manifest.light.backdrop, BackdropSpec::None);

    // 其余 3 套均为零位图 GradientMesh 并精确匹配 ClashTest 强调色与玻璃预设
    let aurora = get_builtin_skin("aurora-glass").expect("aurora-glass 应存在");
    assert_eq!(
        aurora.manifest.dark.accent_color.as_deref(),
        Some("#3b82f6")
    );
    assert_eq!(
        aurora.manifest.light.accent_color.as_deref(),
        Some("#2563eb")
    );
    assert_eq!(
        aurora.manifest.dark.glass.map(|g| g.preset),
        Some(GlassPreset::Clear)
    );
    assert!(aurora.manifest.dark.backdrop.gradient_mesh().is_some());
    assert!(aurora.manifest.light.backdrop.gradient_mesh().is_some());

    let amber = get_builtin_skin("amber-mist").expect("amber-mist 应存在");
    assert_eq!(amber.manifest.dark.accent_color.as_deref(), Some("#f59e0b"));
    assert_eq!(
        amber.manifest.dark.glass.map(|g| g.preset),
        Some(GlassPreset::Balanced)
    );

    let emerald = get_builtin_skin("emerald-depth").expect("emerald-depth 应存在");
    assert_eq!(
        emerald.manifest.dark.accent_color.as_deref(),
        Some("#10b981")
    );
    assert_eq!(
        emerald.manifest.dark.glass.map(|g| g.preset),
        Some(GlassPreset::Frosted)
    );

    // ID 正则严格校验
    assert!(is_valid_skin_id("a"));
    assert!(is_valid_skin_id("my-liquid_skin-01"));
    assert!(is_valid_skin_id(&"a".repeat(48)));
    assert!(!is_valid_skin_id(""));
    assert!(!is_valid_skin_id(&"a".repeat(49)));
    assert!(!is_valid_skin_id("-leading-dash"));
    assert!(!is_valid_skin_id("_leading-under"));
    assert!(!is_valid_skin_id("UpperCase"));
    assert!(!is_valid_skin_id("has space"));
    assert!(!is_valid_skin_id("../escape"));

    // 外部皮肤禁止与内置 ID 冲突
    let mut conflict = aurora.manifest.clone();
    assert!(matches!(
        conflict.validate_and_normalize(false),
        Err(SkinError::BuiltinConflict(_))
    ));
}

#[test]
fn clashtest_manifest_and_zip_compat_import() {
    let ws = TempWorkspace::new("clashtest-compat");
    let mgr = SkinManager::new(ws.skins_dir(), ws.wallpapers_dir());

    let dark_png = encode_test_image(64, 48, ImageFormat::Png, [20, 36, 72, 255]);
    let light_jpg = encode_test_image(64, 48, ImageFormat::Jpeg, [232, 240, 252, 255]);
    let preview_webp = encode_test_image(64, 48, ImageFormat::WebP, [80, 120, 220, 255]);

    // 真实 ClashTest 格式 skin.json（含 preferredTheme="auto"、customCssFile、backdropCss 与双壁纸）
    let clashtest_manifest = r##"{
  "schemaVersion": 1,
  "id": "ocean-breeze",
  "name": "海风琉璃",
  "version": "2.1.0",
  "author": "ClashTest Author",
  "description": "从 ClashTest 直接迁移的液态玻璃皮肤包",
  "preview": "assets/preview.webp",
  "preferredTheme": "auto",
  "preferredMaterial": "mica",
  "customCssFile": "theme.css",
  "dark": {
    "accentColor": "#38BDF8",
    "wallpaper": "assets/bg-dark.png",
    "backdropCss": "linear-gradient(160deg, #07111a 0%, #0b1c2c 100%)",
    "cardRadiusPx": 20,
    "glass": {
      "preset": "clear",
      "wallpaperBlurPx": 4,
      "scrimOpacity": 22,
      "glassTransparency": 70,
      "fit": "cover"
    }
  },
  "light": {
    "accentColor": "#0284C7",
    "wallpaper": "assets/bg-light.jpg",
    "backdropCss": "",
    "cardRadiusPx": 18,
    "glass": {
      "preset": "balanced",
      "wallpaperBlurPx": 8,
      "scrimOpacity": 30,
      "glassTransparency": 55,
      "fit": "contain"
    }
  }
}"##;

    let zip_path = ws.path().join("clashtest-ocean-breeze.zip");
    create_zip_with_entries(
        &zip_path,
        &[
            (
                "ocean-breeze/skin.json",
                clashtest_manifest.as_bytes(),
                None,
            ),
            (
                "ocean-breeze/theme.css",
                b".liquid-glass-card { border-color: red; }",
                None,
            ),
            ("ocean-breeze/assets/bg-dark.png", &dark_png, None),
            ("ocean-breeze/assets/bg-light.jpg", &light_jpg, None),
            ("ocean-breeze/assets/preview.webp", &preview_webp, None),
            // 模拟 macOS Finder 打包附带的 __MACOSX 元数据，必须拦截且不得落盘
            ("__MACOSX/ocean-breeze/._skin.json", b"appledouble", None),
        ],
    );

    let installed = mgr
        .import_zip(&zip_path)
        .expect("ClashTest 皮肤包应兼容导入成功");
    assert!(!installed.builtin);
    assert!(installed.imported_from_clashtest);
    assert_eq!(installed.manifest.id, "ocean-breeze");
    assert_eq!(installed.manifest.name, "海风琉璃");
    assert_eq!(installed.manifest.preferred_theme, ThemeMode::System);
    assert_eq!(installed.manifest.preferred_material, WindowMaterial::Mica);
    assert_eq!(
        installed.manifest.dark.accent_color.as_deref(),
        Some("#38bdf8")
    );
    assert_eq!(
        installed.manifest.light.accent_color.as_deref(),
        Some("#0284c7")
    );
    assert_eq!(installed.manifest.dark.card_radius_px, Some(20));
    assert_eq!(installed.manifest.light.card_radius_px, Some(18));
    assert_eq!(
        installed.manifest.dark.backdrop,
        BackdropSpec::Wallpaper("assets/bg-dark.png".to_string())
    );
    assert_eq!(
        installed.manifest.light.backdrop,
        BackdropSpec::Wallpaper("assets/bg-light.jpg".to_string())
    );
    assert!(
        installed
            .dark_wallpaper_path
            .as_ref()
            .is_some_and(|p| p.is_file())
    );
    assert!(
        installed
            .light_wallpaper_path
            .as_ref()
            .is_some_and(|p| p.is_file())
    );
    assert!(installed.preview_path.as_ref().is_some_and(|p| p.is_file()));

    // 验证明确中文 compat_notes 提示忽略了 theme.css 与 backdropCss
    assert!(
        installed
            .compat_notes
            .iter()
            .any(|n| n.contains("theme.css")),
        "应提示忽略 theme.css，实际: {:?}",
        installed.compat_notes
    );
    assert!(
        installed
            .compat_notes
            .iter()
            .any(|n| n.contains("backdropCss")),
        "应提示忽略 backdropCss，实际: {:?}",
        installed.compat_notes
    );

    // 验证 theme.css 与 __MACOSX 均未落盘至安装目录
    let installed_dir = installed.dir_path.as_ref().expect("安装目录应存在");
    assert!(!installed_dir.join("theme.css").exists());
    assert!(!installed_dir.join("__MACOSX").exists());

    // 验证热重载后依然保持兼容导入元数据
    let reloaded = mgr.reload_skins().expect("热重载应成功");
    let summary = reloaded
        .iter()
        .find(|s| s.id == "ocean-breeze")
        .expect("重载后应能找到已安装皮肤");
    assert!(summary.imported_from_clashtest);
    assert!(!summary.compat_notes.is_empty());
}

#[test]
fn zip_security_rejects_zip_slip_symlinks_forged_images_and_limits() {
    let ws = TempWorkspace::new("security");
    let mgr = SkinManager::new(ws.skins_dir(), ws.wallpapers_dir());

    let valid_manifest = br#"{"schemaVersion":1,"id":"bad-pack","name":"Bad","version":"1.0.0"}"#;
    let valid_png = encode_test_image(16, 16, ImageFormat::Png, [10, 20, 30, 255]);

    // 1. Zip-Slip 路径穿越拒收
    let zip_slip = ws.path().join("zip-slip.zip");
    create_zip_with_entries(
        &zip_slip,
        &[
            ("skin.json", valid_manifest, None),
            ("../escaped.txt", b"pwned", None),
        ],
    );
    assert!(matches!(
        mgr.import_zip(&zip_slip),
        Err(SkinError::SecurityViolation(_))
    ));
    assert!(!ws.path().join("escaped.txt").exists());

    // 2. 符号链接拒收（真实 ZIP symlink 条目 S_IFLNK）
    let symlink_zip = ws.path().join("symlink.zip");
    {
        let file = File::create(&symlink_zip).unwrap();
        let mut zw = ZipWriter::new(file);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zw.start_file("skin.json", opts).unwrap();
        zw.write_all(valid_manifest).unwrap();
        zw.add_symlink("assets/link.png", "/etc/passwd", opts)
            .unwrap();
        zw.finish().unwrap();
    }
    assert!(matches!(
        mgr.import_zip(&symlink_zip),
        Err(SkinError::SecurityViolation(_))
    ));

    // 3. 伪造图片内容（文本冒充 .png）拒收
    let fake_text_png = ws.path().join("fake-text-png.zip");
    create_zip_with_entries(
        &fake_text_png,
        &[
            ("skin.json", valid_manifest, None),
            ("assets/bg.png", b"<html>not a png</html>", None),
        ],
    );
    assert!(matches!(
        mgr.import_zip(&fake_text_png),
        Err(SkinError::UnsupportedImage(_))
    ));

    // 4. 伪造扩展名（真实 PNG 伪装为 .jpg）拒收
    let mismatched_ext = ws.path().join("mismatched-ext.zip");
    create_zip_with_entries(
        &mismatched_ext,
        &[
            ("skin.json", valid_manifest, None),
            ("assets/bg.jpg", &valid_png, None),
        ],
    );
    assert!(matches!(
        mgr.import_zip(&mismatched_ext),
        Err(SkinError::SecurityViolation(_))
    ));

    // 5. 超过 100 个条目拒收
    let too_many_zip = ws.path().join("too-many.zip");
    {
        let file = File::create(&too_many_zip).unwrap();
        let mut zw = ZipWriter::new(file);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zw.start_file("skin.json", opts).unwrap();
        zw.write_all(valid_manifest).unwrap();
        for i in 0..MAX_ZIP_ENTRIES {
            zw.start_file(format!("notes/n{i}.txt"), opts).unwrap();
            zw.write_all(b"x").unwrap();
        }
        zw.finish().unwrap();
    }
    assert!(matches!(
        mgr.import_zip(&too_many_zip),
        Err(SkinError::SecurityViolation(_))
    ));

    // 6. 超过 50 MB 解压上限（高压缩比零字节炸弹）拒收
    let bomb_zip = ws.path().join("bomb.zip");
    {
        let file = File::create(&bomb_zip).unwrap();
        let mut zw = ZipWriter::new(file);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zw.start_file("skin.json", opts).unwrap();
        zw.write_all(valid_manifest).unwrap();
        zw.start_file("README.txt", opts).unwrap();
        let chunk = vec![b'A'; 1024 * 1024];
        for _ in 0..52 {
            zw.write_all(&chunk).unwrap();
        }
        zw.finish().unwrap();
    }
    assert!(matches!(
        mgr.import_zip(&bomb_zip),
        Err(SkinError::SecurityViolation(_))
    ));

    // 7. 内置皮肤 ID 冲突拒收
    let builtin_conflict = ws.path().join("builtin-conflict.zip");
    create_zip_with_entries(
        &builtin_conflict,
        &[(
            "skin.json",
            br#"{"schemaVersion":1,"id":"aurora-glass","name":"Fake Aurora","version":"1.0.0"}"#,
            None,
        )],
    );
    assert!(matches!(
        mgr.import_zip(&builtin_conflict),
        Err(SkinError::BuiltinConflict(_))
    ));

    // 8. 不受支持的危险文件类型拒收
    let danger_ext = ws.path().join("danger.zip");
    create_zip_with_entries(
        &danger_ext,
        &[
            ("skin.json", valid_manifest, None),
            ("payload.exe", b"MZ...", None),
        ],
    );
    assert!(matches!(
        mgr.import_zip(&danger_ext),
        Err(SkinError::SecurityViolation(_))
    ));

    // 9. 单张壁纸超过 25 MB 拒收
    let oversized = vec![0u8; (MAX_WALLPAPER_BYTES as usize) + 1];
    assert!(matches!(
        validate_image_bytes(&oversized, Some("png")),
        Err(SkinError::ImageTooLarge { .. })
    ));

    // 10. 覆盖升级原子替换 + 失败回滚保持旧版完好且不残留临时目录
    let v1_zip = ws.path().join("upgrade-v1.zip");
    create_zip_with_entries(
        &v1_zip,
        &[(
            "skin.json",
            br#"{"schemaVersion":1,"id":"atomic-skin","name":"Atomic V1","version":"1.0.0"}"#,
            None,
        )],
    );
    let pkg_v1 = mgr.import_zip(&v1_zip).expect("安装 V1 失败");
    assert_eq!(pkg_v1.manifest.version, "1.0.0");

    let v2_zip = ws.path().join("upgrade-v2.zip");
    create_zip_with_entries(
        &v2_zip,
        &[(
            "skin.json",
            br#"{"schemaVersion":1,"id":"atomic-skin","name":"Atomic V2","version":"2.0.0"}"#,
            None,
        )],
    );
    let pkg_v2 = mgr.import_zip(&v2_zip).expect("覆盖升级 V2 失败");
    assert_eq!(pkg_v2.manifest.version, "2.0.0");
    assert!(!ws.skins_dir().join("atomic-skin.bak").exists());

    // 损坏包尝试覆盖升级时应被拒绝，且 V2 保持完好、无残留 .stage-skin-* 目录
    let broken_v3_zip = ws.path().join("upgrade-v3-broken.zip");
    create_zip_with_entries(
        &broken_v3_zip,
        &[(
            "skin.json",
            br#"{"schemaVersion":99,"id":"atomic-skin","name":"Broken V3","version":"3.0.0"}"#,
            None,
        )],
    );
    assert!(mgr.import_zip(&broken_v3_zip).is_err());
    assert_eq!(
        mgr.get_skin("atomic-skin")
            .expect("旧版 V2 应保持完整")
            .manifest
            .version,
        "2.0.0"
    );
    let leftover_stage = fs::read_dir(ws.skins_dir()).unwrap().flatten().any(|e| {
        e.file_name()
            .to_str()
            .is_some_and(|n| n.starts_with(".stage-skin-") || n.ends_with(".bak"))
    });
    assert!(!leftover_stage, "不应残留临时 staging 或 .bak 目录");
}

#[test]
fn wallpaper_dedup_slots_gc_and_export_roundtrip() {
    let ws = TempWorkspace::new("wallpapers");
    let mgr = SkinManager::new(ws.skins_dir(), ws.wallpapers_dir());

    // 拒绝伪造壁纸文件
    let fake_wp = ws.path().join("fake.png");
    fs::write(&fake_wp, b"plain text pretending to be png").unwrap();
    assert!(mgr.import_wallpaper_file(&fake_wp).is_err());

    // PNG / JPEG / WebP 全部校验通过，且相同内容 SHA-256 去重
    let png_bytes = encode_test_image(48, 32, ImageFormat::Png, [30, 80, 160, 255]);
    let jpg_bytes = encode_test_image(48, 32, ImageFormat::Jpeg, [240, 210, 180, 255]);
    let webp_bytes = encode_test_image(48, 32, ImageFormat::WebP, [40, 180, 130, 255]);

    let src1 = ws.path().join("a.png");
    let src2 = ws.path().join("b.png");
    let src_jpg = ws.path().join("light.jpg");
    let src_webp = ws.path().join("unused.webp");
    fs::write(&src1, &png_bytes).unwrap();
    fs::write(&src2, &png_bytes).unwrap();
    fs::write(&src_jpg, &jpg_bytes).unwrap();
    fs::write(&src_webp, &webp_bytes).unwrap();

    let name1 = mgr.import_wallpaper_file(&src1).expect("导入 PNG 失败");
    let name2 = mgr.import_wallpaper_file(&src2).expect("重复导入 PNG 失败");
    assert_eq!(name1, name2);
    assert!(name1.starts_with("wp-"));
    assert!(name1.ends_with(".png"));
    assert_eq!(name1.len(), 3 + 16 + 4); // wp- + 16 hex + .png

    let light_name = mgr.import_wallpaper_file(&src_jpg).expect("导入 JPEG 失败");
    assert!(light_name.ends_with(".jpg"));
    let unused_name = mgr
        .import_wallpaper_file(&src_webp)
        .expect("导入 WebP 失败");
    assert!(unused_name.ends_with(".webp"));

    // 验证深浅分离壁纸槽解析
    let settings = AppearanceSettings {
        theme_mode: ThemeMode::System,
        window_material: WindowMaterial::Glass,
        active_skin_id: "aurora-glass".to_string(),
        use_custom_wallpaper: true,
        custom_wallpaper: CustomWallpaperConfig {
            shared: None,
            dark: Some(name1.clone()),
            light: Some(light_name.clone()),
            separate_by_theme: true,
        },
        glass: GlassTuning {
            preset: GlassPreset::Custom,
            wallpaper_blur_px: 10,
            scrim_opacity: 28,
            glass_transparency: 64,
            fit: WallpaperFit::Cover,
        },
        reduced_transparency: false,
    };

    match mgr.resolve_effective_backdrop(&settings, true) {
        EffectiveBackdrop::Wallpaper { source, path } => {
            assert_eq!(source, BackdropSource::Custom);
            assert!(path.ends_with(&name1));
        }
        other => panic!("深色模式应命中深色自定义壁纸，实际: {other:?}"),
    }
    match mgr.resolve_effective_backdrop(&settings, false) {
        EffectiveBackdrop::Wallpaper { source, path } => {
            assert_eq!(source, BackdropSource::Custom);
            assert!(path.ends_with(&light_name));
        }
        other => panic!("浅色模式应命中浅色自定义壁纸，实际: {other:?}"),
    }

    // 未引用壁纸自动 GC：仅删除 unused_name，保留 dark/light
    let pruned = mgr
        .prune_unused_wallpapers_for_settings(&settings)
        .expect("壁纸 GC 失败");
    assert_eq!(pruned, 1);
    assert!(mgr.resolve_wallpaper_path(&name1).is_some());
    assert!(mgr.resolve_wallpaper_path(&light_name).is_some());
    assert!(mgr.resolve_wallpaper_path(&unused_name).is_none());

    // 导出当前配置为 .zip 并重新导入往返验证
    let exported_zip = ws.path().join("exported-custom.zip");
    mgr.export_zip(
        &exported_zip,
        &SkinExportRequest {
            id: Some("neon-wave".to_string()),
            name: "霓虹波浪".to_string(),
            version: Some("1.2.0".to_string()),
            author: Some("Tester".to_string()),
            description: Some("导出往返测试".to_string()),
        },
        &settings,
    )
    .expect("导出皮肤包失败");

    let imported = mgr.import_zip(&exported_zip).expect("回导皮肤包失败");
    assert_eq!(imported.manifest.id, "neon-wave");
    assert!(!imported.imported_from_clashtest);
    assert!(imported.dark_wallpaper_path.is_some());
    assert!(imported.light_wallpaper_path.is_some());
    assert_eq!(
        imported.manifest.dark.glass.map(|g| g.wallpaper_blur_px),
        Some(10)
    );

    // 卸载外部皮肤成功，卸载内置皮肤被拒绝
    mgr.delete_skin("neon-wave").expect("卸载外部皮肤应成功");
    assert!(mgr.get_skin("neon-wave").is_none());
    assert!(matches!(
        mgr.delete_skin(DEFAULT_SKIN_ID),
        Err(SkinError::BuiltinConflict(_))
    ));
}

#[test]
fn sample_template_and_notify_directory_watcher() {
    let ws = TempWorkspace::new("watcher");
    let mgr = SkinManager::new(ws.skins_dir(), ws.wallpapers_dir());

    let sample = mgr.create_sample_template().expect("生成示例皮肤模板失败");
    assert_eq!(sample.manifest.id, SAMPLE_SKIN_ID);
    assert!(!sample.builtin);
    assert!(sample.manifest.dark.backdrop.gradient_mesh().is_some());
    assert!(sample.manifest.light.backdrop.gradient_mesh().is_some());

    // 启动 notify 目录监听器并触发真实文件系统变更
    let (tx, rx) = mpsc::channel();
    let watcher = mgr
        .watch_skins_dir(move |evt| {
            let _ = tx.send(evt);
        })
        .expect("启动目录监听失败");
    assert_eq!(watcher.watched_dir(), mgr.skins_dir());

    let probe_file = mgr.skins_dir().join(SAMPLE_SKIN_ID).join("README.txt");
    fs::write(&probe_file, "updated sample readme").expect("写入监听探测文件失败");

    let evt = rx
        .recv_timeout(Duration::from_secs(3))
        .expect("notify 应在超时内收到皮肤目录变更事件");
    assert!(!evt.paths.is_empty());
    drop(watcher);
}

#[test]
fn gradient_mesh_rasterizer_blur_overscan_and_backdrop_cache() {
    // 1. 光栅化全部 3 套内置光学渐变网格并验证尺寸、色彩层次与深浅亮度差
    for id in ["aurora-glass", "amber-mist", "emerald-depth"] {
        let pkg = get_builtin_skin(id).unwrap();
        let dark_spec = pkg.manifest.dark.backdrop.gradient_mesh().unwrap();
        let light_spec = pkg.manifest.light.backdrop.gradient_mesh().unwrap();

        let dark_img = rasterize_gradient_mesh_default(dark_spec);
        let light_img = rasterize_gradient_mesh_default(light_spec);
        assert_eq!(
            dark_img.dimensions(),
            (DEFAULT_MESH_WIDTH, DEFAULT_MESH_HEIGHT)
        );
        assert_eq!(
            light_img.dimensions(),
            (DEFAULT_MESH_WIDTH, DEFAULT_MESH_HEIGHT)
        );

        let avg_luma = |img: &RgbaImage| -> f64 {
            let sum: u64 = img
                .pixels()
                .map(|p| u64::from(p[0]) + u64::from(p[1]) + u64::from(p[2]))
                .sum();
            (sum as f64) / ((img.width() as f64) * (img.height() as f64) * 3.0)
        };
        let dark_luma = avg_luma(&dark_img);
        let light_luma = avg_luma(&light_img);
        assert!(
            light_luma > dark_luma + 100.0,
            "{id}: 浅色亮度 {light_luma:.1} 应远高于深色亮度 {dark_luma:.1}"
        );

        // 检查不同角落像素存在平滑变化而非纯色
        assert_ne!(dark_img.get_pixel(8, 8), dark_img.get_pixel(500, 310));
        assert_eq!(dark_img.get_pixel(256, 160)[3], 255);
    }

    // 2. 高速可分离箱式模糊测试（构造左黑右白锐利边界）
    let mut split_img = RgbaImage::new(128, 80);
    for y in 0..80 {
        for x in 0..128 {
            let v = if x < 64 { 0 } else { 240 };
            split_img.put_pixel(x, y, Rgba([v, v, v, 255]));
        }
    }
    let no_blur = blur_rgba_image(&split_img, 0);
    assert_eq!(no_blur.as_raw(), split_img.as_raw());

    let blurred = blur_rgba_image(&split_img, 8);
    assert_eq!(blurred.dimensions(), split_img.dimensions());
    // 边界附近像素应平滑过渡到中间灰度，不再是 0 或 240 阶跃
    let mid_left = blurred.get_pixel(62, 40)[0];
    let mid_right = blurred.get_pixel(65, 40)[0];
    assert!(
        mid_left > 20 && mid_left < 200,
        "模糊边界左侧值异常: {mid_left}"
    );
    assert!(
        mid_right > 40 && mid_right < 220,
        "模糊边界右侧值异常: {mid_right}"
    );
    assert!(mid_right >= mid_left);

    // 验证箱式模糊零相位偏移：对称中心亮块模糊后左右/上下严格对称且中心亮度高于外圈
    let mut impulse = RgbaImage::from_pixel(33, 33, Rgba([0, 0, 0, 255]));
    for y in 14..=18 {
        for x in 14..=18 {
            impulse.put_pixel(x, y, Rgba([255, 255, 255, 255]));
        }
    }
    let impulse_blur = blur_rgba_image(&impulse, 4);
    assert_eq!(
        impulse_blur.get_pixel(12, 16),
        impulse_blur.get_pixel(20, 16)
    );
    assert_eq!(
        impulse_blur.get_pixel(16, 12),
        impulse_blur.get_pixel(16, 20)
    );
    assert!(impulse_blur.get_pixel(16, 16)[0] > impulse_blur.get_pixel(12, 16)[0]);

    // 3. Cover 模式 1.06x 过扫描裁剪防边缘漏色
    assert!((overscan_scale_for_fit(WallpaperFit::Cover) - 1.06).abs() < 1e-6);
    assert!((overscan_scale_for_fit(WallpaperFit::Contain) - 1.0).abs() < 1e-6);

    let cover_prepared = prepare_wallpaper_rgba(&split_img, 8, WallpaperFit::Cover);
    let contain_prepared = prepare_wallpaper_rgba(&split_img, 8, WallpaperFit::Contain);
    assert!(cover_prepared.width() < split_img.width());
    assert!(cover_prepared.height() < split_img.height());
    assert_eq!(contain_prepared.dimensions(), split_img.dimensions());

    // 4. GPUI RenderImage BGRA 通道顺序校验（纯红 RGBA -> BGRA [0, 0, 255, 255]）
    let red_rgba = RgbaImage::from_pixel(4, 4, Rgba([255, 10, 20, 255]));
    let render_img = rgba_image_to_render_image(&red_rgba);
    let bytes = render_img.as_bytes(0).expect("首帧字节应存在");
    assert_eq!(&bytes[0..4], &[20, 10, 255, 255]);

    // 5. BackdropCache 命中、按 (key, blur_px, is_dark) 区分与容量 LRU 淘汰
    let cache = BackdropCache::new(2);
    let aurora = get_builtin_skin("aurora-glass").unwrap();
    let dark_mesh = aurora.manifest.dark.backdrop.gradient_mesh().unwrap();
    let light_mesh = aurora.manifest.light.backdrop.gradient_mesh().unwrap();

    let img_a1 = cache.get_or_render_mesh("aurora-glass", dark_mesh, 6, true);
    let img_a2 = cache.get_or_render_mesh("aurora-glass", dark_mesh, 6, true);
    assert!(Arc::ptr_eq(&img_a1, &img_a2));

    let img_b = cache.get_or_render_mesh("aurora-glass", light_mesh, 6, false);
    assert!(!Arc::ptr_eq(&img_a1, &img_b));
    assert_eq!(cache.len(), 2);

    // 触发 LRU 淘汰：第 3 个条目插入后缓存长度维持上限 2
    let _img_c = cache.get_or_render_mesh("aurora-glass", dark_mesh, 12, true);
    assert_eq!(cache.len(), 2);

    cache.invalidate_prefix("mesh:aurora-glass");
    assert!(cache.is_empty());
}

/// 构造一个文件体积仅约 57 字节、但 IHDR 块校验和合法且声明指定超大宽高的 PNG（模拟图像解压炸弹）。
fn craft_tiny_png_header_bomb(width: u32, height: u32) -> Vec<u8> {
    fn crc32_ieee(bytes: &[u8]) -> u32 {
        let mut crc: u32 = 0xFFFF_FFFF;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    fn push_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], payload: &[u8]) {
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(chunk_type);
        out.extend_from_slice(payload);
        let crc = crc32_ieee(&out[start..]);
        out.extend_from_slice(&crc.to_be_bytes());
    }

    let mut png = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(6); // RGBA
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    push_chunk(&mut png, b"IHDR", &ihdr);
    push_chunk(&mut png, b"IEND", &[]);
    png
}

#[test]
fn rejects_tiny_png_image_dimension_and_pixel_bombs() {
    let ws = TempWorkspace::new("image-bomb");
    let mgr = SkinManager::new(ws.skins_dir(), ws.wallpapers_dir());

    // 1. 单边超过 8192 px（11000x11000，文件仅 45 字节）必须被立即拒收
    let edge_bomb = craft_tiny_png_header_bomb(11_000, 11_000);
    assert!(edge_bomb.len() < 128);
    assert!(matches!(
        validate_image_bytes(&edge_bomb, Some("png")),
        Err(SkinError::UnsupportedImage(_))
    ));
    assert!(matches!(
        mgr.import_wallpaper_bytes(&edge_bomb, Some("png")),
        Err(SkinError::UnsupportedImage(_))
    ));

    // 2. 单边未超过 8192 px，但总像素 8000x6000 = 48 MP > 40 MP 上限，必须被拒收
    let pixel_bomb = craft_tiny_png_header_bomb(8_000, 6_000);
    assert!(pixel_bomb.len() < 128);
    assert!(matches!(
        validate_image_bytes(&pixel_bomb, Some("png")),
        Err(SkinError::UnsupportedImage(_))
    ));

    // 3. 放入皮肤 .zip 中同样在导入阶段被拦截
    let bomb_zip = ws.path().join("png-bomb-skin.zip");
    create_zip_with_entries(
        &bomb_zip,
        &[
            (
                "skin.json",
                br#"{"schemaVersion":1,"id":"bomb-skin","name":"Bomb","version":"1.0.0"}"#,
                None,
            ),
            ("assets/bg.png", &edge_bomb, None),
        ],
    );
    assert!(matches!(
        mgr.import_zip(&bomb_zip),
        Err(SkinError::UnsupportedImage(_))
    ));

    // 4. 直接调用 load_wallpaper_rgba_from_path 也必须拒收
    let bomb_file = ws.path().join("bomb.png");
    fs::write(&bomb_file, &pixel_bomb).unwrap();
    assert!(matches!(
        load_wallpaper_rgba_from_path(&bomb_file),
        Err(SkinError::UnsupportedImage(_))
    ));
}
