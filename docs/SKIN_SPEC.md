# OwnCore.RDP 声明式皮肤规范与插件指南（Schema v1）

本文档定义 **OwnCore.RDP** 桌面端皮肤引擎（`crates/owncore-skin`）的声明式 `skin.json`（Schema v1）结构、4 套内置零位图光学皮肤、托管壁纸去重与 GC 规则、`ClashTest` `.zip` 皮肤包兼容导入规则、压缩包与图像安全防线，以及手写与调试自定义皮肤包的完整示例。

相关参考：

- 项目总览：[`README.md`](../README.md)
- 视觉美学与轻量化红线：[`AGENTS.md`](../AGENTS.md)
- 安全架构与边界说明：[`docs/SECURITY.md`](SECURITY.md)

---

## 1. 设计原则与目录约定

OwnCore.RDP 桌面端采用纯原生 `gpui` GPU 渲染，皮肤系统遵循以下工程红线：

1. **全项目零 Emoji 与零内嵌大字体**：皮肤名称、描述与提示文案严禁包含 Emoji；字体固定使用 Windows 原生字体栈（界面：`Segoe UI Variable Text` -> `Microsoft YaHei UI` -> `Segoe UI`；等宽：`Cascadia Code` -> `Consolas` -> `Microsoft YaHei UI`），端口、延迟与计数器统一启用 `tnum` 等宽数字。
2. **克制中性色板与 1px 细线美学**：浅色基准画布 `#FBFBFD` / 卡片 `#FFFFFF` / 内嵌 `#F4F4F6`；深色基准画布 `#09090B` / 卡片 `#111114` / 内嵌 `#18181C`；容器使用 1px Hairline 描边与顶部 1px 镜面高光（窗口失焦时自动调暗高光）。
3. **默认目录布局**：
   - 外部皮肤插件目录：`./data/skins/<skin-id>/`（`DEFAULT_SKINS_DIR`），目录内必须包含 `skin.json`；
   - 托管自定义壁纸目录：`./data/wallpapers/`（`DEFAULT_WALLPAPERS_DIR`）。
4. **目录热重载（`SkinDirWatcher`）**：基于 `notify` 递归监听 `./data/skins/`，自动忽略只读 `Access` 事件以及 `.stage-skin-*`、`.bak`、`.tmp` 瞬态文件噪声，修改外部 `skin.json` 或壁纸保存后自动触发 `SkinManager::reload_skins()`。
5. **背景生效优先级（`SkinManager::resolve_effective_backdrop`）**：
   1. 用户启用自定义壁纸（`useCustomWallpaper = true`）且对应槽位存在有效托管壁纸；
   2. 当前激活皮肤为 `default` 时固定返回无背景（透出 Win11 原生 DWM `Acrylic` / `Mica` 或纯色画布）；
   3. 当前激活皮肤的当前明暗侧壁纸（空则回退另一明暗侧壁纸）；
   4. 当前激活皮肤的当前明暗侧 `GradientMesh`（空则回退另一明暗侧 `GradientMesh`）；
   5. 无应用内背景（`EffectiveBackdrop::None`）。

---

## 2. 声明式 `skin.json` 规范（Schema v1）

所有 JSON 字段均采用 `camelCase` 命名，与 `crates/owncore-skin/src/manifest.rs` 及 `crates/owncore-skin/src/theme.rs` 精确对应。

### 2.1 顶层清单字段（`SkinManifest`）

| 字段 | 类型 | 必填 | 默认值 | 校验与规范化规则 |
| --- | --- | --- | --- | --- |
| `schemaVersion` | `number (u32)` | 是 | 无 | 必须严格等于 `1`（`SKIN_MANIFEST_SCHEMA_VERSION`） |
| `id` | `string` | 是 | 无 | 自动 `trim` 并转小写；必须匹配 `^[a-z0-9][a-z0-9_-]{0,47}$`（最长 `48` 字符）；外部皮肤禁止与 4 个内置 ID 冲突 |
| `name` | `string` | 是 | 无 | 展示名称，去首尾空白后不能为空 |
| `version` | `string` | 否 | `"1.0.0"` | 版本号，空字符串回退 `"1.0.0"` |
| `author` | `string` | 否 | 省略 | 作者署名，纯空白归一化为 `null`/省略 |
| `description` | `string` | 否 | 省略 | 皮肤说明，纯空白归一化为 `null`/省略 |
| `preview` | `string` | 否 | 省略 | 皮肤包内相对预览图路径（仅限 `.png` / `.jpg` / `.jpeg` / `.webp`，经路径安全清洗） |
| `preferredTheme` | `string` | 否 | `"system"` | 可选值：`"dark"`、`"light"`、`"system"`（兼容别名 `"auto"` 映射为 `"system"`） |
| `preferredMaterial` | `string` | 否 | `"glass"` | 可选值：`"glass"`（液态玻璃/Acrylic）、`"mica"`（云母）、`"solid"`（纯色）；非 Win11 22H2+ 或开启辅助功能 `reducedTransparency` 时自动优雅降级为 `"solid"` |
| `dark` | `SkinThemeTokens` | 否 | `{}` | 深色模式下的外观令牌 |
| `light` | `SkinThemeTokens` | 否 | `{}` | 浅色模式下的外观令牌 |

### 2.2 单主题外观令牌（`SkinThemeTokens`）

`dark` 与 `light` 共享同一结构：

| 字段 | 类型 | 必填 | 默认值 | 校验与规范化规则 |
| --- | --- | --- | --- | --- |
| `accentColor` | `string` | 否 | 系统默认强调蓝 | 严格校验 7 字符 `#RRGGBB` 并标准化为小写 `#rrggbb`；非法值被安全忽略 |
| `backdrop` | `BackdropSpec` | 否 | `{"type": "none"}` | 标签联合对象，支持 `none`、`wallpaper`、`gradientMesh` 三种形态（见下节） |
| `palette` | `PaletteOverrides` | 否 | 省略 | 可选声明式色板微调对象，全部字段校验 `#RRGGBB`，全空时自动省略 |
| `cardRadiusPx` | `number (u16)` | 否 | `14` | 卡片圆角像素；传 `0` 等效未设置（回退 `14 px`），非零值强制钳位至 `8..=24` px |
| `glass` | `GlassTuning` | 否 | `Balanced` 预设 | 液态玻璃光学与模糊调节参数 |

### 2.3 背景规格（`BackdropSpec`）

`backdrop` 采用 `{"type": "...", "value": ...}` 标记联合编码：

1. **无应用内背景**：
   ```json
   { "type": "none" }
   ```
2. **相对路径壁纸**：
   ```json
   { "type": "wallpaper", "value": "assets/bg-dark.webp" }
   ```
   路径须为皮肤目录内相对路径，空串退化为 `none`，非空串经 `clean_relative_image_path` 拦截控制字符、绝对路径、盘符/协议（含 `:`）、`..` 路径穿越及非 `png`/`jpg`/`jpeg`/`webp` 后缀。
3. **零位图光学渐变网格（`GradientMeshSpec`）**：
   ```json
   {
     "type": "gradientMesh",
     "value": {
       "angleDeg": 155.0,
       "linearStops": [
         { "position": 0.0, "color": "#0b0816" },
         { "position": 0.52, "color": "#130e24" },
         { "position": 1.0, "color": "#0a0b17" }
       ],
       "radials": [
         {
           "centerX": 0.18,
           "centerY": 0.14,
           "radiusX": 0.66,
           "radiusY": 0.54,
           "color": "#8b5cf6",
           "opacity": 0.42,
           "falloffStop": 0.70
         }
       ]
     }
   }
   ```
   - `angleDeg`：底层线性渐变角度（默认 `160.0`，遵循 CSS 角度约定：`0deg` 向上、`90deg` 向右、`180deg` 向下）。
   - `linearStops`：至少包含 1 个色标；`position` 钳位 `0.0..=1.0` 并自动升序排序，`color` 必须为有效 `#RRGGBB`。
   - `radials`：可选径向椭圆光团数组；`centerX`/`centerY` 为归一化坐标，`radiusX`/`radiusY` 钳位 `0.02..=4.0`，`color` 必须为有效 `#RRGGBB`，`opacity` 钳位 `0.0..=1.0`，`falloffStop` 默认 `0.70` 且钳位 `0.05..=1.5`（使用平滑 Hermite 衰减避免光晕折痕）。

### 2.4 可选色板覆写（`PaletteOverrides`）

所有字段均为可选 `#RRGGBB` 十六进制色值（非法格式自动忽略，不中断加载）：

- 中性表面与边界：`canvas`、`card`、`inset`、`border`
- 文本层级：`textPrimary`、`textSecondary`、`textMuted`
- 语义微彩：`emerald`、`amber`、`rose`、`violet`

### 2.5 液态玻璃光学参数（`GlassTuning`）与背景渲染管线

| 字段 | 类型 | 默认值 | 允许范围 | 说明 |
| --- | --- | --- | --- | --- |
| `preset` | `string` | `"balanced"` | `"clear"` / `"balanced"` / `"frosted"` / `"custom"` | 预设档位 |
| `wallpaperBlurPx` | `number (u8)` | `6` | `0..=24` | 壁纸/渐变网格模糊半径（像素） |
| `scrimOpacity` | `number (u8)` | `34` | `0..=85` | 护眼遮罩不透明度（百分比） |
| `glassTransparency` | `number (u8)` | `52` | `0..=100` | 玻璃通透度（数值越高越通透） |
| `fit` | `string` | `"cover"` | `"cover"` / `"contain"` | 壁纸铺满方式 |

三档内置光学预设参数：

| 预设标识 | 中文名 | `wallpaperBlurPx` | `scrimOpacity` | `glassTransparency` | `fit` |
| --- | --- | --- | --- | --- | --- |
| `clear` | 通透琉璃 | `2` | `20` | `72` | `cover` |
| `balanced` | 均衡护眼 | `6` | `34` | `52` | `cover` |
| `frosted` | 柔雾沉浸 | `14` | `50` | `32` | `cover` |

背景渲染与缓存机制（`crates/owncore-skin/src/backdrop.rs`）：

- `GradientMesh` 默认以 `512x320` 光栅化并应用 4x4 有序 Bayer 抖动矩阵，消除深色 8-bit 渐变色带断层。
- 高分辨率位图壁纸在模糊前自动等比降采样至长边上限 `1920 px`（`MAX_BACKDROP_EDGE_PX`），随后执行 O(W * H) 可分离 3-Pass 箱式模糊（Peter Kovesi 等效高斯盒宽度推导，耗时与模糊半径无关）。
- `fit == "cover"` 且 `wallpaperBlurPx > 0` 时，自动应用 `1.06x`（`COVER_OVERSCAN_SCALE`）过扫描中心裁边，彻底消除高半径模糊导致的画布边缘漏色。
- 最终像素转换为 GPUI 原生 BGRA 顺序的 `Arc<gpui::RenderImage>`，由线程安全 `BackdropCache`（按 `(key, blur_px, is_dark)` 索引，默认 LRU 容量 `16` 条）缓存。

---

## 3. 4 套内置零位图光学皮肤

所有内置皮肤定义于 `crates/owncore-skin/src/builtins.rs`，严禁内嵌任何位图文件，完全零二进制体积负担且不可卸载或被外部皮肤覆盖：

| 内置 ID | 中文名 | 深色强调色 | 浅色强调色 | 默认材质 / 主题 | 光学预设 | 背景实现 |
| --- | --- | --- | --- | --- | --- | --- |
| `default` | 原生默认 | 系统蓝 (`#3b82f6`) | 系统蓝 (`#2563eb`) | `glass` / `system` | 无覆写 | `none`（完整透出 Win11 原生 DWM Acrylic / Mica） |
| `aurora-glass` | 极光琉璃 | `#3b82f6` | `#2563eb` | `glass` / `system` | `clear` | 蓝靛青 4 光团深浅 `GradientMesh` |
| `amber-mist` | 琥珀暖雾 | `#f59e0b` | `#d97706` | `glass` / `system` | `balanced` | 深色红铜暮光 / 浅色象牙杏雾 `GradientMesh` |
| `emerald-depth` | 翡翠深海 | `#10b981` | `#059669` | `glass` / `system` | `frosted` | 深海青翠 / 玉雾薄荷 3 光团 `GradientMesh` |

---

## 4. 托管壁纸 SHA-256 去重与垃圾回收（GC）

用户自定义本机壁纸通过 `SkinManager::import_wallpaper_file` 或 `import_wallpaper_bytes` 托管至 `./data/wallpapers/`（实现位于 `crates/owncore-skin/src/manager.rs`）：

1. **校验与内容寻址去重**：
   - 先通过 `validate_image_bytes` 执行完整体积、文件魔数、后缀一致性与图像头尺寸防线校验。
   - 计算图片原始字节的 SHA-256，取前 16 位小写十六进制作为内容指纹，按真实格式规范扩展名生成托管文件名：`wp-<sha256[:16]>.<png|jpg|webp>`。
   - 若 `./data/wallpapers/` 中已存在同名文件且字节长度一致，直接复用现有文件，避免重复复制占用磁盘。
   - 新文件经同目录 `.tmp` 临时文件写入后原子替换，防止半写损坏。
2. **文件名安全校验**：`validate_managed_wallpaper_name` 严禁空串、`.`、`..`、路径分隔符与 Windows 非法字符（`/ \ : * ? " < > |`），并锁定扩展名白名单为 `png` / `jpg` / `jpeg` / `webp`。
3. **自动垃圾回收（GC）**：`prune_unused_wallpapers` / `prune_unused_wallpapers_for_settings` 扫描 `./data/wallpapers/`，仅对以 `wp-` 开头的文件执行引用集合比对，自动删除不再被 `customWallpaper.shared`、`dark` 或 `light` 任一槽位引用的孤立壁纸并返回已回收数量。

---

## 5. `ClashTest` `.zip` 皮肤包直接兼容导入规则

OwnCore.RDP 内置 `crates/owncore-skin/src/clashtest_compat.rs` 兼容解析器，支持直接导入或手工解压 `ClashTest` 皮肤包，无需修改原包即可识别转换。

### 5.1 自动识别特征（`looks_like_clashtest_manifest`）

解析 `skin.json` 时，满足以下任一条件即自动进入 ClashTest 兼容模式：

- 顶层包含非空 `customCssFile` 字段；
- `preferredTheme` 为 `"auto"`（忽略大小写）；
- `dark` 或 `light` 对象中包含 `wallpaper` 或 `backdropCss` 字段；
- `dark` 或 `light` 对象中 `cardRadiusPx <= 0` 或 `accentColor` 为空字符串。

### 5.2 字段映射与保留规则

| ClashTest 字段 | OwnCore.RDP 转换行为 |
| --- | --- |
| `schemaVersion` | `0` 或 `1` 均归一化为 `1`；其他版本号报错拒收 |
| `id` / `name` / `version` / `author` / `description` / `preview` | 原样提取并按 Schema v1 执行合法性与内置 ID 冲突校验 |
| `preferredTheme` | `"dark"` -> `dark`，`"light"` -> `light`，`"auto"` 或其他 -> `system` |
| `preferredMaterial` | `"mica"` -> `mica`，`"solid"` -> `solid`，其他 -> `glass` |
| `dark.accentColor` / `light.accentColor` | 校验为 `#RRGGBB` 保留，空串或非法值忽略 |
| `dark.wallpaper` / `light.wallpaper` | 经 `clean_relative_image_path` 清洗后映射为 `BackdropSpec::Wallpaper` |
| `dark.cardRadiusPx` / `light.cardRadiusPx` | `<= 0` 视为未设置；正整数钳位至 `8..=24` |
| `dark.glass` / `light.glass` | 自动转换 `preset`（`clear`/`balanced`/`frosted`/其余归 `custom`）、`wallpaperBlurPx`（`0..=24`）、`scrimOpacity`（`0..=85`）、`glassTransparency`（`0..=100`）与 `fit`（`contain`/其余归 `cover`） |

### 5.3 安全忽略的 Web 专用内容

GPUI 原生客户端不内嵌 WebView，也不解析任意 CSS，因此以下 Web 专用内容会被**安全忽略且绝不落盘执行**：

- `skin.json` 中声明的 `customCssFile`（例如 `theme.css`）；
- `.zip` 压缩包中或皮肤目录内的所有 `.css` 文件（`.zip` 导入阶段直接在内存中跳过，不写入 Staging 目录）；
- `dark.backdropCss` 与 `light.backdropCss` 中的 CSS 背景表达式。

触发兼容导入后，`SkinPackage.imported_from_clashtest` 置为 `true`，并在 `compat_notes` 中写入明确中文提示，便于界面告知用户哪些 Web CSS 内容已被安全忽略。

---

## 6. 皮肤包与图像安全防线

所有 `.zip` 导入与图像读取均强制经过 `crates/owncore-skin/src/archive.rs` 中的多层纵深防护：

### 6.1 压缩包布局与体积红线

- **目录布局**：仅允许两种合法布局——扁平布局（根目录 `skin.json`）或唯一顶层文件夹布局（`<folder>/skin.json`，且拒绝位于该顶层目录之外的任意逃逸文件）。自动跳过 macOS 打包产生的 `__MACOSX/` 与 `.DS_Store`。
- **条目数量上限**：最多 `100` 个文件/目录条目（`MAX_ZIP_ENTRIES = 100`），空包直接拒收。
- **解压体积上限**：总解压字节上限 **`50 MiB`**（`MAX_ZIP_UNCOMPRESSED_BYTES = 50 * 1024 * 1024`）。除检查中央目录声明长度外，实际解压流严格采用 `(&mut entry).take(remaining + 1)` 实时累计真实读取字节数，拦截伪造中央目录长度的 Zip 炸弹。

### 6.2 路径穿越、符号链接与文件类型白名单

- **路径安全检查**：全面拦截 NUL 字节、符号链接（`entry.is_symlink()` 及 Unix 权限位 `(mode & 0o170000) == 0o120000`）、绝对路径（`/` 开头）、Windows 盘符前缀（含 `:`）、任意 `..` 路径段、`entry.enclosed_name()` 为 `None` 的异常路径，并在写入前校验目标路径严格位于规范化 Staging 目录之内（`is_strict_subpath`）。
- **扩展名白名单**：
  - 允许写入图片：`png`、`jpg`、`jpeg`、`webp`（逐张执行魔数与尺寸头校验）；
  - 允许写入文本：`json`、`txt`、`md`；
  - 特殊兼容跳过：`css`（不落盘，仅记录兼容提示）；
  - 其余任意文件类型（如可执行文件、脚本、HTML、SVG 等）一律拦截返回 `SkinError::SecurityViolation`。

### 6.3 图像魔数与解压炸弹防线

`validate_image_bytes` 与 `image_decode_limits` 同时作用于 `.zip` 皮肤包、托管壁纸导入以及壁纸解码加载全链路：

| 防线维度 | 硬性阈值 / 规则 | 拦截风险 |
| --- | --- | --- |
| 单张图片文件体积 | `<= 25 MiB`（`MAX_WALLPAPER_BYTES`） | 超大原图占用磁盘与内存 |
| 文件头魔数校验 | PNG (`\x89PNG\r\n\x1a\n`) / JPEG (`FF D8 FF`) / WebP (`RIFF....WEBP`) | 非图片载荷伪装 |
| 扩展名一致性 | 声明后缀必须与魔数真实格式匹配（如禁止 PNG 伪装为 `.jpg`） | 扩展名欺骗 |
| 单边像素上限 | `width <= 8192 px` 且 `height <= 8192 px`（`MAX_IMAGE_DIMENSION`），禁止宽或高为 `0` | 畸形超长/超宽图像 |
| 总像素上限 | `width * height <= 40,000,000`（`40 MP`，`MAX_IMAGE_PIXELS`） | 高像素低体积图像解压炸弹 |
| 解码内存分配上限 | `max_alloc <= 256 MiB`（`MAX_IMAGE_DECODE_ALLOC_BYTES`） | 图像解码阶段内存耗尽 |

### 6.4 Staging 原子安装、`.bak` 自动回滚与安全卸载

1. **Staging 隔离校验**：导入时先在 `./data/skins/.stage-skin-<pid>-<seq>` 独立临时目录完成解压与完整 `load_external_skin_dir` 校验。该目录由 RAII 守卫 `StageDirGuard` 管理，任意环节出错或提前返回都会自动删除临时目录，不污染已安装皮肤。
2. **`.bak` 原子替换与回滚**：拒绝覆盖 4 套内置皮肤 ID。若目标外部皮肤 `<id>` 已存在，先将旧目录重命名为 `<id>.bak`，再将 Staging 目录重命名为 `<id>`；若替换失败立即把 `<id>.bak` 重命名回 `<id>` 实现自动回滚，成功后解除守卫并清理 `<id>.bak`。
3. **安全卸载（`SkinManager::delete_skin`）**：校验皮肤 ID 合法性、拒绝卸载内置皮肤，并经 `fs::canonicalize` 二次核验目标路径严格位于 `skins_dir` 内部后才执行删除。
4. **导出 `.zip`（`export_skin_zip`）**：打包当前外观令牌与壁纸至 `skin.json` + `assets/*`（Deflate 压缩），先写入同目录 `.tmp` 并 `sync_all()` 后再原子替换目标文件。

---

## 7. 手写与调试自定义皮肤包指南

### 7.1 一键生成官方示例模板

调用 `SkinManager::create_sample_template()` 可在 `./data/skins/sample-liquid-skin/` 自动生成标准示例皮肤目录（含 `skin.json` 与 `README.txt`）并立即加载，可直接在此基础上修改调试。

### 7.2 示例 A：纯声明式零位图渐变皮肤

目录结构：

```text
data/skins/midnight-indigo/
└── skin.json
```

`skin.json`：

```json
{
  "schemaVersion": 1,
  "id": "midnight-indigo",
  "name": "午夜靛蓝",
  "version": "1.0.0",
  "author": "YourName",
  "description": "纯声明式深浅双主题光学渐变皮肤，无位图依赖。",
  "preferredTheme": "system",
  "preferredMaterial": "glass",
  "dark": {
    "accentColor": "#6366f1",
    "cardRadiusPx": 16,
    "glass": {
      "preset": "balanced",
      "wallpaperBlurPx": 6,
      "scrimOpacity": 34,
      "glassTransparency": 52,
      "fit": "cover"
    },
    "backdrop": {
      "type": "gradientMesh",
      "value": {
        "angleDeg": 155.0,
        "linearStops": [
          { "position": 0.0, "color": "#090a14" },
          { "position": 0.55, "color": "#101326" },
          { "position": 1.0, "color": "#09090f" }
        ],
        "radials": [
          {
            "centerX": 0.16,
            "centerY": 0.14,
            "radiusX": 0.65,
            "radiusY": 0.55,
            "color": "#6366f1",
            "opacity": 0.38,
            "falloffStop": 0.70
          },
          {
            "centerX": 0.85,
            "centerY": 0.84,
            "radiusX": 0.55,
            "radiusY": 0.50,
            "color": "#38bdf8",
            "opacity": 0.26,
            "falloffStop": 0.70
          }
        ]
      }
    }
  },
  "light": {
    "accentColor": "#4f46e5",
    "cardRadiusPx": 16,
    "glass": {
      "preset": "balanced",
      "wallpaperBlurPx": 6,
      "scrimOpacity": 30,
      "glassTransparency": 56,
      "fit": "cover"
    },
    "backdrop": {
      "type": "gradientMesh",
      "value": {
        "angleDeg": 160.0,
        "linearStops": [
          { "position": 0.0, "color": "#f4f6ff" },
          { "position": 1.0, "color": "#eef2fb" }
        ],
        "radials": [
          {
            "centerX": 0.18,
            "centerY": 0.14,
            "radiusX": 0.65,
            "radiusY": 0.55,
            "color": "#818cf8",
            "opacity": 0.34,
            "falloffStop": 0.70
          }
        ]
      }
    }
  }
}
```

### 7.3 示例 B：带深浅双壁纸与色板微调的可分享 `.zip` 皮肤包

目录结构：

```text
slate-mist/
├── skin.json
└── assets/
    ├── preview.webp
    ├── bg-dark.webp
    └── bg-light.webp
```

`skin.json`：

```json
{
  "schemaVersion": 1,
  "id": "slate-mist",
  "name": "石板轻雾",
  "version": "1.0.0",
  "author": "YourName",
  "description": "包含深浅双壁纸与微调中性色板的声明式皮肤包。",
  "preview": "assets/preview.webp",
  "preferredTheme": "system",
  "preferredMaterial": "glass",
  "dark": {
    "accentColor": "#38bdf8",
    "backdrop": {
      "type": "wallpaper",
      "value": "assets/bg-dark.webp"
    },
    "palette": {
      "canvas": "#09090b",
      "card": "#111114",
      "inset": "#18181c"
    },
    "cardRadiusPx": 14,
    "glass": {
      "preset": "frosted",
      "wallpaperBlurPx": 14,
      "scrimOpacity": 48,
      "glassTransparency": 34,
      "fit": "cover"
    }
  },
  "light": {
    "accentColor": "#0284c7",
    "backdrop": {
      "type": "wallpaper",
      "value": "assets/bg-light.webp"
    },
    "palette": {
      "canvas": "#fbfbfd",
      "card": "#ffffff",
      "inset": "#f4f4f6"
    },
    "cardRadiusPx": 14,
    "glass": {
      "preset": "balanced",
      "wallpaperBlurPx": 8,
      "scrimOpacity": 32,
      "glassTransparency": 50,
      "fit": "cover"
    }
  }
}
```

### 7.4 打包与热重载调试（Windows PowerShell 5.1）

```powershell
# 打包为标准 .zip 皮肤包（根目录包含 skin.json 与 assets/）
Compress-Archive -Path '.\slate-mist\*' -DestinationPath '.\slate-mist.zip' -Force
```

调试建议：

1. 开发期间可直接将目录放入 `./data/skins/<id>/`，保存 `skin.json` 后 `SkinDirWatcher` 会自动触发热重载；
2. 确认所有图片为真实 PNG / JPEG / WebP、单张 `<= 25 MiB`、分辨率不超过 `8192 px` 且总像素 `<= 40 MP`；
3. 分享前使用 `.zip` 形式通过客户端外观工坊导入测试，确保压缩包总解压体积 `<= 50 MiB`、条目数 `<= 100` 且不包含非白名单文件。
