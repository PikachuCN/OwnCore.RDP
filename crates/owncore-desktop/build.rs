//! Windows 资源编译构建脚本（纯 Rust 标准库，零新增外部 Cargo 依赖）：
//! - 仅在 `CARGO_CFG_TARGET_OS == "windows"` 时生效；
//! - 自动读取 `CARGO_PKG_VERSION` 生成 `$OUT_DIR/version_macros.h`；
//! - 定位 Windows SDK `rc.exe` 编译 `assets/app.rc`（含 ID=1 多分辨率图标与 `VS_VERSION_INFO`）；
//! - 通过 `cargo:rustc-link-arg-bins` 将生成的 `.res` 资源嵌入 `owncore-desktop.exe`。

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../assets/app.rc");
    println!("cargo:rerun-if-changed=../../assets/icon.ico");
    println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");
    println!("cargo:rerun-if-env-changed=RC_EXE");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(
        env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set by Cargo"),
    );
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR must be set by Cargo"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("owncore-desktop must reside under crates/owncore-desktop");
    let assets_dir = workspace_root.join("assets");
    let rc_script = assets_dir.join("app.rc");
    let ico_file = assets_dir.join("icon.ico");

    assert!(
        rc_script.is_file(),
        "未找到 Windows 资源脚本: {}",
        rc_script.display()
    );
    assert!(
        ico_file.is_file(),
        "未找到 Windows 应用图标: {}",
        ico_file.display()
    );

    let pkg_version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".to_string());
    let (major, minor, patch) = parse_semver_triplet(&pkg_version);
    let file_ver_str = format!("{major}.{minor}.{patch}.0");
    let product_ver_str = sanitize_rc_string(&pkg_version);

    let header_path = out_dir.join("version_macros.h");
    let header_content = format!(
        "#define OWNCORE_VER_MAJOR {major}\n\
         #define OWNCORE_VER_MINOR {minor}\n\
         #define OWNCORE_VER_PATCH {patch}\n\
         #define OWNCORE_VER_BUILD 0\n\
         #define OWNCORE_VER_FILE_STR \"{file_ver_str}\"\n\
         #define OWNCORE_VER_PRODUCT_STR \"{product_ver_str}\"\n"
    );
    fs::write(&header_path, header_content).expect("无法写入 version_macros.h");

    let rc_exe = find_rc_exe().unwrap_or_else(|| {
        panic!(
            "未找到 Windows SDK rc.exe；请安装 Windows 10/11 SDK 或通过 RC_EXE 指定 rc.exe 路径"
        );
    });

    let res_path = out_dir.join("owncore_app.res");
    let output = Command::new(&rc_exe)
        .current_dir(&out_dir)
        .arg("/nologo")
        .arg("/c")
        .arg("65001")
        .arg("/i")
        .arg(&out_dir)
        .arg("/i")
        .arg(&assets_dir)
        .arg("/fo")
        .arg(&res_path)
        .arg(&rc_script)
        .output()
        .unwrap_or_else(|e| panic!("调用 rc.exe ({}) 失败: {e}", rc_exe.display()));

    if !output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        panic!(
            "rc.exe 编译 app.rc 失败（状态码 {:?}）\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status.code()
        );
    }

    assert!(
        res_path.is_file(),
        "rc.exe 执行完成但未生成资源文件: {}",
        res_path.display()
    );

    println!("cargo:rustc-link-arg-bins={}", res_path.display());
}

fn parse_semver_triplet(raw: &str) -> (u16, u16, u16) {
    let core = raw.split(['-', '+']).next().unwrap_or("0.1.0");
    let mut parts = core.split('.');
    let major = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let minor = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(1);
    let patch = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (major, minor, patch)
}

fn sanitize_rc_string(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c.is_ascii() && !c.is_control() && c != '"' && c != '\\')
        .collect()
}

fn find_rc_exe() -> Option<PathBuf> {
    if let Ok(explicit) = env::var("RC_EXE") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }

    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    let arch_dir = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86") => "x86",
        _ => "x64",
    };

    let kit_roots = [
        PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin"),
        PathBuf::from(r"C:\Program Files\Windows Kits\10\bin"),
    ];

    let mut versioned: Vec<(Vec<u32>, PathBuf)> = Vec::new();
    for root in &kit_roots {
        if let Ok(entries) = fs::read_dir(root) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                let parsed: Vec<u32> = name_str
                    .split('.')
                    .filter_map(|part| part.parse::<u32>().ok())
                    .collect();
                if parsed.len() >= 3 {
                    let candidate = entry.path().join(arch_dir).join("rc.exe");
                    if candidate.is_file() {
                        versioned.push((parsed, candidate));
                    }
                }
            }
        }
    }

    versioned.sort_by(|a, b| b.0.cmp(&a.0));
    if let Some((_, best)) = versioned.into_iter().next() {
        return Some(best);
    }

    for root in &kit_roots {
        let direct = root.join(arch_dir).join("rc.exe");
        if direct.is_file() {
            return Some(direct);
        }
    }

    None
}
