//! 内嵌手机端与管理端静态 Web SPA 资源分发（只读嵌入 `../../web`）。

use axum::extract::Path;
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use rust_embed::Embed;

/// 编译期只读内嵌的 `web/` 静态资源集合。
#[derive(Embed)]
#[folder = "../../web"]
pub struct WebAssets;

/// 为全部 SPA 页面路由统一返回 `index.html`。
pub async fn serve_spa_index() -> Response {
    serve_embedded_path("index.html")
}

/// 为 `/favicon.svg` 返回内嵌品牌矢量网站图标（`image/svg+xml`）。
pub async fn serve_favicon_svg() -> Response {
    serve_embedded_path("favicon.svg")
}

/// 为 `/styles/{*path}` 返回对应 CSS 静态资源。
pub async fn serve_style_asset(Path(path): Path<String>) -> Response {
    let Some(clean) = sanitize_asset_subpath(&path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    serve_embedded_path(&format!("styles/{clean}"))
}

/// 为 `/js/{*path}` 返回对应 ES Module 静态脚本。
pub async fn serve_js_asset(Path(path): Path<String>) -> Response {
    let Some(clean) = sanitize_asset_subpath(&path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    serve_embedded_path(&format!("js/{clean}"))
}

fn sanitize_asset_subpath(raw: &str) -> Option<String> {
    let trimmed = raw.trim_start_matches('/');
    if trimmed.is_empty()
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn serve_embedded_path(path: &str) -> Response {
    let Some(file) = WebAssets::get(path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mime = mime_for_path(path);
    let mut resp = (StatusCode::OK, file.data.into_owned()).into_response();
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(mime));
    resp
}

fn mime_for_path(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if lower.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if lower.ends_with(".js") || lower.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if lower.ends_with(".svg") {
        "image/svg+xml"
    } else if lower.ends_with(".json") {
        "application/json; charset=utf-8"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".ico") {
        "image/x-icon"
    } else {
        "application/octet-stream"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[tokio::test]
    async fn favicon_svg_is_embedded_compact_and_served_as_svg_xml() {
        let resp = serve_favicon_svg().await;
        assert_eq!(resp.status(), StatusCode::OK);
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok());
        assert_eq!(content_type, Some("image/svg+xml"));

        let bytes = to_bytes(resp.into_body(), 16 * 1024)
            .await
            .expect("read favicon body");
        assert!(
            bytes.len() < 3 * 1024,
            "favicon.svg must stay compact (< 3 KB), got {} bytes",
            bytes.len()
        );
        let xml = std::str::from_utf8(&bytes).expect("favicon.svg must be valid utf-8");
        assert!(xml.trim_start().starts_with("<svg "));
        assert!(xml.trim_end().ends_with("</svg>"));
        // 严禁任何外部脚本/图片外链（标准 xmlns 命名空间除外）
        assert!(!xml.contains("href="));
        assert!(!xml.contains("https://"));
        assert!(!xml.contains("<script"));
    }
}
