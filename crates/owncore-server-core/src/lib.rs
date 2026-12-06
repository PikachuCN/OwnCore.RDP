//! OwnCore.RDP 无状态 Axum 0.8 服务端核心路由、2FA 认证与安全中间件底座。
//!
//! 同一套无状态路由同时服务于 `server-vercel`（Vercel Rust Serverless）与
//! `owncore-server-cli`（单二进制自托管）。

pub mod admin;
pub mod auth;
pub mod config;
pub mod pairings;
pub mod router;
pub mod security;
pub mod totp;
pub mod vault_api;
pub mod web_assets;

pub use auth::{generate_recovery_codes, normalize_recovery_code};
pub use config::{AppState, ServerConfig, ServerError};
pub use router::build_router;
pub use security::{HSTS_HEADER_VALUE, MAX_REQUEST_BODY_BYTES, PERMISSIONS_POLICY, STRICT_CSP};
pub use totp::{generate_totp_enrollment, verify_totp_code};
pub use web_assets::WebAssets;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_web_index_exists() {
        assert!(WebAssets::get("index.html").is_some());
    }
}
