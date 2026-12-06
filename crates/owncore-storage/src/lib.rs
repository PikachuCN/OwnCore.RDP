//! OwnCore.RDP Serverless 与自托管持久化抽象层（Turso libSQL + 本地 SQLite WAL）。
//!
//! 职责边界：
//! - [`trait_def`]：数据库无关的 [`StorageBackend`] 异步契约、存储领域记录与统一 [`StorageError`]；
//! - [`libsql_store`]：基于 `libsql` 的 [`LibSqlStorage`] 实现，支持远程 Turso Hrana、本地 SQLite WAL 与纯内存测试模式；
//! - `migrations/`：编号 SQL 迁移脚本（`001_identity.sql` 至 `004_audit_ratelimit.sql`）。

pub mod libsql_store;
pub mod trait_def;

pub use libsql_store::LibSqlStorage;
pub use trait_def::{
    AuditLogFilter, AuditLogRecord, ClaimedTicketOutput, CleanupStats, CompletePasskeyRegInput,
    CompletePasskeyRegOutput, DesktopSessionRecord, DesktopSessionWithUser, EnrollmentTokenRecord,
    NewAuditLogRecord, NewPairTicketRecord, NewUserRecord, PairTicketRecord,
    PairingHeartbeatOutput, PairingRecord, PasskeyRecord, PasskeyRegModeInput, PhoneVaultRefRecord,
    RateLimitDecision, RecoverySessionRecord, StorageBackend, StorageError, StorageResult,
    TotpRecord, UserRecord, VaultConflictRecord, VaultItemRecord, VaultPushInputItem,
    VaultPushOutcome, WebAuthnChallengeRecord, WebSessionRecord, WebSessionWithUser,
};

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use owncore_protocol::{
        PairingSessionMode, PairingStatus, TicketSessionState, TicketStatus, UserRole,
        VaultItemType,
    };

    use super::*;

    fn sample_admin(id: &str, username: &str) -> NewUserRecord {
        NewUserRecord {
            id: id.to_string(),
            username: username.to_string(),
            display_name: "系统管理员".to_string(),
            role: UserRole::Admin,
            handle: format!("handle-{id}"),
            vault_kdf_params_json: None,
            wrapped_vmk_passphrase: None,
            created_at: 1_765_000_000,
        }
    }

    #[tokio::test]
    async fn migrations_health_and_config_validation_work() {
        assert!(LibSqlStorage::connect("   ", None).await.is_err());
        assert!(
            LibSqlStorage::connect("libsql://demo.turso.io", None)
                .await
                .is_err()
        );

        let store = LibSqlStorage::connect_memory().await.expect("memory db");
        assert_eq!(store.endpoint(), ":memory:");
        store.health_check().await.expect("healthz");

        let first = store.run_migrations().await.expect("first migrate");
        assert_eq!(first, 4);
        let second = store.run_migrations().await.expect("idempotent migrate");
        assert_eq!(second, 0);
        assert!(!store.is_installed().await.expect("not installed"));
    }

    #[tokio::test]
    async fn concurrent_claim_ticket_succeeds_exactly_once_and_wipes_envelope() {
        let store = Arc::new(LibSqlStorage::connect_memory().await.expect("memory db"));
        store.run_migrations().await.expect("migrate");

        let now = 1_765_000_000i64;
        store
            .install_initial_admin(&sample_admin("u-admin", "admin"), &["rc1".into()], now)
            .await
            .expect("install");

        store
            .create_pairing(&PairingRecord {
                id: "pair-race-01".into(),
                client_hash: "chash".into(),
                qr_hash: "qhash".into(),
                phone_hash: None,
                user_id: None,
                auth_epoch: 0,
                verification_code: "123456".into(),
                client_public_key: "A".repeat(87),
                device_name: Some("Workstation".into()),
                session_mode: PairingSessionMode::FastSession,
                status: PairingStatus::Pending,
                ttl_seconds: 1800,
                scan_expires_at: now + 120,
                expires_at: now + 120,
                last_seen_at: now,
                session_approved_until: None,
                pending_desktop_token_cipher: None,
                vmk_handoff_envelope_json: None,
                vmk_handoff_ticket_id: None,
                created_at: now,
            })
            .await
            .expect("create pairing");

        store
            .bind_pairing("pair-race-01", "u-admin", 1, "phash", now + 1800, now)
            .await
            .expect("bind");

        store
            .approve_pairing_batch(
                "pair-race-01",
                &[NewPairTicketRecord {
                    id: "tkt-race-01".into(),
                    pairing_id: "pair-race-01".into(),
                    batch_id: Some("batch-01".into()),
                    host_id: None,
                    phone_cred_ref: Some("ref-1".into()),
                    host_name: "核心库".into(),
                    host: "10.0.0.10".into(),
                    port: 3389,
                    username: "Administrator".into(),
                    domain: None,
                    envelope_json: r#"{"version":1,"public_key":"pk","iv":"iv","ciphertext":"ct"}"#
                        .into(),
                    expires_at: now + 60,
                    created_at: now,
                }],
                now,
            )
            .await
            .expect("approve batch");

        let mut handles = Vec::new();
        for _ in 0..16 {
            let s = Arc::clone(&store);
            handles.push(tokio::spawn(async move {
                s.claim_ticket("pair-race-01", "tkt-race-01", now + 5).await
            }));
        }

        let mut success_count = 0usize;
        let mut already_claimed_count = 0usize;
        for h in handles {
            match h.await.expect("join") {
                Ok(claimed) => {
                    success_count += 1;
                    assert!(claimed.envelope_json.is_some());
                    assert_eq!(claimed.ticket.status, TicketStatus::Claimed);
                    assert_eq!(claimed.ticket.session_state, TicketSessionState::Connecting);
                }
                Err(StorageError::TicketAlreadyClaimed) => {
                    already_claimed_count += 1;
                }
                Err(other) => panic!("unexpected claim error: {other:?}"),
            }
        }
        assert_eq!(success_count, 1);
        assert_eq!(already_claimed_count, 15);

        // 确认数据库中的信封已被瞬间擦除
        let (tickets, _) = store
            .list_tickets_for_pairing("pair-race-01", 0, 10, now + 5)
            .await
            .expect("list tickets");
        assert_eq!(tickets.len(), 1);
        assert!(tickets[0].envelope_json.is_none());
        assert_eq!(tickets[0].status, TicketStatus::Claimed);
    }

    #[tokio::test]
    async fn totp_replay_and_vault_multi_user_isolation_and_conflict() {
        let store = LibSqlStorage::connect_memory().await.expect("memory db");
        store.run_migrations().await.expect("migrate");

        let now = 1_765_000_000i64;
        store
            .install_initial_admin(&sample_admin("u-1", "alice"), &["rc-a".into()], now)
            .await
            .expect("install u-1");
        store
            .create_invited_user(
                &NewUserRecord {
                    id: "u-2".into(),
                    username: "bob".into(),
                    display_name: "Bob".into(),
                    role: UserRole::User,
                    handle: "handle-u-2".into(),
                    vault_kdf_params_json: None,
                    wrapped_vmk_passphrase: None,
                    created_at: now,
                },
                "inv-hash-bob",
                now + 900,
                now,
            )
            .await
            .expect("invite u-2");

        // TOTP 同时间步防重放
        store
            .upsert_pending_totp("u-1", "cipher-blob", now)
            .await
            .expect("pending totp");
        store
            .enable_and_consume_totp_step("u-1", 58_833_333)
            .await
            .expect("enable totp");
        assert!(matches!(
            store.consume_totp_step("u-1", 58_833_333).await,
            Err(StorageError::TotpReplay)
        ));
        assert!(matches!(
            store.consume_totp_step("u-1", 58_833_332).await,
            Err(StorageError::TotpReplay)
        ));
        store
            .consume_totp_step("u-1", 58_833_334)
            .await
            .expect("next step ok");

        // 多用户使用相同 UUID（如内置列固定 ID）互不冲突且完全隔离
        let shared_id = "4f430001-0000-0000-0000-000000000001".to_string();
        let p1 = store
            .push_vault_items(
                "u-1",
                &[VaultPushInputItem {
                    id: shared_id.clone(),
                    item_type: VaultItemType::Column,
                    expected_version: 0,
                    ciphertext_b64: "alice-ct-v1".into(),
                    nonce_b64: "alice-nonce-1".into(),
                    deleted: false,
                }],
                now,
            )
            .await
            .expect("alice push");
        assert_eq!(p1.accepted.len(), 1);
        assert!(p1.conflicts.is_empty());

        let p2 = store
            .push_vault_items(
                "u-2",
                &[VaultPushInputItem {
                    id: shared_id.clone(),
                    item_type: VaultItemType::Column,
                    expected_version: 0,
                    ciphertext_b64: "bob-ct-v1".into(),
                    nonce_b64: "bob-nonce-1".into(),
                    deleted: false,
                }],
                now,
            )
            .await
            .expect("bob push");
        assert_eq!(p2.accepted.len(), 1);
        assert!(p2.conflicts.is_empty());

        // 乐观锁冲突测试：alice 使用旧版本 0 再次推送同一条目必须返回冲突且不覆盖
        let conflict = store
            .push_vault_items(
                "u-1",
                &[VaultPushInputItem {
                    id: shared_id.clone(),
                    item_type: VaultItemType::Column,
                    expected_version: 0,
                    ciphertext_b64: "stale-overwrite".into(),
                    nonce_b64: "stale-nonce".into(),
                    deleted: false,
                }],
                now + 1,
            )
            .await
            .expect("conflict push");
        assert!(conflict.accepted.is_empty());
        assert_eq!(conflict.conflicts.len(), 1);
        assert_eq!(conflict.conflicts[0].server_item.version, 1);
        assert_eq!(
            conflict.conflicts[0].server_item.ciphertext_b64,
            "alice-ct-v1"
        );

        let (alice_items, _, _) = store
            .get_vault_changes("u-1", 0, 50)
            .await
            .expect("alice changes");
        let (bob_items, _, _) = store
            .get_vault_changes("u-2", 0, 50)
            .await
            .expect("bob changes");
        assert_eq!(alice_items.len(), 1);
        assert_eq!(alice_items[0].ciphertext_b64, "alice-ct-v1");
        assert_eq!(bob_items.len(), 1);
        assert_eq!(bob_items[0].ciphertext_b64, "bob-ct-v1");
    }

    #[tokio::test]
    async fn local_sqlite_file_backup_and_cleanup_work() {
        let dir = std::env::temp_dir().join(format!("owncore-storage-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db_path = dir.join("owncore.db");
        let backup_path = dir.join("backup.db");

        let store = LibSqlStorage::connect_local(&db_path)
            .await
            .expect("local sqlite");
        store.run_migrations().await.expect("migrate");
        let now = 1_765_000_000i64;
        store
            .install_initial_admin(&sample_admin("u-local", "admin"), &["rc1".into()], now)
            .await
            .expect("install");

        // 限流与过期清理
        let d1 = store
            .check_rate_limit("auth", "127.0.0.1", 2, 60, now)
            .await
            .expect("rl1");
        assert!(d1.allowed);
        let d2 = store
            .check_rate_limit("auth", "127.0.0.1", 2, 60, now + 1)
            .await
            .expect("rl2");
        assert!(d2.allowed);
        let d3 = store
            .check_rate_limit("auth", "127.0.0.1", 2, 60, now + 2)
            .await
            .expect("rl3");
        assert!(!d3.allowed);

        store
            .insert_audit_log(&NewAuditLogRecord {
                action: "old.event".into(),
                actor_user_id: Some("u-local".into()),
                actor_username: Some("admin".into()),
                target_id: None,
                remote_ip: Some("127.0.0.1".into()),
                detail: None,
                created_at: now - 10_000_000,
            })
            .await
            .expect("audit");

        let stats = store
            .cleanup_expired(now + 120, 90 * 86_400)
            .await
            .expect("cleanup");
        assert_eq!(stats.expired_rate_limits, 1);
        assert_eq!(stats.pruned_audit_logs, 1);

        // 安全快照备份
        store.backup_to_file(&backup_path).await.expect("backup");
        assert!(backup_path.exists());

        let restored = LibSqlStorage::connect_local(&backup_path)
            .await
            .expect("open backup");
        assert!(restored.is_installed().await.expect("installed in backup"));
        drop(restored);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
