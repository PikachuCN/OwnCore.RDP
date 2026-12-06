-- 002_pairings.sql: 扫码配对会话与端到端信封审批票据表

CREATE TABLE IF NOT EXISTS pairings (
    id TEXT PRIMARY KEY,
    client_hash TEXT NOT NULL,
    qr_hash TEXT NOT NULL,
    phone_hash TEXT,
    user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
    auth_epoch INTEGER NOT NULL DEFAULT 0,
    verification_code TEXT NOT NULL,
    client_public_key TEXT NOT NULL,
    device_name TEXT,
    session_mode TEXT NOT NULL DEFAULT 'fast_session',
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'paired', 'expired', 'closed', 'revoked')),
    ttl_seconds INTEGER NOT NULL DEFAULT 1800,
    scan_expires_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    session_approved_until INTEGER,
    pending_desktop_token_cipher TEXT,
    vmk_handoff_envelope_json TEXT,
    vmk_handoff_ticket_id TEXT,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pairings_user_status ON pairings(user_id, status);
CREATE INDEX IF NOT EXISTS idx_pairings_expires_at ON pairings(expires_at);

CREATE TABLE IF NOT EXISTS pair_tickets (
    id TEXT PRIMARY KEY,
    pairing_id TEXT NOT NULL REFERENCES pairings(id) ON DELETE CASCADE,
    batch_id TEXT,
    host_id TEXT,
    phone_cred_ref TEXT,
    host_name TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    username TEXT NOT NULL,
    domain TEXT,
    status TEXT NOT NULL DEFAULT 'approved' CHECK (status IN ('approved', 'claimed', 'expired', 'cancelled')),
    session_state TEXT NOT NULL DEFAULT 'pending' CHECK (session_state IN ('pending', 'connecting', 'connected', 'ended', 'failed')),
    error_code TEXT,
    envelope_json TEXT,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pair_tickets_pairing_id ON pair_tickets(pairing_id);
CREATE INDEX IF NOT EXISTS idx_pair_tickets_expires_at ON pair_tickets(expires_at);
