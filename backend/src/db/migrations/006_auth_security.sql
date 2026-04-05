-- Migration 006: Auth xavfsizlik yaxshilanishlari
-- 1. Refresh tokens jadvali
-- 2. Failed login tracking (brute-force himoya)
-- 3. Password reset tokens
-- 4. Audit logs
-- 5. Users jadvaliga yangi ustunlar

-- ─── 1. Refresh Tokens ───────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS refresh_tokens (
  id           UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id      UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash   TEXT        NOT NULL UNIQUE,  -- SHA-256 hash (token ochiq DB da saqlanmaydi)
  expires_at   TIMESTAMPTZ NOT NULL,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  revoked_at   TIMESTAMPTZ,                 -- NULL = aktiv, qiymat = bekor qilingan
  user_agent   TEXT,
  ip_address   TEXT,
  CONSTRAINT refresh_tokens_not_expired CHECK (expires_at > created_at)
);

CREATE INDEX idx_refresh_tokens_user    ON refresh_tokens(user_id, created_at DESC);
CREATE INDEX idx_refresh_tokens_hash    ON refresh_tokens(token_hash) WHERE revoked_at IS NULL;
CREATE INDEX idx_refresh_tokens_expires ON refresh_tokens(expires_at) WHERE revoked_at IS NULL;

-- ─── 2. Failed Login Tracking ────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS login_attempts (
  id           UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
  email        TEXT        NOT NULL,
  ip_address   TEXT        NOT NULL,
  success      BOOLEAN     NOT NULL DEFAULT false,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_login_attempts_email    ON login_attempts(email, created_at DESC);
CREATE INDEX idx_login_attempts_ip       ON login_attempts(ip_address, created_at DESC);
-- Eski yozuvlarni avtomatik tozalash uchun index (15 daqiqadan eski)
CREATE INDEX idx_login_attempts_cleanup  ON login_attempts(created_at);

-- ─── 3. Password Reset Tokens ────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS password_reset_tokens (
  id           UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id      UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash   TEXT        NOT NULL UNIQUE,
  expires_at   TIMESTAMPTZ NOT NULL DEFAULT (now() + interval '1 hour'),
  used_at      TIMESTAMPTZ,            -- NULL = ishlatilmagan
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  ip_address   TEXT
);

CREATE INDEX idx_reset_tokens_user ON password_reset_tokens(user_id, created_at DESC);
CREATE INDEX idx_reset_tokens_hash ON password_reset_tokens(token_hash) WHERE used_at IS NULL;

-- ─── 4. Audit Logs ───────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS audit_logs (
  id           UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id      UUID        REFERENCES users(id) ON DELETE SET NULL,
  action       TEXT        NOT NULL,   -- 'login', 'logout', 'scan_start', 'password_change', ...
  resource     TEXT,                   -- 'scan:uuid', 'user:uuid', ...
  ip_address   TEXT,
  user_agent   TEXT,
  metadata     JSONB       DEFAULT '{}'::jsonb,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_audit_logs_user   ON audit_logs(user_id, created_at DESC);
CREATE INDEX idx_audit_logs_action ON audit_logs(action, created_at DESC);

-- ─── 5. Users jadvaliga yangi ustunlar ───────────────────────────────────────
ALTER TABLE users
  ADD COLUMN IF NOT EXISTS failed_login_count  INTEGER     NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS locked_until        TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS last_login_at       TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS last_login_ip       TEXT,
  ADD COLUMN IF NOT EXISTS password_changed_at TIMESTAMPTZ;

-- ─── Cleanup function — eski login attempt'larni tozalash ────────────────────
CREATE OR REPLACE FUNCTION cleanup_old_login_attempts()
RETURNS void AS $$
BEGIN
  DELETE FROM login_attempts WHERE created_at < NOW() - INTERVAL '24 hours';
  DELETE FROM password_reset_tokens WHERE expires_at < NOW() - INTERVAL '1 day';
  DELETE FROM refresh_tokens WHERE expires_at < NOW() - INTERVAL '1 day';
END;
$$ LANGUAGE plpgsql;

COMMENT ON TABLE refresh_tokens        IS 'JWT refresh tokenlar — SHA-256 hash saqlanadi';
COMMENT ON TABLE login_attempts        IS 'Login urinishlari — brute-force aniqlash uchun';
COMMENT ON TABLE password_reset_tokens IS 'Parol tiklash tokenlar — 1 soat amal qiladi';
COMMENT ON TABLE audit_logs            IS 'Muhim amallar audit log';
