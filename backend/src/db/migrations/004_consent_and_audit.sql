-- Foydalanuvchi roziligi va audit log
ALTER TABLE users
  ADD COLUMN IF NOT EXISTS terms_accepted_at  TIMESTAMPTZ DEFAULT NULL,
  ADD COLUMN IF NOT EXISTS terms_ip           TEXT        DEFAULT NULL,
  ADD COLUMN IF NOT EXISTS is_suspended       BOOLEAN     NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS suspension_reason  TEXT        DEFAULT NULL;

CREATE TABLE IF NOT EXISTS scan_audit (
  id         UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id    UUID        NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  user_id    UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  target_url TEXT        NOT NULL,
  client_ip  TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_scan_audit_user ON scan_audit(user_id, created_at DESC);
