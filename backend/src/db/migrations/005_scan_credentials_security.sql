-- Migration 005: Scan credentials xavfsizligi
-- Scan config JSONB dagi credentials ni alohida shifrlangan column ga ko'chiramiz
-- Bu parollarni audit log va oddiy query'larda ko'rinmasligini ta'minlaydi

-- Alohida shifrlangan credentials column
ALTER TABLE scans
  ADD COLUMN IF NOT EXISTS credentials_encrypted TEXT;

-- Config dan credentials ni tozalash uchun trigger
-- (Credentials config ga saqlanmasligi uchun)
CREATE OR REPLACE FUNCTION sanitize_scan_config()
RETURNS TRIGGER AS $$
BEGIN
  -- config JSONB dan credentials maydonini olib tashlash
  -- (U alohida credentials_encrypted column da saqlanadi)
  NEW.config = NEW.config - 'credentials';
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER scan_config_sanitize
  BEFORE INSERT OR UPDATE ON scans
  FOR EACH ROW
  EXECUTE FUNCTION sanitize_scan_config();

-- Proxy sessiyalar uchun audit log
CREATE TABLE IF NOT EXISTS proxy_session_audit (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  session_id   TEXT NOT NULL,
  user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  action       TEXT NOT NULL CHECK (action IN ('created', 'accessed', 'stopped', 'scan_started')),
  ip_address   TEXT,
  user_agent   TEXT,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_proxy_audit_user ON proxy_session_audit(user_id, created_at DESC);
CREATE INDEX idx_proxy_audit_session ON proxy_session_audit(session_id);

COMMENT ON TABLE proxy_session_audit IS 'Proxy sessiya harakatlari audit log';
COMMENT ON COLUMN scans.credentials_encrypted IS 'AES-256 shifrlangan scan credentials (parollar)';
