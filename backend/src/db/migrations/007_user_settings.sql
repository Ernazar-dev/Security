-- Migration 007: Foydalanuvchi sozlamalari va notification
-- user_settings jadvali — JSONB yondashuv (moslashuvchan, keyinchalik yangi sozlamalar oson qo'shiladi)

CREATE TABLE IF NOT EXISTS user_settings (
  user_id               UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  settings              JSONB NOT NULL DEFAULT '{}'::jsonb,
  updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Standart sozlamalar:
-- {
--   "notification_email":    false,     -- Email notification yoq/yoq
--   "notification_telegram": false,     -- Telegram notification yoq/yoq
--   "telegram_chat_id":      null,      -- Telegram chat ID
--   "notify_on_critical":    true,      -- Kritik zaiflik topilganda darhol
--   "notify_on_complete":    true,      -- Skan tugaganda
--   "weekly_report":         false,     -- Haftalik hisobot
--   "theme":                 "system",  -- UI tema: "light" | "dark" | "system"
--   "language":              "uz",      -- Interfeys tili
--   "scan_defaults": {
--     "maxDepth":    3,
--     "maxPages":    50,
--     "scanXss":     true,
--     ...
--   }
-- }

-- Index — JSONB qidiruv uchun
CREATE INDEX IF NOT EXISTS idx_user_settings_telegram
  ON user_settings ((settings->>'telegram_chat_id'))
  WHERE settings->>'telegram_chat_id' IS NOT NULL;

-- Har yangilashda updated_at o'zgarsin
CREATE OR REPLACE FUNCTION update_user_settings_timestamp()
RETURNS TRIGGER AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER user_settings_updated_at
  BEFORE UPDATE ON user_settings
  FOR EACH ROW EXECUTE FUNCTION update_user_settings_timestamp();

-- Mavjud foydalanuvchilar uchun default sozlamalar
INSERT INTO user_settings (user_id, settings)
SELECT id, '{}'::jsonb FROM users
ON CONFLICT (user_id) DO NOTHING;

COMMENT ON TABLE user_settings IS 'Foydalanuvchi sozlamalari — notification, UI, skan defaults';
