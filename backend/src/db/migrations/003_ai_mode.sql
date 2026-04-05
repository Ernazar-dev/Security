-- AI rejimi va onboarding holati
ALTER TABLE users
  ADD COLUMN IF NOT EXISTS ai_mode TEXT NOT NULL DEFAULT 'free'
    CHECK (ai_mode IN ('free', 'byok', 'premium')),
  ADD COLUMN IF NOT EXISTS onboarding_done BOOLEAN NOT NULL DEFAULT false;

COMMENT ON COLUMN users.ai_mode IS
  'free=AI siz | byok=o''z kaliti | premium=tizim kaliti (pullik)';
