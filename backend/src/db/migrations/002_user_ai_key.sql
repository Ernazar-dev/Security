-- Add user-provided Anthropic API key
-- Users can bring their own key, reducing platform costs

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS anthropic_key TEXT DEFAULT NULL;

COMMENT ON COLUMN users.anthropic_key IS
  'User-provided Anthropic API key (encrypted at rest in production). If set, used instead of platform key.';
