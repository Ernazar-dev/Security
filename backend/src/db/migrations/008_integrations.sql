-- Migration 008: Tashqi integratsiyalar
-- Jira, GitHub Issues, Slack integratsiyalari uchun

CREATE TABLE IF NOT EXISTS integrations (
  id           UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id      UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  type         TEXT        NOT NULL CHECK (type IN ('jira', 'github', 'slack', 'linear')),
  config       JSONB       NOT NULL DEFAULT '{}'::jsonb,
  -- config tarkibi (type ga qarab):
  -- jira:   { host, email, token_encrypted, project_key, issue_type }
  -- github: { owner, repo, token_encrypted, labels, assignee }
  -- slack:  { webhook_url_encrypted, channel }
  is_active    BOOLEAN     NOT NULL DEFAULT true,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (user_id, type)   -- Har foydalanuvchi har tipdan bitta integratsiya
);

CREATE INDEX idx_integrations_user ON integrations(user_id) WHERE is_active = true;

-- Zaifliklarni integratsiya orqali yuborish tarixi
CREATE TABLE IF NOT EXISTS integration_exports (
  id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
  integration_id  UUID        NOT NULL REFERENCES integrations(id) ON DELETE CASCADE,
  vulnerability_id UUID       NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
  external_id     TEXT        NOT NULL,   -- Jira issue key (PROJ-123), GitHub issue number
  external_url    TEXT,                   -- Jira/GitHub issue URL
  status          TEXT        NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'resolved', 'closed')),
  exported_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (integration_id, vulnerability_id)
);

CREATE INDEX idx_exports_integration ON integration_exports(integration_id);
CREATE INDEX idx_exports_vuln        ON integration_exports(vulnerability_id);

-- Trigger: updated_at avtomatik
CREATE OR REPLACE FUNCTION update_integration_timestamp()
RETURNS TRIGGER AS $$
BEGIN NEW.updated_at = now(); RETURN NEW; END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER integrations_updated_at
  BEFORE UPDATE ON integrations
  FOR EACH ROW EXECUTE FUNCTION update_integration_timestamp();

CREATE TRIGGER integration_exports_updated_at
  BEFORE UPDATE ON integration_exports
  FOR EACH ROW EXECUTE FUNCTION update_integration_timestamp();

COMMENT ON TABLE integrations        IS 'Jira, GitHub, Slack integratsiya sozlamalari';
COMMENT ON TABLE integration_exports IS 'Zaifliklarni tashqi sistemalarga eksport tarixi';
