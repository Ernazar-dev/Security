-- Migration: 001_initial_schema
-- Run with: npm run db:migrate

-- Enable UUID generation
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ─────────────────────────────────────────
-- USERS
-- ─────────────────────────────────────────
CREATE TABLE users (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email        TEXT UNIQUE NOT NULL,
  name         TEXT,
  password_hash TEXT NOT NULL,
  plan         TEXT NOT NULL DEFAULT 'free'
                 CHECK (plan IN ('free', 'pro', 'enterprise')),
  api_key      TEXT UNIQUE DEFAULT encode(gen_random_bytes(32), 'hex'),
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ─────────────────────────────────────────
-- SCANS
-- ─────────────────────────────────────────
CREATE TABLE scans (
  id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id        UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  target_type    TEXT NOT NULL CHECK (target_type IN ('url', 'git')),
  target_url     TEXT,
  target_repo    TEXT,
  status         TEXT NOT NULL DEFAULT 'queued'
                   CHECK (status IN (
                     'queued', 'discovering', 'interacting',
                     'scanning', 'analyzing', 'reporting', 'done', 'failed'
                   )),
  config         JSONB NOT NULL DEFAULT '{}'::jsonb,
  error_message  TEXT,
  progress       INTEGER NOT NULL DEFAULT 0 CHECK (progress BETWEEN 0 AND 100),
  started_at     TIMESTAMPTZ,
  completed_at   TIMESTAMPTZ,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_scans_user_id       ON scans(user_id, created_at DESC);
CREATE INDEX idx_scans_status        ON scans(status) WHERE status NOT IN ('done', 'failed');

-- ─────────────────────────────────────────
-- ATTACK SURFACE (discovered by crawler)
-- ─────────────────────────────────────────
CREATE TABLE attack_surface (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id         UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  type            TEXT NOT NULL
                    CHECK (type IN ('page', 'endpoint', 'form', 'param', 'auth_flow')),
  url             TEXT NOT NULL,
  method          TEXT DEFAULT 'GET',
  params          JSONB NOT NULL DEFAULT '[]'::jsonb,
  headers         JSONB NOT NULL DEFAULT '{}'::jsonb,
  auth_required   BOOLEAN NOT NULL DEFAULT false,
  discovered_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_surface_scan_id ON attack_surface(scan_id);

-- ─────────────────────────────────────────
-- VULNERABILITIES
-- ─────────────────────────────────────────
CREATE TABLE vulnerabilities (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id       UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  surface_id    UUID REFERENCES attack_surface(id),
  type          TEXT NOT NULL,
  severity      TEXT NOT NULL
                  CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
  title         TEXT NOT NULL,
  raw_evidence  JSONB NOT NULL DEFAULT '{}'::jsonb,
  cvss_score    NUMERIC(3,1),
  cwe_id        TEXT,
  confirmed     BOOLEAN NOT NULL DEFAULT false,
  false_positive BOOLEAN NOT NULL DEFAULT false,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_vulns_scan_id  ON vulnerabilities(scan_id);
CREATE INDEX idx_vulns_severity ON vulnerabilities(scan_id, severity);

-- ─────────────────────────────────────────
-- AI ANALYSES
-- ─────────────────────────────────────────
CREATE TABLE ai_analyses (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  vulnerability_id    UUID NOT NULL UNIQUE REFERENCES vulnerabilities(id) ON DELETE CASCADE,
  model_used          TEXT NOT NULL,
  explanation         TEXT,
  root_cause          TEXT,
  real_world_impact   TEXT,
  remediation_plan    TEXT,
  code_fix            JSONB,   -- { language, before, after, explanation }
  confidence          NUMERIC(3,2) CHECK (confidence BETWEEN 0 AND 1),
  tokens_used         INTEGER,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ─────────────────────────────────────────
-- REPORTS
-- ─────────────────────────────────────────
CREATE TABLE reports (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id           UUID NOT NULL UNIQUE REFERENCES scans(id) ON DELETE CASCADE,
  executive_summary TEXT,
  risk_score        INTEGER CHECK (risk_score BETWEEN 0 AND 100),
  vuln_counts       JSONB NOT NULL DEFAULT '{}'::jsonb,
  pdf_path          TEXT,
  json_path         TEXT,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Auto-update updated_at on users
CREATE OR REPLACE FUNCTION update_updated_at()
RETURNS TRIGGER AS $$
BEGIN NEW.updated_at = now(); RETURN NEW; END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER users_updated_at
  BEFORE UPDATE ON users
  FOR EACH ROW EXECUTE FUNCTION update_updated_at();
