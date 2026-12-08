-- AAI schema. Tenant isolation is enforced by Postgres itself (row-level security),
-- so an application bug cannot leak one client's rows to another.
-- The app connects as aai_app (NOT a superuser, NOT the table owner) so RLS always applies.

CREATE ROLE aai_app LOGIN PASSWORD :'app_pw';

CREATE TABLE clients (
    client_id   text PRIMARY KEY,
    name        text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE engagements (
    engagement_id text PRIMARY KEY,
    client_id     text NOT NULL REFERENCES clients(client_id),
    title         text NOT NULL,
    test_type     text NOT NULL,
    payload       jsonb NOT NULL DEFAULT '{}',
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE findings (
    finding_id     text NOT NULL,
    engagement_id  text NOT NULL REFERENCES engagements(engagement_id),
    client_id      text NOT NULL REFERENCES clients(client_id),
    status         text NOT NULL DEFAULT 'Open',
    payload        jsonb NOT NULL,            -- serialized Finding
    reviewer_approved boolean NOT NULL DEFAULT false,
    updated_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (engagement_id, finding_id)
);

-- Consultant corrections: the raw material for the golden set / finding library.
CREATE TABLE corrections (
    id            bigserial PRIMARY KEY,
    client_id     text NOT NULL REFERENCES clients(client_id),
    finding_id    text NOT NULL,
    field         text NOT NULL,
    before        text,
    after         text,
    edited_by     text NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);

-- Append-only, hash-chained audit trail (ISO 27001 evidence).
CREATE TABLE audit_log (
    id         bigserial PRIMARY KEY,
    ts         timestamptz NOT NULL DEFAULT now(),
    client_id  text,
    actor      text NOT NULL,
    action     text NOT NULL,
    resource   text,
    detail     jsonb NOT NULL DEFAULT '{}',
    prev_hash  text,
    row_hash   text NOT NULL
);

-- Versioned regulatory rules can also live in the DB; YAML in configs/rules is the source of truth for now.
CREATE TABLE rule_versions (
    id          bigserial PRIMARY KEY,
    rule_set    text NOT NULL,
    version     text NOT NULL,
    checksum    text NOT NULL,
    loaded_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (rule_set, version)
);

-- Durable orchestrator plans (Sprint 3): survives worker/API container restarts under RLS.
CREATE TABLE orchestrator_plans (
    plan_id    text PRIMARY KEY,
    client_id  text NOT NULL REFERENCES clients(client_id),
    status     text NOT NULL DEFAULT 'planned',
    payload    jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------- row-level security
-- The app must run:  SELECT set_config('app.client_id', '<id>', true);  at the start of each transaction.
-- If it forgets, current_setting returns NULL and NO rows match. It fails closed.
ALTER TABLE engagements ENABLE ROW LEVEL SECURITY;  ALTER TABLE engagements FORCE ROW LEVEL SECURITY;
ALTER TABLE findings    ENABLE ROW LEVEL SECURITY;  ALTER TABLE findings    FORCE ROW LEVEL SECURITY;
ALTER TABLE corrections ENABLE ROW LEVEL SECURITY;  ALTER TABLE corrections FORCE ROW LEVEL SECURITY;
ALTER TABLE audit_log   ENABLE ROW LEVEL SECURITY;  ALTER TABLE audit_log   FORCE ROW LEVEL SECURITY;
ALTER TABLE orchestrator_plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE orchestrator_plans FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON engagements
  USING (client_id = current_setting('app.client_id', true))
  WITH CHECK (client_id = current_setting('app.client_id', true));
CREATE POLICY tenant_isolation ON findings
  USING (client_id = current_setting('app.client_id', true))
  WITH CHECK (client_id = current_setting('app.client_id', true));
CREATE POLICY tenant_isolation ON corrections
  USING (client_id = current_setting('app.client_id', true))
  WITH CHECK (client_id = current_setting('app.client_id', true));
CREATE POLICY tenant_isolation ON audit_log
  USING (client_id = current_setting('app.client_id', true))
  WITH CHECK (client_id = current_setting('app.client_id', true));
CREATE POLICY tenant_isolation ON orchestrator_plans
  USING (client_id = current_setting('app.client_id', true))
  WITH CHECK (client_id = current_setting('app.client_id', true));

-- ---------------------------------------------------------------- privileges
GRANT SELECT ON clients, rule_versions TO aai_app;
GRANT SELECT, INSERT, UPDATE ON engagements, findings, orchestrator_plans TO aai_app;
GRANT SELECT, INSERT ON corrections TO aai_app;
-- audit_log: insert + read only. No UPDATE/DELETE grant = immutable to the app.
GRANT SELECT, INSERT ON audit_log TO aai_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO aai_app;
