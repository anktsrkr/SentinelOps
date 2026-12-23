-- SentinelOps Phase 2 initial schema (PostgreSQL 16/18, idempotent DDL)

CREATE TABLE IF NOT EXISTS incidents (
    id                  TEXT PRIMARY KEY,
    title               TEXT NOT NULL,
    scenario_id         TEXT NULL,
    status              TEXT NOT NULL,
    category            TEXT NOT NULL,
    severity            TEXT NOT NULL,
    service_name        TEXT NOT NULL,
    alert_fingerprint   TEXT NOT NULL,
    trace_correlation_id TEXT NOT NULL,
    started_at          TIMESTAMPTZ NOT NULL,
    resolved_at         TIMESTAMPTZ NULL,
    mttr_seconds        DOUBLE PRECISION NULL,
    tokens_used         INTEGER NOT NULL DEFAULT 0,
    token_budget        INTEGER NOT NULL DEFAULT 12000,
    payload_json        JSONB NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_incidents_status ON incidents (status);
CREATE INDEX IF NOT EXISTS ix_incidents_fingerprint_started ON incidents (alert_fingerprint, started_at DESC);
CREATE INDEX IF NOT EXISTS ix_incidents_started_at ON incidents (started_at DESC);

CREATE TABLE IF NOT EXISTS workflow_checkpoints (
    workflow_id         TEXT NOT NULL,
    checkpoint_id       TEXT NOT NULL,
    parent_checkpoint_id TEXT NULL,
    stage               TEXT NOT NULL,
    state_json          JSONB NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (workflow_id, checkpoint_id)
);

CREATE INDEX IF NOT EXISTS ix_workflow_checkpoints_latest
    ON workflow_checkpoints (workflow_id, created_at DESC);

CREATE TABLE IF NOT EXISTS a2a_tasks (
    task_id             TEXT PRIMARY KEY,
    context_id          TEXT NOT NULL,
    owner_principal     TEXT NULL,
    status_state        TEXT NOT NULL,
    status_timestamp    TIMESTAMPTZ NULL,
    task_json           JSONB NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_a2a_tasks_context_id ON a2a_tasks (context_id);
CREATE INDEX IF NOT EXISTS ix_a2a_tasks_status_ts ON a2a_tasks (status_state, status_timestamp DESC);
CREATE INDEX IF NOT EXISTS ix_a2a_tasks_owner ON a2a_tasks (owner_principal);

CREATE TABLE IF NOT EXISTS a2a_push_configs (
    task_id             TEXT NOT NULL,
    config_id           TEXT NOT NULL,
    version             TEXT NOT NULL,
    tenant              TEXT NULL,
    config_ciphertext   TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (task_id, config_id)
);

CREATE INDEX IF NOT EXISTS ix_a2a_push_configs_task_id ON a2a_push_configs (task_id);

CREATE TABLE IF NOT EXISTS approval_requests (
    id                  TEXT PRIMARY KEY,
    incident_id         TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    payload_sha256      TEXT NOT NULL,
    tier                SMALLINT NOT NULL,
    status              TEXT NOT NULL,
    action_json         JSONB NOT NULL,
    requested_at        TIMESTAMPTZ NOT NULL,
    expires_at          TIMESTAMPTZ NOT NULL,
    decided_by          TEXT NULL,
    decision_channel    TEXT NULL,
    rationale           TEXT NULL,
    decided_at          TIMESTAMPTZ NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_approval_requests_incident_id ON approval_requests (incident_id);
CREATE INDEX IF NOT EXISTS ix_approval_requests_status_expires ON approval_requests (status, expires_at);

CREATE TABLE IF NOT EXISTS policy_audit_log (
    id                  TEXT PRIMARY KEY,
    incident_id         TEXT NOT NULL,
    agent_id            TEXT NOT NULL,
    mcp_server          TEXT NOT NULL,
    tool_name           TEXT NOT NULL,
    tier                SMALLINT NOT NULL,
    verdict             TEXT NOT NULL,
    args_redacted_json  JSONB NOT NULL,
    idempotency_key     TEXT NOT NULL,
    latency_ms          BIGINT NOT NULL,
    tokens_used         INTEGER NOT NULL DEFAULT 0,
    occurred_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_policy_audit_log_incident ON policy_audit_log (incident_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS ix_policy_audit_log_occurred ON policy_audit_log (occurred_at DESC);

CREATE OR REPLACE FUNCTION prevent_policy_audit_log_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'policy_audit_log is append-only; % is not permitted', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_policy_audit_log_append_only ON policy_audit_log;
CREATE TRIGGER trg_policy_audit_log_append_only
    BEFORE UPDATE OR DELETE ON policy_audit_log
    FOR EACH ROW EXECUTE FUNCTION prevent_policy_audit_log_mutation();

CREATE TABLE IF NOT EXISTS outbox_events (
    event_id            TEXT PRIMARY KEY,
    incident_id         TEXT NOT NULL,
    event_type          TEXT NOT NULL,
    stage               TEXT NOT NULL,
    payload_json        JSONB NOT NULL,
    trace_correlation_id TEXT NULL,
    occurred_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    published_at        TIMESTAMPTZ NULL,
    attempts            INTEGER NOT NULL DEFAULT 0,
    last_error          TEXT NULL
);

CREATE INDEX IF NOT EXISTS ix_outbox_events_unpublished
    ON outbox_events (occurred_at ASC)
    WHERE published_at IS NULL;

CREATE TABLE IF NOT EXISTS idempotency_keys (
    idempotency_key     TEXT PRIMARY KEY,
    scope               TEXT NOT NULL,
    request_hash        TEXT NOT NULL,
    status              TEXT NOT NULL,
    response_json       JSONB NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at          TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_idempotency_keys_expires ON idempotency_keys (expires_at);

CREATE TABLE IF NOT EXISTS demo_orders (
    id                  TEXT PRIMARY KEY,
    customer_email      TEXT NOT NULL,
    amount_cents        INTEGER NOT NULL,
    currency            TEXT NOT NULL DEFAULT 'EUR',
    tax_exempt          BOOLEAN NOT NULL DEFAULT FALSE,
    promo_code          TEXT NULL,
    status              TEXT NOT NULL,
    release_version     TEXT NOT NULL,
    trace_id            TEXT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_demo_orders_created_at ON demo_orders (created_at DESC);

CREATE TABLE IF NOT EXISTS feature_flags (
    flag_key            TEXT PRIMARY KEY,
    enabled             BOOLEAN NOT NULL DEFAULT FALSE,
    rollout_pct         SMALLINT NOT NULL DEFAULT 100,
    description         TEXT NOT NULL DEFAULT '',
    updated_by          TEXT NOT NULL DEFAULT 'system',
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS deployment_history (
    id                  TEXT PRIMARY KEY,
    service_name        TEXT NOT NULL,
    release_version     TEXT NOT NULL,
    commit_sha          TEXT NOT NULL,
    status              TEXT NOT NULL,
    deployed_by         TEXT NOT NULL,
    rollback_from_id    TEXT NULL,
    notes               TEXT NULL,
    deployed_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_deployment_history_service_ts
    ON deployment_history (service_name, deployed_at DESC);
