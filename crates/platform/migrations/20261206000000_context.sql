-- Agent context requests: the runner asks the operator for data it cannot guess
-- (test accounts, tokens, business notes). Secrets are stored encrypted and are
-- never returned by public endpoints.

ALTER TABLE jobs DROP CONSTRAINT jobs_state_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_state_check CHECK (state IN (
    'QUEUED', 'LEASED', 'PROVISIONING', 'RUNNING', 'PAUSED', 'WAITING_CONTEXT',
    'COLLECTING', 'COMPLETED', 'FAILED', 'CANCELLED'));

ALTER TABLE leases DROP CONSTRAINT leases_release_reason_check;
ALTER TABLE leases ADD CONSTRAINT leases_release_reason_check CHECK (release_reason IN (
    'completed', 'failed', 'cancelled', 'expired', 'waiting_context'));

ALTER TABLE jobs ADD COLUMN context jsonb;
ALTER TABLE jobs ADD COLUMN secret_refs uuid[] NOT NULL DEFAULT '{}';

CREATE TABLE finding_context_requests (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    finding_id      uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    -- Job that asked. NULL for requests emitted by the scan itself.
    job_id          uuid REFERENCES jobs(id) ON DELETE SET NULL,
    epoch           integer,
    message         text NOT NULL,
    fields          jsonb NOT NULL DEFAULT '[]',
    status          text NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'answered', 'stale')),
    -- Non-secret answers only. Secret values live in finding_context_secrets.
    values          jsonb NOT NULL DEFAULT '{}',
    -- Field names of secrets that were supplied. Values are never stored here.
    secret_fields   text[] NOT NULL DEFAULT '{}',
    note            text,
    answered_by     uuid REFERENCES users(id) ON DELETE SET NULL,
    answered_at     timestamptz,
    response_job_id uuid REFERENCES jobs(id) ON DELETE SET NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX finding_context_one_pending
    ON finding_context_requests (finding_id) WHERE status = 'pending';
CREATE INDEX finding_context_finding_idx
    ON finding_context_requests (finding_id, created_at DESC);

CREATE TABLE finding_context_secrets (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    request_id  uuid NOT NULL REFERENCES finding_context_requests(id) ON DELETE CASCADE,
    finding_id  uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    field_key   text NOT NULL,
    -- AES-256-GCM: nonce || ciphertext. Plaintext never reaches this table.
    nonce       bytea NOT NULL,
    ciphertext  bytea NOT NULL,
    kind        text NOT NULL DEFAULT 'raw',
    used_at     timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT finding_context_secret_key UNIQUE (request_id, field_key)
);
CREATE INDEX finding_context_secret_request_idx ON finding_context_secrets (request_id);
