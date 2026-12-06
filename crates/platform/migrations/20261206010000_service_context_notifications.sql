-- Service access context and notification plumbing.

CREATE TABLE service_access (
    service_id  uuid PRIMARY KEY REFERENCES services(id) ON DELETE CASCADE,
    tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    login_url   text,
    username    text,
    notes       text,
    updated_by  uuid REFERENCES users(id) ON DELETE SET NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE service_secrets (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    service_id  uuid NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    field_key   text NOT NULL DEFAULT 'password',
    nonce       bytea NOT NULL,
    ciphertext  bytea NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT service_secrets_key UNIQUE (service_id, field_key)
);

CREATE TABLE notification_settings (
    tenant_id  uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    emails     text[] NOT NULL DEFAULT '{}',
    events     jsonb NOT NULL DEFAULT
               '{"new_finding":true,"pending_approval":true,"context_request":true,"scan_failed":false}',
    digest     text NOT NULL DEFAULT 'immediate'
               CHECK (digest IN ('immediate', 'hourly', 'daily')),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE email_outbox (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    event           text NOT NULL CHECK (event IN (
                        'new_finding', 'pending_approval', 'context_request', 'scan_failed')),
    finding_id      uuid REFERENCES findings(id) ON DELETE CASCADE,
    scan_id         uuid REFERENCES scans(id) ON DELETE CASCADE,
    dedupe_key      text NOT NULL UNIQUE,
    status          text NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'sent', 'failed')),
    attempts        integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_error      text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    sent_at         timestamptz
);
CREATE INDEX email_outbox_due_idx ON email_outbox (next_attempt_at)
    WHERE status = 'pending';
