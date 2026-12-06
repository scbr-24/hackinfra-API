CREATE TABLE tenant_integrations (
    tenant_id        uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    provider         text NOT NULL CHECK (provider IN ('github')),
    token_ciphertext bytea NOT NULL,
    nonce            bytea NOT NULL,
    account          text,
    token_hint       text,
    expires_at       timestamptz,
    updated_by       uuid REFERENCES users(id) ON DELETE SET NULL,
    updated_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, provider)
);
