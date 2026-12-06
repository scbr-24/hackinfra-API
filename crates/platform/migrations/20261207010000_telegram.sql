-- Telegram alerts for critical/high findings.

ALTER TABLE notification_settings
    ADD COLUMN telegram_chat_ids text[] NOT NULL DEFAULT '{}';

-- One row per (finding, chat). The chat id is copied at enqueue time so the
-- worker never resolves recipients by tenant.
CREATE TABLE telegram_outbox (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    finding_id      uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    -- Numeric Telegram chat id (negative for groups and channels).
    chat_id         text NOT NULL,
    dedupe_key      text NOT NULL UNIQUE,
    status          text NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'sent', 'failed')),
    attempts        integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_error      text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    sent_at         timestamptz
);
CREATE INDEX telegram_outbox_due_idx ON telegram_outbox (next_attempt_at)
    WHERE status = 'pending';
