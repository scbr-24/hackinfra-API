-- HackInfra Platform: migracion canonica (unica).
-- Reemplaza las migraciones demo 0001-0003; la base debe recrearse desde cero.
--
-- Convenciones:
--   * Valores de dominio en ingles y snake_case (iguales al protocolo).
--     La traduccion al espanol de la UI vive en la capa API.
--   * Enumeraciones como text + CHECK (mas faciles de evolucionar que tipos ENUM).
--   * Toda tabla multi-tenant lleva tenant_id.
--   * updated_at se mantiene por trigger, para soportar ?updated_since= en polling.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE OR REPLACE FUNCTION set_updated_at() RETURNS trigger AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- ---------------------------------------------------------------------------
-- Empresas, usuarios, sesiones
-- ---------------------------------------------------------------------------

CREATE TABLE tenants (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    slug              text NOT NULL UNIQUE,
    name              text NOT NULL,
    environment       text NOT NULL DEFAULT 'production',
    next_finding_seq  bigint NOT NULL DEFAULT 1,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER tenants_updated_at BEFORE UPDATE ON tenants
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE users (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id      uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    email          text NOT NULL,
    name           text NOT NULL,
    password_hash  text NOT NULL,
    -- Roles minimos: admin (todo), approver (aprueba/rechaza parches), viewer (solo lectura).
    role           text NOT NULL CHECK (role IN ('admin', 'approver', 'viewer')),
    disabled_at    timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX users_email_key ON users (lower(email));
CREATE INDEX users_tenant_idx ON users (tenant_id);
CREATE TRIGGER users_updated_at BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE sessions (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id       uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    -- sha256 del token opaco; el token en claro solo viaja en la cookie.
    token_hash    bytea NOT NULL UNIQUE,
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    revoked_at    timestamptz
);
CREATE INDEX sessions_user_idx ON sessions (user_id);

-- Presupuestos de tokens (pantalla Configuracion). Una fila por tenant.
CREATE TABLE tenant_settings (
    tenant_id         uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    budget_critical   bigint NOT NULL DEFAULT 40000,
    budget_high       bigint NOT NULL DEFAULT 25000,
    budget_medium     bigint NOT NULL DEFAULT 12000,
    budget_low        bigint NOT NULL DEFAULT 6000,
    initial_scan_max  bigint NOT NULL DEFAULT 12000000,
    change_scan_max   bigint NOT NULL DEFAULT 500000,
    updated_at        timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT budgets_positive CHECK (budget_low > 0),
    CONSTRAINT budgets_ordered CHECK (
        budget_critical >= budget_high AND budget_high >= budget_medium AND budget_medium >= budget_low),
    CONSTRAINT change_le_initial CHECK (change_scan_max <= initial_scan_max),
    CONSTRAINT investigation_le_change CHECK (budget_critical <= change_scan_max)
);
CREATE TRIGGER tenant_settings_updated_at BEFORE UPDATE ON tenant_settings
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ---------------------------------------------------------------------------
-- Servicios y scans
-- ---------------------------------------------------------------------------

CREATE TABLE services (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id      uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    host           text NOT NULL,
    ports          integer[] NOT NULL,
    criticality    text NOT NULL CHECK (criticality IN ('critical', 'high', 'medium', 'low')),
    repo           text,
    repo_provider  text CHECK (repo_provider IN ('github', 'gitlab')),
    branches       text[] NOT NULL DEFAULT '{}',
    auto_scan      boolean NOT NULL DEFAULT true,
    verify_method  text CHECK (verify_method IN ('dns', 'file')),
    verify_token   text NOT NULL,
    -- Regla: nunca se crea un job para un servicio con verified_at NULL.
    verified_at    timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    deleted_at     timestamptz,
    CONSTRAINT ports_not_empty CHECK (cardinality(ports) > 0),
    CONSTRAINT ports_in_range CHECK (0 < ALL (ports) AND 65536 > ALL (ports))
);
CREATE UNIQUE INDEX services_tenant_host_key ON services (tenant_id, lower(host)) WHERE deleted_at IS NULL;
CREATE INDEX services_tenant_updated_idx ON services (tenant_id, updated_at);
CREATE TRIGGER services_updated_at BEFORE UPDATE ON services
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE scans (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    service_id      uuid NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    trigger         text NOT NULL CHECK (trigger IN ('initial', 'change', 'manual')),
    status          text NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'completed', 'failed')),
    ref             text,
    tokens_used     bigint NOT NULL DEFAULT 0,
    findings_count  integer NOT NULL DEFAULT 0,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    completed_at    timestamptz
);
CREATE INDEX scans_service_idx ON scans (service_id, created_at DESC);
CREATE TRIGGER scans_updated_at BEFORE UPDATE ON scans
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ---------------------------------------------------------------------------
-- Findings y parches
-- ---------------------------------------------------------------------------

CREATE TABLE findings (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    -- Numero visible por tenant (VULN-014). Se toma de tenants.next_finding_seq.
    seq                 bigint NOT NULL,
    service_id          uuid NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    -- Upsert: el mismo problema en el mismo host:puerto no se duplica entre scans.
    fingerprint         text NOT NULL,
    host                text NOT NULL,
    port                integer NOT NULL CHECK (port > 0 AND port < 65536),
    software            text,
    title               text NOT NULL,
    description         text,
    severity            text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    status              text NOT NULL DEFAULT 'investigating'
                        CHECK (status IN ('investigating', 'pending_approval', 'approved', 'rejected')),
    stage               text CHECK (stage IN ('exploiting', 'patching', 'validating')),
    impact              text,
    validation          text,
    corpus_id           text,
    hint                text,
    first_seen_scan_id  uuid REFERENCES scans(id) ON DELETE SET NULL,
    last_seen_scan_id   uuid REFERENCES scans(id) ON DELETE SET NULL,
    last_seen_at        timestamptz NOT NULL DEFAULT now(),
    notify_due_at       timestamptz,
    notified_at         timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT findings_seq_key UNIQUE (tenant_id, seq),
    CONSTRAINT findings_fingerprint_key UNIQUE (service_id, fingerprint)
);
CREATE INDEX findings_tenant_status_idx ON findings (tenant_id, status, severity);
CREATE INDEX findings_tenant_updated_idx ON findings (tenant_id, updated_at);
CREATE TRIGGER findings_updated_at BEFORE UPDATE ON findings
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ---------------------------------------------------------------------------
-- Runners, jobs, leases, comandos, microVMs
-- ---------------------------------------------------------------------------

CREATE TABLE runners (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name               text NOT NULL UNIQUE,
    token_hash         bytea NOT NULL UNIQUE,
    max_jobs           integer NOT NULL DEFAULT 1 CHECK (max_jobs > 0),
    protocol_version   text,
    registered_at      timestamptz,
    last_heartbeat_at  timestamptz,
    created_at         timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE jobs (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id         uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    kind              text NOT NULL CHECK (kind IN ('scan', 'investigation')),
    state             text NOT NULL DEFAULT 'QUEUED' CHECK (state IN (
                          'QUEUED', 'LEASED', 'PROVISIONING', 'RUNNING', 'PAUSED',
                          'COLLECTING', 'COMPLETED', 'FAILED', 'CANCELLED')),
    service_id        uuid NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    scan_id           uuid REFERENCES scans(id) ON DELETE CASCADE,
    finding_id        uuid REFERENCES findings(id) ON DELETE CASCADE,
    -- Copia de la criticidad del servicio al encolar: define orden y presupuesto.
    criticality       text NOT NULL CHECK (criticality IN ('critical', 'high', 'medium', 'low')),
    priority          smallint NOT NULL,
    max_tokens        bigint NOT NULL CHECK (max_tokens > 0),
    deadline_seconds  integer NOT NULL CHECK (deadline_seconds > 0),
    queue_reason      text CHECK (queue_reason IN ('capacity', 'provider')),
    error_code        text,
    error_detail      text,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    finished_at       timestamptz,
    CONSTRAINT job_kind_refs CHECK (
        (kind = 'scan' AND scan_id IS NOT NULL AND finding_id IS NULL) OR
        (kind = 'investigation' AND finding_id IS NOT NULL))
);
-- Cola: lo mas critico primero, luego lo mas antiguo.
CREATE INDEX jobs_queue_idx ON jobs (priority, created_at) WHERE state = 'QUEUED';
CREATE INDEX jobs_tenant_idx ON jobs (tenant_id, updated_at);
CREATE INDEX jobs_finding_idx ON jobs (finding_id) WHERE finding_id IS NOT NULL;
CREATE TRIGGER jobs_updated_at BEFORE UPDATE ON jobs
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Defensa en profundidad para la regla verified_at.
CREATE OR REPLACE FUNCTION jobs_require_verified_service() RETURNS trigger AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM services
        WHERE id = NEW.service_id AND tenant_id = NEW.tenant_id
          AND verified_at IS NOT NULL AND deleted_at IS NULL
    ) THEN
        RAISE EXCEPTION 'service % is not verified', NEW.service_id
            USING ERRCODE = 'check_violation', CONSTRAINT = 'jobs_service_verified';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER jobs_service_verified BEFORE INSERT ON jobs
    FOR EACH ROW EXECUTE FUNCTION jobs_require_verified_service();

CREATE TABLE job_events (
    id          bigserial PRIMARY KEY,
    job_id      uuid NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    from_state  text,
    to_state    text NOT NULL,
    actor       text NOT NULL CHECK (actor IN ('platform', 'runner', 'user', 'reaper')),
    detail      jsonb NOT NULL DEFAULT '{}',
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX job_events_job_idx ON job_events (job_id, id);

CREATE TABLE leases (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id             uuid NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    runner_id          uuid NOT NULL REFERENCES runners(id) ON DELETE CASCADE,
    -- Epoch monotono por job: toda llamada con epoch distinto al vigente se rechaza.
    epoch              integer NOT NULL CHECK (epoch > 0),
    expires_at         timestamptz NOT NULL,
    last_heartbeat_at  timestamptz NOT NULL DEFAULT now(),
    created_at         timestamptz NOT NULL DEFAULT now(),
    released_at        timestamptz,
    release_reason     text CHECK (release_reason IN ('completed', 'failed', 'cancelled', 'expired')),
    -- Idempotencia de complete: se guarda el resultado procesado.
    completed_manifest_sha256 text,
    CONSTRAINT leases_job_epoch_key UNIQUE (job_id, epoch)
);
CREATE UNIQUE INDEX leases_one_active_per_job ON leases (job_id) WHERE released_at IS NULL;
CREATE INDEX leases_active_expiry_idx ON leases (expires_at) WHERE released_at IS NULL;

CREATE TABLE lease_commands (
    id            bigserial PRIMARY KEY,
    lease_id      uuid NOT NULL REFERENCES leases(id) ON DELETE CASCADE,
    command       text NOT NULL CHECK (command IN ('cancel', 'pause', 'resume')),
    requested_by  uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    delivered_at  timestamptz
);
CREATE INDEX lease_commands_pending_idx ON lease_commands (lease_id) WHERE delivered_at IS NULL;

CREATE TABLE microvms (
    id                  text PRIMARY KEY,
    tenant_id           uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    lease_id            uuid NOT NULL UNIQUE REFERENCES leases(id) ON DELETE CASCADE,
    job_id              uuid NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    runner_id           uuid NOT NULL REFERENCES runners(id) ON DELETE CASCADE,
    stage               text CHECK (stage IN ('exploiting', 'patching', 'validating')),
    inference_provider  text,
    tokens_used         bigint NOT NULL DEFAULT 0,
    tokens_budget       bigint NOT NULL,
    allowed_egress      text[] NOT NULL DEFAULT '{}',
    egress_blocked      integer NOT NULL DEFAULT 0,
    sandbox             jsonb,
    started_at          timestamptz NOT NULL DEFAULT now(),
    ended_at            timestamptz,
    updated_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX microvms_tenant_active_idx ON microvms (tenant_id) WHERE ended_at IS NULL;
CREATE TRIGGER microvms_updated_at BEFORE UPDATE ON microvms
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ---------------------------------------------------------------------------
-- Evidencia, parches, resultados
-- ---------------------------------------------------------------------------

CREATE TABLE artifacts (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    job_id       uuid NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    finding_id   uuid REFERENCES findings(id) ON DELETE SET NULL,
    name         text NOT NULL,
    kind         text NOT NULL CHECK (kind IN ('manifest', 'control', 'artifact')),
    bucket_key   text NOT NULL UNIQUE,
    bytes        bigint NOT NULL CHECK (bytes >= 0),
    sha256       text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    -- Se marca cuando complete confirma el hash declarado al pedir la URL.
    confirmed_at timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT artifacts_job_name_key UNIQUE (job_id, name)
);
CREATE INDEX artifacts_finding_idx ON artifacts (finding_id) WHERE finding_id IS NOT NULL;

CREATE TABLE patches (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id          uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    finding_id         uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    job_id             uuid NOT NULL UNIQUE REFERENCES jobs(id) ON DELETE CASCADE,
    file_path          text,
    diff               text NOT NULL,
    diff_sha256        text NOT NULL CHECK (diff_sha256 ~ '^[0-9a-f]{64}$'),
    fix_note           text,
    validated          boolean NOT NULL DEFAULT false,
    validation_detail  text,
    created_at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX patches_finding_idx ON patches (finding_id, created_at DESC);

-- Resultado crudo de complete (para auditoria/debug). Uno por job.
CREATE TABLE job_results (
    job_id      uuid PRIMARY KEY REFERENCES jobs(id) ON DELETE CASCADE,
    lease_id    uuid NOT NULL REFERENCES leases(id) ON DELETE CASCADE,
    result      jsonb NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Consumo de tokens. job_id UNIQUE: un complete repetido no duplica consumo.
CREATE TABLE usage_records (
    id                  bigserial PRIMARY KEY,
    tenant_id           uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    job_id              uuid NOT NULL UNIQUE REFERENCES jobs(id) ON DELETE CASCADE,
    tokens_used         bigint NOT NULL CHECK (tokens_used >= 0),
    inference_calls     integer NOT NULL DEFAULT 0,
    inference_provider  text,
    budget_exhausted    boolean NOT NULL DEFAULT false,
    created_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX usage_tenant_idx ON usage_records (tenant_id, created_at);

-- ---------------------------------------------------------------------------
-- Decisiones y auditoria
-- ---------------------------------------------------------------------------

CREATE TABLE decisions (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    -- Una sola decision por finding.
    finding_id  uuid NOT NULL UNIQUE REFERENCES findings(id) ON DELETE CASCADE,
    patch_id    uuid REFERENCES patches(id) ON DELETE SET NULL,
    user_id     uuid NOT NULL REFERENCES users(id),
    action      text NOT NULL CHECK (action IN ('approve', 'reject')),
    reason      text,
    -- PR manual (sprint): URL que registra TI tras abrirlo a mano.
    pr_url      text,
    applied_at  timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT reject_requires_reason CHECK (
        action <> 'reject' OR (reason IS NOT NULL AND length(btrim(reason)) > 0))
);

CREATE TABLE audit_log (
    id             bigserial PRIMARY KEY,
    tenant_id      uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id        uuid REFERENCES users(id) ON DELETE SET NULL,
    action         text NOT NULL,
    resource_type  text NOT NULL,
    resource_id    text NOT NULL,
    detail         jsonb NOT NULL DEFAULT '{}',
    created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_log_resource_idx ON audit_log (tenant_id, resource_type, resource_id, id);

-- ---------------------------------------------------------------------------
-- Secretos (resueltos por lease vivo; nunca se guardan en la laptop)
-- ---------------------------------------------------------------------------

CREATE TABLE secrets (
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id             uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name                  text NOT NULL,
    allowed_destinations  text[] NOT NULL DEFAULT '{}',
    ciphertext            bytea NOT NULL,
    created_at            timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT secrets_tenant_name_key UNIQUE (tenant_id, name)
);

CREATE TABLE secret_uses (
    id           bigserial PRIMARY KEY,
    secret_id    uuid NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    lease_id     uuid NOT NULL REFERENCES leases(id) ON DELETE CASCADE,
    destination  text NOT NULL,
    granted      boolean NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX secret_uses_lease_idx ON secret_uses (lease_id);
