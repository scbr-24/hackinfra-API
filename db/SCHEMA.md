# Esquema de Postgres — HackInfra Platform

Dueño: **Track A**. Única migración activa: `crates/platform/migrations/20261205000000_init.sql`.
Las migraciones demo 0001-0003 no forman parte del path activo; toda base existente debe
recrearse (`dropdb && createdb`) antes de correr la plataforma.

La plataforma aplica la migración al arrancar (`sqlx::migrate!`, tabla `_sqlx_migrations`).

## Convenciones

- Valores de dominio en inglés y `snake_case`, iguales al protocolo del runner.
  La API traduce a los valores de la UI cuando el OpenAPI de Track C lo defina.
- Enumeraciones como `text` + `CHECK`.
- Toda tabla de negocio lleva `tenant_id`.
- `updated_at` se mantiene por trigger, para que el polling use `?updated_since=`.

## Mapeo de valores UI ↔ base

| Concepto | UI | Base / protocolo |
|---|---|---|
| Criticidad | `critica`, `alta`, `media`, `baja` | `critical`, `high`, `medium`, `low` |
| Trigger de scan | `inicial`, `cambio`, `manual` | `initial`, `change`, `manual` |
| Estado de scan | `en_curso`, `completado` | `running`, `completed` (+ `failed`) |
| Estado de finding | `en_investigacion`, `por_aprobar`, `aprobada`, `rechazada` | `investigating`, `pending_approval`, `approved`, `rejected` |
| Etapa | `explotando`, `desarrollando`, `validando` | `exploiting`, `patching`, `validating` |
| Verificación | `dns`, `archivo` | `dns`, `file` |
| Proveedor de repo | `GitHub`, `GitLab` | `github`, `gitlab` |
| Motivo en cola | `capacidad`, `proveedor` | `capacity`, `provider` |

> Los valores de `stage` y de los estados quedan sujetos a lo que congele Track C en `crates/protocol`.

## Tablas

### Identidad
- **tenants**: empresa. `next_finding_seq` alimenta el número visible `VULN-NNN`.
- **users**: `role ∈ {admin, approver, viewer}`. Email único sin distinguir mayúsculas.
  - `admin`: todo. `approver`: aprueba y rechaza. `viewer`: solo lectura.
- **sessions**: token opaco; se guarda solo el `sha256`. Cookie `hi_session` o `Authorization: Bearer`.
- **tenant_settings**: presupuestos de tokens. Restricciones: `critical ≥ high ≥ medium ≥ low > 0`,
  `change_scan_max ≤ initial_scan_max`, `budget_critical ≤ change_scan_max`.

### Servicios
- **services**: `host`, `ports int[]` (1..65535, no vacío), `criticality`, `branches`, `auto_scan`,
  `verify_token` (aleatorio, por servicio), `verify_method`, `verified_at`. Borrado lógico con `deleted_at`.
  Host único por tenant entre servicios no borrados.
- **scans**: historial por servicio (`trigger`, `status`, `tokens_used`, `findings_count`, `ref`).

### Ejecución
- **runners**: `name`, `token_hash`, `max_jobs`, `protocol_version`, `last_heartbeat_at`.
- **jobs**: `kind ∈ {scan, investigation}`, `state` (abajo), `criticality` copiada del servicio,
  `priority` (menor = antes), `max_tokens` según `tenant_settings`, `deadline_seconds`,
  `queue_reason`, `error_code`. Un job de scan referencia `scan_id`, uno de investigación referencia `finding_id`.
  - **Trigger `jobs_service_verified`**: rechaza `INSERT` si el servicio no tiene `verified_at`.
- **job_events**: cada transición (`from_state`, `to_state`, `actor ∈ {platform, runner, user, reaper}`).
- **leases**: `epoch` monótono por job (`UNIQUE (job_id, epoch)`), como máximo un lease activo por job
  (índice parcial `released_at IS NULL`), `expires_at`, `last_heartbeat_at`, `release_reason`.
  `completed_manifest_sha256` sirve para que `complete` sea idempotente.
- **lease_commands**: `cancel | pause | resume`; viajan en la respuesta del heartbeat (`delivered_at`).
- **microvms**: id de la VM, lease/job/runner, `stage`, proveedor, tokens usados contra el presupuesto,
  `allowed_egress`, `egress_blocked`, `sandbox` (jsonb).

### Estados del job

```
QUEUED -> LEASED -> PROVISIONING -> RUNNING <-> PAUSED -> COLLECTING -> COMPLETED
                                                       \-> FAILED | CANCELLED
```

El runner solo reporta `RUNNING` y `COLLECTING`; el resto lo controla Platform. El reaper
libera los leases con `expires_at` vencido (`release_reason = 'expired'`).

### Hallazgos y evidencia
- **findings**: `UNIQUE (service_id, fingerprint)` sirve para el upsert entre scans; `UNIQUE (tenant_id, seq)`.
  `status`, `stage`, `impact`, `validation`, `notify_due_at`, `notified_at`, `first/last_seen_scan_id`.
- **artifacts**: `UNIQUE (job_id, name)`, `bucket_key` único (`evidence/<tenant>/<job>/<name>`),
  `sha256` hex en minúsculas, `confirmed_at` cuando `complete` confirma el hash declarado.
- **patches**: uno por job de investigación; `diff` crudo, `diff_sha256`, `file_path`, `fix_note`, `validated`.
- **job_results**: resultado crudo de `complete` (jsonb), uno por job.
- **usage_records**: `job_id UNIQUE`, de modo que un `complete` repetido no duplica tokens.

### Decisiones
- **decisions**: `finding_id UNIQUE` (una sola decisión por finding). `CHECK`: un `reject` exige
  `reason` no vacío. `pr_url` guarda el PR manual del sprint.
- **audit_log**: usuario, acción, recurso (`resource_type`, `resource_id`), `detail`, fecha.

### Secretos
- **secrets**: cifrados (`ciphertext`), con `allowed_destinations`.
- **secret_uses**: cada resolución por lease, concedida o no.

## Pruebas

```
createdb hackinfra_test
DATABASE_URL='postgres:///hackinfra_test?host=/run/postgresql' cargo test   # dentro de crates/platform
```

`#[sqlx::test]` crea una base efímera por test y aplica la migración. El usuario debe ser dueño
de la base de `DATABASE_URL` y tener permiso `CREATEDB`.
