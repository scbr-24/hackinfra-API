# Contexto, microVMs y ciclo de una investigacion

Documento de referencia del backend HackInfra (`hackinfra-API`) y su relacion con
el runner (`hackinfra`). Explica como viaja el contexto del operador, como se
crean y destruyen microVMs, donde viven los secretos y que estados expone la API.

---

## 1. Componentes

```text
Frontend
   |
   | HTTPS + cookie hi_session / Bearer
   v
API platform (Railway)
   |  Postgres
   |  volumen de evidencia /data/evidence
   |
   | /internal/v1 (x-runner-token)
   v
Runner (laptop con KVM)
   |
   | Firecracker + TAP + vsock
   v
MicroVM invitada
   |- /init (PID 1)
   |- /agent (scan / investigate)
   |- /corpus-basic.json (fallback)
   |- /evidence (imagen ext4 temporal)
```

Repositorios:

```text
hackinfra-API   API, Postgres, migraciones, backend
hackinfra       runner KVM, agente guest, corpus
hackinfrafrontend  UI
```

---

## 2. Modelo de datos relevante

### 2.1 Servicios y acceso

```sql
services
  id, tenant_id, host, ports, criticality, verified_at, deleted_at

service_access
  service_id PK, tenant_id, login_url, username, notes,
  updated_by, updated_at

service_secrets
  id, tenant_id, service_id, field_key='password',
  nonce, ciphertext, created_at
  UNIQUE(service_id, field_key)
```

Reglas:

- `service_access` guarda el contexto estable del servicio.
- `service_secrets` guarda solo la contrasena cifrada.
- El password se reutiliza en cada scan/investigacion.
- Nunca se devuelve por la API publica.
- `login_url` debe ser `http(s)` y pertenecer al host del servicio.

### 2.2 Findings y pedidos de contexto

```sql
findings
  id, tenant_id, seq, service_id, fingerprint, host, port,
  title, severity, status, stage, impact, validation,
  corpus_id, hint, first_seen_scan_id, last_seen_scan_id,
  last_seen_at, created_at, updated_at

finding_context_requests
  id, tenant_id, finding_id, job_id, epoch,
  message, fields jsonb, status pending|answered|stale,
  values jsonb, secret_fields text[], note,
  answered_by, answered_at, response_job_id, created_at

finding_context_secrets
  id, tenant_id, request_id, finding_id, field_key,
  nonce, ciphertext, kind, used_at, created_at
  UNIQUE(request_id, field_key)
```

`GET /api/v1/findings/{id}` expone la investigacion en dos lugares:

- `finding.investigation`: resumen con `state`, `outcome`, `job_id`, `finished_at`.
- `investigation` en la raiz de la respuesta: objeto compatible con el polling de
  la UI (`job_id`, `state`, `error_code`, `error`, `created_at`, `updated_at`,
  `finished_at`). El frontend usa `job_id` para consultar `GET /jobs/{id}`.

Cada finding expone ademas el estado de su ultima investigacion:

```json
"investigation": {
  "state": "completed",
  "outcome": "no_patch",
  "job_id": "uuid",
  "finished_at": "2026-12-06T07:14:51Z"
}
```

`state`: `queued`, `leased`, `provisioning`, `running`, `paused`,
`waiting_context`, `collecting`, `completed`, `failed`, `cancelled`.

`outcome`: `patch_ready`, `no_patch` o `null`.

Cuando una investigacion termina sin `patch.diff`, el finding pasa a
`pending_approval` con `stage='validating'` para que la UI deje de mostrar el
spinner. La evidencia queda disponible en artifacts.

Reglas:

- Un finding tiene como maximo un pedido `pending`.
- Al responder, el pedido pasa a `answered` y se crea un job nuevo.
- Un pedido reemplazado pasa a `stale`.
- Los secretos del pedido se borran al completar/fallar/cancelar/expirar el job.
- El historial (`GET /findings/{id}/context`) muestra los nombres de campos
  secretos con valor `null`, nunca el valor.

### 2.3 Jobs, leases y microVMs

```sql
jobs
  id, tenant_id, kind scan|investigation, state,
  service_id, scan_id, finding_id, criticality, priority,
  max_tokens, deadline_seconds,
  context jsonb, secret_refs uuid[],
  error_code, error_detail, created_at, updated_at, finished_at

leases
  id, job_id, runner_id, epoch, expires_at,
  last_heartbeat_at, released_at, release_reason,
  completed_manifest_sha256

microvms
  id, tenant_id, lease_id, job_id, runner_id, stage,
  inference_provider, tokens_used, tokens_budget,
  allowed_egress, egress_blocked, sandbox,
  started_at, ended_at, updated_at
```

Estados de job:

```text
QUEUED
LEASED
PROVISIONING
RUNNING
PAUSED
WAITING_CONTEXT
COLLECTING
COMPLETED
FAILED
CANCELLED
```

`WAITING_CONTEXT` libera la microVM. No consume recursos mientras el operador
responde.

### 2.4 Notificaciones

```sql
notification_settings
  tenant_id PK, emails text[], events jsonb, digest, updated_at

email_outbox
  id, tenant_id, event, finding_id, scan_id,
  dedupe_key UNIQUE, status, attempts,
  next_attempt_at, last_error, created_at, sent_at
```

Eventos:

```text
new_finding
pending_approval
context_request
scan_failed
```

Defaults:

```json
{
  "emails": [],
  "events": {
    "new_finding": true,
    "pending_approval": true,
    "context_request": true,
    "scan_failed": false
  },
  "digest": "immediate"
}
```

---

## 3. Cifrado

Todos los secretos usan AES-256-GCM.

```text
clave: CONTEXT_SECRET_KEY (64 hex = 32 bytes)
nonce: 12 bytes aleatorios por secreto
guardado: nonce || ciphertext
```

Si `CONTEXT_SECRET_KEY` no existe, el backend deriva una clave de `RUNNER_TOKEN`
y emite un warning. En produccion debe configurarse explicitamente.

Invariantes:

- la clave no se escribe en logs;
- el valor plano no se escribe en logs;
- el valor plano no aparece en `GET` publicos;
- el valor plano no entra al prompt del modelo;
- el valor plano solo se descifra en memoria cuando un runner activo lo pide.

---

## 4. Contexto de servicio

### GET `/api/v1/services/{id}/context`

Auth: usuario autenticado.

Sin fila:

```json
{
  "login_url": null,
  "username": null,
  "notes": null,
  "has_password": false,
  "updated_at": null
}
```

Con datos:

```json
{
  "login_url": "https://app.example.com/api/login",
  "username": "alice@demo",
  "notes": "probar IDOR en /api/accounts/{id}",
  "has_password": true,
  "updated_at": "2026-12-06T06:43:34Z"
}
```

### PUT `/api/v1/services/{id}/context`

Auth: admin.

```json
{
  "login_url": "https://app.example.com/api/login",
  "username": "alice@demo",
  "notes": "probar IDOR",
  "password": "s3cret"
}
```

Password:

- ausente: conserva el actual;
- string: cifra y reemplaza;
- `null`: borra.

Validaciones (`422 validation_failed`):

- `login_url` debe ser `http(s)`;
- `login_url` debe pertenecer al host del servicio;
- password sin username es invalido;
- `notes` maximo 2000 caracteres;
- password debe ser string o null.

Auditoria:

```text
service.context_updated
```

Sin valores.

### PATCH `/api/v1/services/{id}`

Auth: admin. Permite agregar o quitar el repositorio despues del alta.

```json
{"repo":"acme/api","repo_provider":"github","branches":["main"]}
```

`repo` y `repo_provider` aceptan `null` para quitar el repositorio.
Responde el mismo shape que `GET /services/{id}` y audita
`service.repo_updated`.

### DELETE `/api/v1/services/{id}/context`

Auth: admin. Borra `service_access` y `service_secrets`. Responde `204`.

Auditoria:

```text
service.context_deleted
```

---

## 5. Contexto dentro del job

Cuando se crea un scan o una investigacion, el backend agrega al job:

```json
{
  "service_access": {
    "login_url": "https://app.example.com/api/login",
    "username": "alice@demo",
    "notes": "probar IDOR",
    "password_ref": "uuid-del-service-secret"
  }
}
```

Y agrega el UUID a `jobs.secret_refs`.

Cuando el operador responde un `context_request`, el job nuevo lleva:

```json
{
  "request_id": "uuid",
  "message": "...",
  "values": {
    "username": "alice@demo",
    "notes": "probar /admin"
  },
  "note": null,
  "secret_refs": {
    "password": "uuid-del-context-secret"
  },
  "service_access": {
    "login_url": "...",
    "username": "...",
    "notes": "...",
    "password_ref": "uuid-del-service-secret"
  }
}
```

`secret_refs` contiene referencias, nunca valores.

---

## 6. Pedido de contexto desde el agente

### 6.1 Pedido emitido por un scan

El agente puede adjuntar `context_request` a un finding:

```json
{
  "fingerprint": "admin-auth-required-443",
  "title": "Acceso administrativo sin validar",
  "severity": "low",
  "cwe": "CWE-287",
  "port": 443,
  "path": "/admin",
  "context_request": {
    "message": "Necesito una cuenta de prueba...",
    "fields": [
      {"key": "username", "label": "Usuario", "kind": "text", "required": true},
      {"key": "password", "label": "Contrasena", "kind": "secret", "required": true},
      {"key": "notes", "label": "Notas", "kind": "text", "required": false, "multiline": true}
    ]
  }
}
```

Al procesar `complete`, el backend crea un `finding_context_requests` pendiente.

### 6.2 Pedido emitido por una investigacion

El runner llama:

```http
POST /internal/v1/leases/{lease_id}/context-request
x-runner-token: ...
content-type: application/json
```

```json
{
  "epoch": 1,
  "message": "Necesito una cuenta de prueba...",
  "fields": [
    {"key": "username", "label": "Usuario", "kind": "text", "required": true},
    {"key": "password", "label": "Contrasena", "kind": "secret", "required": true}
  ]
}
```

Respuesta:

```json
202 Accepted
{
  "request_id": "uuid",
  "status": "WAITING_CONTEXT"
}
```

Efectos en una transaccion:

1. pedidos pendientes anteriores del finding pasan a `stale`;
2. se inserta el pedido nuevo;
3. el job pasa a `WAITING_CONTEXT`;
4. se inserta `job_events`;
5. el lease se libera con `release_reason='waiting_context'`;
6. la microVM se marca terminada;
7. se encola `context_request` si hay correos configurados.

El runner destruye la VM y no llama `complete`.

---

## 7. Respuesta del operador

### POST `/api/v1/findings/{id}/context`

Auth: admin.

Con campos:

```json
{
  "request_id": "uuid",
  "values": {
    "username": "qa@acme.test",
    "password": "s3cret",
    "notes": "probar /admin"
  }
}
```

Texto libre:

```json
{
  "request_id": "uuid",
  "values": {},
  "note": "Acepta ?from=YYYY-MM-DD"
}
```

Respuesta:

```json
202 Accepted
{
  "job_id": "uuid",
  "status": "QUEUED"
}
```

Validaciones:

```text
404 not_found                  finding inexistente
409 invalid_finding_status     finding no esta investigating
409 service_not_verified       servicio borrado o no verificado
409 context_request_stale      request respondido o reemplazado
422 validation_failed          falta un campo obligatorio
```

Efectos:

1. valida el pedido pendiente;
2. cifra los campos `kind=secret`;
3. guarda valores no secretos en `values`;
4. guarda solo nombres en `secret_fields`;
5. crea job `investigation` con `context` y `secret_refs`;
6. marca el pedido `answered`;
7. escribe `finding.context_responded` en auditoria;
8. `context_request` desaparece del finding.

### Historial

`GET /api/v1/findings/{id}/context`

```json
[
  {
    "id": "uuid",
    "status": "answered",
    "values": {"username": "qa@acme.test"},
    "secrets": {"password": null},
    "note": null,
    "response_job_id": "uuid"
  }
]
```

Los valores secretos nunca aparecen.

---

## 8. Resolucion de secretos

### POST `/internal/v1/leases/{lease_id}/secrets/resolve`

Auth: runner token.

```json
{
  "epoch": 1,
  "ref_id": "uuid",
  "target_host": "app.example.com"
}
```

Respuesta:

```json
{
  "value": "s3cret",
  "kind": "raw",
  "header": null
}
```

Busqueda en dos niveles:

1. `finding_context_secrets` del job de respuesta del lease;
2. `service_secrets` del servicio del job.

En ambos casos se valida:

- lease activo;
- runner correcto;
- epoch correcto;
- tenant correcto.

Auditoria:

```text
finding.context_secret_resolved
service.secret_resolved
```

Los secretos de contexto se borran al terminar el job.
Los secretos de servicio se conservan para futuros scans.

---

## 9. Ciclo de una microVM

```text
1. job QUEUED
2. runner pide lease
3. backend resuelve DNS del host
4. crea lease y microvm
5. job LEASED
6. runner crea netns aislada
7. crea TAP, veth, NAT y allowlist nftables
8. arranca Firecracker
9. guest ping / wait ready
10. job PROVISIONING -> RUNNING
11. agente ejecuta scan o investigate
12. heartbeat renueva lease y entrega comandos
13. evidencia se escribe en imagen ext4
14. complete o fail
15. microvm ended_at
16. lease released
17. evidencia subida al volumen
18. job COMPLETED / FAILED / CANCELLED
```

### Red de la VM

Modo `isolated`:

```text
guest 172.16.N.2
  gateway 172.16.N.1 (TAP)
  veth 10.200.N.2
  vpeer 10.200.N.1 (host)
  NAT para 172.16.N.0/30
  allowlist nftables por target y puerto
  broker de secretos en vpeer:8088
```

Modo `shared`:

```text
runner ya vive en una netns aislada
TAP directo 172.16.N.1
broker en 172.16.N.1:8088
```

Invariantes:

- solo target y puertos autorizados;
- metadata `169.254.169.254` bloqueada;
- internet general bloqueada;
- secretos no cruzan al guest;
- el modelo no recibe valores.

---

## 10. Flujo completo con contexto

```text
scan
  -> finding con context_request
  -> UI muestra "Necesita contexto"
  -> operador responde
  -> job investigation QUEUED con service_access + secret_refs
  -> runner resuelve password
  -> login broker hace login
  -> guarda cookie/Bearer
  -> prueba admin e IDOR
  -> completa con findings
  -> backend upserta findings
  -> finding original pasa a pending_approval si no hay parche
```

Flujo sin pedido previo:

```text
operador inicia investigacion
  -> runner descubre HTML/JS/OpenAPI
  -> detecta 401/403 o formulario
  -> si no hay service_access, pide contexto
  -> WAITING_CONTEXT
  -> operador responde
  -> job nuevo autenticado
```

Flujo con `service_access` ya configurado:

```text
operador inicia investigacion
  -> runner usa login_url + username + password_ref
  -> no pide contexto
  -> login JSON
  -> pruebas autenticadas
```

---

## 11. Descubrimiento del agente

El agente obtiene candidatos de:

- links HTML;
- rutas embebidas en JS (`fetch`, `axios`, strings `/api/...`);
- `openapi.json`, `swagger.json`, `v3/api-docs`;
- corpus filtrado por tags/categoria;
- rutas fijas de admin/login/api.

Luego prueba:

```text
GET  /
GET  /admin
GET  /login
GET  /api
GET  /api/v1
GET  /api/users/1
GET  /api/users/2
GET  /api/accounts/1
GET  /api/accounts/2
POST {} en rutas login/auth/session
```

Deteccion de IDOR:

1. autenticar con el broker;
2. pedir dos IDs del mismo recurso;
3. exigir `200` en ambos;
4. comparar el cuerpo;
5. si los cuerpos difieren, crear finding `CWE-639` con
   `validation.status='needs_review'`.

Ejemplo NeoPay:

```text
GET /api/accounts/1 -> 200, balance 1000
GET /api/accounts/2 -> 200, balance 999999
-> Posible IDOR en recurso de usuario (medium)
```

Si hay credenciales, las pruebas pasan por el broker con cookie/Bearer.
Si no hay credenciales y aparece auth, pide contexto.

---

## 12. Evidencia

Cada job genera:

```text
manifest.json
manifest.sha256
control.log
artifacts/report.json
artifacts/findings.json
artifacts/scan.log
```

Se guardan en el volumen:

```text
/data/evidence/{tenant_id}/{job_id}/...
```

La API publica:

```text
GET /api/v1/findings/{id}/artifacts
GET /api/v1/artifacts/{id}
```

Nota: los jobs fallidos no suben evidencia; queda solo en la laptop del runner.

---

## 12.a Generacion de codigo real

La investigacion puede descargar el repo a una copia temporal en el runner:

```http
GET /internal/v1/leases/{id}/repo
x-runner-token: ...
```

El backend usa el token GitHub de la organizacion y devuelve un tarball de la
rama configurada. El runner:

1. extrae el tarball en un directorio temporal;
2. selecciona hasta 6 archivos relevantes por titulo, impacto y ruta del finding;
3. manda solo esos fragmentos al modelo;
4. pide ediciones estructuradas `{files:[{path,edits:[{find,replace}]}]}`;
5. aplica los reemplazos sobre la copia temporal;
6. genera un diff canónico con `git diff --cached`;
7. valida con `git apply --recount --check`;
8. si el modelo devuelve un diff crudo, lo sanitiza y usa `--recount`;
9. si aplica, escribe `artifacts/patch.diff` en la evidencia.

El repo real nunca se modifica ni se prueba. La copia temporal se borra. El PR
solo se crea despues de aprobar.

## 12.b Pull request automatico

Si `GITHUB_TOKEN` esta configurado, `apply_patch` y `hub` son `true`.
Al aprobar un finding con `pending_approval`, repo GitHub y `patch.diff`:

1. toma `branches[0]` o la rama por defecto del repo;
2. crea una rama `hackinfra/VULN-{seq}-{slug}`;
3. clona con token, ejecuta `git apply --check` y `git apply`;
4. hace commit y push;
5. abre el PR con titulo, impacto, CWE/CVE, fix note, validacion y diff;
6. guarda `pr_url` en la decision.

Respuesta:

```json
{
  "status": "approved",
  "pr_mode": "auto",
  "pr_url": "https://github.com/acme/api/pull/42",
  "message": "Aprobado. Pull request creado."
}
```

Errores:

```text
409 repo_required?         no se usa: sin repo queda pr_mode manual
409 patch_missing          no hay patch.diff
422 patch_does_not_apply   git apply fallo
502 pr_creation_failed     GitHub fallo
```

Variables:

```text
GITHUB_TOKEN          token con contents:write y pull_requests:write
GITHUB_API_URL        default https://api.github.com
GITHUB_CLONE_BASE     default https://github.com (tests)
```

## 12.c Token GitHub por organizacion

`tenant_integrations` guarda el token GitHub cifrado con `context_key`.

```text
GET    /api/v1/integrations/github   cualquier rol
PUT    /api/v1/integrations/github   admin
DELETE /api/v1/integrations/github   admin
```

GET devuelve:

```json
{
  "configured": true,
  "source": "tenant",
  "account": "atsum05",
  "token_hint": "a1b2",
  "expires_at": null,
  "updated_at": "...",
  "updated_by": "Administrador Acme",
  "repos": [{"service_id":"uuid","repo":"owner/repo","access":true}]
}
```

`source` puede ser `tenant`, `env` o `null`.
El token nunca se devuelve ni se audita.

PUT valida `GET /user` contra GitHub:

- 401 -> `422 validation_failed` con `fields.token`.
- GitHub inaccesible -> `502 github_unreachable`.
- OK -> guarda cifrado y audita `integration.github_updated`.

DELETE elimina el token de la organizacion y vuelve al de entorno.
Audita `integration.github_removed`.

`capabilities.apply_patch` y `hub` se calculan por organizacion:
tenant token o `GITHUB_TOKEN`.

`approve` usa el token de la organizacion; si no existe, usa el de entorno.

## 13. Cancelacion

`POST /api/v1/microvms/{job_id}/stop`:

Si el job esta `QUEUED`, se cancela directamente: job `CANCELLED`, lease
liberado, microVM terminada, auditado. Si ya es terminal, responde `204`
idempotente. Si hay microVM activa:

1. inserta `lease_commands.command='cancel'`;
2. el heartbeat entrega `cancel`;
3. el runner llama `control.request_cancel()`;
4. `cancellable()` corta boot, scan, investigate, inferencia o espera;
5. el runner hace `vm.shutdown()`;
6. reporta `fail` con `cancelled`;
7. backend marca job `CANCELLED`, libera lease y termina microVM.

Tambien existe cancelacion por:
- borrar servicio;
- expirar lease (reaper).

---

## 14. Reaper

Cada 5 segundos:

- busca leases vencidos;
- marca job `FAILED` con `lease_expired`;
- libera lease;
- termina microVM;
- marca scan `failed`;
- encola `scan_failed`;
- borra secretos de contexto del job.

---

## 15. Correos

El worker corre cada 10 segundos:

```text
SELECT pending due FOR UPDATE SKIP LOCKED LIMIT 10
```

Reintentos:

```text
intento 1 -> 20s
intento 2 -> 40s
intento 3 -> 80s
intento 4 -> 160s
intento 5 -> failed
```

Proveedores:

```text
EMAIL_PROVIDER=log     imprime en logs
EMAIL_PROVIDER=resend  POST api.resend.com/emails
```

Variables:

```text
EMAIL_PROVIDER
EMAIL_FROM
RESEND_API_KEY
APP_URL
```

El link es:

```text
{APP_URL}/vulnerabilidades?hallazgo={finding_id}
```

### Alertas por Telegram

Cada hallazgo guardado con severidad `critical` o `high` (de un scan o de una
investigacion) encola un mensaje en `telegram_outbox`, una fila por chat. Un
hallazgo avisa una sola vez a cada chat, aunque vuelva a aparecer en scans
posteriores. No depende de `events` ni de `digest`.

Destinatarios:

```text
notification_settings.telegram_chat_ids   chats del tenant (PUT /settings/notifications)
TELEGRAM_OPERATOR_CHAT_ID                 operador de la plataforma; recibe copia de todo
```

Variables:

```text
TELEGRAM_BOT_TOKEN          token del bot (de @BotFather); sin el, solo se escribe en el log
TELEGRAM_OPERATOR_CHAT_ID   chat id numerico del operador
```

El envio es `POST api.telegram.org/bot{token}/sendMessage`. El destinatario
debe haber iniciado el bot (o el bot estar en el grupo). El mensaje lleva
severidad, host y link, sin detalles de la vulnerabilidad.

Reintentos como en email. Un `400`/`403` de Telegram (chat inexistente o bot
bloqueado) marca la fila `failed` sin reintentar; el detalle queda en
`last_error`.

---

## 16. Errores tipicos

### `service_not_verified`

El finding pertenece a un servicio borrado o no verificado. La API ya no
devuelve 500; devuelve `409`.

### `context_request_stale`

Otra persona respondio, o el pedido fue reemplazado. Refrescar la UI.

### `invalid_finding_status`

El finding no esta `investigating` (por ejemplo, ya esta en aprobacion).

### `proxy_auth_failed`

El login respondio, pero una ruta autenticada sigue en 401. Revisar token/cookie
del broker. El proxy debe inyectar `Authorization: Bearer <token>` o la cookie
de sesion en cada request autenticada.

### `guest task failed: error:agent`

El agente murio dentro de la VM. Revisar `scan.log` en `evidence.img` de la
laptop; los jobs fallidos no suben artefactos.

---

## 17. Variables de entorno relevantes

Backend:

```text
DATABASE_URL
BIND_ADDR / PORT
PUBLIC_BASE_URL
COOKIE_SECURE
DEMO_BOOTSTRAP
DEMO_ADMIN_EMAIL
DEMO_ADMIN_PASSWORD
RUNNER_TOKEN
HACKINFRA_EVIDENCE
CONTEXT_SECRET_KEY
EMAIL_PROVIDER
EMAIL_FROM
RESEND_API_KEY
APP_URL
TELEGRAM_BOT_TOKEN
TELEGRAM_OPERATOR_CHAT_ID
```

Runner:

```text
CONTROL_URL
RUNNER_TOKEN
RUNNER_ID
RUNNER_MAX_JOBS
RUNNER_HEARTBEAT_MS
HACKINFRA_WORK
HACKINFRA_EVIDENCE
HACKINFRA_NET_MODE=isolated|shared
HACKINFRA_CORPUS
INFERENCE_PROVIDERS
INFERENCE_MODEL              fallback para ambos agentes
INFERENCE_MODEL_SCAN         modelo del agente de scan
INFERENCE_MODEL_INVESTIGATION modelo del agente de investigacion
INFERENCE_API_KEY
```

---

## 18. Invariantes de seguridad

1. Un job nunca se crea para un servicio sin verificar.
2. Un finding de un servicio borrado no se expone.
3. Un secreto nunca se devuelve por API publica.
4. Un secreto nunca se escribe en logs.
5. Un secreto nunca entra al prompt del modelo.
6. El guest no puede llegar a metadata ni a internet fuera del target.
7. El broker solo acepta el host autorizado del servicio.
8. Los secretos de contexto se borran al terminar el job.
9. Los secretos de servicio se conservan y se auditan en cada uso.
10. Toda respuesta de contexto queda auditada sin valores.
