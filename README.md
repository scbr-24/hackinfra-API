# hackinfra API

Backend de la plataforma HackInfra.

- API pública: `/api/v1`
- API interna del runner: `/internal/v1`
- Postgres en Railway
- Auth con cookie `hi_session` o `Authorization: Bearer`
- Migración canónica: `crates/platform/migrations/20261205000000_init.sql`
- Contrato compartido: `crates/protocol`
- OpenAPI inicial: `crates/protocol/openapi/openapi.yaml`

El runner de Firecracker vive en:

- https://github.com/sudo-giusppe/hackinfra

El frontend vive en:

- https://github.com/MangoFrapuccino/hackinfrafrontend

## Desarrollo

```bash
cargo test -p platform
cargo run -p platform
```

Variables:

| Variable | Descripción |
|---|---|
| `DATABASE_URL` | Postgres |
| `BIND_ADDR` | bind local, por defecto `0.0.0.0:$PORT` |
| `PUBLIC_BASE_URL` | URL pública para artefactos |
| `HACKINFRA_EVIDENCE` | directorio local de artefactos en el demo |
| `RUNNER_TOKEN` | token compartido del runner en el demo |
| `DEMO_BOOTSTRAP` | crea empresa/usuario demo |
| `DEMO_ADMIN_EMAIL` | email demo |
| `DEMO_ADMIN_PASSWORD` | password demo |
| `COOKIE_SECURE` | cookie Secure |
| `SESSION_TTL_HOURS` | duración de sesión |

## Flujo actual

1. Login.
2. Crear servicio.
3. Verificar servicio.
4. Encolar scan.
5. El runner pide lease, levanta la VM y devuelve findings/evidencia.
6. La API persiste findings.
7. Iniciar investigación.
8. El runner devuelve patch y validación.
9. Aprobar o rechazar; el PR queda manual.

## Railway

Dockerfile construye solo `platform`. Migraciones se aplican al arrancar. Postgres y evidencia local del demo no deben tratarse como almacenamiento de producción; ver `scale/`.
