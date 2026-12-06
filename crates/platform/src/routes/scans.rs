use axum::{
    extract::{Path, State},
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::{
    auth::CurrentUser,
    error::{ApiError, ApiResult},
    AppState,
};

#[derive(Serialize)]
pub struct ScanView {
    pub id: Uuid,
    pub job_id: Option<Uuid>,
    pub service_id: Uuid,
    pub host: String,
    pub repo: Option<String>,
    pub trigger: String,
    pub status: String,
    pub ref_name: Option<String>,
    pub tokens_used: i64,
    pub findings_count: i32,
    pub created_at: DateTime<Utc>,
}

#[derive(Deserialize)]
pub struct CreateScan {
    pub trigger: String,
    #[serde(default)]
    pub git_ref: Option<String>,
}

pub async fn list(
    State(state): State<AppState>,
    user: CurrentUser,
) -> ApiResult<Json<Vec<ScanView>>> {
    let rows = sqlx::query(
        "SELECT s.id, j.id AS job_id, s.service_id, sv.host, sv.repo, s.trigger,
                CASE
                  WHEN j.id IS NULL THEN s.status
                  WHEN j.state = 'COMPLETED' THEN 'completed'
                  WHEN j.state IN ('FAILED','CANCELLED') THEN 'failed'
                  ELSE 'running'
                END AS status,
                s.ref, s.tokens_used, s.findings_count, s.created_at
         FROM scans s
         JOIN services sv ON sv.id = s.service_id
         LEFT JOIN LATERAL (
             SELECT id, state FROM jobs WHERE scan_id = s.id ORDER BY created_at DESC LIMIT 1
         ) j ON TRUE
         WHERE s.tenant_id = $1
         ORDER BY s.created_at DESC",
    )
    .bind(user.tenant_id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows.into_iter().map(row_to_view).collect()))
}

pub async fn get(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<ScanView>> {
    let row = sqlx::query(
        "SELECT s.id, j.id AS job_id, s.service_id, sv.host, sv.repo, s.trigger,
                CASE
                  WHEN j.id IS NULL THEN s.status
                  WHEN j.state = 'COMPLETED' THEN 'completed'
                  WHEN j.state IN ('FAILED','CANCELLED') THEN 'failed'
                  ELSE 'running'
                END AS status,
                s.ref, s.tokens_used, s.findings_count, s.created_at
         FROM scans s
         JOIN services sv ON sv.id = s.service_id
         LEFT JOIN LATERAL (
             SELECT id, state FROM jobs WHERE scan_id = s.id ORDER BY created_at DESC LIMIT 1
         ) j ON TRUE
         WHERE s.id = $1 AND s.tenant_id = $2",
    )
    .bind(id)
    .bind(user.tenant_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(ApiError::not_found)?;
    Ok(Json(row_to_view(row)))
}

pub async fn create(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(service_id): Path<Uuid>,
    Json(body): Json<CreateScan>,
) -> ApiResult<(axum::http::StatusCode, Json<ScanView>)> {
    user.require_manager()?;
    let trigger = match body.trigger.as_str() {
        "initial" | "inicial" => "initial",
        "change" | "cambio" => "change",
        "manual" => "manual",
        _ => {
            return Err(ApiError::validation(
                json!({ "trigger": "trigger invalido" }),
            ))
        }
    };

    let mut tx = state.db.begin().await?;
    let service = sqlx::query(
        "SELECT host, ports, repo, criticality FROM services
         WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(service_id)
    .bind(user.tenant_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(ApiError::not_found)?;

    use sqlx::Row;
    let host: String = service.get("host");
    let _ports: Vec<i32> = service.get("ports");
    let repo: Option<String> = service.get("repo");
    let criticality: String = service.get("criticality");

    let verified: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT verified_at FROM services WHERE id = $1")
            .bind(service_id)
            .fetch_one(&mut *tx)
            .await?;
    if verified.is_none() {
        return Err(ApiError::new(
            axum::http::StatusCode::CONFLICT,
            "service_not_verified",
            "El servicio debe verificarse antes de escanear",
        ));
    }

    let max_tokens: i64 = sqlx::query_scalar(
        "SELECT CASE WHEN $2 = 'initial' THEN initial_scan_max ELSE change_scan_max END
         FROM tenant_settings WHERE tenant_id = $1",
    )
    .bind(user.tenant_id)
    .bind(trigger)
    .fetch_optional(&mut *tx)
    .await?
    .unwrap_or(1_000_000);

    let priority: i16 = match criticality.as_str() {
        "critical" => 1,
        "high" => 2,
        "medium" => 3,
        _ => 4,
    };

    let scan_id: Uuid = sqlx::query_scalar(
        "INSERT INTO scans (tenant_id, service_id, trigger, status, ref)
         VALUES ($1,$2,$3,'running',$4) RETURNING id",
    )
    .bind(user.tenant_id)
    .bind(service_id)
    .bind(trigger)
    .bind(&body.git_ref)
    .fetch_one(&mut *tx)
    .await?;

    let loaded = crate::service_context::load(&mut tx, service_id, user.tenant_id).await?;
    let (service_access, password_ref) = match loaded {
        Some((access, id)) => (Some(access), id),
        None => (None, None),
    };
    let job_context = service_access.map(|access| json!({ "service_access": access }));
    let secret_refs: Vec<Uuid> = password_ref.into_iter().collect();
    let job_id: Uuid = sqlx::query_scalar(
        "INSERT INTO jobs
         (tenant_id, kind, state, service_id, scan_id, criticality, priority, max_tokens,
          deadline_seconds, context, secret_refs)
         VALUES ($1,'scan','QUEUED',$2,$3,$4,$5,$6,3600,$7,$8)
         RETURNING id",
    )
    .bind(user.tenant_id)
    .bind(service_id)
    .bind(scan_id)
    .bind(&criticality)
    .bind(priority)
    .bind(max_tokens)
    .bind(&job_context)
    .bind(&secret_refs)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO job_events (job_id, to_state, actor, detail)
         VALUES ($1,'QUEUED','platform',$2)",
    )
    .bind(job_id)
    .bind(json!({ "scan_id": scan_id, "trigger": trigger }))
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok((
        axum::http::StatusCode::CREATED,
        Json(ScanView {
            id: scan_id,
            job_id: Some(job_id),
            service_id,
            host,
            repo,
            trigger: trigger.into(),
            status: "running".into(),
            ref_name: body.git_ref,
            tokens_used: 0,
            findings_count: 0,
            created_at: Utc::now(),
        }),
    ))
}

fn row_to_view(row: sqlx::postgres::PgRow) -> ScanView {
    use sqlx::Row;
    ScanView {
        id: row.get("id"),
        job_id: row.get("job_id"),
        service_id: row.get("service_id"),
        host: row.get("host"),
        repo: row.get("repo"),
        trigger: row.get("trigger"),
        status: row.get("status"),
        ref_name: row.get("ref"),
        tokens_used: row.get("tokens_used"),
        findings_count: row.get("findings_count"),
        created_at: row.get("created_at"),
    }
}

pub async fn by_service(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(service_id): Path<Uuid>,
) -> ApiResult<Json<Vec<ScanView>>> {
    let rows = sqlx::query(
        "SELECT s.id, j.id AS job_id, s.service_id, sv.host, sv.repo, s.trigger,
                CASE
                  WHEN j.id IS NULL THEN s.status
                  WHEN j.state = 'COMPLETED' THEN 'completed'
                  WHEN j.state IN ('FAILED','CANCELLED') THEN 'failed'
                  ELSE 'running'
                END AS status,
                s.ref, s.tokens_used, s.findings_count, s.created_at
         FROM scans s
         JOIN services sv ON sv.id = s.service_id
         LEFT JOIN LATERAL (
             SELECT id, state FROM jobs WHERE scan_id = s.id ORDER BY created_at DESC LIMIT 1
         ) j ON TRUE
         WHERE s.service_id = $1 AND s.tenant_id = $2
         ORDER BY s.created_at DESC",
    )
    .bind(service_id)
    .bind(user.tenant_id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows.into_iter().map(row_to_view).collect()))
}

pub async fn job(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<serde_json::Value>> {
    let row = sqlx::query(
        "SELECT j.id, j.kind, j.state, j.error_code, j.error_detail, j.max_tokens,
                j.deadline_seconds, j.created_at, j.updated_at, j.finished_at,
                s.host, s.ports, sc.id AS scan_id
         FROM jobs j
         JOIN services s ON s.id = j.service_id
         LEFT JOIN scans sc ON sc.id = j.scan_id
         WHERE j.id = $1 AND j.tenant_id = $2",
    )
    .bind(id)
    .bind(user.tenant_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(ApiError::not_found)?;
    use sqlx::Row;
    Ok(Json(json!({
        "id": row.get::<Uuid, _>("id"),
        "kind": row.get::<String, _>("kind"),
        "state": row.get::<String, _>("state"),
        "error_code": row.get::<Option<String>, _>("error_code"),
        "error": row.get::<Option<String>, _>("error_detail"),
        "max_tokens": row.get::<i64, _>("max_tokens"),
        "deadline_seconds": row.get::<i32, _>("deadline_seconds"),
        "host": row.get::<String, _>("host"),
        "ports": row.get::<Vec<i32>, _>("ports"),
        "scan_id": row.get::<Option<Uuid>, _>("scan_id"),
        "created_at": row.get::<DateTime<Utc>, _>("created_at"),
        "updated_at": row.get::<DateTime<Utc>, _>("updated_at"),
        "finished_at": row.get::<Option<DateTime<Utc>>, _>("finished_at"),
    })))
}
