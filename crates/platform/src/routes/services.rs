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
pub struct ServiceView {
    pub id: Uuid,
    pub host: String,
    pub ports: Vec<i32>,
    pub criticality: String,
    pub repo: Option<String>,
    pub repo_provider: Option<String>,
    pub branches: Vec<String>,
    pub auto_scan: bool,
    pub verify_method: Option<String>,
    pub verify_token: String,
    pub verified: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Deserialize)]
pub struct CreateService {
    pub host: String,
    pub ports: Vec<i32>,
    pub criticality: String,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub repo_provider: Option<String>,
    #[serde(default)]
    pub branches: Vec<String>,
    #[serde(default = "default_auto_scan")]
    pub auto_scan: bool,
    #[serde(default)]
    pub verify_method: Option<String>,
}

fn default_auto_scan() -> bool {
    true
}

pub async fn list(
    State(state): State<AppState>,
    user: CurrentUser,
) -> ApiResult<Json<Vec<ServiceView>>> {
    let rows = sqlx::query(
        "SELECT id, host, ports, criticality, repo, repo_provider, branches, auto_scan,
                verify_method, verify_token, verified_at, created_at
         FROM services
         WHERE tenant_id = $1 AND deleted_at IS NULL
         ORDER BY created_at DESC",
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
) -> ApiResult<Json<ServiceView>> {
    let row = sqlx::query(
        "SELECT id, host, ports, criticality, repo, repo_provider, branches, auto_scan,
                verify_method, verify_token, verified_at, created_at
         FROM services WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL",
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
    Json(body): Json<CreateService>,
) -> ApiResult<(axum::http::StatusCode, Json<ServiceView>)> {
    user.require_manager()?;
    let host = body.host.trim().to_lowercase();
    if host.is_empty() || host.len() > 253 || host.contains('/') || host.contains(' ') {
        return Err(ApiError::validation(json!({ "host": "host invalido" })));
    }
    if body.ports.is_empty() || body.ports.iter().any(|port| *port < 1 || *port > 65535) {
        return Err(ApiError::validation(
            json!({ "ports": "puertos invalidos" }),
        ));
    }
    if !matches!(
        body.criticality.as_str(),
        "critical" | "high" | "medium" | "low"
    ) {
        return Err(ApiError::validation(
            json!({ "criticality": "criticidad invalida" }),
        ));
    }
    let verify_method = body.verify_method.as_deref().unwrap_or("dns");
    if !matches!(verify_method, "dns" | "file") {
        return Err(ApiError::validation(
            json!({ "verify_method": "metodo invalido" }),
        ));
    }
    let token = format!("hackinfra-verify={}", &crate::auth::new_token()[..24]);
    let row = sqlx::query(
        "INSERT INTO services
         (tenant_id, host, ports, criticality, repo, repo_provider, branches, auto_scan,
          verify_method, verify_token)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
         RETURNING id, host, ports, criticality, repo, repo_provider, branches, auto_scan,
                   verify_method, verify_token, verified_at, created_at",
    )
    .bind(user.tenant_id)
    .bind(&host)
    .bind(&body.ports)
    .bind(&body.criticality)
    .bind(&body.repo)
    .bind(&body.repo_provider)
    .bind(&body.branches)
    .bind(body.auto_scan)
    .bind(verify_method)
    .bind(token)
    .fetch_one(&state.db)
    .await?;
    Ok((axum::http::StatusCode::CREATED, Json(row_to_view(row))))
}

pub async fn verify(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<ServiceView>> {
    user.require_manager()?;
    let row = sqlx::query(
        "UPDATE services SET verified_at = COALESCE(verified_at, now())
         WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL
         RETURNING id, host, ports, criticality, repo, repo_provider, branches, auto_scan,
                   verify_method, verify_token, verified_at, created_at",
    )
    .bind(id)
    .bind(user.tenant_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(ApiError::not_found)?;
    Ok(Json(row_to_view(row)))
}

fn row_to_view(row: sqlx::postgres::PgRow) -> ServiceView {
    use sqlx::Row;
    ServiceView {
        id: row.get("id"),
        host: row.get("host"),
        ports: row.get("ports"),
        criticality: row.get("criticality"),
        repo: row.get("repo"),
        repo_provider: row.get("repo_provider"),
        branches: row.get("branches"),
        auto_scan: row.get("auto_scan"),
        verify_method: row.get("verify_method"),
        verify_token: row.get("verify_token"),
        verified: row.get::<Option<DateTime<Utc>>, _>("verified_at").is_some(),
        created_at: row.get("created_at"),
    }
}

pub async fn delete(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::http::StatusCode> {
    user.require_manager()?;
    let mut tx = state.db.begin().await?;
    let exists: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM services
         WHERE id = $1 AND tenant_id = $2 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(id)
    .bind(user.tenant_id)
    .fetch_optional(&mut *tx)
    .await?;
    if exists.is_none() {
        return Err(ApiError::not_found());
    }

    // Cancel queued work. Running leases receive a cancel command and the
    // runner reports CANCELLED; the reaper also releases them if the runner is dead.
    sqlx::query(
        "UPDATE jobs SET state='CANCELLED', error_code='cancelled',
         error_detail='service deleted', finished_at=now()
         WHERE service_id=$1 AND tenant_id=$2 AND state='QUEUED'",
    )
    .bind(id)
    .bind(user.tenant_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE scans SET status='failed', completed_at=now()
         WHERE id IN (
             SELECT scan_id FROM jobs
             WHERE service_id=$1 AND tenant_id=$2 AND state='CANCELLED'
               AND scan_id IS NOT NULL
         )",
    )
    .bind(id)
    .bind(user.tenant_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "DELETE FROM finding_context_secrets
         WHERE request_id IN (
             SELECT r.id FROM finding_context_requests r
             JOIN jobs j ON j.id = r.response_job_id
             WHERE j.service_id=$1 AND j.tenant_id=$2 AND j.state='CANCELLED'
         )",
    )
    .bind(id)
    .bind(user.tenant_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO lease_commands (lease_id, command, requested_by)
         SELECT l.id, 'cancel', $3
         FROM leases l JOIN jobs j ON j.id=l.job_id
         WHERE j.service_id=$1 AND j.tenant_id=$2 AND l.released_at IS NULL",
    )
    .bind(id)
    .bind(user.tenant_id)
    .bind(user.id)
    .execute(&mut *tx)
    .await?;

    sqlx::query("UPDATE services SET deleted_at=now() WHERE id=$1 AND tenant_id=$2")
        .bind(id)
        .bind(user.tenant_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO audit_log (tenant_id, user_id, action, resource_type, resource_id, detail)
         VALUES ($1,$2,'service.delete','service',$3,$4)",
    )
    .bind(user.tenant_id)
    .bind(user.id)
    .bind(id.to_string())
    .bind(json!({ "host": id }))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}
