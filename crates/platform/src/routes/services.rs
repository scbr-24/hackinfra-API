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

#[derive(Deserialize)]
pub struct UpdateService {
    #[serde(default, deserialize_with = "some_value")]
    pub repo: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "some_value")]
    pub repo_provider: Option<serde_json::Value>,
    #[serde(default)]
    pub branches: Option<Vec<String>>,
}

fn some_value<'de, D>(deserializer: D) -> Result<Option<serde_json::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Some(serde_json::Value::deserialize(deserializer)?))
}

pub async fn update(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateService>,
) -> ApiResult<Json<ServiceView>> {
    user.require_manager()?;
    let mut tx = state.db.begin().await?;
    let row = sqlx::query(
        "SELECT repo, repo_provider, branches FROM services
         WHERE id=$1 AND tenant_id=$2 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(id)
    .bind(user.tenant_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(ApiError::not_found)?;
    use sqlx::Row;
    let old_repo: Option<String> = row.get("repo");
    let old_provider: Option<String> = row.get("repo_provider");
    let old_branches: Vec<String> = row.get("branches");
    let (repo, provider) = match (&body.repo, &body.repo_provider) {
        (Some(serde_json::Value::Null), _) => (None, None),
        (Some(serde_json::Value::String(repo)), provider) => {
            let repo = repo.trim().to_string();
            let valid = repo
                .split_once('/')
                .map(|(owner, name)| {
                    !owner.is_empty()
                        && !name.is_empty()
                        && !owner.contains('/')
                        && !name.contains('/')
                        && repo.len() <= 200
                })
                .unwrap_or(false);
            if !valid {
                return Err(ApiError::validation(
                    json!({ "repo": "formato owner/repo" }),
                ));
            }
            let provider = match provider {
                Some(serde_json::Value::String(value)) => value.to_lowercase(),
                _ => old_provider.clone().unwrap_or_else(|| "github".into()),
            };
            if !matches!(provider.as_str(), "github" | "gitlab") {
                return Err(ApiError::validation(json!({ "repo_provider": "invalido" })));
            }
            (Some(repo), Some(provider))
        }
        (None, Some(serde_json::Value::Null)) => (old_repo, None),
        (None, Some(serde_json::Value::String(value))) => {
            let value = value.to_lowercase();
            if !matches!(value.as_str(), "github" | "gitlab") {
                return Err(ApiError::validation(json!({ "repo_provider": "invalido" })));
            }
            (old_repo, Some(value))
        }
        (None, None) => (old_repo, old_provider),
        _ => {
            return Err(ApiError::validation(json!({ "repo": "invalido" })));
        }
    };
    let branches = body.branches.unwrap_or(old_branches);
    if repo.is_some() && branches.is_empty() {
        return Err(ApiError::validation(
            json!({ "branches": "requerido con repo" }),
        ));
    }
    if branches.len() > 20 || branches.iter().any(|b| b.is_empty() || b.len() > 200) {
        return Err(ApiError::validation(json!({ "branches": "invalido" })));
    }
    sqlx::query("UPDATE services SET repo=$2, repo_provider=$3, branches=$4 WHERE id=$1")
        .bind(id)
        .bind(&repo)
        .bind(&provider)
        .bind(&branches)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO audit_log (tenant_id, user_id, action, resource_type, resource_id, detail)
         VALUES ($1,$2,'service.repo_updated','service',$3,$4)",
    )
    .bind(user.tenant_id)
    .bind(user.id)
    .bind(id.to_string())
    .bind(json!({ "repo": repo, "repo_provider": provider, "branches": branches }))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    get(State(state), user, Path(id)).await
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

#[derive(Deserialize)]
pub struct ServiceContextBody {
    #[serde(default)]
    pub login_url: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub password: Option<serde_json::Value>,
}

async fn service_host(state: &AppState, service_id: Uuid, tenant_id: Uuid) -> ApiResult<String> {
    sqlx::query_scalar(
        "SELECT host FROM services WHERE id=$1 AND tenant_id=$2 AND deleted_at IS NULL",
    )
    .bind(service_id)
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(ApiError::not_found)
}

pub async fn get_context(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<serde_json::Value>> {
    service_host(&state, id, user.tenant_id).await?;
    let row = sqlx::query(
        "SELECT sa.login_url, sa.username, sa.notes, sa.updated_at,
                EXISTS (SELECT 1 FROM service_secrets ss
                        WHERE ss.service_id=sa.service_id AND ss.field_key='password') AS has_password
         FROM service_access sa WHERE sa.service_id=$1 AND sa.tenant_id=$2",
    )
    .bind(id)
    .bind(user.tenant_id)
    .fetch_optional(&state.db)
    .await?;
    use sqlx::Row;
    Ok(Json(match row {
        Some(row) => json!({
            "login_url": row.get::<Option<String>, _>("login_url"),
            "username": row.get::<Option<String>, _>("username"),
            "notes": row.get::<Option<String>, _>("notes"),
            "has_password": row.get::<bool, _>("has_password"),
            "updated_at": row.get::<Option<DateTime<Utc>>, _>("updated_at"),
        }),
        None => json!({
            "login_url": null, "username": null, "notes": null,
            "has_password": false, "updated_at": null,
        }),
    }))
}

pub async fn put_context(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<Uuid>,
    Json(body): Json<ServiceContextBody>,
) -> ApiResult<Json<serde_json::Value>> {
    user.require_manager()?;
    let host = service_host(&state, id, user.tenant_id).await?;
    let mut tx = state.db.begin().await?;
    let existing = sqlx::query(
        "SELECT sa.login_url, sa.username, sa.notes,
                ss.id AS secret_id
         FROM service_access sa
         LEFT JOIN service_secrets ss
           ON ss.service_id=sa.service_id AND ss.field_key='password'
         WHERE sa.service_id=$1 AND sa.tenant_id=$2",
    )
    .bind(id)
    .bind(user.tenant_id)
    .fetch_optional(&mut *tx)
    .await?;
    use sqlx::Row;
    let (old_url, old_user, old_notes, old_secret) = existing
        .map(|row| {
            (
                row.get::<Option<String>, _>("login_url"),
                row.get::<Option<String>, _>("username"),
                row.get::<Option<String>, _>("notes"),
                row.get::<Option<Uuid>, _>("secret_id"),
            )
        })
        .unwrap_or((None, None, None, None));
    let login_url = body.login_url.or(old_url);
    let username = body.username.or(old_user);
    let notes = body.notes.or(old_notes);
    let mut invalid = serde_json::Map::new();
    if let Some(url) = login_url
        .as_deref()
        .filter(|value| !value.trim().is_empty())
    {
        match url::Url::parse(url) {
            Ok(parsed) if matches!(parsed.scheme(), "http" | "https") => {
                let target_host = parsed.host_str().unwrap_or("");
                let service_host = host.split(':').next().unwrap_or(&host);
                if !target_host.eq_ignore_ascii_case(service_host) {
                    invalid.insert(
                        "login_url".into(),
                        json!("debe pertenecer al host del servicio"),
                    );
                }
            }
            _ => {
                invalid.insert("login_url".into(), json!("debe ser http(s)"));
            }
        }
    }
    if let Some(notes) = notes.as_deref() {
        if notes.chars().count() > 2000 {
            invalid.insert("notes".into(), json!("maximo 2000 caracteres"));
        }
    }
    let has_password = match &body.password {
        None => old_secret.is_some(),
        Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::String(value)) => !value.is_empty(),
        Some(_) => {
            invalid.insert("password".into(), json!("debe ser string o null"));
            false
        }
    };
    if has_password && username.as_deref().unwrap_or("").trim().is_empty() {
        invalid.insert("username".into(), json!("requerido con password"));
    }
    if !invalid.is_empty() {
        return Err(ApiError::validation(serde_json::Value::Object(invalid)));
    }

    match &body.password {
        Some(serde_json::Value::Null) => {
            sqlx::query("DELETE FROM service_secrets WHERE service_id=$1 AND tenant_id=$2")
                .bind(id)
                .bind(user.tenant_id)
                .execute(&mut *tx)
                .await?;
        }
        Some(serde_json::Value::String(value)) if !value.is_empty() => {
            let (nonce, ciphertext) = crate::crypto::encrypt(&state.config.context_key, value)
                .map_err(|err| {
                    tracing::error!(error = %err, "encrypt service password");
                    ApiError::internal()
                })?;
            sqlx::query(
                "INSERT INTO service_secrets (tenant_id, service_id, field_key, nonce, ciphertext)
                 VALUES ($1,$2,'password',$3,$4)
                 ON CONFLICT (service_id, field_key) DO UPDATE
                 SET nonce=$3, ciphertext=$4, created_at=now()",
            )
            .bind(user.tenant_id)
            .bind(id)
            .bind(&nonce)
            .bind(&ciphertext)
            .execute(&mut *tx)
            .await?;
        }
        _ => {}
    }
    sqlx::query(
        "INSERT INTO service_access (service_id, tenant_id, login_url, username, notes,
                                     updated_by, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,now())
         ON CONFLICT (service_id) DO UPDATE
         SET login_url=$3, username=$4, notes=$5, updated_by=$6, updated_at=now()",
    )
    .bind(id)
    .bind(user.tenant_id)
    .bind(&login_url)
    .bind(&username)
    .bind(&notes)
    .bind(user.id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO audit_log (tenant_id, user_id, action, resource_type, resource_id, detail)
         VALUES ($1,$2,'service.context_updated','service',$3,$4)",
    )
    .bind(user.tenant_id)
    .bind(user.id)
    .bind(id.to_string())
    .bind(json!({
        "login_url": login_url,
        "username": username,
        "has_password": has_password,
        "notes_chars": notes.as_deref().map(|value| value.chars().count()).unwrap_or(0),
    }))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    get_context(State(state), user, Path(id)).await
}

pub async fn delete_context(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::http::StatusCode> {
    user.require_manager()?;
    service_host(&state, id, user.tenant_id).await?;
    let mut tx = state.db.begin().await?;
    sqlx::query("DELETE FROM service_secrets WHERE service_id=$1 AND tenant_id=$2")
        .bind(id)
        .bind(user.tenant_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM service_access WHERE service_id=$1 AND tenant_id=$2")
        .bind(id)
        .bind(user.tenant_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO audit_log (tenant_id, user_id, action, resource_type, resource_id, detail)
         VALUES ($1,$2,'service.context_deleted','service',$3,'{}')",
    )
    .bind(user.tenant_id)
    .bind(user.id)
    .bind(id.to_string())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}
