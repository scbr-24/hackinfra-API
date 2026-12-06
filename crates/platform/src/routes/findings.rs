use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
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
pub struct FindingView {
    pub id: Uuid,
    pub seq: i64,
    pub service_id: Uuid,
    pub host: String,
    pub port: i32,
    pub software: Option<String>,
    pub title: String,
    pub description: Option<String>,
    pub severity: String,
    pub status: String,
    pub stage: Option<String>,
    pub impact: Option<String>,
    pub validation: Option<String>,
    pub cve: Option<String>,
    pub cwe: Option<String>,
    pub context_request: Option<serde_json::Value>,
    pub investigation: Option<serde_json::Value>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Deserialize)]
pub struct DecisionBody {
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub pr_url: Option<String>,
}

pub async fn list(
    State(state): State<AppState>,
    user: CurrentUser,
) -> ApiResult<Json<Vec<FindingView>>> {
    let rows = sqlx::query(
        "SELECT f.id, f.seq, f.service_id, f.host, f.port, f.software, f.title,
                f.description, f.severity, f.status, f.stage, f.impact, f.validation,
                NULL::text AS cve, f.corpus_id AS cwe, f.created_at, f.updated_at,
                (SELECT jsonb_build_object(
                            'state', lower(j.state),
                            'outcome', CASE WHEN j.state='COMPLETED' AND EXISTS (
                                            SELECT 1 FROM patches p WHERE p.job_id=j.id)
                                          THEN 'patch_ready'
                                          WHEN j.state='COMPLETED' THEN 'no_patch'
                                          ELSE NULL END,
                            'job_id', j.id,
                            'finished_at', j.finished_at)
                 FROM jobs j
                 WHERE j.finding_id=f.id AND j.kind='investigation'
                 ORDER BY j.created_at DESC LIMIT 1) AS investigation,
                (SELECT jsonb_build_object(
                            'id', r.id,
                            'message', r.message,
                            'fields', r.fields,
                            'created_at', r.created_at)
                 FROM finding_context_requests r
                 WHERE r.finding_id = f.id AND r.status = 'pending'
                 ORDER BY r.created_at DESC LIMIT 1) AS context_request
         FROM findings f
         WHERE f.tenant_id = $1
           AND EXISTS (SELECT 1 FROM services s
                       WHERE s.id = f.service_id AND s.deleted_at IS NULL)
         ORDER BY f.created_at DESC",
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
) -> ApiResult<Json<serde_json::Value>> {
    let row = sqlx::query(
        "SELECT f.id, f.seq, f.service_id, f.host, f.port, f.software, f.title,
                f.description, f.severity, f.status, f.stage, f.impact, f.validation,
                NULL::text AS cve, f.corpus_id AS cwe, f.created_at, f.updated_at,
                (SELECT jsonb_build_object(
                            'state', lower(j.state),
                            'outcome', CASE WHEN j.state='COMPLETED' AND EXISTS (
                                            SELECT 1 FROM patches p WHERE p.job_id=j.id)
                                          THEN 'patch_ready'
                                          WHEN j.state='COMPLETED' THEN 'no_patch'
                                          ELSE NULL END,
                            'job_id', j.id,
                            'finished_at', j.finished_at)
                 FROM jobs j
                 WHERE j.finding_id=f.id AND j.kind='investigation'
                 ORDER BY j.created_at DESC LIMIT 1) AS investigation,
                (SELECT jsonb_build_object(
                            'id', r.id,
                            'message', r.message,
                            'fields', r.fields,
                            'created_at', r.created_at)
                 FROM finding_context_requests r
                 WHERE r.finding_id = f.id AND r.status = 'pending'
                 ORDER BY r.created_at DESC LIMIT 1) AS context_request
         FROM findings f
         WHERE f.id = $1 AND f.tenant_id = $2
           AND EXISTS (SELECT 1 FROM services s
                       WHERE s.id = f.service_id AND s.deleted_at IS NULL)",
    )
    .bind(id)
    .bind(user.tenant_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(ApiError::not_found)?;
    let view = row_to_view(row);

    let patch = sqlx::query(
        "SELECT file_path, diff, fix_note, validated, validation_detail
         FROM patches WHERE finding_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?;
    let patch_json = patch.map(|row| {
        use sqlx::Row;
        json!({
            "file_path": row.get::<Option<String>, _>("file_path"),
            "diff": row.get::<String, _>("diff"),
            "fix_note": row.get::<Option<String>, _>("fix_note"),
            "validated": row.get::<bool, _>("validated"),
            "validation_detail": row.get::<Option<String>, _>("validation_detail"),
        })
    });

    let decision = sqlx::query(
        "SELECT action, reason, pr_url, created_at FROM decisions
         WHERE finding_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?;
    let decision_json = decision.map(|row| {
        use sqlx::Row;
        json!({
            "action": row.get::<String, _>("action"),
            "reason": row.get::<Option<String>, _>("reason"),
            "pr_url": row.get::<Option<String>, _>("pr_url"),
            "created_at": row.get::<DateTime<Utc>, _>("created_at"),
        })
    });

    let investigation = sqlx::query(
        "SELECT id, state, error_code, error_detail, created_at, updated_at, finished_at
         FROM jobs
         WHERE finding_id=$1 AND kind='investigation'
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?;
    let investigation_json = investigation.and_then(|row| {
        use sqlx::Row;
        let state: String = row.get("state");
        // Una investigacion terminal no debe ocultar el boton de reinicio ni
        // competir con el job recien encolado en la sesion actual.
        if view.status == "investigating"
            && matches!(state.as_str(), "COMPLETED" | "FAILED" | "CANCELLED")
        {
            return None;
        }
        Some(json!({
            "job_id": row.get::<Uuid, _>("id"),
            "state": state,
            "error_code": row.get::<Option<String>, _>("error_code"),
            "error": row.get::<Option<String>, _>("error_detail"),
            "created_at": row.get::<DateTime<Utc>, _>("created_at"),
            "updated_at": row.get::<DateTime<Utc>, _>("updated_at"),
            "finished_at": row.get::<Option<DateTime<Utc>>, _>("finished_at"),
        }))
    });

    Ok(Json(json!({
        "finding": view,
        "patch": patch_json,
        "decision": decision_json,
        "investigation": investigation_json,
    })))
}

pub async fn investigate(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    user.require_manager()?;
    let mut tx = state.db.begin().await?;
    let row = sqlx::query(
        "SELECT f.service_id, s.criticality, f.status, s.verified_at, s.deleted_at
         FROM findings f
         JOIN services s ON s.id = f.service_id
         WHERE f.id = $1 AND f.tenant_id = $2 FOR UPDATE OF f",
    )
    .bind(id)
    .bind(user.tenant_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(ApiError::not_found)?;
    use sqlx::Row;
    let service_id: Uuid = row.get("service_id");
    let criticality: String = row.get("criticality");
    let status: String = row.get("status");
    let verified: Option<DateTime<Utc>> = row.get("verified_at");
    let deleted: Option<DateTime<Utc>> = row.get("deleted_at");
    if deleted.is_some() || verified.is_none() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "service_not_verified",
            "El servicio del finding no esta activo o verificado",
        ));
    }
    if status != "investigating" {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "invalid_finding_status",
            "El finding no esta abierto para investigacion",
        ));
    }
    let budget: i64 = sqlx::query_scalar(&format!(
        "SELECT budget_{} FROM tenant_settings WHERE tenant_id = $1",
        criticality
    ))
    .bind(user.tenant_id)
    .fetch_optional(&mut *tx)
    .await?
    .unwrap_or(25_000);
    let priority: i16 = match criticality.as_str() {
        "critical" => 1,
        "high" => 2,
        "medium" => 3,
        _ => 4,
    };
    let loaded = crate::service_context::load(&mut tx, service_id, user.tenant_id).await?;
    let (service_access, password_ref) = match loaded {
        Some((access, id)) => (Some(access), id),
        None => (None, None),
    };
    let job_context = service_access.map(|access| json!({ "service_access": access }));
    let secret_refs: Vec<Uuid> = password_ref.into_iter().collect();
    let job_id: Uuid = sqlx::query_scalar(
        "INSERT INTO jobs
         (tenant_id, kind, state, service_id, finding_id, criticality, priority, max_tokens,
          deadline_seconds, context, secret_refs)
         VALUES ($1,'investigation','QUEUED',$2,$3,$4,$5,$6,7200,$7,$8)
         RETURNING id",
    )
    .bind(user.tenant_id)
    .bind(service_id)
    .bind(id)
    .bind(&criticality)
    .bind(priority)
    .bind(budget)
    .bind(&job_context)
    .bind(&secret_refs)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO job_events (job_id, to_state, actor, detail)
         VALUES ($1,'QUEUED','platform',$2)",
    )
    .bind(job_id)
    .bind(json!({ "finding_id": id }))
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE findings SET status = 'investigating', stage = 'exploiting' WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({ "job_id": job_id, "status": "QUEUED" })),
    ))
}

pub async fn approve(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<Uuid>,
    Json(body): Json<DecisionBody>,
) -> ApiResult<Json<serde_json::Value>> {
    decide(state, user, id, "approve", body).await
}

pub async fn reject(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<Uuid>,
    Json(body): Json<DecisionBody>,
) -> ApiResult<Json<serde_json::Value>> {
    decide(state, user, id, "reject", body).await
}

async fn decide(
    state: AppState,
    user: CurrentUser,
    id: Uuid,
    action: &'static str,
    body: DecisionBody,
) -> ApiResult<Json<serde_json::Value>> {
    user.require_approver()?;
    if action == "reject" && body.reason.as_deref().unwrap_or("").trim().is_empty() {
        return Err(ApiError::validation(json!({ "reason": "requerido" })));
    }
    let mut tx = state.db.begin().await?;
    let row = sqlx::query(
        "SELECT f.status, f.seq, f.title, f.severity, f.impact, f.validation,
                f.corpus_id, s.repo, s.repo_provider, s.branches
         FROM findings f JOIN services s ON s.id=f.service_id
         WHERE f.id=$1 AND f.tenant_id=$2 FOR UPDATE OF f",
    )
    .bind(id)
    .bind(user.tenant_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(ApiError::not_found)?;
    use sqlx::Row;
    let status: String = row.get("status");
    if status != "pending_approval" {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "invalid_finding_status",
            "El finding no esta pendiente de aprobacion",
        ));
    }
    let patch_row = sqlx::query(
        "SELECT id, diff, fix_note, validation_detail FROM patches
         WHERE finding_id=$1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    let patch_id: Option<Uuid> = patch_row.as_ref().map(|row| row.get("id"));
    let mut pr_url = body.pr_url.clone();
    let mut pr_mode = "manual";
    let tenant_github_token = if action == "approve" {
        crate::integrations::token_for(&state, user.tenant_id)
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "read tenant github token");
                ApiError::internal()
            })?
    } else {
        None
    };
    if let Some(github_token) = tenant_github_token {
        let provider: Option<String> = row.get("repo_provider");
        if provider.as_deref() == Some("github") {
            if let Some(repo) = row.get::<Option<String>, _>("repo") {
                let patch = patch_row
                    .as_ref()
                    .map(|row| row.get::<String, _>("diff"))
                    .ok_or_else(|| {
                        ApiError::new(
                            StatusCode::CONFLICT,
                            "patch_missing",
                            "No hay patch.diff para crear el PR",
                        )
                    })?;
                let branches: Vec<String> = row.get("branches");
                let fix_note: Option<String> =
                    patch_row.as_ref().and_then(|row| row.get("fix_note"));
                let validation_detail: Option<String> = patch_row
                    .as_ref()
                    .and_then(|row| row.get("validation_detail"));
                let seq: i64 = row.get("seq");
                let title: String = row.get("title");
                let severity: String = row.get("severity");
                let cwe: Option<String> = row.get("corpus_id");
                let impact: Option<String> = row.get("impact");
                let request = crate::github::PrRequest {
                    repo: &repo,
                    base_branch: branches.first().map(String::as_str),
                    seq,
                    title: &title,
                    severity: &severity,
                    cwe: cwe.as_deref(),
                    cve: None,
                    impact: impact.as_deref(),
                    fix_note: fix_note.as_deref(),
                    validation: validation_detail.as_deref(),
                    patch: &patch,
                };
                match crate::github::create_pull_request(&state.config, &github_token, request)
                    .await
                {
                    Ok(url) => {
                        pr_url = Some(url);
                        pr_mode = "auto";
                    }
                    Err(crate::github::PrError::PatchApply(detail)) => {
                        return Err(ApiError::new(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "patch_does_not_apply",
                            format!("El patch no aplica limpio: {detail}"),
                        ))
                    }
                    Err(err) => {
                        return Err(ApiError::new(
                            StatusCode::BAD_GATEWAY,
                            "pr_creation_failed",
                            format!("No se pudo crear el PR: {err}"),
                        ))
                    }
                }
            }
        }
    }
    sqlx::query(
        "INSERT INTO decisions (tenant_id, finding_id, patch_id, user_id, action, reason, pr_url)
         VALUES ($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(user.tenant_id)
    .bind(id)
    .bind(patch_id)
    .bind(user.id)
    .bind(action)
    .bind(&body.reason)
    .bind(&pr_url)
    .execute(&mut *tx)
    .await?;
    let new_status = if action == "approve" {
        "approved"
    } else {
        "rejected"
    };
    sqlx::query("UPDATE findings SET status = $2 WHERE id = $1")
        .bind(id)
        .bind(new_status)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO audit_log (tenant_id, user_id, action, resource_type, resource_id, detail)
         VALUES ($1,$2,$3,'finding',$4,$5)",
    )
    .bind(user.tenant_id)
    .bind(user.id)
    .bind(format!("finding.{action}"))
    .bind(id.to_string())
    .bind(json!({ "reason": body.reason, "pr_url": pr_url }))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(json!({
        "status": new_status,
        "pr_mode": pr_mode,
        "pr_url": pr_url,
        "message": if action == "approve" {
            if pr_mode == "auto" {
                "Aprobado. Pull request creado."
            } else {
                "Aprobado. Abre el PR manualmente con el diff."
            }
        } else {
            "Rechazado."
        }
    })))
}

#[derive(Deserialize)]
pub struct ContextBody {
    pub request_id: Uuid,
    #[serde(default)]
    pub values: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub note: Option<String>,
}

pub async fn submit_context(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<Uuid>,
    Json(body): Json<ContextBody>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    user.require_manager()?;
    let mut tx = state.db.begin().await?;
    let row = sqlx::query(
        "SELECT f.service_id, s.criticality, f.status, s.verified_at, s.deleted_at
         FROM findings f
         JOIN services s ON s.id = f.service_id
         WHERE f.id = $1 AND f.tenant_id = $2 FOR UPDATE OF f",
    )
    .bind(id)
    .bind(user.tenant_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(ApiError::not_found)?;
    use sqlx::Row;
    let service_id: Uuid = row.get("service_id");
    let criticality: String = row.get("criticality");
    let status: String = row.get("status");
    let verified: Option<DateTime<Utc>> = row.get("verified_at");
    let deleted: Option<DateTime<Utc>> = row.get("deleted_at");
    if deleted.is_some() || verified.is_none() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "service_not_verified",
            "El servicio del finding no esta activo o verificado",
        ));
    }
    if status != "investigating" {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "invalid_finding_status",
            "El finding no esta abierto para investigacion",
        ));
    }

    let request = sqlx::query(
        "SELECT id, message, fields, status FROM finding_context_requests
         WHERE id = $1 AND finding_id = $2 AND tenant_id = $3 FOR UPDATE",
    )
    .bind(body.request_id)
    .bind(id)
    .bind(user.tenant_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(request) = request else {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "context_request_stale",
            "La solicitud de contexto ya fue respondida o reemplazada",
        ));
    };
    if request.get::<String, _>("status") != "pending" {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "context_request_stale",
            "La solicitud de contexto ya fue respondida o reemplazada",
        ));
    }

    let fields: Vec<serde_json::Value> = request
        .get::<serde_json::Value, _>("fields")
        .as_array()
        .cloned()
        .unwrap_or_default();
    let note = body.note.as_deref().unwrap_or("").trim().to_string();
    let mut invalid = serde_json::Map::new();
    if fields.is_empty() {
        if note.is_empty() && body.values.is_empty() {
            invalid.insert("note".into(), json!("required"));
        }
    }
    let mut text_values = serde_json::Map::new();
    let mut secrets: Vec<(String, String)> = Vec::new();
    for field in &fields {
        let Some(key) = field.get("key").and_then(|v| v.as_str()) else {
            continue;
        };
        let required = field
            .get("required")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let value = body.values.get(key).map(|v| v.trim()).unwrap_or("");
        if required && value.is_empty() {
            invalid.insert(key.to_string(), json!("required"));
            continue;
        }
        if value.is_empty() {
            continue;
        }
        let secret = field.get("kind").and_then(|v| v.as_str()) == Some("secret");
        if secret {
            if !valid_field_key(key) {
                invalid.insert(key.to_string(), json!("invalid"));
                continue;
            }
            secrets.push((key.to_string(), value.to_string()));
        } else {
            text_values.insert(key.to_string(), json!(value));
        }
    }
    if !invalid.is_empty() {
        return Err(ApiError::validation(serde_json::Value::Object(invalid)));
    }

    sqlx::query("DELETE FROM finding_context_secrets WHERE request_id = $1")
        .bind(body.request_id)
        .execute(&mut *tx)
        .await?;
    let mut secret_refs = Vec::new();
    for (key, value) in &secrets {
        let (nonce, ciphertext) = crate::crypto::encrypt(&state.config.context_key, value)
            .map_err(|err| {
                tracing::error!(error = %err, "encrypt context secret");
                ApiError::internal()
            })?;
        let secret_id: Uuid = sqlx::query_scalar(
            "INSERT INTO finding_context_secrets
             (tenant_id, request_id, finding_id, field_key, nonce, ciphertext)
             VALUES ($1,$2,$3,$4,$5,$6) RETURNING id",
        )
        .bind(user.tenant_id)
        .bind(body.request_id)
        .bind(id)
        .bind(key)
        .bind(&nonce)
        .bind(&ciphertext)
        .fetch_one(&mut *tx)
        .await?;
        secret_refs.push((key.clone(), secret_id));
    }

    let budget: i64 = sqlx::query_scalar(&format!(
        "SELECT budget_{} FROM tenant_settings WHERE tenant_id = $1",
        criticality
    ))
    .bind(user.tenant_id)
    .fetch_optional(&mut *tx)
    .await?
    .unwrap_or(25_000);
    let priority: i16 = match criticality.as_str() {
        "critical" => 1,
        "high" => 2,
        "medium" => 3,
        _ => 4,
    };
    let text_values = serde_json::Value::Object(text_values);
    let secret_map: serde_json::Map<String, serde_json::Value> = secret_refs
        .iter()
        .map(|(key, id)| (key.clone(), json!(id.to_string())))
        .collect();
    let loaded = crate::service_context::load(&mut tx, service_id, user.tenant_id).await?;
    let (service_access, service_password) = match loaded {
        Some((access, id)) => (Some(access), id),
        None => (None, None),
    };
    let context = json!({
        "request_id": body.request_id,
        "message": request.get::<String, _>("message"),
        "values": text_values.clone(),
        "note": if note.is_empty() { None } else { Some(note.clone()) },
        "secret_refs": secret_map,
        "service_access": service_access,
    });
    let job_id: Uuid = sqlx::query_scalar(
        "INSERT INTO jobs
         (tenant_id, kind, state, service_id, finding_id, criticality, priority, max_tokens,
          deadline_seconds, context, secret_refs)
         VALUES ($1,'investigation','QUEUED',$2,$3,$4,$5,$6,7200,$7,$8)
         RETURNING id",
    )
    .bind(user.tenant_id)
    .bind(service_id)
    .bind(id)
    .bind(&criticality)
    .bind(priority)
    .bind(budget)
    .bind(&context)
    .bind(
        secret_refs
            .iter()
            .map(|(_, id)| *id)
            .chain(service_password)
            .collect::<Vec<_>>(),
    )
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO job_events (job_id, to_state, actor, detail)
         VALUES ($1,'QUEUED','platform',$2)",
    )
    .bind(job_id)
    .bind(json!({ "finding_id": id, "context_request_id": body.request_id }))
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE finding_context_requests SET status='answered', values=$2, note=$3,
                answered_by=$4, answered_at=now(), response_job_id=$5, secret_fields=$6
         WHERE id=$1",
    )
    .bind(body.request_id)
    .bind(&text_values)
    .bind(if note.is_empty() {
        None
    } else {
        Some(note.clone())
    })
    .bind(user.id)
    .bind(job_id)
    .bind(
        secrets
            .iter()
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>(),
    )
    .execute(&mut *tx)
    .await?;
    let key_names: Vec<&String> = secrets.iter().map(|(key, _)| key).collect();
    sqlx::query(
        "INSERT INTO audit_log (tenant_id, user_id, action, resource_type, resource_id, detail)
         VALUES ($1,$2,'finding.context_responded','finding',$3,$4)",
    )
    .bind(user.tenant_id)
    .bind(user.id)
    .bind(id.to_string())
    .bind(json!({ "request_id": body.request_id, "secret_fields": key_names }))
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE findings SET stage='exploiting' WHERE id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({ "job_id": job_id, "status": "QUEUED" })),
    ))
}

pub async fn context_history(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<serde_json::Value>> {
    let rows = sqlx::query(
        "SELECT r.id, r.message, r.fields, r.status, r.values, r.note,
                r.created_at, r.answered_at, r.response_job_id, r.secret_fields
         FROM finding_context_requests r
         JOIN findings f ON f.id = r.finding_id
         WHERE f.id = $1 AND f.tenant_id = $2 ORDER BY r.created_at DESC",
    )
    .bind(id)
    .bind(user.tenant_id)
    .fetch_all(&state.db)
    .await?;
    use sqlx::Row;
    Ok(Json(json!(rows
        .into_iter()
        .map(|row| {
            let secret_fields: Vec<String> = row.get("secret_fields");
            let secrets: serde_json::Map<String, serde_json::Value> = secret_fields
                .iter()
                .map(|key| (key.clone(), serde_json::Value::Null))
                .collect();
            json!({
                "id": row.get::<Uuid, _>("id"),
                "message": row.get::<String, _>("message"),
                "fields": row.get::<serde_json::Value, _>("fields"),
                "status": row.get::<String, _>("status"),
                "values": row.get::<serde_json::Value, _>("values"),
                "secrets": secrets,
                "note": row.get::<Option<String>, _>("note"),
                "created_at": row.get::<DateTime<Utc>, _>("created_at"),
                "answered_at": row.get::<Option<DateTime<Utc>>, _>("answered_at"),
                "response_job_id": row.get::<Option<Uuid>, _>("response_job_id"),
            })
        })
        .collect::<Vec<_>>())))
}

fn valid_field_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

pub async fn artifacts(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Vec<serde_json::Value>>> {
    let rows = sqlx::query(
        "SELECT a.id, a.name, a.kind, a.bytes, a.sha256
         FROM artifacts a JOIN findings f ON f.id = a.finding_id
         WHERE f.id = $1 AND f.tenant_id = $2 ORDER BY a.created_at DESC",
    )
    .bind(id)
    .bind(user.tenant_id)
    .fetch_all(&state.db)
    .await?;
    use sqlx::Row;
    Ok(Json(
        rows.into_iter()
            .map(|row| {
                let artifact_id: Uuid = row.get("id");
                json!({
                    "id": artifact_id,
                    "name": row.get::<String, _>("name"),
                    "kind": row.get::<String, _>("kind"),
                    "bytes": row.get::<i64, _>("bytes"),
                    "sha256": row.get::<String, _>("sha256"),
                    "url": format!("/api/v1/artifacts/{artifact_id}"),
                })
            })
            .collect(),
    ))
}

pub async fn download(
    State(state): State<AppState>,
    user: CurrentUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Response> {
    let row = sqlx::query(
        "SELECT a.bucket_key, a.sha256 FROM artifacts a
         JOIN findings f ON f.id = a.finding_id
         WHERE a.id = $1 AND f.tenant_id = $2",
    )
    .bind(id)
    .bind(user.tenant_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(ApiError::not_found)?;
    use sqlx::Row;
    let key: String = row.get("bucket_key");
    let sha: String = row.get("sha256");
    let path = state.config.evidence_root.join(key.trim_start_matches('/'));
    let bytes = tokio::fs::read(&path)
        .await
        .map_err(|_| ApiError::not_found())?;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(value) = HeaderValue::from_str(&sha) {
        headers.insert("x-evidence-sha256", value);
    }
    Ok((StatusCode::OK, headers, bytes).into_response())
}

fn row_to_view(row: sqlx::postgres::PgRow) -> FindingView {
    use sqlx::Row;
    FindingView {
        id: row.get("id"),
        seq: row.get("seq"),
        service_id: row.get("service_id"),
        host: row.get("host"),
        port: row.get("port"),
        software: row.get("software"),
        title: row.get("title"),
        description: row.get("description"),
        severity: row.get("severity"),
        status: row.get("status"),
        stage: row.get("stage"),
        impact: row.get("impact"),
        validation: row.get("validation"),
        cve: row.get("cve"),
        cwe: row.get("cwe"),
        context_request: row.get("context_request"),
        investigation: row.get("investigation"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}
