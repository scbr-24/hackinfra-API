use axum::{
    body::Bytes,
    extract::DefaultBodyLimit,
    routing::{get, post, put},
    Json, Router,
};
use serde_json::{json, Value};

use crate::AppState;

pub mod auth;
pub mod findings;
pub mod integrations;
pub mod internal;
pub mod scans;
pub mod services;
pub mod settings;

pub fn router(state: AppState) -> Router {
    let api_v1 = Router::new()
        .route("/auth/login", post(auth::login))
        .route("/auth/logout", post(auth::logout))
        .route("/me", get(auth::me))
        .route("/org", get(auth::org))
        .route(
            "/integrations/github",
            get(integrations::get_github)
                .put(integrations::put_github)
                .delete(integrations::delete_github),
        )
        .route(
            "/settings/notifications",
            get(settings::get_notifications).put(settings::put_notifications),
        )
        .route("/services", get(services::list).post(services::create))
        .route(
            "/services/{id}",
            get(services::get)
                .patch(services::update)
                .delete(services::delete),
        )
        .route("/services/{id}/verify", post(services::verify))
        .route(
            "/services/{id}/context",
            get(services::get_context)
                .put(services::put_context)
                .delete(services::delete_context),
        )
        .route(
            "/services/{id}/scans",
            get(scans::by_service).post(scans::create),
        )
        .route("/scans", get(scans::list))
        .route("/scans/{id}", get(scans::get))
        .route("/jobs/{id}", get(scans::job))
        .route("/findings", get(findings::list))
        .route("/findings/{id}", get(findings::get))
        .route("/findings/{id}/investigations", post(findings::investigate))
        .route("/findings/{id}/approve", post(findings::approve))
        .route("/findings/{id}/reject", post(findings::reject))
        .route(
            "/findings/{id}/context",
            get(findings::context_history).post(findings::submit_context),
        )
        .route("/findings/{id}/artifacts", get(findings::artifacts))
        .route("/artifacts/{id}", get(findings::download))
        .route("/microvms", get(microvms))
        .route("/microvms/{id}", get(microvm))
        .route("/microvms/{id}/pause", post(pause))
        .route("/microvms/{id}/resume", post(resume))
        .route("/microvms/{id}/stop", post(stop))
        .route("/providers", get(providers))
        .route("/capabilities", get(capabilities));

    let internal_v1 = Router::new()
        .route("/register", post(internal::register))
        .route("/runners/register", post(internal::register))
        .route("/heartbeat", post(internal::heartbeat))
        .route("/runners/heartbeat", post(internal::heartbeat))
        .route("/leases", post(internal::lease))
        .route("/leases/{lease_id}/state", post(internal::state))
        .route("/leases/{lease_id}/artifacts", post(internal::artifacts))
        .route("/leases/{lease_id}/complete", post(internal::complete))
        .route("/leases/{lease_id}/fail", post(internal::fail))
        .route(
            "/leases/{lease_id}/context-request",
            post(internal::context_request),
        )
        .route(
            "/leases/{lease_id}/secrets/resolve",
            post(internal::resolve_secret),
        )
        .route("/leases/{lease_id}/repo", get(internal::repo))
        .route("/uploads/{*key}", put(internal::upload));

    Router::new()
        .route("/healthz", get(healthz))
        .route("/health", get(healthz))
        .nest("/api/v1", api_v1)
        .nest("/internal/v1", internal_v1)
        .layer(DefaultBodyLimit::max(96 * 1024 * 1024))
        .with_state(state)
}

async fn healthz() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

async fn microvms(
    axum::extract::State(state): axum::extract::State<AppState>,
    user: crate::auth::CurrentUser,
) -> crate::error::ApiResult<Json<Value>> {
    use sqlx::Row;
    let rows = sqlx::query(
        "SELECT id, job_id, runner_id, stage, inference_provider, tokens_used, tokens_budget,
                allowed_egress, egress_blocked, started_at, ended_at
         FROM microvms WHERE tenant_id = $1 AND ended_at IS NULL ORDER BY started_at DESC",
    )
    .bind(user.tenant_id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(json!(rows.into_iter().map(|row| json!({
        "id": row.get::<String, _>("id"),
        "job_id": row.get::<uuid::Uuid, _>("job_id"),
        "runner_id": row.get::<uuid::Uuid, _>("runner_id"),
        "state": if row.get::<Option<chrono::DateTime<chrono::Utc>>, _>("ended_at").is_some() { "DESTROYED" } else { "RUNNING" },
        "stage": row.get::<Option<String>, _>("stage"),
        "inference_provider": row.get::<Option<String>, _>("inference_provider"),
        "tokens_used": row.get::<i64, _>("tokens_used"),
        "tokens_budget": row.get::<i64, _>("tokens_budget"),
        "allowed_egress": row.get::<Vec<String>, _>("allowed_egress"),
        "blocked_egress": row.get::<i32, _>("egress_blocked"),
        "started_at": row.get::<chrono::DateTime<chrono::Utc>, _>("started_at"),
        "ended_at": row.get::<Option<chrono::DateTime<chrono::Utc>>, _>("ended_at"),
    })).collect::<Vec<_>>())))
}

async fn microvm(
    axum::extract::State(state): axum::extract::State<AppState>,
    user: crate::auth::CurrentUser,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> crate::error::ApiResult<Json<Value>> {
    use sqlx::Row;
    let row = sqlx::query(
        "SELECT id, job_id, runner_id, stage, inference_provider, tokens_used, tokens_budget,
                allowed_egress, egress_blocked, sandbox, started_at, ended_at
         FROM microvms WHERE id = $1 AND tenant_id = $2",
    )
    .bind(id)
    .bind(user.tenant_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(crate::error::ApiError::not_found)?;
    Ok(Json(json!({
        "id": row.get::<String, _>("id"),
        "job_id": row.get::<uuid::Uuid, _>("job_id"),
        "state": if row.get::<Option<chrono::DateTime<chrono::Utc>>, _>("ended_at").is_some() { "DESTROYED" } else { "RUNNING" },
        "stage": row.get::<Option<String>, _>("stage"),
        "inference_provider": row.get::<Option<String>, _>("inference_provider"),
        "tokens_used": row.get::<i64, _>("tokens_used"),
        "tokens_budget": row.get::<i64, _>("tokens_budget"),
        "allowed_egress": row.get::<Vec<String>, _>("allowed_egress"),
        "blocked_egress": row.get::<i32, _>("egress_blocked"),
        "sandbox": row.get::<Option<serde_json::Value>, _>("sandbox"),
        "started_at": row.get::<chrono::DateTime<chrono::Utc>, _>("started_at"),
        "ended_at": row.get::<Option<chrono::DateTime<chrono::Utc>>, _>("ended_at"),
    })))
}

async fn pause(
    axum::extract::State(state): axum::extract::State<AppState>,
    user: crate::auth::CurrentUser,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> crate::error::ApiResult<axum::http::StatusCode> {
    command(&state, &user, &id, "pause").await
}

async fn resume(
    axum::extract::State(state): axum::extract::State<AppState>,
    user: crate::auth::CurrentUser,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> crate::error::ApiResult<axum::http::StatusCode> {
    command(&state, &user, &id, "resume").await
}

async fn stop(
    axum::extract::State(state): axum::extract::State<AppState>,
    user: crate::auth::CurrentUser,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> crate::error::ApiResult<axum::http::StatusCode> {
    command(&state, &user, &id, "cancel").await
}

async fn command(
    state: &AppState,
    user: &crate::auth::CurrentUser,
    microvm_id: &str,
    command: &str,
) -> crate::error::ApiResult<axum::http::StatusCode> {
    user.require_manager()?;
    let mut tx = state.db.begin().await?;
    let lease_id: Option<uuid::Uuid> = sqlx::query_scalar(
        "SELECT m.lease_id FROM microvms m JOIN leases l ON l.id=m.lease_id
         WHERE m.id=$1 AND m.tenant_id=$2 AND m.ended_at IS NULL AND l.released_at IS NULL",
    )
    .bind(microvm_id)
    .bind(user.tenant_id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(lease_id) = lease_id {
        sqlx::query(
            "INSERT INTO lease_commands (lease_id, command, requested_by) VALUES ($1,$2,$3)",
        )
        .bind(lease_id)
        .bind(command)
        .bind(user.id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(axum::http::StatusCode::ACCEPTED);
    }

    let job_id =
        uuid::Uuid::parse_str(microvm_id).map_err(|_| crate::error::ApiError::not_found())?;
    let job =
        sqlx::query("SELECT state, scan_id FROM jobs WHERE id=$1 AND tenant_id=$2 FOR UPDATE")
            .bind(job_id)
            .bind(user.tenant_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(crate::error::ApiError::not_found)?;
    use sqlx::Row;
    let job_state: String = job.get("state");
    let scan_id: Option<uuid::Uuid> = job.get("scan_id");
    if command != "cancel" {
        return Err(crate::error::ApiError::new(
            axum::http::StatusCode::CONFLICT,
            "microvm_not_active",
            "La microVM no esta activa",
        ));
    }
    if matches!(job_state.as_str(), "COMPLETED" | "FAILED" | "CANCELLED") {
        tx.commit().await?;
        return Ok(axum::http::StatusCode::NO_CONTENT);
    }

    // Job en cola o sin microVM activa: se cancela directamente.
    sqlx::query(
        "UPDATE jobs SET state='CANCELLED', error_code='cancelled',
                error_detail='stopped by user', finished_at=now()
         WHERE id=$1",
    )
    .bind(job_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE leases SET released_at=now(), release_reason='cancelled'
         WHERE job_id=$1 AND released_at IS NULL",
    )
    .bind(job_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE microvms SET ended_at=now() WHERE job_id=$1 AND ended_at IS NULL")
        .bind(job_id)
        .execute(&mut *tx)
        .await?;
    if let Some(scan_id) = scan_id {
        sqlx::query("UPDATE scans SET status='failed', completed_at=now() WHERE id=$1")
            .bind(scan_id)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query(
        "INSERT INTO job_events (job_id, from_state, to_state, actor, detail)
         VALUES ($1,$2,'CANCELLED','user',$3)",
    )
    .bind(job_id)
    .bind(&job_state)
    .bind(json!({ "reason": "stopped_by_user" }))
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO audit_log (tenant_id, user_id, action, resource_type, resource_id, detail)
         VALUES ($1,$2,'job.cancel','job',$3,'{}')",
    )
    .bind(user.tenant_id)
    .bind(user.id)
    .bind(job_id.to_string())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(axum::http::StatusCode::ACCEPTED)
}

async fn providers(
    axum::extract::State(_state): axum::extract::State<AppState>,
    _user: crate::auth::CurrentUser,
) -> crate::error::ApiResult<Json<Value>> {
    Ok(Json(json!({ "providers": [] })))
}

async fn capabilities(
    axum::extract::State(state): axum::extract::State<AppState>,
    _user: crate::auth::CurrentUser,
) -> crate::error::ApiResult<Json<Value>> {
    let pr = crate::integrations::token_for(&state, _user.tenant_id)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "read github token");
            crate::error::ApiError::internal()
        })?
        .is_some();
    Ok(Json(json!({
        "pause": true,
        "scan": true,
        "scan_real": true,
        "secrets_http": false,
        "secrets_ssh": false,
        "provider_health": true,
        "apply_patch": pr,
        "hub": pr
    })))
}

#[allow(dead_code)]
fn _keep(_: Bytes) {}
