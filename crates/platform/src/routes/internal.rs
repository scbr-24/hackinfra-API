use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    auth,
    error::{ApiError, ApiResult},
    AppState,
};

#[derive(Deserialize)]
pub struct RegisterRequest {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default = "one")]
    pub max_jobs: i32,
}

fn one() -> i32 {
    1
}

#[derive(Serialize)]
pub struct RegisterResponse {
    pub runner_id: Uuid,
    pub protocol_version: &'static str,
}

pub async fn register(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RegisterRequest>,
) -> ApiResult<(StatusCode, Json<RegisterResponse>)> {
    let token = runner_token(&headers)?;
    let name = body
        .name
        .or(body.id)
        .unwrap_or_else(|| format!("runner-{}", &Uuid::new_v4().to_string()[..8]));
    let hash = auth::hash_token(&token);
    let runner_id: Uuid = sqlx::query_scalar(
        "INSERT INTO runners (name, token_hash, max_jobs, protocol_version, registered_at, last_heartbeat_at)
         VALUES ($1,$2,$3,'v1',now(),now())
         ON CONFLICT (name) DO UPDATE SET token_hash=$2, max_jobs=$3, registered_at=now(), last_heartbeat_at=now()
         RETURNING id",
    )
    .bind(&name)
    .bind(hash)
    .bind(body.max_jobs.max(1))
    .fetch_one(&state.db)
    .await?;
    Ok((
        StatusCode::OK,
        Json(RegisterResponse {
            runner_id,
            protocol_version: "v1",
        }),
    ))
}

#[derive(Deserialize)]
pub struct ActiveBody {
    pub lease_id: Uuid,
    pub epoch: i32,
    #[serde(default)]
    pub stage: Option<String>,
    #[serde(default)]
    pub tokens_used: u64,
    #[serde(default)]
    pub inference_provider: Option<String>,
}

#[derive(Deserialize)]
pub struct HeartbeatBody {
    #[serde(default)]
    pub active: Vec<ActiveBody>,
    #[serde(default)]
    pub providers: Vec<Value>,
}

#[derive(Serialize)]
pub struct HeartbeatResponse {
    pub cancel: Vec<String>,
    pub pause: Vec<String>,
    pub resume: Vec<String>,
}

pub async fn heartbeat(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<HeartbeatBody>,
) -> ApiResult<Json<HeartbeatResponse>> {
    let (runner_id, _) = runner(&state, &headers).await?;
    sqlx::query("UPDATE runners SET last_heartbeat_at = now() WHERE id = $1")
        .bind(runner_id)
        .execute(&state.db)
        .await?;

    let mut cancel = Vec::new();
    let mut pause = Vec::new();
    let mut resume = Vec::new();
    for active in &body.active {
        sqlx::query(
            "UPDATE leases SET last_heartbeat_at = now(), expires_at = now() + interval '60 seconds'
             WHERE id = $1 AND runner_id = $2 AND epoch = $3 AND released_at IS NULL",
        )
        .bind(active.lease_id)
        .bind(runner_id)
        .bind(active.epoch)
        .execute(&state.db)
        .await?;
        if let Some(stage) = &active.stage {
            sqlx::query(
                "UPDATE microvms SET stage = $2, tokens_used = $3, inference_provider = $4,
                 updated_at = now() WHERE lease_id = $1",
            )
            .bind(active.lease_id)
            .bind(stage)
            .bind(active.tokens_used as i64)
            .bind(&active.inference_provider)
            .execute(&state.db)
            .await?;
        }
    }

    let rows = sqlx::query(
        "SELECT lc.id, lc.command, l.job_id
         FROM lease_commands lc JOIN leases l ON l.id = lc.lease_id
         WHERE l.runner_id = $1 AND lc.delivered_at IS NULL AND l.released_at IS NULL",
    )
    .bind(runner_id)
    .fetch_all(&state.db)
    .await?;
    use sqlx::Row;
    for row in rows {
        let command: String = row.get("command");
        let job_id: Uuid = row.get("job_id");
        match command.as_str() {
            "cancel" => cancel.push(job_id.to_string()),
            "pause" => pause.push(job_id.to_string()),
            "resume" => resume.push(job_id.to_string()),
            _ => {}
        }
    }
    sqlx::query(
        "UPDATE lease_commands SET delivered_at = now()
         WHERE id IN (
             SELECT lc.id FROM lease_commands lc JOIN leases l ON l.id = lc.lease_id
             WHERE l.runner_id = $1 AND lc.delivered_at IS NULL AND l.released_at IS NULL
         )",
    )
    .bind(runner_id)
    .execute(&state.db)
    .await?;

    Ok(Json(HeartbeatResponse {
        cancel,
        pause,
        resume,
    }))
}

#[derive(Deserialize)]
pub struct LeaseBody {
    #[serde(default)]
    pub slots: usize,
}

pub async fn lease(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(_body): Json<LeaseBody>,
) -> ApiResult<axum::response::Response> {
    let (runner_id, _) = runner(&state, &headers).await?;
    let mut tx = state.db.begin().await?;
    let row = sqlx::query(
        "SELECT id, tenant_id, service_id, kind, criticality, max_tokens,
                deadline_seconds, scan_id, finding_id, context, secret_refs
         FROM jobs
         WHERE state = 'QUEUED'
         ORDER BY priority ASC, created_at ASC
         FOR UPDATE SKIP LOCKED LIMIT 1",
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        tx.rollback().await?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    };
    use sqlx::Row;
    let job_id: Uuid = row.get("id");
    let tenant_id: Uuid = row.get("tenant_id");
    let service_id: Uuid = row.get("service_id");
    let kind: String = row.get("kind");
    let criticality: String = row.get("criticality");
    let max_tokens: i64 = row.get("max_tokens");
    let deadline_seconds: i32 = row.get("deadline_seconds");
    let scan_id: Option<Uuid> = row.get("scan_id");
    let _finding_id: Option<Uuid> = row.get("finding_id");
    let job_context: Option<Value> = row.get("context");
    let secret_refs: Vec<Uuid> = row.get("secret_refs");
    let service = sqlx::query(
        "SELECT host, ports, repo, repo_provider, branches FROM services WHERE id = $1",
    )
    .bind(service_id)
    .fetch_one(&mut *tx)
    .await?;
    let host: String = service.get("host");
    let ports: Vec<i32> = service.get("ports");
    let repo: Option<String> = service.get("repo");
    let repo_provider: Option<String> = service.get("repo_provider");
    let branches: Vec<String> = service.get("branches");
    let target_port = ports.first().copied().unwrap_or(443);
    let target_ip = tokio::net::lookup_host((host.as_str(), target_port as u16))
        .await
        .map_err(|err| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "target_unresolved",
                format!("no se pudo resolver {host}: {err}"),
            )
        })?
        .find(|addr| addr.is_ipv4())
        .map(|addr| addr.ip().to_string())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "target_unresolved",
                format!("{host} no tiene IPv4"),
            )
        })?;
    let scan = if let Some(scan_id) = scan_id {
        sqlx::query("SELECT trigger, ref FROM scans WHERE id = $1")
            .bind(scan_id)
            .fetch_optional(&mut *tx)
            .await?
    } else {
        None
    };
    let trigger: Option<String> = scan.as_ref().and_then(|row| row.get("trigger"));
    let git_ref: Option<String> = scan.as_ref().and_then(|row| row.get("ref"));

    sqlx::query("UPDATE jobs SET state = 'LEASED' WHERE id = $1")
        .bind(job_id)
        .execute(&mut *tx)
        .await?;
    let epoch: i32 = 1;
    let lease_id: Uuid = sqlx::query_scalar(
        "INSERT INTO leases (job_id, runner_id, epoch, expires_at)
         VALUES ($1,$2,$3,now() + interval '60 seconds') RETURNING id",
    )
    .bind(job_id)
    .bind(runner_id)
    .bind(epoch)
    .fetch_one(&mut *tx)
    .await?;
    let microvm_id = job_id.to_string();
    sqlx::query(
        "INSERT INTO microvms
         (id, tenant_id, lease_id, job_id, runner_id, stage, tokens_budget, allowed_egress)
         VALUES ($1,$2,$3,$4,$5,'exploiting',$6,$7)",
    )
    .bind(&microvm_id)
    .bind(tenant_id)
    .bind(lease_id)
    .bind(job_id)
    .bind(runner_id)
    .bind(max_tokens)
    .bind(vec![format!("{target_ip}:{target_port}")])
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO job_events (job_id, from_state, to_state, actor, detail)
         VALUES ($1,'QUEUED','LEASED','runner',$2)",
    )
    .bind(job_id)
    .bind(json!({ "lease_id": lease_id }))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let finding = if kind == "investigation" {
        let f = sqlx::query(
            "SELECT f.id, f.title, f.severity, f.port, f.corpus_id AS cwe, f.impact, f.hint, f.path
             FROM findings f JOIN jobs j ON j.finding_id = f.id WHERE j.id = $1",
        )
        .bind(job_id)
        .fetch_optional(&state.db)
        .await?;
        f.map(|row| {
            use sqlx::Row;
            let cwe: Option<String> = row.get("cwe");
            json!({
                "mode": "known_vulnerability",
                "corpus_id": cwe.clone(),
                "hint": row.get::<Option<String>, _>("hint"),
                "title": row.get::<String, _>("title"),
                "severity": row.get::<String, _>("severity"),
                "path": row.get::<Option<String>, _>("path"),
                "cve": null,
                "cwe": cwe,
            })
        })
    } else {
        None
    };

    let job = json!({
        "id": job_id.to_string(),
        "tenant_id": tenant_id.to_string(),
        "target": {
            "host": target_ip,
            "hostname": host,
            "ports": ports,
            "criticality": criticality,
            "authorization_ref": service_id.to_string(),
        },
        "budget": { "max_tokens": max_tokens, "deadline_seconds": deadline_seconds },
        "finding": finding,
        "callback_url": null,
        "kind": kind,
        "scan": if kind == "scan" {
            Some(json!({
                "trigger": trigger.unwrap_or_else(|| "manual".into()),
                "scope": { "type": "network", "host": target_ip, "ports": ports },
                "authorization_ref": service_id.to_string(),
            }))
        } else { None },
        "parent_scan_id": null,
        "service_repo": {
            "repo": repo,
            "repo_provider": repo_provider,
            "branches": branches,
        },
        "context": job_context,
        "secret_refs": secret_refs,
        "progress": null,
        "pause": { "requested": false, "paused_at_ms": null },
        "state": "PROVISIONING",
        "created_at_ms": Utc::now().timestamp_millis(),
        "updated_at_ms": Utc::now().timestamp_millis(),
        "events": [],
        "result": null,
        "decision": null,
        "error": null,
        "error_code": null
    });
    let _ = repo;
    let _ = git_ref;

    Ok(Json(json!({
        "lease_id": lease_id,
        "epoch": epoch,
        "expires_at_ms": Utc::now().timestamp_millis() + 60_000,
        "job": job
    }))
    .into_response())
}

#[derive(Deserialize)]
pub struct StateBody {
    pub epoch: i32,
    pub state: String,
    #[serde(default)]
    pub detail: String,
}

pub async fn state(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(lease_id): Path<Uuid>,
    Json(body): Json<StateBody>,
) -> ApiResult<StatusCode> {
    let (runner_id, _) = runner(&state, &headers).await?;
    let job_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT job_id FROM leases WHERE id = $1 AND runner_id = $2 AND epoch = $3 AND released_at IS NULL",
    )
    .bind(lease_id)
    .bind(runner_id)
    .bind(body.epoch)
    .fetch_optional(&state.db)
    .await?;
    let Some(job_id) = job_id else {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "lease_invalid",
            "Lease vencido o ajeno",
        ));
    };
    let state_value = match body.state.as_str() {
        "RUNNING" => "RUNNING",
        "PAUSED" => "PAUSED",
        "COLLECTING" => "COLLECTING",
        _ => return Err(ApiError::validation(json!({ "state": "invalido" }))),
    };
    sqlx::query("UPDATE jobs SET state = $2 WHERE id = $1")
        .bind(job_id)
        .bind(state_value)
        .execute(&state.db)
        .await?;
    sqlx::query("UPDATE microvms SET stage = $2, updated_at = now() WHERE lease_id = $1")
        .bind(lease_id)
        .bind(if state_value == "COLLECTING" {
            "validating"
        } else {
            "exploiting"
        })
        .execute(&state.db)
        .await?;
    sqlx::query(
        "INSERT INTO job_events (job_id, to_state, actor, detail) VALUES ($1,$2,'runner',$3)",
    )
    .bind(job_id)
    .bind(state_value)
    .bind(json!({ "detail": body.detail }))
    .execute(&state.db)
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct ArtifactFile {
    pub name: String,
    #[serde(default = "artifact_kind")]
    pub kind: String,
    pub bytes: u64,
    pub sha256: String,
}

fn artifact_kind() -> String {
    "artifact".into()
}

#[derive(Deserialize)]
pub struct ArtifactsBody {
    #[serde(default)]
    pub files: Vec<ArtifactFile>,
}

#[derive(Serialize)]
pub struct UploadTarget {
    pub name: String,
    pub kind: String,
    pub key: String,
    pub url: String,
    pub bytes: u64,
    pub sha256: String,
}

pub async fn artifacts(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(lease_id): Path<Uuid>,
    Json(body): Json<ArtifactsBody>,
) -> ApiResult<Json<Value>> {
    let (runner_id, _) = runner(&state, &headers).await?;
    let (job_id, tenant_id) = lease_job(&state, lease_id, runner_id).await?;
    let uploads = body
        .files
        .into_iter()
        .map(|file| {
            let key = format!("{tenant_id}/{job_id}/{}", file.name);
            UploadTarget {
                name: file.name,
                kind: file.kind,
                key: key.clone(),
                url: format!(
                    "{}/internal/v1/uploads/{}?token={}",
                    state.config.public_base_url, key, state.config.runner_token
                ),
                bytes: file.bytes,
                sha256: file.sha256,
            }
        })
        .collect::<Vec<_>>();
    Ok(Json(json!({ "uploads": uploads })))
}

#[derive(Deserialize)]
pub struct UploadQuery {
    pub token: String,
}

pub async fn repo(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(lease_id): Path<Uuid>,
) -> ApiResult<axum::response::Response> {
    let (runner_id, _) = runner(&state, &headers).await?;
    let (job_id, tenant_id) = lease_job(&state, lease_id, runner_id).await?;
    let row = sqlx::query(
        "SELECT s.repo, s.repo_provider, s.branches
         FROM jobs j JOIN services s ON s.id=j.service_id
         WHERE j.id=$1",
    )
    .bind(job_id)
    .fetch_one(&state.db)
    .await?;
    use sqlx::Row;
    let repo: Option<String> = row.get("repo");
    let provider: Option<String> = row.get("repo_provider");
    let branches: Vec<String> = row.get("branches");
    if provider.as_deref() != Some("github") {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "repo_required",
            "El servicio no tiene repo GitHub",
        ));
    }
    let repo = repo.ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "repo_required",
            "El servicio no tiene repo",
        )
    })?;
    let token = crate::integrations::token_for(&state, tenant_id)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "read github token for repo");
            ApiError::internal()
        })?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                "github_token_missing",
                "No hay token GitHub configurado",
            )
        })?;
    let branch = branches.first().cloned().unwrap_or_else(|| "main".into());
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .map_err(|_| ApiError::internal())?;
    let response = client
        .get(format!(
            "{}/repos/{repo}/tarball/{branch}",
            state.config.github_api_url
        ))
        .bearer_auth(&token)
        .header("accept", "application/vnd.github+json")
        .header("user-agent", "HackInfra")
        .send()
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "download github tarball");
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "github_unreachable",
                "No se pudo descargar el repositorio",
            )
        })?;
    if !response.status().is_success() {
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "github_repo_error",
            format!("GitHub tarball returned {}", response.status()),
        ));
    }
    let bytes = response.bytes().await.map_err(|_| ApiError::internal())?;
    let mut out = axum::response::Response::new(axum::body::Body::from(bytes));
    out.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/gzip"),
    );
    Ok(out)
}

pub async fn upload(
    State(state): State<AppState>,
    Path(key): Path<String>,
    Query(query): Query<UploadQuery>,
    body: Bytes,
) -> ApiResult<StatusCode> {
    if query.token != state.config.runner_token {
        return Err(ApiError::unauthorized());
    }
    let path = state
        .config
        .evidence_root
        .join(key.trim_start_matches('/').replace("..", "_"));
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    tokio::fs::write(&path, body).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct CompleteBody {
    pub epoch: i32,
    pub manifest_sha256: String,
    #[serde(default)]
    pub files: Vec<ArtifactFile>,
    pub result: Value,
}

pub async fn complete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(lease_id): Path<Uuid>,
    Json(body): Json<CompleteBody>,
) -> ApiResult<Json<Value>> {
    let (runner_id, _) = runner(&state, &headers).await?;
    let (job_id, tenant_id) = lease_job(&state, lease_id, runner_id).await?;
    let mut tx = state.db.begin().await?;
    let kind: String = sqlx::query_scalar("SELECT kind FROM jobs WHERE id = $1")
        .bind(job_id)
        .fetch_one(&mut *tx)
        .await?;
    let scan_id: Option<Uuid> = sqlx::query_scalar("SELECT scan_id FROM jobs WHERE id = $1")
        .bind(job_id)
        .fetch_one(&mut *tx)
        .await?;
    let finding_id: Option<Uuid> = sqlx::query_scalar("SELECT finding_id FROM jobs WHERE id = $1")
        .bind(job_id)
        .fetch_one(&mut *tx)
        .await?;

    let tokens = body
        .result
        .get("tokens_used")
        .and_then(Value::as_u64)
        .unwrap_or(0) as i64;
    let calls = body
        .result
        .get("inference_calls")
        .and_then(Value::as_u64)
        .unwrap_or(0) as i32;
    let provider = body
        .result
        .get("inference_provider")
        .and_then(Value::as_str)
        .map(str::to_owned);

    sqlx::query(
        "INSERT INTO job_results (job_id, lease_id, result) VALUES ($1,$2,$3)
         ON CONFLICT (job_id) DO UPDATE SET result = $3",
    )
    .bind(job_id)
    .bind(lease_id)
    .bind(&body.result)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO usage_records
         (tenant_id, job_id, tokens_used, inference_calls, inference_provider)
         VALUES ($1,$2,$3,$4,$5)
         ON CONFLICT (job_id) DO UPDATE SET tokens_used=$3, inference_calls=$4, inference_provider=$5",
    )
    .bind(tenant_id)
    .bind(job_id)
    .bind(tokens)
    .bind(calls)
    .bind(&provider)
    .execute(&mut *tx)
    .await?;

    let mut first_finding: Option<Uuid> = finding_id;
    if kind == "scan" {
        if let Some(findings) = body.result.get("findings").and_then(Value::as_array) {
            for finding in findings {
                let fingerprint = finding
                    .get("fingerprint")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                let title = finding
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("Hallazgo");
                let severity = finding
                    .get("severity")
                    .and_then(Value::as_str)
                    .unwrap_or("medium");
                let port = finding.get("port").and_then(Value::as_i64).unwrap_or(0) as i32;
                let path = finding.get("path").and_then(Value::as_str);
                let cwe = finding.get("cwe").and_then(Value::as_str);
                let impact = finding.get("impact").and_then(Value::as_str);
                let fix_note = finding.get("fix_note").and_then(Value::as_str);
                let host: String = sqlx::query_scalar("SELECT host FROM services WHERE id = (SELECT service_id FROM jobs WHERE id=$1)")
                    .bind(job_id)
                    .fetch_one(&mut *tx)
                    .await?;
                let seq: i64 = sqlx::query_scalar(
                    "UPDATE tenants SET next_finding_seq = next_finding_seq + 1
                     WHERE id = $1 RETURNING next_finding_seq - 1",
                )
                .bind(tenant_id)
                .fetch_one(&mut *tx)
                .await?;
                let (id, stored_severity): (Uuid, String) = sqlx::query_as(
                    "INSERT INTO findings
                     (tenant_id, seq, service_id, fingerprint, host, port, title, severity,
                      status, stage, impact, validation, corpus_id, hint, path, first_seen_scan_id,
                      last_seen_scan_id)
                     VALUES ($1,$2,(SELECT service_id FROM jobs WHERE id=$3),$4,$5,$6,$7,$8,
                             'investigating','exploiting',$9,$10,$11,$12,$13,$14,$14)
                     ON CONFLICT (service_id, fingerprint) DO UPDATE SET
                       last_seen_scan_id = $14, last_seen_at = now(), updated_at = now(),
                       status = CASE WHEN findings.status = 'rejected'
                                     THEN 'investigating' ELSE findings.status END,
                       stage = CASE WHEN findings.status = 'rejected'
                                    THEN 'exploiting' ELSE findings.stage END
                     RETURNING id, severity",
                )
                .bind(tenant_id)
                .bind(seq)
                .bind(job_id)
                .bind(fingerprint)
                .bind(&host)
                .bind(port)
                .bind(title)
                .bind(severity)
                .bind(impact)
                .bind(fix_note)
                .bind(cwe)
                .bind(cwe)
                .bind(path)
                .bind(scan_id)
                .fetch_one(&mut *tx)
                .await?;
                if let Some(request) = finding.get("context_request") {
                    if let Some((message, fields)) = normalize_context_request(request) {
                        sqlx::query(
                            "UPDATE finding_context_requests SET status='stale'
                             WHERE finding_id=$1 AND status='pending'",
                        )
                        .bind(id)
                        .execute(&mut *tx)
                        .await?;
                        sqlx::query(
                            "INSERT INTO finding_context_requests
                             (tenant_id, finding_id, job_id, message, fields)
                             VALUES ($1,$2,$3,$4,$5)",
                        )
                        .bind(tenant_id)
                        .bind(id)
                        .bind(job_id)
                        .bind(message)
                        .bind(fields)
                        .execute(&mut *tx)
                        .await?;
                        let _ = crate::email::enqueue(
                            &mut tx,
                            tenant_id,
                            "context_request",
                            Some(id),
                            scan_id,
                            format!("context_request:{id}:{job_id}"),
                        )
                        .await;
                    }
                }
                let _ = crate::email::enqueue(
                    &mut tx,
                    tenant_id,
                    "new_finding",
                    Some(id),
                    scan_id,
                    format!("new_finding:{id}:{job_id}"),
                )
                .await;
                crate::telegram::enqueue_finding(
                    &mut tx,
                    &state.config,
                    tenant_id,
                    id,
                    &stored_severity,
                )
                .await;
                first_finding.get_or_insert(id);
            }
        }
        if let Some(scan_id) = scan_id {
            sqlx::query(
                "UPDATE scans SET status='completed', findings_count=$2,
                        tokens_used=$3, completed_at=now()
                 WHERE id=$1",
            )
            .bind(scan_id)
            .bind(
                body.result
                    .get("findings")
                    .and_then(Value::as_array)
                    .map(|v| v.len() as i32)
                    .unwrap_or(0),
            )
            .bind(tokens)
            .execute(&mut *tx)
            .await?;
        }
    }

    if kind == "investigation" {
        if let Some(findings) = body.result.get("findings").and_then(Value::as_array) {
            let service_id: Uuid = sqlx::query_scalar("SELECT service_id FROM jobs WHERE id=$1")
                .bind(job_id)
                .fetch_one(&mut *tx)
                .await?;
            let host: String = sqlx::query_scalar("SELECT host FROM services WHERE id=$1")
                .bind(service_id)
                .fetch_one(&mut *tx)
                .await?;
            for finding in findings {
                let fingerprint = finding
                    .get("fingerprint")
                    .and_then(Value::as_str)
                    .unwrap_or("agent-authenticated");
                let title = finding
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("Hallazgo autenticado");
                let severity = finding
                    .get("severity")
                    .and_then(Value::as_str)
                    .unwrap_or("medium");
                let port = finding.get("port").and_then(Value::as_i64).unwrap_or(0) as i32;
                let path = finding.get("path").and_then(Value::as_str);
                let cwe = finding.get("cwe").and_then(Value::as_str);
                let impact = finding.get("impact").and_then(Value::as_str);
                let fix_note = finding.get("fix_note").and_then(Value::as_str);
                let seq: i64 = sqlx::query_scalar(
                    "UPDATE tenants SET next_finding_seq = next_finding_seq + 1
                     WHERE id = $1 RETURNING next_finding_seq - 1",
                )
                .bind(tenant_id)
                .fetch_one(&mut *tx)
                .await?;
                let (new_id, stored_severity): (Uuid, String) = sqlx::query_as(
                    "INSERT INTO findings
                     (tenant_id, seq, service_id, fingerprint, host, port, title, severity,
                      status, stage, impact, validation, corpus_id, path)
                     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'investigating','exploiting',$9,$10,$11,$12)
                     ON CONFLICT (service_id, fingerprint) DO UPDATE SET
                       last_seen_at = now(), updated_at = now(), impact = COALESCE($9, findings.impact)
                     RETURNING id, severity",
                )
                .bind(tenant_id)
                .bind(seq)
                .bind(service_id)
                .bind(fingerprint)
                .bind(&host)
                .bind(port)
                .bind(title)
                .bind(severity)
                .bind(impact)
                .bind(fix_note)
                .bind(cwe)
                .bind(path)
                .fetch_one(&mut *tx)
                .await?;
                crate::telegram::enqueue_finding(
                    &mut tx,
                    &state.config,
                    tenant_id,
                    new_id,
                    &stored_severity,
                )
                .await;
            }
        }
    }

    for file in &body.files {
        let key = format!("{tenant_id}/{job_id}/{}", file.name);
        sqlx::query(
            "INSERT INTO artifacts
             (tenant_id, job_id, finding_id, name, kind, bucket_key, bytes, sha256, confirmed_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now())
             ON CONFLICT (job_id, name) DO UPDATE SET bytes=$7, sha256=$8, confirmed_at=now()",
        )
        .bind(tenant_id)
        .bind(job_id)
        .bind(first_finding)
        .bind(&file.name)
        .bind(if file.name == "manifest.json" {
            "manifest"
        } else if file.kind == "control" {
            "control"
        } else {
            "artifact"
        })
        .bind(key)
        .bind(file.bytes as i64)
        .bind(&file.sha256)
        .execute(&mut *tx)
        .await?;
    }

    let mut investigation_patch = false;
    if kind == "investigation" {
        if let Some(finding_id) = finding_id {
            let report = body.result.get("report").cloned().unwrap_or(Value::Null);
            let diff_file = body.files.iter().find(|f| f.name.ends_with("patch.diff"));
            if let Some(diff_file) = diff_file {
                let key = format!("{tenant_id}/{job_id}/{}", diff_file.name);
                let path = state.config.evidence_root.join(&key);
                if let Ok(diff) = tokio::fs::read_to_string(&path).await {
                    let diff_sha =
                        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(diff.as_bytes()));
                    let validation = report
                        .get("patch_validation")
                        .and_then(|v| v.get("status"))
                        .and_then(Value::as_str)
                        .unwrap_or("unknown");
                    sqlx::query(
                        "INSERT INTO patches
                         (tenant_id, finding_id, job_id, file_path, diff, diff_sha256,
                          fix_note, validated, validation_detail)
                         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
                         ON CONFLICT (job_id) DO UPDATE SET diff=$5, validated=$8",
                    )
                    .bind(tenant_id)
                    .bind(finding_id)
                    .bind(job_id)
                    .bind(
                        report
                            .get("affected_files")
                            .and_then(Value::as_array)
                            .and_then(|v| v.first())
                            .and_then(Value::as_str),
                    )
                    .bind(diff)
                    .bind(diff_sha)
                    .bind(report.get("fix_note").and_then(Value::as_str))
                    .bind(validation == "passed")
                    .bind(validation)
                    .execute(&mut *tx)
                    .await?;
                    investigation_patch = true;
                    sqlx::query("UPDATE findings SET status='pending_approval', stage='validating', impact=COALESCE($2,impact), validation=$3 WHERE id=$1")
                        .bind(finding_id)
                        .bind(report.get("impact_confirmed").and_then(Value::as_str))
                        .bind(validation)
                        .execute(&mut *tx)
                        .await?;
                    let _ = crate::email::enqueue(
                        &mut tx,
                        tenant_id,
                        "pending_approval",
                        Some(finding_id),
                        None,
                        format!("pending_approval:{finding_id}:{job_id}"),
                    )
                    .await;
                }
            }
            if !investigation_patch {
                sqlx::query(
                    "UPDATE findings SET status='pending_approval', stage='validating',
                            validation=COALESCE(validation,'Investigacion completada sin parche; revisar evidencia')
                     WHERE id=$1 AND status='investigating'",
                )
                .bind(finding_id)
                .execute(&mut *tx)
                .await?;
                let _ = crate::email::enqueue(
                    &mut tx,
                    tenant_id,
                    "pending_approval",
                    Some(finding_id),
                    None,
                    format!("pending_approval:{finding_id}:{job_id}"),
                )
                .await;
            }
        }
    }

    sqlx::query("UPDATE jobs SET state='COMPLETED', finished_at=now() WHERE id=$1")
        .bind(job_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE microvms SET ended_at=now(), stage=NULL WHERE lease_id=$1")
        .bind(lease_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE leases SET released_at=now(), release_reason='completed', completed_manifest_sha256=$2 WHERE id=$1")
        .bind(lease_id)
        .bind(&body.manifest_sha256)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO job_events (job_id, from_state, to_state, actor) VALUES ($1,'COLLECTING','COMPLETED','runner')",
    )
    .bind(job_id)
    .execute(&mut *tx)
    .await?;
    purge_context_secrets(&mut tx, job_id).await?;
    tx.commit().await?;
    Ok(Json(json!({ "status": "COMPLETED" })))
}

#[derive(Deserialize)]
pub struct FailBody {
    pub epoch: i32,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub error_code: Option<String>,
}

pub async fn fail(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(lease_id): Path<Uuid>,
    Json(body): Json<FailBody>,
) -> ApiResult<StatusCode> {
    let (runner_id, _) = runner(&state, &headers).await?;
    let (job_id, _) = lease_job(&state, lease_id, runner_id).await?;
    let mut tx = state.db.begin().await?;
    let cancelled: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM lease_commands WHERE lease_id=$1 AND command='cancel')",
    )
    .bind(lease_id)
    .fetch_one(&mut *tx)
    .await?;
    let final_state = if cancelled { "CANCELLED" } else { "FAILED" };
    let error_code = if cancelled {
        "cancelled"
    } else {
        body.error_code.as_deref().unwrap_or("guest_error")
    };
    sqlx::query(
        "UPDATE jobs SET state=$2, error_code=$3, error_detail=$4, finished_at=now() WHERE id=$1",
    )
    .bind(job_id)
    .bind(final_state)
    .bind(error_code)
    .bind(&body.error)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE leases SET released_at=now(), release_reason=$2 WHERE id=$1")
        .bind(lease_id)
        .bind(if cancelled { "cancelled" } else { "failed" })
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE microvms SET ended_at=now() WHERE lease_id=$1")
        .bind(lease_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO job_events (job_id, to_state, actor, detail) VALUES ($1,$2,'runner',$3)",
    )
    .bind(job_id)
    .bind(final_state)
    .bind(json!({ "error": body.error }))
    .execute(&mut *tx)
    .await?;
    if let Some(scan_id) =
        sqlx::query_scalar::<_, Option<Uuid>>("SELECT scan_id FROM jobs WHERE id=$1")
            .bind(job_id)
            .fetch_one(&mut *tx)
            .await?
    {
        sqlx::query("UPDATE scans SET status='failed', completed_at=now() WHERE id=$1")
            .bind(scan_id)
            .execute(&mut *tx)
            .await?;
        let tenant_id: Uuid = sqlx::query_scalar("SELECT tenant_id FROM jobs WHERE id=$1")
            .bind(job_id)
            .fetch_one(&mut *tx)
            .await?;
        let _ = crate::email::enqueue(
            &mut tx,
            tenant_id,
            "scan_failed",
            None,
            Some(scan_id),
            format!("scan_failed:{scan_id}:{job_id}"),
        )
        .await;
    }
    purge_context_secrets(&mut tx, job_id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn lease_job(state: &AppState, lease_id: Uuid, runner_id: Uuid) -> ApiResult<(Uuid, Uuid)> {
    let row = sqlx::query(
        "SELECT j.id, j.tenant_id FROM leases l JOIN jobs j ON j.id=l.job_id
         WHERE l.id=$1 AND l.runner_id=$2 AND l.released_at IS NULL",
    )
    .bind(lease_id)
    .bind(runner_id)
    .fetch_optional(&state.db)
    .await?;
    use sqlx::Row;
    row.map(|row| (row.get("id"), row.get("tenant_id")))
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                "lease_invalid",
                "Lease vencido o ajeno",
            )
        })
}

fn runner_token(headers: &HeaderMap) -> ApiResult<String> {
    headers
        .get("x-runner-token")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .ok_or_else(ApiError::unauthorized)
}

async fn runner(state: &AppState, headers: &HeaderMap) -> ApiResult<(Uuid, String)> {
    let token = runner_token(headers)?;
    let hash = auth::hash_token(&token);
    let row = sqlx::query("SELECT id, name FROM runners WHERE token_hash = $1")
        .bind(hash)
        .fetch_optional(&state.db)
        .await?;
    use sqlx::Row;
    row.map(|row| (row.get("id"), row.get("name")))
        .ok_or_else(ApiError::unauthorized)
}

use axum::response::IntoResponse;

#[derive(Deserialize)]
pub struct ContextRequestBody {
    pub epoch: i32,
    pub message: String,
    #[serde(default)]
    pub fields: Value,
}

pub async fn context_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(lease_id): Path<Uuid>,
    Json(body): Json<ContextRequestBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let (runner_id, _) = runner(&state, &headers).await?;
    let mut tx = state.db.begin().await?;
    let row = sqlx::query(
        "SELECT j.id, j.tenant_id, j.finding_id
         FROM leases l JOIN jobs j ON j.id = l.job_id
         WHERE l.id=$1 AND l.runner_id=$2 AND l.epoch=$3 AND l.released_at IS NULL
         FOR UPDATE OF j",
    )
    .bind(lease_id)
    .bind(runner_id)
    .bind(body.epoch)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "lease_invalid",
            "Lease vencido o ajeno",
        ));
    };
    use sqlx::Row;
    let job_id: Uuid = row.get("id");
    let tenant_id: Uuid = row.get("tenant_id");
    let finding_id: Option<Uuid> = row.get("finding_id");
    let Some(finding_id) = finding_id else {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "context_not_supported",
            "Solo una investigacion puede pedir contexto",
        ));
    };
    let Some((message, fields)) = normalize_context_request(&json!({
        "message": body.message,
        "fields": body.fields,
    })) else {
        return Err(ApiError::validation(json!({
            "message": "requerido",
            "fields": "invalido"
        })));
    };
    sqlx::query(
        "UPDATE finding_context_requests SET status='stale'
         WHERE finding_id=$1 AND status='pending'",
    )
    .bind(finding_id)
    .execute(&mut *tx)
    .await?;
    let request_id: Uuid = sqlx::query_scalar(
        "INSERT INTO finding_context_requests
         (tenant_id, finding_id, job_id, epoch, message, fields)
         VALUES ($1,$2,$3,$4,$5,$6) RETURNING id",
    )
    .bind(tenant_id)
    .bind(finding_id)
    .bind(job_id)
    .bind(body.epoch)
    .bind(&message)
    .bind(&fields)
    .fetch_one(&mut *tx)
    .await?;
    let _ = crate::email::enqueue(
        &mut tx,
        tenant_id,
        "context_request",
        Some(finding_id),
        None,
        format!("context_request:{request_id}:{job_id}"),
    )
    .await;
    sqlx::query("UPDATE jobs SET state='WAITING_CONTEXT' WHERE id=$1")
        .bind(job_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO job_events (job_id, from_state, to_state, actor, detail)
         VALUES ($1,'RUNNING','WAITING_CONTEXT','runner',$2)",
    )
    .bind(job_id)
    .bind(json!({ "context_request_id": request_id }))
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE leases SET released_at=now(), release_reason='waiting_context' WHERE id=$1",
    )
    .bind(lease_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE microvms SET ended_at=now() WHERE lease_id=$1")
        .bind(lease_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({ "request_id": request_id, "status": "WAITING_CONTEXT" })),
    ))
}

#[derive(Deserialize)]
pub struct ResolveSecretBody {
    #[serde(default)]
    pub runner_id: Option<String>,
    pub epoch: i32,
    #[serde(alias = "ref")]
    pub ref_id: String,
    #[serde(default)]
    pub target_host: Option<String>,
}

#[derive(Serialize)]
pub struct ResolvedSecret {
    pub value: String,
    pub kind: String,
    pub header: Option<String>,
}

pub async fn resolve_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(lease_id): Path<Uuid>,
    Json(body): Json<ResolveSecretBody>,
) -> ApiResult<Json<ResolvedSecret>> {
    let (runner_id, _) = runner(&state, &headers).await?;
    let reference = body
        .ref_id
        .trim()
        .strip_prefix("context:")
        .unwrap_or(body.ref_id.trim());
    let secret_id = Uuid::parse_str(reference)
        .map_err(|_| ApiError::validation(json!({ "ref": "invalido" })))?;
    let row = sqlx::query(
        "SELECT s.id, s.nonce, s.ciphertext, s.field_key, s.finding_id, s.tenant_id
         FROM finding_context_secrets s
         JOIN finding_context_requests r ON r.id = s.request_id
         JOIN leases l ON l.job_id = r.response_job_id
         WHERE s.id=$1 AND l.id=$2 AND l.runner_id=$3 AND l.epoch=$4
           AND l.released_at IS NULL",
    )
    .bind(secret_id)
    .bind(lease_id)
    .bind(runner_id)
    .bind(body.epoch)
    .fetch_optional(&state.db)
    .await?;
    use sqlx::Row;
    if let Some(row) = row {
        let value = crate::crypto::decrypt(
            &state.config.context_key,
            &row.get::<Vec<u8>, _>("nonce"),
            &row.get::<Vec<u8>, _>("ciphertext"),
        )
        .map_err(|err| {
            tracing::error!(error = %err, "decrypt context secret");
            ApiError::internal()
        })?;
        let field_key: String = row.get("field_key");
        let finding_id: Uuid = row.get("finding_id");
        let tenant_id: Uuid = row.get("tenant_id");
        sqlx::query("UPDATE finding_context_secrets SET used_at=now() WHERE id=$1")
            .bind(secret_id)
            .execute(&state.db)
            .await?;
        sqlx::query(
            "INSERT INTO audit_log (tenant_id, action, resource_type, resource_id, detail)
             VALUES ($1,'finding.context_secret_resolved','finding',$2,$3)",
        )
        .bind(tenant_id)
        .bind(finding_id.to_string())
        .bind(json!({
            "field_key": field_key,
            "lease_id": lease_id,
            "target_host": body.target_host,
        }))
        .execute(&state.db)
        .await?;
        return Ok(Json(ResolvedSecret {
            value,
            kind: "raw".into(),
            header: None,
        }));
    }

    // Fall back to a service-level password. Service secrets are reusable and
    // are not deleted after the investigation.
    let row = sqlx::query(
        "SELECT ss.nonce, ss.ciphertext, ss.field_key, ss.service_id, ss.tenant_id
         FROM service_secrets ss
         JOIN jobs j ON j.service_id = ss.service_id
         JOIN leases l ON l.job_id = j.id
         WHERE ss.id=$1 AND l.id=$2 AND l.runner_id=$3 AND l.epoch=$4
           AND l.released_at IS NULL",
    )
    .bind(secret_id)
    .bind(lease_id)
    .bind(runner_id)
    .bind(body.epoch)
    .fetch_optional(&state.db)
    .await?;
    let Some(row) = row else {
        return Err(ApiError::not_found());
    };
    let value = crate::crypto::decrypt(
        &state.config.context_key,
        &row.get::<Vec<u8>, _>("nonce"),
        &row.get::<Vec<u8>, _>("ciphertext"),
    )
    .map_err(|err| {
        tracing::error!(error = %err, "decrypt service secret");
        ApiError::internal()
    })?;
    let field_key: String = row.get("field_key");
    let service_id: Uuid = row.get("service_id");
    let tenant_id: Uuid = row.get("tenant_id");
    sqlx::query(
        "INSERT INTO audit_log (tenant_id, action, resource_type, resource_id, detail)
         VALUES ($1,'service.secret_resolved','service',$2,$3)",
    )
    .bind(tenant_id)
    .bind(service_id.to_string())
    .bind(json!({
        "field_key": field_key,
        "lease_id": lease_id,
        "target_host": body.target_host,
    }))
    .execute(&state.db)
    .await?;
    Ok(Json(ResolvedSecret {
        value,
        kind: "raw".into(),
        header: None,
    }))
}

fn normalize_context_request(value: &Value) -> Option<(String, Value)> {
    let message = value.get("message").and_then(Value::as_str)?.trim();
    if message.is_empty() || message.len() > 2000 {
        return None;
    }
    let fields = value
        .get("fields")
        .and_then(Value::as_array)
        .map(|fields| {
            fields
                .iter()
                .take(12)
                .filter_map(|field| {
                    let key = field.get("key").and_then(Value::as_str)?.trim();
                    if !valid_field_key(key) {
                        return None;
                    }
                    let kind = match field.get("kind").and_then(Value::as_str) {
                        Some("secret") => "secret",
                        _ => "text",
                    };
                    let label = field
                        .get("label")
                        .and_then(Value::as_str)
                        .unwrap_or(key)
                        .chars()
                        .take(120)
                        .collect::<String>();
                    Some(json!({
                        "key": key,
                        "label": label,
                        "kind": kind,
                        "required": field.get("required").and_then(Value::as_bool).unwrap_or(false),
                        "placeholder": field.get("placeholder").and_then(Value::as_str).map(|v| v.chars().take(160).collect::<String>()),
                        "multiline": field.get("multiline").and_then(Value::as_bool).unwrap_or(false),
                    }))
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Some((message.to_string(), Value::Array(fields)))
}

fn valid_field_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

async fn purge_context_secrets(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    job_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM finding_context_secrets
         WHERE request_id IN (
             SELECT id FROM finding_context_requests WHERE response_job_id=$1
         )",
    )
    .bind(job_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}
