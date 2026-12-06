use axum::{extract::State, http::StatusCode, Json};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;

use crate::{
    auth::CurrentUser,
    error::{ApiError, ApiResult},
    integrations::{self, GithubIntegration},
    AppState,
};

#[derive(Deserialize)]
pub struct PutGithub {
    pub token: String,
}

pub async fn get_github(
    State(state): State<AppState>,
    user: CurrentUser,
) -> ApiResult<Json<GithubIntegration>> {
    let Some(mut token) = integrations::tenant_token(&state, user.tenant_id)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "read github integration");
            ApiError::internal()
        })?
    else {
        return Ok(Json(GithubIntegration::empty()));
    };
    let mut expires_at = token.expires_at;
    if token.account.is_none() {
        if let Ok((status, value, expires)) =
            integrations::github_json(&state, &token.token, "/user").await
        {
            if status == 200 {
                token.account = value
                    .get("login")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                if expires_at.is_none() {
                    expires_at = expires.and_then(|value| {
                        DateTime::parse_from_rfc3339(&value)
                            .ok()
                            .map(|value| value.with_timezone(&Utc))
                    });
                }
            }
        }
    }
    let repos = integrations::repos_for(&state, user.tenant_id, &token.token).await;
    Ok(Json(GithubIntegration {
        configured: true,
        source: Some(token.source.into()),
        account: token.account,
        token_hint: token.token_hint,
        expires_at,
        updated_at: token.updated_at,
        updated_by: token.updated_by,
        repos,
    }))
}

pub async fn put_github(
    State(state): State<AppState>,
    user: CurrentUser,
    Json(body): Json<PutGithub>,
) -> ApiResult<Json<GithubIntegration>> {
    user.require_manager()?;
    let token = body.token.trim().to_string();
    if token.is_empty() {
        return Err(ApiError::validation(json!({ "token": "requerido" })));
    }
    let (status, value, expires_header) = integrations::github_json(&state, &token, "/user")
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "validate github token");
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "github_unreachable",
                "No se pudo contactar a GitHub",
            )
        })?;
    if status == 401 {
        return Err(ApiError::validation(
            json!({ "token": "Token inválido o vencido" }),
        ));
    }
    if status != 200 {
        return Err(ApiError::validation(
            json!({ "token": "GitHub rechazó el token" }),
        ));
    }
    let account = value
        .get("login")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let expires_at = expires_header.and_then(|value| {
        DateTime::parse_from_rfc3339(&value)
            .ok()
            .map(|value| value.with_timezone(&Utc))
    });
    let hint = integrations::hint(&token);
    let (nonce, ciphertext) =
        crate::crypto::encrypt(&state.config.context_key, &token).map_err(|err| {
            tracing::error!(error = %err, "encrypt github token");
            ApiError::internal()
        })?;
    sqlx::query(
        "INSERT INTO tenant_integrations
         (tenant_id, provider, token_ciphertext, nonce, account, token_hint, expires_at,
          updated_by, updated_at)
         VALUES ($1,'github',$2,$3,$4,$5,$6,$7,now())
         ON CONFLICT (tenant_id, provider) DO UPDATE
         SET token_ciphertext=$2, nonce=$3, account=$4, token_hint=$5,
             expires_at=$6, updated_by=$7, updated_at=now()",
    )
    .bind(user.tenant_id)
    .bind(&ciphertext)
    .bind(&nonce)
    .bind(&account)
    .bind(&hint)
    .bind(expires_at)
    .bind(user.id)
    .execute(&state.db)
    .await?;
    sqlx::query(
        "INSERT INTO audit_log (tenant_id, user_id, action, resource_type, resource_id, detail)
         VALUES ($1,$2,'integration.github_updated','integration','github',$3)",
    )
    .bind(user.tenant_id)
    .bind(user.id)
    .bind(json!({ "account": account, "token_hint": hint }))
    .execute(&state.db)
    .await?;
    get_github(State(state), user).await
}

pub async fn delete_github(
    State(state): State<AppState>,
    user: CurrentUser,
) -> ApiResult<StatusCode> {
    user.require_manager()?;
    sqlx::query("DELETE FROM tenant_integrations WHERE tenant_id=$1 AND provider='github'")
        .bind(user.tenant_id)
        .execute(&state.db)
        .await?;
    sqlx::query(
        "INSERT INTO audit_log (tenant_id, user_id, action, resource_type, resource_id, detail)
         VALUES ($1,$2,'integration.github_removed','integration','github','{}')",
    )
    .bind(user.tenant_id)
    .bind(user.id)
    .execute(&state.db)
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
