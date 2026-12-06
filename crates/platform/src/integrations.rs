use crate::{crypto, AppState};
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

#[derive(Serialize)]
pub struct RepoAccess {
    pub service_id: Uuid,
    pub repo: String,
    pub access: bool,
}

#[derive(Serialize)]
pub struct GithubIntegration {
    pub configured: bool,
    pub source: Option<String>,
    pub account: Option<String>,
    pub token_hint: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
    pub updated_by: Option<String>,
    pub repos: Vec<RepoAccess>,
}

impl GithubIntegration {
    pub fn empty() -> Self {
        Self {
            configured: false,
            source: None,
            account: None,
            token_hint: None,
            expires_at: None,
            updated_at: None,
            updated_by: None,
            repos: Vec::new(),
        }
    }
}

pub struct TenantToken {
    pub token: String,
    pub source: &'static str,
    pub account: Option<String>,
    pub token_hint: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
    pub updated_by: Option<String>,
}

pub async fn tenant_token(state: &AppState, tenant_id: Uuid) -> Result<Option<TenantToken>> {
    let row = sqlx::query(
        "SELECT ti.nonce, ti.token_ciphertext, ti.account, ti.token_hint, ti.expires_at,
                ti.updated_at, u.name AS updated_by
         FROM tenant_integrations ti
         LEFT JOIN users u ON u.id = ti.updated_by
         WHERE ti.tenant_id=$1 AND ti.provider='github'",
    )
    .bind(tenant_id)
    .fetch_optional(&state.db)
    .await?;
    use sqlx::Row;
    if let Some(row) = row {
        let nonce: Vec<u8> = row.get("nonce");
        let ciphertext: Vec<u8> = row.get("token_ciphertext");
        let token = crypto::decrypt(&state.config.context_key, &nonce, &ciphertext)?;
        return Ok(Some(TenantToken {
            token,
            source: "tenant",
            account: row.get("account"),
            token_hint: row.get("token_hint"),
            expires_at: row.get("expires_at"),
            updated_at: row.get("updated_at"),
            updated_by: row.get("updated_by"),
        }));
    }
    if let Some(token) = state.config.github_token.clone() {
        return Ok(Some(TenantToken {
            token_hint: Some(hint(&token)),
            token,
            source: "env",
            account: None,
            expires_at: None,
            updated_at: None,
            updated_by: None,
        }));
    }
    Ok(None)
}

pub async fn token_for(state: &AppState, tenant_id: Uuid) -> Result<Option<String>> {
    Ok(tenant_token(state, tenant_id)
        .await?
        .map(|token| token.token))
}

pub fn hint(token: &str) -> String {
    token
        .chars()
        .rev()
        .take(4)
        .collect::<String>()
        .chars()
        .rev()
        .collect()
}

pub async fn github_json(
    state: &AppState,
    token: &str,
    path: &str,
) -> Result<(u16, serde_json::Value, Option<String>)> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()?;
    let response = client
        .get(format!("{}{}", state.config.github_api_url, path))
        .bearer_auth(token)
        .header("accept", "application/vnd.github+json")
        .header("user-agent", "HackInfra")
        .send()
        .await?;
    let status = response.status().as_u16();
    let expires = response
        .headers()
        .get("github-authentication-token-expiration")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let value = response.json().await.unwrap_or(serde_json::Value::Null);
    Ok((status, value, expires))
}

pub async fn repos_for(state: &AppState, tenant_id: Uuid, token: &str) -> Vec<RepoAccess> {
    let rows = sqlx::query(
        "SELECT id, repo FROM services
         WHERE tenant_id=$1 AND deleted_at IS NULL AND repo_provider='github' AND repo IS NOT NULL",
    )
    .bind(tenant_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    use sqlx::Row;
    let mut repos = Vec::new();
    for row in rows {
        let service_id: Uuid = row.get("id");
        let repo: String = row.get("repo");
        let access = github_json(state, token, &format!("/repos/{repo}"))
            .await
            .map(|(status, _, _)| status == 200)
            .unwrap_or(false);
        repos.push(RepoAccess {
            service_id,
            repo,
            access,
        });
    }
    repos
}
