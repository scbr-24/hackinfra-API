//! POST /auth/login, POST /auth/logout, GET /me, GET /org.
//!
//! Las formas de request/response son provisorias hasta que Track C congele el OpenAPI.

use axum::{extract::State, http::StatusCode, Json};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::{
    auth::{self, CurrentUser, Role, SESSION_COOKIE},
    error::{ApiError, ApiResult},
    AppState,
};

#[derive(Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct MeResponse {
    pub user: UserView,
    pub can_approve: bool,
    pub org: OrgView,
}

#[derive(Serialize)]
pub struct UserView {
    pub id: Uuid,
    pub email: String,
    pub name: String,
    pub role: Role,
}

#[derive(Serialize)]
pub struct OrgView {
    pub id: Uuid,
    pub name: String,
    pub environment: String,
}

#[derive(Serialize)]
pub struct LoginResponse {
    #[serde(flatten)]
    pub me: MeResponse,
    /// Mismo valor que la cookie, para clientes sin cookies (E2E/CLI).
    pub token: String,
    pub expires_at: chrono::DateTime<Utc>,
}

pub async fn login(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(req): Json<LoginRequest>,
) -> ApiResult<(CookieJar, Json<LoginResponse>)> {
    let email = req.email.trim().to_owned();
    if email.is_empty() || req.password.is_empty() {
        return Err(ApiError::validation(json!({
            "email": if email.is_empty() { Some("requerido") } else { None },
            "password": if req.password.is_empty() { Some("requerido") } else { None },
        })));
    }

    let row: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT id, password_hash FROM users WHERE lower(email) = lower($1) AND disabled_at IS NULL",
    )
    .bind(&email)
    .fetch_optional(&state.db)
    .await?;

    let password = req.password;
    let stored_hash = row.as_ref().map(|(_, h)| h.clone());
    let ok = tokio::task::spawn_blocking(move || {
        auth::verify_password(&password, stored_hash.as_deref())
    })
    .await
    .map_err(|_| ApiError::internal())?;
    let user_id = match (ok, row) {
        (true, Some((id, _))) => id,
        _ => {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_credentials",
                "Email o contrasena incorrectos",
            ))
        }
    };

    let token = auth::new_token();
    let expires_at = Utc::now() + Duration::hours(state.config.session_ttl_hours);
    sqlx::query("INSERT INTO sessions (user_id, token_hash, expires_at) VALUES ($1, $2, $3)")
        .bind(user_id)
        .bind(auth::hash_token(&token))
        .bind(expires_at)
        .execute(&state.db)
        .await?;

    let me = load_me(&state, user_id).await?;
    let cookie = Cookie::build((SESSION_COOKIE, token.clone()))
        .path("/")
        .http_only(true)
        .secure(state.config.cookie_secure)
        .same_site(SameSite::Lax)
        .max_age(time_duration(state.config.session_ttl_hours))
        .build();

    Ok((
        jar.add(cookie),
        Json(LoginResponse {
            me,
            token,
            expires_at,
        }),
    ))
}

pub async fn logout(
    State(state): State<AppState>,
    user: CurrentUser,
    jar: CookieJar,
) -> ApiResult<(CookieJar, StatusCode)> {
    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL")
        .bind(user.session_id)
        .execute(&state.db)
        .await?;
    let jar = jar.remove(Cookie::build(SESSION_COOKIE).path("/").build());
    Ok((jar, StatusCode::NO_CONTENT))
}

pub async fn me(State(state): State<AppState>, user: CurrentUser) -> ApiResult<Json<MeResponse>> {
    Ok(Json(load_me(&state, user.id).await?))
}

pub async fn org(State(state): State<AppState>, user: CurrentUser) -> ApiResult<Json<OrgView>> {
    let (id, name, environment): (Uuid, String, String) =
        sqlx::query_as("SELECT id, name, environment FROM tenants WHERE id = $1")
            .bind(user.tenant_id)
            .fetch_one(&state.db)
            .await?;
    Ok(Json(OrgView {
        id,
        name,
        environment,
    }))
}

async fn load_me(state: &AppState, user_id: Uuid) -> ApiResult<MeResponse> {
    let (id, email, name, role, org_id, org_name, environment): (
        Uuid,
        String,
        String,
        String,
        Uuid,
        String,
        String,
    ) = sqlx::query_as(
        r#"
        SELECT u.id, u.email, u.name, u.role, t.id, t.name, t.environment
        FROM users u JOIN tenants t ON t.id = u.tenant_id
        WHERE u.id = $1
        "#,
    )
    .bind(user_id)
    .fetch_one(&state.db)
    .await?;
    let role = Role::parse(&role).ok_or_else(ApiError::internal)?;
    Ok(MeResponse {
        user: UserView {
            id,
            email,
            name,
            role,
        },
        can_approve: role.can_approve(),
        org: OrgView {
            id: org_id,
            name: org_name,
            environment,
        },
    })
}

fn time_duration(hours: i64) -> time::Duration {
    time::Duration::hours(hours)
}
