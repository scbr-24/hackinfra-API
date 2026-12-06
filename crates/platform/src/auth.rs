//! Autenticacion: contrasenas (argon2), sesiones opacas y extractor `CurrentUser`.
//!
//! El token de sesion es aleatorio (32 bytes, hex). En la base solo se guarda su sha256.
//! Se acepta por cookie `hi_session` (UI) o por `Authorization: Bearer` (E2E/CLI).

use std::sync::OnceLock;

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::{
    extract::FromRequestParts,
    http::{header, request::Parts},
};
use axum_extra::extract::cookie::CookieJar;
use rand::RngCore;
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{error::ApiError, AppState};

pub const SESSION_COOKIE: &str = "hi_session";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Admin,
    Approver,
    Viewer,
}

impl Role {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "admin" => Some(Self::Admin),
            "approver" => Some(Self::Approver),
            "viewer" => Some(Self::Viewer),
            _ => None,
        }
    }

    /// Puede aprobar o rechazar parches.
    pub fn can_approve(self) -> bool {
        matches!(self, Self::Admin | Self::Approver)
    }

    /// Puede crear/editar servicios, encolar scans y cambiar la configuracion.
    pub fn can_manage(self) -> bool {
        matches!(self, Self::Admin)
    }
}

/// Usuario autenticado de la peticion actual.
#[derive(Clone, Debug)]
pub struct CurrentUser {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub session_id: Uuid,
    pub email: String,
    pub name: String,
    pub role: Role,
}

impl CurrentUser {
    pub fn require_approver(&self) -> Result<(), ApiError> {
        if self.role.can_approve() {
            Ok(())
        } else {
            Err(ApiError::forbidden())
        }
    }

    pub fn require_manager(&self) -> Result<(), ApiError> {
        if self.role.can_manage() {
            Ok(())
        } else {
            Err(ApiError::forbidden())
        }
    }
}

impl FromRequestParts<AppState> for CurrentUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let token = session_token(parts).ok_or_else(ApiError::unauthorized)?;
        let row: Option<(Uuid, Uuid, Uuid, String, String, String)> = sqlx::query_as(
            r#"
            UPDATE sessions s SET last_seen_at = now()
            FROM users u
            WHERE s.token_hash = $1
              AND s.user_id = u.id
              AND s.revoked_at IS NULL
              AND s.expires_at > now()
              AND u.disabled_at IS NULL
            RETURNING s.id, u.id, u.tenant_id, u.email, u.name, u.role
            "#,
        )
        .bind(hash_token(&token))
        .fetch_optional(&state.db)
        .await?;

        let (session_id, id, tenant_id, email, name, role) =
            row.ok_or_else(ApiError::unauthorized)?;
        let role = Role::parse(&role).ok_or_else(ApiError::internal)?;
        Ok(Self {
            id,
            tenant_id,
            session_id,
            email,
            name,
            role,
        })
    }
}

/// Extrae el token de sesion de la cookie o del header Authorization.
pub fn session_token(parts: &Parts) -> Option<String> {
    if let Some(bearer) = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    {
        return Some(bearer.trim().to_owned());
    }
    CookieJar::from_headers(&parts.headers)
        .get(SESSION_COOKIE)
        .map(|c| c.value().to_owned())
}

pub fn new_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub fn hash_token(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

pub fn hash_password(password: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| anyhow::anyhow!("hash password: {e}"))
}

/// Verifica una contrasena. Con `hash = None` igual hace el trabajo de argon2,
/// para no revelar por tiempo si el email existe.
pub fn verify_password(password: &str, hash: Option<&str>) -> bool {
    static DUMMY: OnceLock<String> = OnceLock::new();
    let dummy = DUMMY.get_or_init(|| hash_password(&new_token()).unwrap_or_default());
    let parsed = match PasswordHash::new(hash.unwrap_or(dummy)) {
        Ok(p) => p,
        Err(_) => return false,
    };
    let ok = Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok();
    ok && hash.is_some()
}
