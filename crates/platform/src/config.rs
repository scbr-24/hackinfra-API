use std::{env, net::SocketAddr};

use anyhow::{Context, Result};

/// Configuracion leida de variables de entorno.
#[derive(Clone, Debug)]
pub struct Config {
    pub database_url: String,
    pub bind_addr: SocketAddr,
    /// Marca la cookie de sesion como `Secure` (true en Railway, false en local http).
    pub cookie_secure: bool,
    pub session_ttl_hours: i64,
    pub public_base_url: String,
    pub evidence_root: std::path::PathBuf,
    pub runner_token: String,
    /// AES-256 key for finding context secrets.
    pub context_key: [u8; 32],
    pub email_provider: String,
    pub email_from: Option<String>,
    pub resend_api_key: Option<String>,
    pub app_url: String,
    pub github_token: Option<String>,
    pub github_api_url: String,
    pub github_clone_base: String,
    /// Token del bot de Telegram. Sin el, las alertas solo se escriben en el log.
    pub telegram_bot_token: Option<String>,
    /// Chat del operador de la plataforma: recibe copia de toda alerta.
    pub telegram_operator_chat_id: Option<String>,
    pub demo: Option<DemoBootstrap>,
}

/// Datos de la empresa y el usuario demo que se crean al arrancar (idempotente).
#[derive(Clone, Debug)]
pub struct DemoBootstrap {
    pub admin_email: String,
    /// Si es None se genera una contrasena aleatoria y se muestra una vez en el log.
    pub admin_password: Option<String>,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let database_url = env::var("DATABASE_URL").context("DATABASE_URL is required")?;

        let bind_addr = match env::var("BIND_ADDR") {
            Ok(v) => v.parse().context("BIND_ADDR must be host:port")?,
            Err(_) => {
                let port: u16 = env::var("PORT")
                    .ok()
                    .map(|p| p.parse().context("PORT must be a number"))
                    .transpose()?
                    .unwrap_or(8080);
                SocketAddr::from(([0, 0, 0, 0], port))
            }
        };

        let demo = if flag("DEMO_BOOTSTRAP", true) {
            Some(DemoBootstrap {
                admin_email: env::var("DEMO_ADMIN_EMAIL")
                    .unwrap_or_else(|_| "admin@acme.test".to_owned()),
                admin_password: env::var("DEMO_ADMIN_PASSWORD")
                    .ok()
                    .filter(|p| !p.is_empty()),
            })
        } else {
            None
        };

        let runner_token = env::var("RUNNER_TOKEN").unwrap_or_else(|_| "dev-runner-token".into());
        let context_key = context_key(&runner_token);

        Ok(Self {
            database_url,
            bind_addr,
            cookie_secure: flag("COOKIE_SECURE", false),
            session_ttl_hours: env::var("SESSION_TTL_HOURS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(12),
            public_base_url: env::var("PUBLIC_BASE_URL")
                .unwrap_or_else(|_| "http://127.0.0.1:8080".into())
                .trim_end_matches('/')
                .to_owned(),
            evidence_root: std::env::var("HACKINFRA_EVIDENCE")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|_| std::path::PathBuf::from(".artifacts/evidence")),
            runner_token,
            context_key,
            email_provider: env::var("EMAIL_PROVIDER").unwrap_or_else(|_| "log".into()),
            email_from: env::var("EMAIL_FROM")
                .ok()
                .filter(|value| !value.is_empty()),
            resend_api_key: env::var("RESEND_API_KEY")
                .ok()
                .filter(|value| !value.is_empty()),
            app_url: env::var("APP_URL")
                .unwrap_or_else(|_| "http://localhost:3000".into())
                .trim_end_matches('/')
                .to_owned(),
            github_token: env::var("GITHUB_TOKEN")
                .ok()
                .filter(|value| !value.is_empty()),
            github_api_url: env::var("GITHUB_API_URL")
                .unwrap_or_else(|_| "https://api.github.com".into())
                .trim_end_matches('/')
                .to_owned(),
            github_clone_base: env::var("GITHUB_CLONE_BASE")
                .unwrap_or_else(|_| "https://github.com".into())
                .trim_end_matches('/')
                .to_owned(),
            telegram_bot_token: optional("TELEGRAM_BOT_TOKEN"),
            telegram_operator_chat_id: optional("TELEGRAM_OPERATOR_CHAT_ID").and_then(|raw| {
                let chat_id = crate::telegram::normalize_chat_id(&raw);
                if chat_id.is_none() {
                    tracing::warn!(
                        "TELEGRAM_OPERATOR_CHAT_ID must be a numeric chat id; ignoring it"
                    );
                }
                chat_id
            }),
            demo,
        })
    }
}

fn optional(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn context_key(runner_token: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};

    if let Ok(value) = env::var("CONTEXT_SECRET_KEY") {
        if let Ok(bytes) = hex::decode(value.trim()) {
            if bytes.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                return key;
            }
        }
        tracing::warn!("CONTEXT_SECRET_KEY must be 64 hex chars; deriving a demo key");
    } else {
        tracing::warn!(
            "CONTEXT_SECRET_KEY is not set; deriving the context encryption key from RUNNER_TOKEN"
        );
    }
    let mut hash = Sha256::new();
    hash.update(b"hackinfra-context-v1:");
    hash.update(runner_token.as_bytes());
    hash.finalize().into()
}

fn flag(name: &str, default: bool) -> bool {
    match env::var(name) {
        Ok(v) => matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"),
        Err(_) => default,
    }
}
