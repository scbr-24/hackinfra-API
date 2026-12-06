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

        Ok(Self {
            database_url,
            bind_addr,
            cookie_secure: flag("COOKIE_SECURE", false),
            session_ttl_hours: env::var("SESSION_TTL_HOURS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(12),
            demo,
        })
    }
}

fn flag(name: &str, default: bool) -> bool {
    match env::var(name) {
        Ok(v) => matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"),
        Err(_) => default,
    }
}
