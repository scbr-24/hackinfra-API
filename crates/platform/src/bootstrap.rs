//! Bootstrap idempotente de la empresa demo (Acme Corp) y su usuario administrador.

use anyhow::Result;
use sqlx::PgPool;
use uuid::Uuid;

use crate::{auth, config::DemoBootstrap};

pub const DEMO_TENANT_SLUG: &str = "acme";
pub const DEMO_TENANT_NAME: &str = "Acme Corp";

/// Crea (si no existen) la empresa demo, su configuracion por defecto y el usuario admin.
/// Nunca sobreescribe la contrasena de un usuario existente.
pub async fn ensure_demo(db: &PgPool, demo: &DemoBootstrap) -> Result<Uuid> {
    let mut tx = db.begin().await?;

    let tenant_id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO tenants (slug, name) VALUES ($1, $2)
        ON CONFLICT (slug) DO UPDATE SET slug = EXCLUDED.slug
        RETURNING id
        "#,
    )
    .bind(DEMO_TENANT_SLUG)
    .bind(DEMO_TENANT_NAME)
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query("INSERT INTO tenant_settings (tenant_id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;

    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE lower(email) = lower($1))")
            .bind(&demo.admin_email)
            .fetch_one(&mut *tx)
            .await?;

    if !exists {
        let (password, generated) = match &demo.admin_password {
            Some(p) => (p.clone(), false),
            None => (auth::new_token()[..16].to_owned(), true),
        };
        let hash = tokio::task::spawn_blocking(move || {
            auth::hash_password(&password).map(|h| (h, password))
        })
        .await??;
        sqlx::query(
            "INSERT INTO users (tenant_id, email, name, password_hash, role) VALUES ($1, $2, $3, $4, 'admin')",
        )
        .bind(tenant_id)
        .bind(&demo.admin_email)
        .bind("Administrador Acme")
        .bind(&hash.0)
        .execute(&mut *tx)
        .await?;

        if generated {
            tracing::warn!(
                email = %demo.admin_email,
                password = %hash.1,
                "demo admin created with a generated password (set DEMO_ADMIN_PASSWORD to choose one)"
            );
        } else {
            tracing::info!(email = %demo.admin_email, "demo admin created");
        }
    }

    tx.commit().await?;
    Ok(tenant_id)
}
