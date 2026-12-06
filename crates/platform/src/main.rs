use std::sync::Arc;

use anyhow::Context;
use platform::{app, bootstrap, AppState, Config, MIGRATOR};
use sqlx::postgres::PgPoolOptions;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "platform=info,tower_http=info".into()),
        )
        .init();

    let config = Config::from_env()?;
    let db = PgPoolOptions::new()
        .max_connections(10)
        .connect(&config.database_url)
        .await
        .context("connect to Postgres")?;

    MIGRATOR.run(&db).await.context("run migrations")?;

    if let Some(demo) = &config.demo {
        bootstrap::ensure_demo(&db, demo)
            .await
            .context("demo bootstrap")?;
    }

    let listener = tokio::net::TcpListener::bind(config.bind_addr).await?;
    tracing::info!(addr = %config.bind_addr, "platform listening");

    let state = AppState {
        db,
        config: Arc::new(config),
    };
    platform::reaper::spawn(state.clone());
    platform::email::spawn(state.clone());
    platform::telegram::spawn(state.clone());
    axum::serve(listener, app(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
