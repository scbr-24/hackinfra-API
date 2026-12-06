//! HackInfra Platform (Track A).

use std::sync::Arc;

use axum::Router;
use sqlx::PgPool;
use tower_http::trace::TraceLayer;

pub mod auth;
pub mod bootstrap;
pub mod config;
pub mod error;
pub mod routes;

pub use config::Config;

/// Migraciones embebidas (solo la canonica 20261205000000_init.sql).
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub config: Arc<Config>,
}

pub fn app(state: AppState) -> Router {
    routes::router(state).layer(TraceLayer::new_for_http())
}
