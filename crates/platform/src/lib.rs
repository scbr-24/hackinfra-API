//! HackInfra Platform (Track A).

use std::sync::Arc;

use axum::Router;
use sqlx::PgPool;
use tower_http::{
    cors::{Any, CorsLayer},
    trace::TraceLayer,
};

pub mod auth;
pub mod bootstrap;
pub mod config;
pub mod crypto;
pub mod email;
pub mod error;
pub mod github;
pub mod integrations;
pub mod reaper;
pub mod routes;
pub mod service_context;
pub mod telegram;

pub use config::Config;

/// Migraciones embebidas (solo la canonica 20261205000000_init.sql).
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub config: Arc<Config>,
}

pub fn app(state: AppState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);
    routes::router(state)
        .layer(cors)
        .layer(TraceLayer::new_for_http())
}
