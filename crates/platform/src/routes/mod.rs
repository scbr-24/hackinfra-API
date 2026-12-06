use axum::{
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};

use crate::AppState;

pub mod auth;

pub fn router(state: AppState) -> Router {
    let api_v1 = Router::new()
        .route("/auth/login", post(auth::login))
        .route("/auth/logout", post(auth::logout))
        .route("/me", get(auth::me))
        .route("/org", get(auth::org));

    Router::new()
        .route("/healthz", get(healthz))
        .nest("/api/v1", api_v1)
        .with_state(state)
}

async fn healthz() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}
