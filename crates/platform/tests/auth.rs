//! Tests de integracion: requieren DATABASE_URL apuntando a un Postgres donde el
//! usuario pueda crear bases (sqlx::test crea una base efimera por test).

use std::sync::Arc;

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use platform::{bootstrap, config::DemoBootstrap, AppState, Config};
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;

const EMAIL: &str = "admin@acme.test";
const PASSWORD: &str = "correct-horse-battery";

async fn setup(db: PgPool) -> Router {
    let demo = DemoBootstrap {
        admin_email: EMAIL.into(),
        admin_password: Some(PASSWORD.into()),
    };
    bootstrap::ensure_demo(&db, &demo).await.unwrap();
    let config = Config {
        database_url: String::new(),
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        cookie_secure: false,
        session_ttl_hours: 1,
        public_base_url: "http://127.0.0.1:8080".into(),
        evidence_root: std::path::PathBuf::from("/tmp/hackinfra-test-evidence"),
        runner_token: "test-runner".into(),
        context_key: [9u8; 32],
        email_provider: "log".into(),
        email_from: None,
        resend_api_key: None,
        app_url: "http://localhost:3000".into(),
        github_token: None,
        github_api_url: "https://api.github.com".into(),
        github_clone_base: "https://github.com".into(),
        telegram_bot_token: None,
        telegram_operator_chat_id: None,
        demo: Some(demo),
    };
    platform::app(AppState {
        db,
        config: Arc::new(config),
    })
}

async fn call(app: &Router, req: Request<Body>) -> (StatusCode, Option<String>, Value) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let cookie = res
        .headers()
        .get(header::SET_COOKIE)
        .map(|v| v.to_str().unwrap().to_owned());
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, cookie, body)
}

fn login_req(email: &str, password: &str) -> Request<Body> {
    Request::post("/api/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "email": email, "password": password }).to_string(),
        ))
        .unwrap()
}

fn get_with_cookie(uri: &str, cookie: &str) -> Request<Body> {
    Request::get(uri)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .unwrap()
}

#[sqlx::test(migrator = "platform::MIGRATOR")]
async fn bootstrap_is_idempotent(db: PgPool) {
    let demo = DemoBootstrap {
        admin_email: EMAIL.into(),
        admin_password: Some(PASSWORD.into()),
    };
    let a = bootstrap::ensure_demo(&db, &demo).await.unwrap();
    let b = bootstrap::ensure_demo(&db, &demo).await.unwrap();
    assert_eq!(a, b);
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&db)
        .await
        .unwrap();
    let settings: i64 = sqlx::query_scalar("SELECT count(*) FROM tenant_settings")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!((users, settings), (1, 1));
}

#[sqlx::test(migrator = "platform::MIGRATOR")]
async fn login_me_logout_flow(db: PgPool) {
    let app = setup(db).await;

    let (status, set_cookie, body) = call(&app, login_req(EMAIL, PASSWORD)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["user"]["role"], "admin");
    assert_eq!(body["can_approve"], true);
    assert_eq!(body["org"]["name"], "Acme Corp");
    let set_cookie = set_cookie.expect("session cookie");
    assert!(set_cookie.contains("HttpOnly"));
    let cookie = set_cookie.split(';').next().unwrap().to_owned();

    let (status, _, body) = call(&app, get_with_cookie("/api/v1/me", &cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["email"], EMAIL);

    let (status, _, body) = call(&app, get_with_cookie("/api/v1/org", &cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["name"], "Acme Corp");

    let logout = Request::post("/api/v1/auth/logout")
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = call(&app, logout).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, _, body) = call(&app, get_with_cookie("/api/v1/me", &cookie)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], "unauthorized");
}

#[sqlx::test(migrator = "platform::MIGRATOR")]
async fn bearer_token_is_accepted(db: PgPool) {
    let app = setup(db).await;
    let (_, _, body) = call(&app, login_req(EMAIL, PASSWORD)).await;
    let token = body["token"].as_str().unwrap();
    let req = Request::get("/api/v1/me")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = call(&app, req).await;
    assert_eq!(status, StatusCode::OK);
}

#[sqlx::test(migrator = "platform::MIGRATOR")]
async fn bad_credentials_are_rejected(db: PgPool) {
    let app = setup(db).await;
    for (email, password) in [(EMAIL, "wrong"), ("nobody@acme.test", PASSWORD)] {
        let (status, cookie, body) = call(&app, login_req(email, password)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(cookie.is_none());
        assert_eq!(body["error"]["code"], "invalid_credentials");
    }
    let (status, _, body) = call(&app, login_req("", "")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["error"]["code"], "validation_failed");
}

#[sqlx::test(migrator = "platform::MIGRATOR")]
async fn me_requires_session(db: PgPool) {
    let app = setup(db).await;
    let (status, _, _) = call(&app, get_with_cookie("/api/v1/me", "hi_session=deadbeef")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call(
        &app,
        Request::get("/api/v1/me").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// Reglas de negocio que la migracion garantiza aunque falle la capa API.
#[sqlx::test(migrator = "platform::MIGRATOR")]
async fn schema_invariants(db: PgPool) {
    let demo = DemoBootstrap {
        admin_email: EMAIL.into(),
        admin_password: Some(PASSWORD.into()),
    };
    let tenant = bootstrap::ensure_demo(&db, &demo).await.unwrap();

    let service: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO services (tenant_id, host, ports, criticality, verify_token)
         VALUES ($1, 'pagos.acme.test', '{443}', 'high', 't') RETURNING id",
    )
    .bind(tenant)
    .fetch_one(&db)
    .await
    .unwrap();
    let scan: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO scans (tenant_id, service_id, trigger) VALUES ($1, $2, 'manual') RETURNING id",
    )
    .bind(tenant)
    .bind(service)
    .fetch_one(&db)
    .await
    .unwrap();

    let insert_job = "INSERT INTO jobs (tenant_id, kind, service_id, scan_id, criticality, priority, max_tokens, deadline_seconds)
                      VALUES ($1, 'scan', $2, $3, 'high', 1, 1000, 600)";

    // Sin verified_at no se puede crear un job.
    let err = sqlx::query(insert_job)
        .bind(tenant)
        .bind(service)
        .bind(scan)
        .execute(&db)
        .await;
    assert!(err.unwrap_err().to_string().contains("not verified"));

    sqlx::query("UPDATE services SET verified_at = now() WHERE id = $1")
        .bind(service)
        .execute(&db)
        .await
        .unwrap();
    sqlx::query(insert_job)
        .bind(tenant)
        .bind(service)
        .bind(scan)
        .execute(&db)
        .await
        .unwrap();

    // Upsert por fingerprint: el mismo (servicio, fingerprint) no se duplica.
    let insert_finding = "INSERT INTO findings (tenant_id, seq, service_id, fingerprint, host, port, title, severity)
                          VALUES ($1, $2, $3, 'fp-1', 'pagos.acme.test', 443, 'x', 'high')";
    sqlx::query(insert_finding)
        .bind(tenant)
        .bind(1i64)
        .bind(service)
        .execute(&db)
        .await
        .unwrap();
    assert!(sqlx::query(insert_finding)
        .bind(tenant)
        .bind(2i64)
        .bind(service)
        .execute(&db)
        .await
        .is_err());

    // Rechazo sin motivo y doble decision son invalidos.
    let finding: uuid::Uuid = sqlx::query_scalar("SELECT id FROM findings")
        .fetch_one(&db)
        .await
        .unwrap();
    let user: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users")
        .fetch_one(&db)
        .await
        .unwrap();
    let decide = "INSERT INTO decisions (tenant_id, finding_id, user_id, action, reason) VALUES ($1, $2, $3, $4, $5)";
    assert!(sqlx::query(decide)
        .bind(tenant)
        .bind(finding)
        .bind(user)
        .bind("reject")
        .bind("   ")
        .execute(&db)
        .await
        .is_err());
    sqlx::query(decide)
        .bind(tenant)
        .bind(finding)
        .bind(user)
        .bind("approve")
        .bind(None::<String>)
        .execute(&db)
        .await
        .unwrap();
    assert!(sqlx::query(decide)
        .bind(tenant)
        .bind(finding)
        .bind(user)
        .bind("reject")
        .bind("otro motivo")
        .execute(&db)
        .await
        .is_err());
}
