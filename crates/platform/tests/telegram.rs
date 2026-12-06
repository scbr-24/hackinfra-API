//! Alertas por Telegram: encolado por severidad y ajustes de chats.
//! Requiere DATABASE_URL (ver tests/auth.rs).

use std::sync::Arc;

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use platform::{bootstrap, config::DemoBootstrap, telegram, AppState, Config};
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const EMAIL: &str = "admin@acme.test";
const PASSWORD: &str = "correct-horse-battery";
const OPERATOR: &str = "100000001";

fn demo() -> DemoBootstrap {
    DemoBootstrap {
        admin_email: EMAIL.into(),
        admin_password: Some(PASSWORD.into()),
    }
}

fn config(operator: Option<&str>) -> Config {
    Config {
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
        telegram_operator_chat_id: operator.map(str::to_owned),
        demo: Some(demo()),
    }
}

async fn tenant(db: &PgPool) -> Uuid {
    bootstrap::ensure_demo(db, &demo()).await.unwrap();
    sqlx::query_scalar("SELECT id FROM tenants LIMIT 1")
        .fetch_one(db)
        .await
        .unwrap()
}

async fn finding(db: &PgPool, tenant_id: Uuid, seq: i64, severity: &str) -> Uuid {
    let service_id: Uuid = sqlx::query_scalar(
        "INSERT INTO services (tenant_id, host, ports, criticality, verify_token)
         VALUES ($1,$2,'{443}','high','token') RETURNING id",
    )
    .bind(tenant_id)
    .bind(format!("svc{seq}.acme.test"))
    .fetch_one(db)
    .await
    .unwrap();
    sqlx::query_scalar(
        "INSERT INTO findings
         (tenant_id, seq, service_id, fingerprint, host, port, title, severity)
         VALUES ($1,$2,$3,'fp','svc.acme.test',443,'Hallazgo',$4) RETURNING id",
    )
    .bind(tenant_id)
    .bind(1000 + seq)
    .bind(service_id)
    .bind(severity)
    .fetch_one(db)
    .await
    .unwrap()
}

async fn enqueue(db: &PgPool, config: &Config, tenant_id: Uuid, finding_id: Uuid, severity: &str) {
    let mut tx = db.begin().await.unwrap();
    telegram::enqueue_finding(&mut tx, config, tenant_id, finding_id, severity).await;
    tx.commit().await.unwrap();
}

async fn chats(db: &PgPool, finding_id: Uuid) -> Vec<String> {
    sqlx::query_scalar("SELECT chat_id FROM telegram_outbox WHERE finding_id=$1 ORDER BY chat_id")
        .bind(finding_id)
        .fetch_all(db)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "platform::MIGRATOR")]
async fn critical_and_high_findings_queue_one_row_per_chat(db: PgPool) {
    let tenant_id = tenant(&db).await;
    sqlx::query(
        "INSERT INTO notification_settings (tenant_id, telegram_chat_ids)
         VALUES ($1, '{200000002,-1003000000003}')",
    )
    .bind(tenant_id)
    .execute(&db)
    .await
    .unwrap();
    let config = config(Some(OPERATOR));

    let critical = finding(&db, tenant_id, 1, "critical").await;
    enqueue(&db, &config, tenant_id, critical, "critical").await;
    assert_eq!(
        chats(&db, critical).await,
        vec![OPERATOR, "-1003000000003", "200000002"]
    );

    // El mismo hallazgo visto otra vez no vuelve a avisar.
    enqueue(&db, &config, tenant_id, critical, "critical").await;
    assert_eq!(chats(&db, critical).await.len(), 3);

    let high = finding(&db, tenant_id, 2, "high").await;
    enqueue(&db, &config, tenant_id, high, "high").await;
    assert_eq!(chats(&db, high).await.len(), 3);
}

#[sqlx::test(migrator = "platform::MIGRATOR")]
async fn medium_and_low_findings_queue_nothing(db: PgPool) {
    let tenant_id = tenant(&db).await;
    let config = config(Some(OPERATOR));
    for (seq, severity) in [(1, "medium"), (2, "low")] {
        let id = finding(&db, tenant_id, seq, severity).await;
        enqueue(&db, &config, tenant_id, id, severity).await;
        assert!(chats(&db, id).await.is_empty(), "{severity}");
    }
}

#[sqlx::test(migrator = "platform::MIGRATOR")]
async fn no_chats_configured_queues_nothing(db: PgPool) {
    let tenant_id = tenant(&db).await;
    let id = finding(&db, tenant_id, 1, "critical").await;
    enqueue(&db, &config(None), tenant_id, id, "critical").await;
    assert!(chats(&db, id).await.is_empty());
}

async fn call(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, body)
}

fn put_settings(token: &str, body: Value) -> Request<Body> {
    Request::put("/api/v1/settings/notifications")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(body.to_string()))
        .unwrap()
}

#[sqlx::test(migrator = "platform::MIGRATOR")]
async fn settings_validate_and_keep_chat_ids(db: PgPool) {
    tenant(&db).await;
    let app = platform::app(AppState {
        db,
        config: Arc::new(config(None)),
    });
    let login = Request::post("/api/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "email": EMAIL, "password": PASSWORD }).to_string(),
        ))
        .unwrap();
    let (status, body) = call(&app, login).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token = body["token"].as_str().unwrap().to_owned();
    let base = json!({ "emails": ["sec@acme.test"], "digest": "immediate" });

    // Chat id mal formado: rechazado con error de campo.
    let mut bad = base.clone();
    bad["telegram_chat_ids"] = json!(["@micanal"]);
    let (status, body) = call(&app, put_settings(&token, bad)).await;
    assert!(status.is_client_error(), "{status} {body}");
    assert!(
        body["error"]["fields"]["telegram_chat_ids"].is_string(),
        "{body}"
    );

    // Valido: se recorta y se deduplica.
    let mut good = base.clone();
    good["telegram_chat_ids"] = json!([" 123456789 ", "123456789"]);
    let (status, body) = call(&app, put_settings(&token, good)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["telegram_chat_ids"], json!(["123456789"]));

    // Campo ausente: se conserva la lista guardada.
    let (status, body) = call(&app, put_settings(&token, base.clone())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["telegram_chat_ids"], json!(["123456789"]));

    // Lista vacia explicita: se borra.
    let mut clear = base;
    clear["telegram_chat_ids"] = json!([]);
    let (status, body) = call(&app, put_settings(&token, clear)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["telegram_chat_ids"], json!([]));
}
