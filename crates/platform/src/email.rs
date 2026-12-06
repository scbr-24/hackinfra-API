use crate::{routes::settings, AppState};
use serde_json::Value;
use sqlx::Row;
use std::time::Duration;
use tokio::time::interval;

pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        let mut ticker = interval(Duration::from_secs(10));
        loop {
            ticker.tick().await;
            if let Err(err) = tick(&state).await {
                tracing::error!(error = %err, "email worker failed");
            }
        }
    });
}

pub async fn enqueue(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant_id: uuid::Uuid,
    event: &str,
    finding_id: Option<uuid::Uuid>,
    scan_id: Option<uuid::Uuid>,
    dedupe_key: String,
) -> Result<(), sqlx::Error> {
    let row = sqlx::query("SELECT emails, events FROM notification_settings WHERE tenant_id=$1")
        .bind(tenant_id)
        .fetch_optional(&mut **tx)
        .await?;
    let defaults = settings::Events::default();
    let (emails, events): (Vec<String>, Value) = match row {
        Some(row) => (row.get("emails"), row.get("events")),
        None => (
            Vec::new(),
            serde_json::to_value(defaults).unwrap_or_else(|_| Value::Null),
        ),
    };
    if emails.is_empty() || !settings::event_enabled(&events, event) {
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO email_outbox
         (tenant_id, event, finding_id, scan_id, dedupe_key)
         VALUES ($1,$2,$3,$4,$5)
         ON CONFLICT (dedupe_key) DO NOTHING",
    )
    .bind(tenant_id)
    .bind(event)
    .bind(finding_id)
    .bind(scan_id)
    .bind(dedupe_key)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn tick(state: &AppState) -> anyhow::Result<()> {
    let mut tx = state.db.begin().await?;
    let rows = sqlx::query(
        "SELECT id, tenant_id, event, finding_id, scan_id, attempts
         FROM email_outbox
         WHERE status='pending' AND next_attempt_at <= now() AND attempts < 5
         ORDER BY next_attempt_at
         FOR UPDATE SKIP LOCKED LIMIT 10",
    )
    .fetch_all(&mut *tx)
    .await?;
    let mut jobs = Vec::new();
    for row in rows {
        jobs.push((
            row.get::<uuid::Uuid, _>("id"),
            row.get::<uuid::Uuid, _>("tenant_id"),
            row.get::<String, _>("event"),
            row.get::<Option<uuid::Uuid>, _>("finding_id"),
            row.get::<Option<uuid::Uuid>, _>("scan_id"),
            row.get::<i32, _>("attempts"),
        ));
    }
    if jobs.is_empty() {
        tx.rollback().await?;
        return Ok(());
    }
    for (id, tenant_id, event, finding_id, scan_id, attempts) in jobs {
        // Destinatarios por fila: un lote puede mezclar filas de varios tenants.
        let emails: Vec<String> =
            sqlx::query_scalar("SELECT emails FROM notification_settings WHERE tenant_id=$1")
                .bind(tenant_id)
                .fetch_optional(&mut *tx)
                .await?
                .unwrap_or_default();
        let subject = match event.as_str() {
            "new_finding" => "Nuevo hallazgo detectado",
            "pending_approval" => "Hallazgo pendiente de aprobacion",
            "context_request" => "Se necesita contexto para continuar",
            "scan_failed" => "Un escaneo fallo",
            _ => "HackInfra",
        };
        let link = finding_id
            .map(|id| format!("{}/vulnerabilidades?hallazgo={id}", state.config.app_url))
            .or_else(|| scan_id.map(|id| format!("{}/servicios?scan={id}", state.config.app_url)))
            .unwrap_or_else(|| state.config.app_url.clone());
        let body = format!("{subject}. Revisa el detalle en {link}");
        match send(state, &emails, subject, &body).await {
            Ok(()) => {
                sqlx::query(
                    "UPDATE email_outbox SET status='sent', sent_at=now(), last_error=NULL WHERE id=$1",
                )
                .bind(id)
                .execute(&mut *tx)
                .await?;
            }
            Err(err) => {
                let attempts = attempts + 1;
                let backoff = 2_i64.pow(attempts.min(5) as u32) * 10;
                sqlx::query(
                    "UPDATE email_outbox SET attempts=$2,
                            next_attempt_at=now() + ($3 || ' seconds')::interval,
                            last_error=$4,
                            status=CASE WHEN $2 >= 5 THEN 'failed' ELSE 'pending' END
                     WHERE id=$1",
                )
                .bind(id)
                .bind(attempts)
                .bind(backoff.to_string())
                .bind(format!("{err:#}"))
                .execute(&mut *tx)
                .await?;
            }
        }
    }
    tx.commit().await?;
    Ok(())
}

async fn send(
    state: &AppState,
    emails: &[String],
    subject: &str,
    body: &str,
) -> anyhow::Result<()> {
    if emails.is_empty() {
        return Ok(());
    }
    match state.config.email_provider.as_str() {
        "resend" => {
            let key = state
                .config
                .resend_api_key
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("RESEND_API_KEY missing"))?;
            let from = state
                .config
                .email_from
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("EMAIL_FROM missing"))?;
            let client = reqwest::Client::new();
            let response = client
                .post("https://api.resend.com/emails")
                .bearer_auth(key)
                .json(&serde_json::json!({
                    "from": from,
                    "to": emails,
                    "subject": subject,
                    "text": body,
                }))
                .send()
                .await?;
            if !response.status().is_success() {
                anyhow::bail!("resend returned {}", response.status());
            }
        }
        _ => {
            tracing::info!(to = ?emails, subject, body, "email (log provider)");
        }
    }
    Ok(())
}
