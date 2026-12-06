//! Alertas por Telegram para hallazgos criticos y altos (Telegram Bot API).
//!
//! Mismo patron que `email.rs`: outbox en Postgres + worker con reintentos. Se
//! encola una fila por chat y por hallazgo, asi que un hallazgo avisa una sola
//! vez a cada chat aunque vuelva a aparecer en escaneos posteriores.
//!
//! Sin `TELEGRAM_BOT_TOKEN` el worker solo escribe el mensaje en el log.

use std::time::Duration;

use serde_json::json;
use sqlx::Row;
use tokio::time::interval;
use uuid::Uuid;

use crate::{AppState, Config};

const MAX_ATTEMPTS: i32 = 5;

/// Severidades que disparan un mensaje.
pub fn alertable(severity: &str) -> bool {
    matches!(severity, "critical" | "high")
}

/// Valida un chat id de Telegram: entero, negativo para grupos y canales
/// (ej. `123456789`, `-1001234567890`). `None` si no es valido.
pub fn normalize_chat_id(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let digits = raw.strip_prefix('-').unwrap_or(raw);
    if !(3..=20).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(raw.to_owned())
}

pub fn spawn(state: AppState) {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap_or_default();
    tokio::spawn(async move {
        let mut ticker = interval(Duration::from_secs(10));
        loop {
            ticker.tick().await;
            if let Err(err) = tick(&state, &client).await {
                tracing::error!(error = %err, "telegram worker failed");
            }
        }
    });
}

/// Encola la alerta de un hallazgo si su severidad es critica o alta.
///
/// Corre dentro de un savepoint de la transaccion del llamador: si algo falla
/// aqui se registra y se descarta, sin abortar la transaccion principal.
pub async fn enqueue_finding(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    config: &Config,
    tenant_id: Uuid,
    finding_id: Uuid,
    severity: &str,
) {
    if !alertable(severity) {
        return;
    }
    if let Err(err) = try_enqueue(tx, config, tenant_id, finding_id).await {
        tracing::error!(error = %err, %finding_id, "telegram enqueue failed");
    }
}

async fn try_enqueue(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    config: &Config,
    tenant_id: Uuid,
    finding_id: Uuid,
) -> Result<(), sqlx::Error> {
    let mut savepoint = sqlx::Acquire::begin(&mut *tx).await?;
    match insert_rows(&mut savepoint, config, tenant_id, finding_id).await {
        Ok(()) => savepoint.commit().await,
        Err(err) => {
            let _ = savepoint.rollback().await;
            Err(err)
        }
    }
}

async fn insert_rows(
    conn: &mut sqlx::PgConnection,
    config: &Config,
    tenant_id: Uuid,
    finding_id: Uuid,
) -> Result<(), sqlx::Error> {
    let mut chats: Vec<String> = sqlx::query_scalar(
        "SELECT telegram_chat_ids FROM notification_settings WHERE tenant_id=$1",
    )
    .bind(tenant_id)
    .fetch_optional(&mut *conn)
    .await?
    .unwrap_or_default();
    if let Some(operator) = &config.telegram_operator_chat_id {
        chats.push(operator.clone());
    }
    chats.sort();
    chats.dedup();
    for chat_id in chats {
        sqlx::query(
            "INSERT INTO telegram_outbox (tenant_id, finding_id, chat_id, dedupe_key)
             VALUES ($1,$2,$3,$4)
             ON CONFLICT (dedupe_key) DO NOTHING",
        )
        .bind(tenant_id)
        .bind(finding_id)
        .bind(&chat_id)
        .bind(format!("tg:{finding_id}:{chat_id}"))
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

enum Outcome {
    Sent,
    /// Fallo transitorio: se reintenta con backoff.
    Retry(String),
    /// Fallo definitivo (chat inexistente, bot bloqueado): no se reintenta.
    Permanent(String),
}

async fn tick(state: &AppState, client: &reqwest::Client) -> anyhow::Result<()> {
    let mut tx = state.db.begin().await?;
    let rows = sqlx::query(
        "SELECT o.id, o.finding_id, o.chat_id, o.attempts, f.severity, f.host
         FROM telegram_outbox o
         JOIN findings f ON f.id = o.finding_id
         WHERE o.status='pending' AND o.next_attempt_at <= now() AND o.attempts < $1
         ORDER BY o.next_attempt_at
         FOR UPDATE OF o SKIP LOCKED LIMIT 10",
    )
    .bind(MAX_ATTEMPTS)
    .fetch_all(&mut *tx)
    .await?;
    if rows.is_empty() {
        tx.rollback().await?;
        return Ok(());
    }
    for row in rows {
        let id: Uuid = row.get("id");
        let finding_id: Uuid = row.get("finding_id");
        let chat_id: String = row.get("chat_id");
        let attempts: i32 = row.get("attempts");
        let severity: String = row.get("severity");
        let host: String = row.get("host");
        let text = format!(
            "Alerta HackInfra\nHallazgo de severidad {} en {}.\nRevisa el detalle: {}/vulnerabilidades?hallazgo={finding_id}",
            severity_label(&severity),
            host,
            state.config.app_url
        );
        let (retry, error) = match send(state, client, &chat_id, &text).await {
            Outcome::Sent => {
                sqlx::query(
                    "UPDATE telegram_outbox SET status='sent', sent_at=now(), last_error=NULL
                     WHERE id=$1",
                )
                .bind(id)
                .execute(&mut *tx)
                .await?;
                continue;
            }
            Outcome::Retry(error) => (true, error),
            Outcome::Permanent(error) => (false, error),
        };
        let attempts = attempts + 1;
        let failed = !retry || attempts >= MAX_ATTEMPTS;
        let backoff = 2_i64.pow(attempts.min(MAX_ATTEMPTS) as u32) * 10;
        tracing::warn!(%finding_id, attempts, failed, error = %error, "telegram send failed");
        sqlx::query(
            "UPDATE telegram_outbox SET attempts=$2,
                    next_attempt_at=now() + ($3 || ' seconds')::interval,
                    last_error=$4,
                    status=CASE WHEN $5 THEN 'failed' ELSE 'pending' END
             WHERE id=$1",
        )
        .bind(id)
        .bind(attempts)
        .bind(backoff.to_string())
        .bind(error)
        .bind(failed)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

fn severity_label(severity: &str) -> &'static str {
    match severity {
        "critical" => "Crítica",
        "high" => "Alta",
        "medium" => "Media",
        _ => "Baja",
    }
}

async fn send(state: &AppState, client: &reqwest::Client, chat_id: &str, text: &str) -> Outcome {
    let Some(token) = state.config.telegram_bot_token.as_deref() else {
        tracing::info!(chat_id, text, "telegram (log, TELEGRAM_BOT_TOKEN not set)");
        return Outcome::Sent;
    };
    let url = format!("https://api.telegram.org/bot{token}/sendMessage");
    let body = json!({
        "chat_id": chat_id,
        "text": text,
        "link_preview_options": { "is_disabled": true },
    });
    let response = match client.post(url).json(&body).send().await {
        Ok(response) => response,
        // La URL lleva el token del bot: nunca debe llegar al log ni a la base.
        Err(err) => return Outcome::Retry(format!("request failed: {}", err.without_url())),
    };
    let status = response.status();
    if status.is_success() {
        return Outcome::Sent;
    }
    let detail: String = response
        .text()
        .await
        .unwrap_or_default()
        .chars()
        .take(300)
        .collect();
    let message = format!("telegram returned {status}: {detail}");
    // 400: chat inexistente; 403: el usuario no inicio o bloqueo el bot.
    if matches!(status.as_u16(), 400 | 403) {
        Outcome::Permanent(message)
    } else {
        Outcome::Retry(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_chat_ids() {
        assert_eq!(
            normalize_chat_id(" 123456789 ").as_deref(),
            Some("123456789")
        );
        assert_eq!(
            normalize_chat_id("-1001234567890").as_deref(),
            Some("-1001234567890")
        );
        assert_eq!(normalize_chat_id("@canal"), None);
        assert_eq!(normalize_chat_id("+56912345678"), None);
        assert_eq!(normalize_chat_id("12"), None);
        assert_eq!(normalize_chat_id("-"), None);
        assert_eq!(normalize_chat_id("12 34 56"), None);
    }

    #[test]
    fn only_critical_and_high_alert() {
        assert!(alertable("critical"));
        assert!(alertable("high"));
        assert!(!alertable("medium"));
        assert!(!alertable("low"));
    }
}
