use axum::{extract::State, Json};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    auth::CurrentUser,
    error::{ApiError, ApiResult},
    AppState,
};

#[derive(Serialize, Deserialize, Clone)]
pub struct Events {
    pub new_finding: bool,
    pub pending_approval: bool,
    pub context_request: bool,
    pub scan_failed: bool,
}

impl Default for Events {
    fn default() -> Self {
        Self {
            new_finding: true,
            pending_approval: true,
            context_request: true,
            scan_failed: false,
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct NotificationSettings {
    pub emails: Vec<String>,
    pub events: Events,
    pub digest: String,
    /// Chats de Telegram que reciben alerta por hallazgos criticos y altos.
    #[serde(default)]
    pub telegram_chat_ids: Vec<String>,
}

impl Default for NotificationSettings {
    fn default() -> Self {
        Self {
            emails: Vec::new(),
            events: Events::default(),
            digest: "immediate".into(),
            telegram_chat_ids: Vec::new(),
        }
    }
}

#[derive(Deserialize)]
pub struct PutBody {
    #[serde(default)]
    pub emails: Vec<String>,
    #[serde(default)]
    pub events: Events,
    #[serde(default = "immediate")]
    pub digest: String,
    /// Ausente = conservar la lista guardada (clientes que aun no envian el campo).
    #[serde(default)]
    pub telegram_chat_ids: Option<Vec<String>>,
}

fn immediate() -> String {
    "immediate".into()
}

pub async fn get_notifications(
    State(state): State<AppState>,
    user: CurrentUser,
) -> ApiResult<Json<NotificationSettings>> {
    let row = sqlx::query(
        "SELECT emails, events, digest, telegram_chat_ids
         FROM notification_settings WHERE tenant_id=$1",
    )
    .bind(user.tenant_id)
    .fetch_optional(&state.db)
    .await?;
    use sqlx::Row;
    Ok(Json(match row {
        Some(row) => NotificationSettings {
            emails: row.get("emails"),
            events: serde_json::from_value(row.get("events")).unwrap_or_default(),
            digest: row.get("digest"),
            telegram_chat_ids: row.get("telegram_chat_ids"),
        },
        None => NotificationSettings::default(),
    }))
}

pub async fn put_notifications(
    State(state): State<AppState>,
    user: CurrentUser,
    Json(body): Json<PutBody>,
) -> ApiResult<Json<NotificationSettings>> {
    user.require_manager()?;
    if !matches!(body.digest.as_str(), "immediate" | "hourly" | "daily") {
        return Err(ApiError::validation(json!({ "digest": "invalido" })));
    }
    let mut invalid = serde_json::Map::new();
    let mut emails = Vec::new();
    for email in &body.emails {
        let email = email.trim();
        let valid = email.len() <= 254
            && email.matches('@').count() == 1
            && email
                .split('@')
                .nth(1)
                .map(|domain| domain.contains('.'))
                .unwrap_or(false);
        if valid {
            emails.push(email.to_lowercase());
        } else {
            invalid.insert("emails".into(), json!("correo invalido"));
        }
    }
    emails.sort();
    emails.dedup();
    let any_event = body.events.new_finding
        || body.events.pending_approval
        || body.events.context_request
        || body.events.scan_failed;
    if any_event && emails.is_empty() {
        invalid.insert("emails".into(), json!("requerido con eventos activos"));
    }
    let telegram_chat_ids = match &body.telegram_chat_ids {
        Some(raw) => {
            let mut chats = Vec::new();
            for chat in raw {
                match crate::telegram::normalize_chat_id(chat) {
                    Some(chat) => chats.push(chat),
                    None => {
                        invalid.insert(
                            "telegram_chat_ids".into(),
                            json!("chat id invalido: debe ser numerico, ej. 123456789"),
                        );
                    }
                }
            }
            chats.sort();
            chats.dedup();
            if chats.len() > 20 {
                invalid.insert("telegram_chat_ids".into(), json!("maximo 20 chats"));
            }
            Some(chats)
        }
        None => None,
    };
    if !invalid.is_empty() {
        return Err(ApiError::validation(serde_json::Value::Object(invalid)));
    }
    let events = serde_json::to_value(&body.events).unwrap_or_else(|_| json!({}));
    let telegram_chat_ids: Vec<String> = sqlx::query_scalar(
        "INSERT INTO notification_settings
         (tenant_id, emails, events, digest, updated_at, telegram_chat_ids)
         VALUES ($1,$2,$3,$4,now(),COALESCE($5,'{}'::text[]))
         ON CONFLICT (tenant_id) DO UPDATE
         SET emails=$2, events=$3, digest=$4, updated_at=now(),
             telegram_chat_ids=COALESCE($5, notification_settings.telegram_chat_ids)
         RETURNING telegram_chat_ids",
    )
    .bind(user.tenant_id)
    .bind(&emails)
    .bind(&events)
    .bind(&body.digest)
    .bind(&telegram_chat_ids)
    .fetch_one(&state.db)
    .await?;
    Ok(Json(NotificationSettings {
        emails,
        events: body.events,
        digest: body.digest,
        telegram_chat_ids,
    }))
}

pub fn event_enabled(events: &Value, event: &str) -> bool {
    events
        .get(event)
        .and_then(Value::as_bool)
        .unwrap_or(matches!(
            event,
            "new_finding" | "pending_approval" | "context_request"
        ))
}
