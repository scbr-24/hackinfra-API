use serde_json::{json, Value};
use uuid::Uuid;

pub async fn load(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    service_id: Uuid,
    tenant_id: Uuid,
) -> Result<Option<(Value, Option<Uuid>)>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT sa.login_url, sa.username, sa.notes, ss.id AS secret_id
         FROM service_access sa
         LEFT JOIN service_secrets ss
           ON ss.service_id=sa.service_id AND ss.field_key='password'
         WHERE sa.service_id=$1 AND sa.tenant_id=$2",
    )
    .bind(service_id)
    .bind(tenant_id)
    .fetch_optional(&mut **tx)
    .await?;
    use sqlx::Row;
    Ok(row.and_then(|row| {
        let login_url: Option<String> = row.get("login_url");
        let username: Option<String> = row.get("username");
        let notes: Option<String> = row.get("notes");
        let secret_id: Option<Uuid> = row.get("secret_id");
        if login_url.is_none() && username.is_none() && notes.is_none() && secret_id.is_none() {
            return None;
        }
        Some((
            json!({
                "login_url": login_url,
                "username": username,
                "notes": notes,
                "password_ref": secret_id.map(|id| id.to_string()),
            }),
            secret_id,
        ))
    }))
}
