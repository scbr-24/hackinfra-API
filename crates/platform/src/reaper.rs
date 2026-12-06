use crate::AppState;
use sqlx::Row;
use tokio::time::{interval, Duration};

pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        let mut ticker = interval(Duration::from_secs(5));
        loop {
            ticker.tick().await;
            if let Err(err) = reap(&state).await {
                tracing::error!(error = %err, "lease reaper failed");
            }
        }
    });
}

async fn reap(state: &AppState) -> anyhow::Result<()> {
    let rows = sqlx::query(
        "SELECT l.id, l.job_id FROM leases l
         WHERE l.released_at IS NULL AND l.expires_at < now()",
    )
    .fetch_all(&state.db)
    .await?;

    for row in rows {
        let lease_id: uuid::Uuid = row.get("id");
        let job_id: uuid::Uuid = row.get("job_id");
        let mut tx = state.db.begin().await?;
        sqlx::query(
            "UPDATE jobs SET state='FAILED', error_code='lease_expired',
             error_detail='runner lease expired', finished_at=now()
             WHERE id=$1 AND state IN ('LEASED','PROVISIONING','RUNNING','PAUSED','COLLECTING')",
        )
        .bind(job_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE leases SET released_at=now(), release_reason='expired' WHERE id=$1")
            .bind(lease_id)
            .execute(&mut *tx)
            .await?;
        let scan_id: Option<uuid::Uuid> =
            sqlx::query_scalar("SELECT scan_id FROM jobs WHERE id=$1")
                .bind(job_id)
                .fetch_one(&mut *tx)
                .await?;
        sqlx::query(
            "UPDATE scans SET status='failed', completed_at=now()
             WHERE id IN (SELECT scan_id FROM jobs WHERE id=$1 AND scan_id IS NOT NULL)",
        )
        .bind(job_id)
        .execute(&mut *tx)
        .await?;
        if let Some(scan_id) = scan_id {
            let tenant_id: uuid::Uuid =
                sqlx::query_scalar("SELECT tenant_id FROM jobs WHERE id=$1")
                    .bind(job_id)
                    .fetch_one(&mut *tx)
                    .await?;
            let _ = crate::email::enqueue(
                &mut tx,
                tenant_id,
                "scan_failed",
                None,
                Some(scan_id),
                format!("scan_failed:{scan_id}:{job_id}"),
            )
            .await;
        }
        sqlx::query("UPDATE microvms SET ended_at=now() WHERE lease_id=$1")
            .bind(lease_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO job_events (job_id, to_state, actor, detail)
             VALUES ($1,'FAILED','reaper',$2)",
        )
        .bind(job_id)
        .bind(serde_json::json!({ "reason": "lease_expired" }))
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM finding_context_secrets
             WHERE request_id IN (
                 SELECT id FROM finding_context_requests WHERE response_job_id=$1
             )",
        )
        .bind(job_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        tracing::warn!(%job_id, "expired lease reaped");
    }
    reap_stuck_jobs(state).await?;
    Ok(())
}

async fn reap_stuck_jobs(state: &AppState) -> anyhow::Result<()> {
    let rows = sqlx::query(
        "SELECT id, state, scan_id FROM jobs
         WHERE state IN ('QUEUED','LEASED','PROVISIONING','RUNNING','PAUSED','COLLECTING')
           AND created_at + (deadline_seconds || ' seconds')::interval < now()",
    )
    .fetch_all(&state.db)
    .await?;
    for row in rows {
        let job_id: uuid::Uuid = row.get("id");
        let job_state: String = row.get("state");
        let scan_id: Option<uuid::Uuid> = row.get("scan_id");
        let mut tx = state.db.begin().await?;
        let tenant_id: Option<uuid::Uuid> = sqlx::query_scalar(
            "UPDATE jobs SET state='FAILED', error_code='deadline_exceeded',
                    error_detail='job deadline exceeded', finished_at=now()
             WHERE id=$1 AND state=$2 RETURNING tenant_id",
        )
        .bind(job_id)
        .bind(&job_state)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(tenant_id) = tenant_id else {
            tx.rollback().await?;
            continue;
        };
        sqlx::query(
            "UPDATE leases SET released_at=now(), release_reason='failed'
             WHERE job_id=$1 AND released_at IS NULL",
        )
        .bind(job_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE microvms SET ended_at=now() WHERE job_id=$1 AND ended_at IS NULL")
            .bind(job_id)
            .execute(&mut *tx)
            .await?;
        if let Some(scan_id) = scan_id {
            sqlx::query("UPDATE scans SET status='failed', completed_at=now() WHERE id=$1")
                .bind(scan_id)
                .execute(&mut *tx)
                .await?;
            let _ = crate::email::enqueue(
                &mut tx,
                tenant_id,
                "scan_failed",
                None,
                Some(scan_id),
                format!("scan_failed:{scan_id}:{job_id}"),
            )
            .await;
        }
        sqlx::query(
            "INSERT INTO job_events (job_id, from_state, to_state, actor, detail)
             VALUES ($1,$2,'FAILED','reaper',$3)",
        )
        .bind(job_id)
        .bind(&job_state)
        .bind(serde_json::json!({ "reason": "deadline_exceeded" }))
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM finding_context_secrets
             WHERE request_id IN (
                 SELECT id FROM finding_context_requests WHERE response_job_id=$1
             )",
        )
        .bind(job_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        tracing::warn!(%job_id, %job_state, "stuck job reaped");
    }
    Ok(())
}
