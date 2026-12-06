//! Protocolo v1 entre la plataforma HackInfra y el runner.
//!
//! Los valores de dominio son los canonicos de la base: ingles, snake_case.
//! La UI traduce a espanol en su capa de adaptacion.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const PROTOCOL_VERSION: &str = "v1";
pub const API_PREFIX: &str = "/api/v1";
pub const INTERNAL_PREFIX: &str = "/internal/v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum JobState {
    Queued,
    Leased,
    Provisioning,
    Running,
    Paused,
    WaitingContext,
    Collecting,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Exploiting,
    Patching,
    Validating,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Criticality {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Investigating,
    PendingApproval,
    Approved,
    Rejected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanTrigger {
    Initial,
    Change,
    Manual,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobSpec {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub service_id: Uuid,
    pub kind: String,
    pub state: JobState,
    pub criticality: Criticality,
    pub target_host: String,
    pub target_ports: Vec<i32>,
    pub max_tokens: i64,
    pub deadline_seconds: i32,
    pub scan: Option<ScanSpec>,
    pub finding: Option<FindingSpec>,
    #[serde(default)]
    pub context: Option<ContextSpec>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContextSpec {
    pub request_id: Uuid,
    pub message: String,
    #[serde(default)]
    pub values: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub secret_refs: std::collections::BTreeMap<String, Uuid>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanSpec {
    pub trigger: ScanTrigger,
    pub repo: Option<String>,
    pub git_ref: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FindingSpec {
    pub id: Uuid,
    pub title: String,
    pub severity: String,
    pub port: i32,
    pub cve: Option<String>,
    pub cwe: Option<String>,
    pub impact: Option<String>,
    pub fix_note: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LeaseGrant {
    pub lease_id: Uuid,
    pub epoch: i32,
    pub expires_at_ms: i64,
    pub job: JobSpec,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LeaseCommand {
    pub command: String,
    pub created_at_ms: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Heartbeat {
    pub runner_id: Uuid,
    pub active: Vec<ActiveLease>,
    pub providers: Vec<ProviderHealth>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ActiveLease {
    pub lease_id: Uuid,
    pub epoch: i32,
    pub stage: Option<Stage>,
    pub tokens_used: u64,
    pub inference_provider: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProviderHealth {
    pub name: String,
    pub status: String,
    pub last_error: Option<String>,
    pub last_ok_ms: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HeartbeatResponse {
    pub commands: Vec<LeaseCommand>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArtifactMeta {
    pub name: String,
    pub kind: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UploadTarget {
    pub name: String,
    pub kind: String,
    pub key: String,
    pub url: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CompleteRequest {
    pub lease_id: Uuid,
    pub epoch: i32,
    pub manifest_sha256: String,
    pub files: Vec<UploadedArtifact>,
    pub result: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UploadedArtifact {
    pub name: String,
    pub kind: String,
    pub key: String,
    pub bytes: u64,
    pub sha256: String,
}
