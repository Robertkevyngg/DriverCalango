//! Trilha de auditoria: um registro JSON por evento (JSON Lines).
//!
//! Separada dos logs de diagnóstico (`tracing`): o log ajuda a depurar; a auditoria responde
//! "o que foi alterado nesta máquina, quando e com qual comando".
//! - Processo normal: pasta de dados do usuário (crate `directories`).
//! - Worker elevado: pasta protegida (`%ProgramData%\DriverCalango\audit\`,
//!   `/var/log/drivercalango/`), com `fsync` após cada registro.

use std::fmt;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::backup::BackupId;
use crate::error::Result;
use crate::exec::{ElevationMethod, ExitMeaning, Tool};
use crate::plan::{PlanId, PlanOutcome};
use crate::validate::Sha256Digest;

pub trait AuditSink: Send + Sync + fmt::Debug {
    fn record(&self, record: &AuditRecord) -> Result<()>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    pub schema_version: u32,
    pub ts: Timestamp,
    pub plan_id: Option<PlanId>,
    pub action_id: Option<u32>,
    pub elevated: bool,
    pub event: AuditEvent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum AuditEvent {
    ScanCompleted {
        scan_id: Uuid,
        devices: usize,
        warnings: usize,
    },
    PlanCreated {
        actions: usize,
        dry_run: bool,
    },
    ElevationRequested {
        method: ElevationMethod,
    },
    ElevationResult {
        granted: bool,
    },
    PlanRejected {
        reason: String,
    },
    CommandStarted {
        key: String,
        tool: Tool,
        args: Vec<String>,
    },
    CommandFinished {
        key: String,
        exit_code: Option<i32>,
        meaning: ExitMeaning,
        duration_ms: u64,
        /// Saídas truncadas (ex.: 16 KiB) + hash da saída completa.
        stdout_excerpt: String,
        stderr_excerpt: String,
        stdout_sha256: Sha256Digest,
    },
    VerificationPassed {
        subject: String,
        evidence: String,
    },
    VerificationFailed {
        subject: String,
        reason: String,
    },
    BackupCommitted {
        backup: BackupId,
        files: usize,
        bytes: u64,
    },
    PlanFinished {
        outcome: PlanOutcome,
    },
}
