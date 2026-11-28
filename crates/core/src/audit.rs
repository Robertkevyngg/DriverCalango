//! Trilha de auditoria: um registro JSON por evento (JSON Lines).
//!
//! Separada dos logs de diagnóstico (`tracing`): o log ajuda a depurar; a auditoria responde
//! "o que foi executado nesta máquina, quando, com qual comando e com que resultado".
//! - Processo normal: pasta de estado do usuário (`UserPaths::audit`).
//! - Worker elevado (Etapa 3): pasta protegida (`%ProgramData%\DriverCalango\audit\`,
//!   `/var/log/drivercalango/`), com `fsync` após cada registro.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use jiff::Timestamp;
use jiff::civil::Date;
use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::backup::BackupId;
use crate::error::{CoreError, Result};
use crate::exec::{ElevationMethod, ExitMeaning, Tool};
use crate::model::SCHEMA_VERSION;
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

impl AuditRecord {
    pub fn now(event: AuditEvent) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            ts: Timestamp::now(),
            plan_id: None,
            action_id: None,
            elevated: false,
            event,
        }
    }

    #[must_use]
    pub const fn for_plan(mut self, plan: PlanId) -> Self {
        self.plan_id = Some(plan);
        self
    }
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
        /// Saídas truncadas (16 KiB) + hash da saída completa.
        stdout_excerpt: String,
        stderr_excerpt: String,
        stdout_sha256: Sha256Digest,
    },
    /// O comando não rodou até o fim (ausente, timeout, cancelado, bloqueado pelo dry-run).
    CommandFailed {
        key: String,
        error: String,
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
    BackupDeleted {
        backup: BackupId,
    },
    PlanFinished {
        outcome: PlanOutcome,
    },
}

/// Um arquivo por dia (`audit-AAAA-MM-DD.jsonl`), só acrescentando linhas.
#[derive(Debug)]
pub struct JsonlAuditSink {
    dir: PathBuf,
    fsync: bool,
    current: Mutex<Option<(Date, File)>>,
}

impl JsonlAuditSink {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            fsync: false,
            current: Mutex::new(None),
        }
    }

    /// `fsync` após cada registro (worker elevado).
    #[must_use]
    pub const fn with_fsync(mut self) -> Self {
        self.fsync = true;
        self
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn open(&self, date: Date) -> Result<File> {
        let io = |path: &Path| {
            let path = path.to_path_buf();
            move |source| CoreError::Io { path, source }
        };
        crate::fsutil::ensure_user_dir_nolink(&self.dir)?;
        let path = self.dir.join(format!("audit-{date}.jsonl"));
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && crate::fsutil::is_link(&meta)
        {
            return Err(CoreError::Policy(format!(
                "{} é um link simbólico; trilha de auditoria recusada",
                path.display()
            )));
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let file = opts.open(&path).map_err(io(&path))?;
        let meta = file.metadata().map_err(io(&path))?;
        if crate::fsutil::is_link(&meta) {
            return Err(CoreError::Policy(format!(
                "{} é um link simbólico; trilha de auditoria recusada",
                path.display()
            )));
        }
        Ok(file)
    }
}

impl AuditSink for JsonlAuditSink {
    fn record(&self, record: &AuditRecord) -> Result<()> {
        let mut line = serde_json::to_string(record).map_err(|source| CoreError::Json {
            context: "registro de auditoria".into(),
            source,
        })?;
        line.push('\n');
        let date = record.ts.to_zoned_datetime(TimeZone::UTC).date();

        let mut current = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        if current.as_ref().is_none_or(|(day, _)| *day != date) {
            *current = Some((date, self.open(date)?));
        }
        let path = self.dir.join(format!("audit-{date}.jsonl"));
        let io = |source| CoreError::Io {
            path: path.clone(),
            source,
        };
        if let Some((_, file)) = current.as_mut() {
            file.write_all(line.as_bytes()).map_err(io)?;
            if self.fsync {
                file.sync_data().map_err(io)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_one_json_object_per_line() {
        let dir = tempfile::tempdir().unwrap();
        let sink = JsonlAuditSink::new(dir.path());
        for actions in [1, 2] {
            sink.record(&AuditRecord::now(AuditEvent::PlanCreated {
                actions,
                dry_run: true,
            }))
            .unwrap();
        }
        let file = std::fs::read_dir(dir.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let text = std::fs::read_to_string(file).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        let parsed: AuditRecord = serde_json::from_str(lines[1]).unwrap();
        assert!(matches!(
            parsed.event,
            AuditEvent::PlanCreated { actions: 2, .. }
        ));
    }
}
