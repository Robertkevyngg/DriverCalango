//! Leitura estruturada da trilha de auditoria (`audit-AAAA-MM-DD.jsonl`).
//!
//! Combina os arquivos de auditoria do usuário e do worker elevado (quando legíveis),
//! agrupando os eventos por [`PlanId`] em ordem do mais recente para o mais antigo.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::audit::{AuditEvent, AuditRecord};
use crate::backup::BackupId;
use crate::plan::{PlanId, PlanOutcome};

/// Limite por arquivo JSONL (evita leitura descontrolada em disco corrompido).
const MAX_AUDIT_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_SUMMARY_COMMANDS: usize = 8;

/// Resumo de um plano registrado na trilha de auditoria.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub plan_id: PlanId,
    pub started_at: Timestamp,
    pub finished_at: Timestamp,
    pub elevated: bool,
    pub dry_run: bool,
    pub actions_planned: Option<usize>,
    pub commands_run: usize,
    pub commands_failed: usize,
    pub verifications_passed: usize,
    pub verifications_failed: usize,
    pub backup: Option<BackupId>,
    pub deleted_backups: Vec<BackupId>,
    pub outcome: Option<PlanOutcome>,
    pub summary_commands: Vec<String>,
}

/// Carrega registros de auditoria das pastas informadas (ignorando pastas inexistentes ou sem
/// permissão de leitura, como `/var/log/drivercalango` fora do root) e agrega por plano.
pub fn load_history(dirs: &[&Path], limit: usize, include_dry_run: bool) -> Vec<HistoryEntry> {
    let mut records = Vec::new();
    for dir in dirs {
        read_dir_records(dir, &mut records);
    }
    aggregate(&records, limit, include_dry_run)
}

fn read_dir_records(dir: &Path, out: &mut Vec<AuditRecord>) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return,
    };
    let mut paths: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|path| {
            path.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("audit-") && n.ends_with(".jsonl"))
        })
        .collect();
    paths.sort();

    for path in paths {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_AUDIT_FILE_BYTES {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(record) = serde_json::from_str::<AuditRecord>(trimmed) {
                out.push(record);
            }
        }
    }
}

struct Accumulator {
    entry: HistoryEntry,
    executed: bool,
}

/// Agrega uma lista de [`AuditRecord`]s por `plan_id`, do mais recente para o mais antigo.
pub fn aggregate(
    records: &[AuditRecord],
    limit: usize,
    include_dry_run: bool,
) -> Vec<HistoryEntry> {
    let mut by_plan: BTreeMap<PlanId, Accumulator> = BTreeMap::new();

    for record in records {
        let Some(plan_id) = record.plan_id else {
            continue;
        };
        let acc = by_plan.entry(plan_id).or_insert_with(|| Accumulator {
            entry: HistoryEntry {
                plan_id,
                started_at: record.ts,
                finished_at: record.ts,
                elevated: record.elevated,
                dry_run: true,
                actions_planned: None,
                commands_run: 0,
                commands_failed: 0,
                verifications_passed: 0,
                verifications_failed: 0,
                backup: None,
                deleted_backups: Vec::new(),
                outcome: None,
                summary_commands: Vec::new(),
            },
            executed: false,
        });

        if record.ts < acc.entry.started_at {
            acc.entry.started_at = record.ts;
        }
        if record.ts > acc.entry.finished_at {
            acc.entry.finished_at = record.ts;
        }
        if record.elevated {
            acc.entry.elevated = true;
            acc.executed = true;
        }

        match &record.event {
            AuditEvent::PlanCreated { actions, dry_run } => {
                acc.entry.actions_planned = Some(*actions);
                if !dry_run {
                    acc.executed = true;
                }
            }
            AuditEvent::ElevationRequested { .. } | AuditEvent::ElevationResult { .. } => {
                acc.executed = true;
            }
            AuditEvent::PlanRejected { reason } => {
                acc.executed = true;
                acc.entry.outcome = Some(PlanOutcome::Rejected {
                    reason: reason.clone(),
                });
            }
            AuditEvent::CommandStarted { tool, args, .. } => {
                acc.executed = true;
                acc.entry.commands_run += 1;
                if acc.entry.summary_commands.len() < MAX_SUMMARY_COMMANDS {
                    let preview = match args.first() {
                        Some(first) => format!("{tool} {first}"),
                        None => tool.to_string(),
                    };
                    if !acc.entry.summary_commands.contains(&preview) {
                        acc.entry.summary_commands.push(preview);
                    }
                }
            }
            AuditEvent::CommandFinished { meaning, .. } => {
                acc.executed = true;
                if *meaning == crate::exec::ExitMeaning::Failure {
                    acc.entry.commands_failed += 1;
                }
            }
            AuditEvent::CommandFailed { .. } => {
                acc.executed = true;
                acc.entry.commands_failed += 1;
            }
            AuditEvent::VerificationPassed { .. } => {
                acc.executed = true;
                acc.entry.verifications_passed += 1;
            }
            AuditEvent::VerificationFailed { .. } => {
                acc.executed = true;
                acc.entry.verifications_failed += 1;
            }
            AuditEvent::BackupCommitted { backup, .. } => {
                acc.executed = true;
                acc.entry.backup = Some(backup.clone());
            }
            AuditEvent::BackupDeleted { backup } => {
                acc.executed = true;
                if !acc.entry.deleted_backups.contains(backup) {
                    acc.entry.deleted_backups.push(backup.clone());
                }
            }
            AuditEvent::PlanFinished { outcome } => {
                acc.executed = true;
                acc.entry.outcome = Some(outcome.clone());
            }
            AuditEvent::ScanCompleted { .. } => {}
        }
    }

    let mut entries: Vec<HistoryEntry> = by_plan
        .into_values()
        .map(|mut acc| {
            acc.entry.dry_run = !acc.executed;
            acc.entry
        })
        .filter(|entry| include_dry_run || !entry.dry_run)
        .collect();

    entries.sort_by(|a, b| {
        b.finished_at
            .cmp(&a.finished_at)
            .then_with(|| b.plan_id.cmp(&a.plan_id))
    });
    if limit > 0 {
        entries.truncate(limit);
    }
    entries
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use uuid::Uuid;

    use super::*;
    use crate::audit::{AuditSink, JsonlAuditSink};
    use crate::exec::Tool;
    use crate::validate::BackupSlotName;

    #[test]
    fn aggregates_runs_and_filters_dry_run_previews() {
        let dir_user = tempfile::tempdir().unwrap();
        let dir_worker = tempfile::tempdir().unwrap();
        let user_sink = JsonlAuditSink::new(dir_user.path());
        let worker_sink = JsonlAuditSink::new(dir_worker.path());

        let preview_plan = PlanId(Uuid::from_u128(1));
        let applied_plan = PlanId(Uuid::from_u128(2));
        let backup = BackupId(BackupSlotName::from_str("20261127T120000Z-00000002").unwrap());

        user_sink
            .record(
                &AuditRecord::now(AuditEvent::PlanCreated {
                    actions: 2,
                    dry_run: true,
                })
                .for_plan(preview_plan),
            )
            .unwrap();

        user_sink
            .record(
                &AuditRecord::now(AuditEvent::PlanCreated {
                    actions: 4,
                    dry_run: true,
                })
                .for_plan(applied_plan),
            )
            .unwrap();

        let mut cmd = AuditRecord::now(AuditEvent::CommandStarted {
            key: "win.pnputil".into(),
            tool: Tool::PnpUtil,
            args: vec!["/export-driver".into(), "oem42.inf".into()],
        })
        .for_plan(applied_plan);
        cmd.elevated = true;
        worker_sink.record(&cmd).unwrap();

        let mut committed = AuditRecord::now(AuditEvent::BackupCommitted {
            backup: backup.clone(),
            files: 5,
            bytes: 4096,
        })
        .for_plan(applied_plan);
        committed.elevated = true;
        worker_sink.record(&committed).unwrap();

        let mut finished = AuditRecord::now(AuditEvent::PlanFinished {
            outcome: PlanOutcome::Completed,
        })
        .for_plan(applied_plan);
        finished.elevated = true;
        worker_sink.record(&finished).unwrap();

        let missing = dir_user.path().join("nao-existe");
        let dirs = [dir_user.path(), dir_worker.path(), missing.as_path()];

        let only_real = load_history(&dirs, 20, false);
        assert_eq!(only_real.len(), 1);
        assert_eq!(only_real[0].plan_id, applied_plan);
        assert!(only_real[0].elevated);
        assert!(!only_real[0].dry_run);
        assert_eq!(only_real[0].backup.as_ref(), Some(&backup));
        assert_eq!(only_real[0].commands_run, 1);
        assert_eq!(only_real[0].outcome, Some(PlanOutcome::Completed));

        let all = load_history(&dirs, 20, true);
        assert_eq!(all.len(), 2);
        assert!(all.iter().any(|e| e.plan_id == preview_plan && e.dry_run));
    }
}
