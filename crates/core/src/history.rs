//! Leitura estruturada da trilha de auditoria (`audit-AAAA-MM-DD.jsonl`).
//!
//! Combina os arquivos de auditoria do usuário e do worker elevado (quando legíveis),
//! agrupando os eventos por [`PlanId`] em ordem do mais recente para o mais antigo.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::audit::{AuditEvent, AuditRecord};
use crate::backup::BackupId;
use crate::error::{CoreError, Result};
use crate::fsutil;
use crate::model::{DeviceStatus, ScanReport};
use crate::plan::{PlanId, PlanOutcome};

/// Limite por arquivo JSONL (evita leitura descontrolada em disco corrompido).
const MAX_AUDIT_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_SUMMARY_COMMANDS: usize = 8;
/// Quantidade máxima de scans arquivados automaticamente em `<data>/scans/`.
pub const MAX_SAVED_SCANS: usize = 30;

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
        let Ok(bytes) = fsutil::read_limited(&path, MAX_AUDIT_FILE_BYTES) else {
            continue;
        };
        let Ok(text) = String::from_utf8(bytes) else {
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

/// Resumo de um scan arquivado automaticamente em `<data>/scans/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedScanSummary {
    pub id: String,
    pub timestamp: Timestamp,
    pub path: PathBuf,
    pub os_name: String,
    pub kernel: Option<String>,
    pub devices: usize,
    pub errors: usize,
}

/// Arquiva um [`ScanReport`] em `<data_dir>/scans/` e mantém no máximo [`MAX_SAVED_SCANS`]
/// arquivos mais recentes.
pub fn archive_scan(data_dir: &Path, report: &ScanReport) -> Result<PathBuf> {
    let scans_dir = data_dir.join("scans");
    fsutil::ensure_user_dir_nolink(&scans_dir)?;
    let simple = report.id.simple().to_string();
    let short = &simple[simple.len().saturating_sub(6)..];
    let file_name = format!(
        "scan-{}-{short}.json",
        report.finished_at.strftime("%Y%m%d-%H%M%SZ")
    );
    let path = scans_dir.join(&file_name);
    let bytes = serde_json::to_vec_pretty(report).map_err(|source| CoreError::Json {
        context: "arquivo de scan histórico".into(),
        source,
    })?;
    fsutil::write_atomic(&path, &bytes)?;

    // Poda scans excedentes mantendo os `MAX_SAVED_SCANS` mais novos (nome ordenado por data).
    if let Ok(entries) = fs::read_dir(&scans_dir) {
        let mut names: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("scan-") && n.ends_with(".json"))
            })
            .collect();
        names.sort();
        if names.len() > MAX_SAVED_SCANS {
            let excess = names.len() - MAX_SAVED_SCANS;
            for old in names.into_iter().take(excess) {
                let _ = fs::remove_file(old);
            }
        }
    }

    Ok(path)
}

/// Lista os scans arquivados em `<data_dir>/scans/`, do mais recente para o mais antigo.
pub fn list_saved_scans(data_dir: &Path) -> Vec<SavedScanSummary> {
    let scans_dir = data_dir.join("scans");
    let Ok(entries) = fs::read_dir(&scans_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !fname.starts_with("scan-") || !fname.ends_with(".json") {
            continue;
        }
        let Ok(report) = load_saved_scan(&path) else {
            continue;
        };
        let errors = report
            .inventory
            .devices
            .iter()
            .filter(|d| {
                matches!(
                    d.status,
                    DeviceStatus::Error { .. } | DeviceStatus::NoDriver
                )
            })
            .count();
        let id = fname
            .strip_prefix("scan-")
            .and_then(|s| s.strip_suffix(".json"))
            .unwrap_or(fname)
            .to_owned();
        out.push(SavedScanSummary {
            id,
            timestamp: report.finished_at,
            path,
            os_name: report.system.os_name,
            kernel: report.system.kernel,
            devices: report.inventory.devices.len(),
            errors,
        });
    }
    out.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then_with(|| b.id.cmp(&a.id)));
    out
}

/// Carrega um [`ScanReport`] previamente salvo em disco (com proteção anti-symlink e limite).
pub fn load_saved_scan(path: &Path) -> Result<ScanReport> {
    let bytes = fsutil::read_limited(path, MAX_AUDIT_FILE_BYTES)?;
    serde_json::from_slice(&bytes).map_err(|source| CoreError::Json {
        context: format!("scan {}", path.display()),
        source,
    })
}

/// Filtra entradas do histórico por texto livre e/ou resultado (`completed`, `partial`, `failed`, `cancelled`).
pub fn filter_history<'a>(
    entries: &'a [HistoryEntry],
    search: Option<&str>,
    outcome_filter: Option<&str>,
) -> Vec<&'a HistoryEntry> {
    let q = search
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let outcome_want = outcome_filter
        .map(str::trim)
        .filter(|s| {
            !s.is_empty() && !s.eq_ignore_ascii_case("all") && !s.eq_ignore_ascii_case("todos")
        })
        .map(str::to_ascii_lowercase);

    entries
        .iter()
        .filter(|e| {
            if let Some(want) = &outcome_want {
                let matches_outcome = match want.as_str() {
                    "completed" | "ok" | "concluido" | "concluídos" => {
                        matches!(e.outcome, Some(PlanOutcome::Completed))
                    }
                    "partial" | "parcial" | "parciais" => {
                        matches!(e.outcome, Some(PlanOutcome::PartiallyCompleted))
                    }
                    "failed" | "aborted" | "rejected" | "falha" | "falhas" => {
                        matches!(
                            e.outcome,
                            Some(PlanOutcome::Aborted { .. } | PlanOutcome::Rejected { .. })
                        ) || e.commands_failed > 0
                    }
                    "cancelled" | "cancelado" | "cancelados" => {
                        matches!(e.outcome, Some(PlanOutcome::Cancelled))
                    }
                    _ => true,
                };
                if !matches_outcome {
                    return false;
                }
            }
            if let Some(q) = &q {
                let id_match = e.plan_id.to_string().to_ascii_lowercase().contains(q);
                let backup_match = e
                    .backup
                    .as_ref()
                    .is_some_and(|b| b.to_string().to_ascii_lowercase().contains(q));
                let cmd_match = e
                    .summary_commands
                    .iter()
                    .any(|c| c.to_ascii_lowercase().contains(q));
                let outcome_match = outcome_code(e).contains(q);
                if !(id_match || backup_match || cmd_match || outcome_match) {
                    return false;
                }
            }
            true
        })
        .collect()
}

fn outcome_code(entry: &HistoryEntry) -> &'static str {
    if entry.dry_run {
        return "dry-run";
    }
    match &entry.outcome {
        Some(PlanOutcome::Completed) => "completed",
        Some(PlanOutcome::PartiallyCompleted) => "partial",
        Some(PlanOutcome::Aborted { .. }) => "aborted",
        Some(PlanOutcome::Cancelled) => "cancelled",
        Some(PlanOutcome::Rejected { .. }) => "rejected",
        None => "in-progress",
    }
}

fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_owned()
    }
}

/// Exporta o histórico filtrado em formato CSV (RFC 4180).
pub fn export_history_csv(entries: &[HistoryEntry]) -> String {
    let mut out = String::from(
        "timestamp,plan_id,mode,outcome,commands_run,commands_failed,verifications_passed,verifications_failed,backup,commands\n",
    );
    for e in entries {
        let mode = if e.dry_run {
            "dry-run"
        } else if e.elevated {
            "elevated"
        } else {
            "user"
        };
        let backup = e
            .backup
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();
        let cmds = e.summary_commands.join("; ");
        let _ = writeln!(
            out,
            "{},{},{},{},{},{},{},{},{},{}",
            csv_escape(&e.finished_at.to_string()),
            csv_escape(&e.plan_id.to_string()),
            mode,
            outcome_code(e),
            e.commands_run,
            e.commands_failed,
            e.verifications_passed,
            e.verifications_failed,
            csv_escape(&backup),
            csv_escape(&cmds),
        );
    }
    out
}

/// Exporta o histórico filtrado em JSON legível.
pub fn export_history_json(entries: &[HistoryEntry]) -> Result<String> {
    serde_json::to_string_pretty(entries).map_err(|source| CoreError::Json {
        context: "exportação de histórico".into(),
        source,
    })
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

        // Filtro + exportação CSV/JSON.
        let filtered = filter_history(&only_real, Some("pnputil"), Some("completed"));
        assert_eq!(filtered.len(), 1);
        assert!(filter_history(&only_real, Some("nao-existe"), None).is_empty());

        let csv = export_history_csv(&only_real);
        assert!(csv.starts_with("timestamp,plan_id,mode,outcome"));
        assert!(csv.contains("pnputil.exe /export-driver"), "{csv}");
        let json = export_history_json(&only_real).unwrap();
        assert!(json.contains("20261127T120000Z-00000002"));
    }

    #[test]
    fn archives_lists_and_prunes_saved_scans() {
        use crate::model::{
            Capabilities, HostFingerprint, Inventory, Platform, SCHEMA_VERSION, SystemInfo,
        };
        let tmp = tempfile::tempdir().unwrap();
        let make_report = |secs: i64, idx: u128| ScanReport {
            schema_version: SCHEMA_VERSION,
            id: Uuid::from_u128(idx),
            started_at: Timestamp::from_second(secs).unwrap(),
            finished_at: Timestamp::from_second(secs).unwrap(),
            system: SystemInfo {
                platform: Platform::Linux,
                os_name: "Ubuntu".into(),
                os_version: "24.04".into(),
                kernel: Some("6.8.0-45-generic".into()),
                arch: "x86_64".into(),
                distro: None,
                elevated: false,
                host: HostFingerprint::from_raw("m", "b"),
            },
            capabilities: Capabilities::default(),
            inventory: Inventory::default(),
            warnings: vec![],
        };
        for i in 0..32u128 {
            let r = make_report(1_700_000_000 + i as i64 * 60, i + 1);
            archive_scan(tmp.path(), &r).unwrap();
        }
        let listed = list_saved_scans(tmp.path());
        assert_eq!(listed.len(), MAX_SAVED_SCANS);
        assert!(listed[0].timestamp > listed[1].timestamp);
        let loaded = load_saved_scan(&listed[0].path).unwrap();
        assert_eq!(loaded.finished_at, listed[0].timestamp);
    }
}
