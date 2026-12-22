//! Execução do plano dentro do worker elevado: cada ação é **recompilada** pelo mesmo
//! `compile()` do dry-run e seus passos rodam em ordem — comandos (via runner), verificações
//! (no próprio Rust ou pelo sistema) e registros (diretórios, cópia de pacote, manifesto).

use std::collections::BTreeSet;

use jiff::Timestamp;

use crate::audit::{AuditEvent, AuditRecord, AuditSink};
use crate::backup::{BackupDraft, BackupId, BackupManifest, BackupStore, RetentionPolicy};
use crate::error::{CoreError, Result};
use crate::exec::{CommandOutput, CommandRunner, Effect, ExecError, ExitMeaning};
use crate::fsutil::{self, CopyLimits};
use crate::integrity::{Evidence, IntegrityError};
use crate::model::{Platform, SCHEMA_VERSION, SystemInfo};
use crate::paths::SystemPaths;
use crate::plan::{
    ActionResult, ActionStatus, ExecutionPlan, ExecutionReport, OnFailure, PlanId, PlanOutcome,
    PlannedAction, RecordOp, Step, StepKind, Verification,
};
use crate::platform::{ActionNote, PlatformBackend, StepOutput};
use crate::progress::{OpContext, ProgressEvent, Stream};
use crate::validate::SafePath;

pub struct Executor<'a> {
    pub backend: &'a dyn PlatformBackend,
    pub runner: &'a dyn CommandRunner,
    pub store: &'a dyn BackupStore,
    pub paths: &'a SystemPaths,
    pub system: &'a SystemInfo,
    pub audit: Option<&'a dyn AuditSink>,
}

impl std::fmt::Debug for Executor<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Executor")
            .field("paths", &self.paths)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default)]
struct RunState {
    plan_id: Option<PlanId>,
    draft: BackupDraft,
    retention: RetentionPolicy,
    staged_dirs: Vec<SafePath>,
}

enum StepEffect {
    None,
    Reboot,
    Committed(BackupId),
}

struct ActionDone {
    note: ActionNote,
    committed: Option<BackupId>,
}

fn is_cancellation(err: &CoreError) -> bool {
    matches!(
        err,
        CoreError::Cancelled | CoreError::Exec(ExecError::Cancelled)
    )
}

/// Remove pastas antigas de execuções concluídas (`runs/<uuid>/` com mais de 7 dias) no bootstrap.
fn prune_stale_run_dirs(runs_dir: &std::path::Path) {
    const MAX_AGE: std::time::Duration = std::time::Duration::from_secs(7 * 24 * 60 * 60);
    let Ok(entries) = std::fs::read_dir(runs_dir) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        // Só limpa diretórios nomeados por UUID de plano (preserva `packages`, `tmp`, etc.).
        if uuid::Uuid::parse_str(name).is_err() {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if fsutil::is_link(&meta) || !meta.is_dir() {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        if now.duration_since(modified).is_ok_and(|age| age > MAX_AGE) {
            let _ = fsutil::remove_tree(&path);
        }
    }
    // Limpa arquivos temporários órfãos em `runs/tmp` com mais de 24 h.
    let tmp_dir = runs_dir.join("tmp");
    if let Ok(meta) = std::fs::symlink_metadata(&tmp_dir)
        && !fsutil::is_link(&meta)
        && meta.is_dir()
        && let Ok(tmp_entries) = std::fs::read_dir(&tmp_dir)
    {
        const TMP_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);
        for entry in tmp_entries.flatten() {
            let path = entry.path();
            if let Ok(m) = std::fs::symlink_metadata(&path)
                && !fsutil::is_link(&m)
                && m.modified()
                    .ok()
                    .and_then(|t| now.duration_since(t).ok())
                    .is_some_and(|age| age > TMP_MAX_AGE)
            {
                if m.is_dir() {
                    let _ = fsutil::remove_tree(&path);
                } else {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
    }
}

/// Últimas linhas da saída de um comando, para o progresso.
fn emit_output(ctx: &OpContext, action_id: Option<u32>, output: &CommandOutput) {
    for (stream, text) in [
        (Stream::Stdout, output.stdout_text()),
        (Stream::Stderr, output.stderr_text()),
    ] {
        // Barras de progresso reescrevem a linha com `\r`: só o último estado interessa.
        let lines: Vec<&str> = text
            .lines()
            .map(|l| l.rsplit('\r').next().unwrap_or(l).trim_end())
            .filter(|l| !l.trim().is_empty())
            .collect();
        for line in &lines[lines.len().saturating_sub(8)..] {
            ctx.emit(ProgressEvent::Output {
                action_id,
                stream,
                line: line.chars().take(400).collect(),
            });
        }
    }
}

impl Executor<'_> {
    fn audit(&self, event: AuditEvent, plan: Option<PlanId>, action: Option<u32>) {
        if let Some(sink) = self.audit {
            let mut record = AuditRecord::now(event);
            record.plan_id = plan;
            record.action_id = action;
            record.elevated = true;
            if let Err(err) = sink.record(&record) {
                tracing::warn!(error = %err, "falha ao gravar auditoria");
            }
        }
    }

    /// Passos fixos (pasta protegida). Erro = nada do plano roda.
    pub async fn bootstrap(&self, ctx: &OpContext) -> Result<()> {
        let mut state = RunState::default();
        let mut outputs = Vec::new();
        for step in self.backend.bootstrap()? {
            self.step(&step, None, &mut outputs, &mut state, ctx)
                .await?;
        }
        prune_stale_run_dirs(std::path::Path::new(&self.paths.runs));
        Ok(())
    }

    /// Compila todas as ações antes de executar qualquer uma: plano que não compila inteiro
    /// não começa.
    pub fn precompile(&self, plan: &ExecutionPlan) -> Result<()> {
        for planned in &plan.actions {
            self.backend.compile(&planned.action)?;
        }
        Ok(())
    }

    pub async fn run(&self, plan: &ExecutionPlan, ctx: &OpContext) -> ExecutionReport {
        let started_at = Timestamp::now();
        let mut state = RunState {
            plan_id: Some(plan.id),
            ..RunState::default()
        };
        let mut results = Vec::with_capacity(plan.actions.len());
        let mut aborted: Option<String> = None;
        let mut cancelled = false;
        let mut skipped_targets = BTreeSet::new();
        let (mut reboot_required, mut any_failed) = (false, false);
        let mut backup = None;

        for planned in &plan.actions {
            if ctx.cancel.is_cancelled() {
                cancelled = true;
            }
            let skip = if cancelled {
                Some("cancelado pelo usuário")
            } else if aborted.is_some() {
                Some("plano interrompido por falha anterior")
            } else if planned.target.is_some_and(|t| skipped_targets.contains(&t)) {
                Some("ação anterior do mesmo item falhou")
            } else {
                None
            };
            if let Some(reason) = skip {
                results.push(ActionResult {
                    action_id: planned.id,
                    status: ActionStatus::NotRun,
                    message: Some(reason.into()),
                });
                continue;
            }

            ctx.emit(ProgressEvent::ActionStarted {
                action_id: planned.id,
                description: planned.action.describe(),
            });
            let (status, message) = match self.action(planned, &mut state, ctx).await {
                Ok(done) => {
                    if let Some(id) = done.committed {
                        backup = Some(id);
                    }
                    reboot_required |= done.note.reboot_required;
                    match (done.note.warning, done.note.reboot_required) {
                        (Some(warning), _) => (ActionStatus::SucceededWithWarning, Some(warning)),
                        (None, true) => (ActionStatus::SucceededRebootRequired, None),
                        (None, false) => (ActionStatus::Succeeded, None),
                    }
                }
                Err(err) if is_cancellation(&err) => {
                    cancelled = true;
                    (ActionStatus::Failed, Some("cancelado".into()))
                }
                Err(err) => {
                    let message = err.to_string();
                    match planned.on_failure {
                        OnFailure::Continue => (ActionStatus::SucceededWithWarning, Some(message)),
                        OnFailure::SkipTarget => {
                            any_failed = true;
                            if let Some(target) = planned.target {
                                skipped_targets.insert(target);
                            }
                            (ActionStatus::Failed, Some(message))
                        }
                        OnFailure::AbortPlan => {
                            any_failed = true;
                            aborted = Some(format!("{}: {message}", planned.action.describe()));
                            (ActionStatus::Failed, Some(message))
                        }
                    }
                }
            };
            ctx.emit(ProgressEvent::ActionFinished {
                action_id: planned.id,
                status,
            });
            results.push(ActionResult {
                action_id: planned.id,
                status,
                message,
            });
        }

        // Limpa todos os pacotes copiados em `runs/packages/` somente ao final do plano
        // (depois que `VerifyDriverPackage` E `InstallDriverPackage` terminaram).
        for dir in state.staged_dirs.drain(..) {
            let _ = fsutil::remove_tree(dir.as_path());
        }

        let outcome = if cancelled {
            PlanOutcome::Cancelled
        } else if let Some(reason) = aborted {
            PlanOutcome::Aborted { reason }
        } else if any_failed {
            PlanOutcome::PartiallyCompleted
        } else {
            PlanOutcome::Completed
        };
        self.audit(
            AuditEvent::PlanFinished {
                outcome: outcome.clone(),
            },
            Some(plan.id),
            None,
        );
        ExecutionReport {
            schema_version: SCHEMA_VERSION,
            plan_id: plan.id,
            started_at,
            finished_at: Timestamp::now(),
            outcome,
            actions: results,
            backup,
            reboot_required,
        }
    }

    async fn action(
        &self,
        planned: &PlannedAction,
        state: &mut RunState,
        ctx: &OpContext,
    ) -> Result<ActionDone> {
        // A primeira ação de um backup reserva o diretório temporário (recriado do zero).
        if let Some(slot) = planned.action.backup_slot()
            && state.draft.slot.as_ref().map(|s| &s.name) != Some(slot)
        {
            state.draft.slot = Some(self.store.begin(slot)?);
            state.draft.entries.clear();
        }
        let steps = self.backend.compile(&planned.action)?;
        let mut outputs = Vec::new();
        let mut note = ActionNote::default();
        let mut committed = None;
        let mut action_staged = Vec::new();
        for step in &steps {
            if let StepKind::Record(RecordOp::StagePackage { dest, .. }) = &step.kind {
                action_staged.push(dest.clone());
            }
            match self
                .step(step, Some(planned.id), &mut outputs, state, ctx)
                .await
            {
                Ok(StepEffect::Reboot) => note.reboot_required = true,
                Ok(StepEffect::Committed(id)) => committed = Some(id),
                Ok(StepEffect::None) => {}
                Err(err) => {
                    // Se uma verificação falhar após copiar o pacote para `runs/packages/`,
                    // remove a cópia imediatamente para não deixar arquivos não verificados lá.
                    for dir in &action_staged {
                        let _ = fsutil::remove_tree(dir.as_path());
                    }
                    return Err(err);
                }
            }
        }
        // Mantém `staged_dirs` até o final de `Executor::run()`, pois `InstallDriverPackage`
        // (Phase::Apply) usa a cópia criada por `VerifyDriverPackage` (Phase::Verify).
        state.staged_dirs.extend(action_staged);
        let after = self
            .backend
            .after_action(&planned.action, &outputs, &mut state.draft)?;
        note.reboot_required |= after.reboot_required;
        note.warning = after.warning;
        Ok(ActionDone { note, committed })
    }

    async fn step(
        &self,
        step: &Step,
        action_id: Option<u32>,
        outputs: &mut Vec<StepOutput>,
        state: &mut RunState,
        ctx: &OpContext,
    ) -> Result<StepEffect> {
        match &step.kind {
            StepKind::Run(spec) => {
                let step_ctx = ctx.with_action_id(action_id);
                let output = self.runner.run(spec, &step_ctx).await?;
                // Comandos mutantes já fazem streaming linha a linha em `ProcessRunner`, mas em
                // caso de falha sempre emitimos as linhas finais (útil quando a saída passou do
                // teto de streaming ao vivo).
                if spec.effect != Effect::Mutating || output.meaning == ExitMeaning::Failure {
                    emit_output(ctx, action_id, &output);
                }
                let effect = match output.meaning {
                    ExitMeaning::Success | ExitMeaning::NothingToDo => StepEffect::None,
                    ExitMeaning::SuccessRebootRequired => StepEffect::Reboot,
                    ExitMeaning::Failure => return Err(ExecError::failed(spec, &output).into()),
                };
                outputs.push(StepOutput {
                    key: spec.key,
                    output,
                });
                Ok(effect)
            }
            StepKind::Verify(check) => {
                self.verify(check, state.plan_id, action_id, ctx).await?;
                Ok(StepEffect::None)
            }
            StepKind::Record(op) => self.record(op, state, action_id),
        }
    }

    async fn verify(
        &self,
        check: &Verification,
        plan: Option<PlanId>,
        action: Option<u32>,
        ctx: &OpContext,
    ) -> Result<Evidence> {
        let subject = match check {
            Verification::Sha256 { path, .. } | Verification::Authenticode { path, .. } => {
                path.to_string()
            }
            Verification::DriverPackageSignature { inf, .. } => inf.to_string(),
            Verification::BackupIntact { backup } => format!("backup {backup}"),
        };
        let result = match check {
            Verification::Sha256 { path, expected } => fsutil::sha256_file(path.as_path())
                .and_then(|(actual, _)| {
                    if &actual == expected {
                        Ok(Evidence::Sha256 { digest: actual })
                    } else {
                        Err(IntegrityError::DigestMismatch {
                            path: path.as_path().to_path_buf(),
                            expected: *expected,
                            actual,
                        }
                        .into())
                    }
                }),
            Verification::BackupIntact { backup } => {
                self.store.verify(backup).map(|v| v.evidence().clone())
            }
            Verification::Authenticode { .. } | Verification::DriverPackageSignature { .. } => {
                self.backend.verify_signature(check, ctx).await
            }
        };
        match &result {
            Ok(evidence) => self.audit(
                AuditEvent::VerificationPassed {
                    subject,
                    evidence: serde_json::to_string(evidence).unwrap_or_default(),
                },
                plan,
                action,
            ),
            Err(err) => self.audit(
                AuditEvent::VerificationFailed {
                    subject,
                    reason: err.to_string(),
                },
                plan,
                action,
            ),
        }
        result
    }

    /// Só escreve dentro da pasta protegida do DriverCalango.
    fn inside(&self, path: &SafePath, base: &str) -> Result<()> {
        let normalize = |s: &str| {
            let s = s.trim_end_matches(['/', '\\']);
            match self.paths.platform {
                Platform::Windows => s.replace('/', "\\").to_ascii_lowercase(),
                Platform::Linux => s.to_owned(),
            }
        };
        let (path_n, base_n) = (normalize(path.as_str()), normalize(base));
        let separator = match self.paths.platform {
            Platform::Windows => '\\',
            Platform::Linux => '/',
        };
        if path_n == base_n || path_n.starts_with(&format!("{base_n}{separator}")) {
            Ok(())
        } else {
            Err(CoreError::Policy(format!(
                "{path} está fora da pasta protegida ({base})"
            )))
        }
    }

    /// Raiz protegida ou pasta de auditoria do worker (no Linux, `/var/log/drivercalango`).
    fn inside_protected(&self, path: &SafePath) -> Result<()> {
        self.inside(path, &self.paths.root)
            .or_else(|_| self.inside(path, &self.paths.audit))
    }

    fn record(
        &self,
        op: &RecordOp,
        state: &mut RunState,
        action_id: Option<u32>,
    ) -> Result<StepEffect> {
        match op {
            RecordOp::CreateDir { path, private } => {
                self.inside_protected(path)?;
                fsutil::create_dir_checked(path.as_path(), *private)?;
            }
            RecordOp::EnsureNoLinks { path } => {
                self.inside_protected(path)?;
                fsutil::ensure_no_links(path.as_path())?;
            }
            RecordOp::StateSnapshot { slot } => {
                // As entradas são montadas pelo `after_action` a partir das saídas.
                if state.draft.slot.as_ref().map(|s| &s.name) != Some(slot) {
                    return Err(CoreError::Policy("snapshot fora do backup".into()));
                }
            }
            RecordOp::StagePackage { inf, dest } => {
                self.inside(dest, &self.paths.runs)?;
                let source = inf.parent().ok_or_else(|| {
                    CoreError::Policy(format!("{inf} não está dentro de uma pasta"))
                })?;
                fsutil::copy_tree(source.as_path(), dest.as_path(), CopyLimits::default())?;
            }
            RecordOp::CommitBackup { slot } => {
                let reserved = match state.draft.slot.take() {
                    Some(reserved) if &reserved.name == slot => reserved,
                    other => {
                        state.draft.slot = other;
                        return Err(CoreError::Policy(format!(
                            "o backup {slot} não foi iniciado neste plano"
                        )));
                    }
                };
                let manifest = BackupManifest {
                    schema_version: SCHEMA_VERSION,
                    id: BackupId(slot.clone()),
                    plan_id: state.plan_id.unwrap_or(PlanId(uuid::Uuid::nil())),
                    created_at: Timestamp::now(),
                    system: self.system.clone(),
                    restore_point: state.draft.restore_point.clone(),
                    entries: std::mem::take(&mut state.draft.entries),
                };
                let id = self.store.commit(reserved, &manifest)?;
                self.audit(
                    AuditEvent::BackupCommitted {
                        backup: id.clone(),
                        files: manifest.file_count(),
                        bytes: manifest.total_bytes(),
                    },
                    state.plan_id,
                    action_id,
                );
                match self.store.prune(&state.retention) {
                    Ok(removed) if !removed.is_empty() => {
                        tracing::info!(?removed, "backups antigos removidos");
                    }
                    Ok(_) => {}
                    Err(err) => tracing::warn!(error = %err, "limpeza de backups falhou"),
                }
                return Ok(StepEffect::Committed(id));
            }
            RecordOp::DeleteBackup { backup } => {
                self.store.delete(backup)?;
                self.audit(
                    AuditEvent::BackupDeleted {
                        backup: backup.clone(),
                    },
                    state.plan_id,
                    action_id,
                );
            }
            RecordOp::SetRetention {
                keep_last,
                max_total_bytes,
            } => {
                state.retention = RetentionPolicy {
                    keep_last: (*keep_last).max(1),
                    max_total_bytes: *max_total_bytes,
                };
            }
        }
        Ok(StepEffect::None)
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;
    use std::sync::Arc;

    use super::*;
    use crate::backup::FsBackupStore;
    use crate::exec::DryRunRunner;
    use crate::model::{HostFingerprint, PackageManagerKind};
    use crate::plan::{CommonAction, LinuxAction, PackageSpec, PrivilegedAction};
    use crate::platform::linux::tests::{laptop_backend, laptop_runner};
    use crate::testing::{
        FakeResponse, FakeRunner, FixedToolLocator, MemoryAuditSink, RecordingProgress,
    };
    use crate::validate::{BackupSlotName, PackageName, PackageVersion};

    fn plan(actions: Vec<(PrivilegedAction, Option<u32>, OnFailure)>) -> ExecutionPlan {
        let now = Timestamp::now();
        ExecutionPlan {
            schema_version: SCHEMA_VERSION,
            id: PlanId(uuid::Uuid::now_v7()),
            created_at: now,
            expires_at: now.checked_add(ExecutionPlan::DEFAULT_TTL).unwrap(),
            platform: Platform::Linux,
            host: HostFingerprint::from_raw("m", "b"),
            actions: actions
                .into_iter()
                .enumerate()
                .map(|(i, (action, target, on_failure))| PlannedAction {
                    id: u32::try_from(i).unwrap(),
                    target,
                    action,
                    on_failure,
                })
                .collect(),
        }
    }

    fn upgrade(name: &str) -> PrivilegedAction {
        PrivilegedAction::Linux(LinuxAction::UpgradePackages {
            manager: PackageManagerKind::Apt,
            packages: vec![PackageSpec {
                name: PackageName::from_str(name).unwrap(),
                version: Some(PackageVersion::from_str("2.0").unwrap()),
            }],
        })
    }

    #[tokio::test]
    async fn runs_backup_then_installs_and_reports_partial_failures() {
        let tmp = tempfile::tempdir().unwrap();
        let slot = BackupSlotName::from_str("20261127T120000Z-0193a3f2").unwrap();
        // O "pkg.snapshot" responde com a versão atual; um upgrade falha, o outro passa.
        let runner = laptop_runner()
            .on(
                "pkg.snapshot",
                FakeResponse::ok("linux-firmware\t1.0\tamd64\tinstall ok installed\n"),
            )
            .on_args(
                "pkg.upgrade",
                &[
                    "install",
                    "-y",
                    "-o",
                    "Dpkg::Options::=--force-confdef",
                    "-o",
                    "Dpkg::Options::=--force-confold",
                    "--only-upgrade",
                    "--",
                    "quebrado=2.0",
                ],
                FakeResponse::exit(100, "").with_stderr("E: falhou"),
            )
            .on("pkg.upgrade", FakeResponse::ok("ok"));
        let runner = Arc::new(runner);
        let backend = laptop_backend(runner.clone(), FixedToolLocator::all());
        let store = FsBackupStore::new(tmp.path().join("backups"));
        let mut paths = SystemPaths::linux();
        paths.root = tmp.path().to_string_lossy().into_owned();
        paths.backups = tmp.path().join("backups").to_string_lossy().into_owned();
        let system = crate::platform::linux::tests::laptop_report(&backend)
            .await
            .system;
        let audit = MemoryAuditSink::default();
        let executor = Executor {
            backend: &backend,
            runner: &*runner,
            store: &store,
            paths: &paths,
            system: &system,
            audit: Some(&audit),
        };
        let plan = plan(vec![
            (
                PrivilegedAction::Linux(LinuxAction::SnapshotState {
                    slot: slot.clone(),
                    manager: Some(PackageManagerKind::Apt),
                    packages: vec![PackageName::from_str("linux-firmware").unwrap()],
                    firmware: false,
                    snaps: Vec::new(),
                    flatpaks: Vec::new(),
                }),
                None,
                OnFailure::AbortPlan,
            ),
            (
                PrivilegedAction::Common(CommonAction::CommitBackup { slot: slot.clone() }),
                None,
                OnFailure::AbortPlan,
            ),
            (upgrade("quebrado"), Some(0), OnFailure::SkipTarget),
            (upgrade("linux-firmware"), Some(1), OnFailure::SkipTarget),
        ]);
        let progress = Arc::new(RecordingProgress::default());
        let ctx = OpContext::new(Default::default(), progress.clone());
        let report = executor.run(&plan, &ctx).await;

        assert_eq!(report.outcome, PlanOutcome::PartiallyCompleted);
        let statuses: Vec<ActionStatus> = report.actions.iter().map(|a| a.status).collect();
        assert_eq!(
            statuses,
            [
                ActionStatus::Succeeded,
                ActionStatus::Succeeded,
                ActionStatus::Failed,
                ActionStatus::Succeeded
            ]
        );
        let id = report.backup.clone().expect("backup publicado");
        let manifest = store.verify(&id).unwrap();
        assert_eq!(manifest.get().entries.len(), 1);
        assert!(
            audit
                .records()
                .iter()
                .any(|r| matches!(r.event, AuditEvent::BackupCommitted { .. }))
        );
        assert!(!progress.events().is_empty());
    }

    #[tokio::test]
    async fn failed_backup_aborts_before_any_install() {
        let tmp = tempfile::tempdir().unwrap();
        let slot = BackupSlotName::from_str("20261127T120000Z-0193a3f2").unwrap();
        let fake = Arc::new(FakeRunner::new().on("pkg.snapshot", FakeResponse::exit(2, "")));
        let backend = laptop_backend(fake.clone(), FixedToolLocator::all());
        let store = FsBackupStore::new(tmp.path());
        let paths = SystemPaths::linux();
        let system = crate::platform::linux::tests::laptop_report(&laptop_backend(
            Arc::new(laptop_runner()),
            FixedToolLocator::all(),
        ))
        .await
        .system;
        let executor = Executor {
            backend: &backend,
            runner: &*fake,
            store: &store,
            paths: &paths,
            system: &system,
            audit: None,
        };
        let plan = plan(vec![
            (
                PrivilegedAction::Linux(LinuxAction::SnapshotState {
                    slot: slot.clone(),
                    manager: Some(PackageManagerKind::Apt),
                    packages: vec![PackageName::from_str("linux-firmware").unwrap()],
                    firmware: false,
                    snaps: Vec::new(),
                    flatpaks: Vec::new(),
                }),
                None,
                OnFailure::AbortPlan,
            ),
            (
                PrivilegedAction::Common(CommonAction::CommitBackup { slot }),
                None,
                OnFailure::AbortPlan,
            ),
            (upgrade("linux-firmware"), Some(0), OnFailure::SkipTarget),
        ]);
        let report = executor.run(&plan, &OpContext::detached()).await;
        assert!(matches!(report.outcome, PlanOutcome::Aborted { .. }));
        assert_eq!(report.actions[2].status, ActionStatus::NotRun);
        assert!(report.backup.is_none());
        assert!(
            !fake.calls().iter().any(|c| c.key.0 == "pkg.upgrade"),
            "nada instalado sem backup"
        );
    }

    #[tokio::test]
    async fn records_refuse_paths_outside_the_protected_store() {
        let backend = laptop_backend(
            Arc::new(DryRunRunner::new(Arc::new(FakeRunner::new()))),
            FixedToolLocator::all(),
        );
        let tmp = tempfile::tempdir().unwrap();
        let store = FsBackupStore::new(tmp.path());
        let paths = SystemPaths::linux();
        let system = crate::platform::linux::tests::laptop_report(&laptop_backend(
            Arc::new(laptop_runner()),
            FixedToolLocator::all(),
        ))
        .await
        .system;
        let runner = FakeRunner::new();
        let executor = Executor {
            backend: &backend,
            runner: &runner,
            store: &store,
            paths: &paths,
            system: &system,
            audit: None,
        };
        let mut state = RunState::default();
        let outside = RecordOp::CreateDir {
            path: SafePath::from_str("/etc/drivercalango-evil").unwrap(),
            private: true,
        };
        assert!(executor.record(&outside, &mut state, None).is_err());
        let sibling = RecordOp::CreateDir {
            path: SafePath::from_str("/var/lib/drivercalango-evil").unwrap(),
            private: true,
        };
        assert!(executor.record(&sibling, &mut state, None).is_err());
        let log_sibling = RecordOp::CreateDir {
            path: SafePath::from_str("/var/log/drivercalango2").unwrap(),
            private: true,
        };
        assert!(executor.record(&log_sibling, &mut state, None).is_err());
    }

    #[tokio::test]
    async fn failed_verify_removes_staged_package_dir_and_blocks_install() {
        use crate::plan::{SignaturePolicy, WindowsAction};
        use crate::platform::BackendEnv;
        use crate::platform::windows::WindowsBackend;
        use crate::validate::Sha256Digest;

        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("pkg-src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let inf_file = src_dir.join("driver.inf");
        std::fs::write(&inf_file, "[Version]\nSignature=\"$Windows NT$\"\n").unwrap();

        let state_root = tmp.path().join("state");
        let paths = SystemPaths {
            platform: Platform::current().unwrap_or(Platform::Linux),
            root: state_root.to_string_lossy().into_owned(),
            backups: state_root.join("backups").to_string_lossy().into_owned(),
            audit: state_root.join("audit").to_string_lossy().into_owned(),
            runs: state_root.join("runs").to_string_lossy().into_owned(),
        };
        let runner = Arc::new(
            FakeRunner::new()
                .on("win.icacls", FakeResponse::ok(""))
                .on("choco.list", FakeResponse::ok("git|2.45.0\n"))
                .on("win.pnputil", FakeResponse::ok("")),
        );
        let backend = WindowsBackend::new(BackendEnv {
            runner: runner.clone(),
            locator: Arc::new(FixedToolLocator::all()),
            system_paths: paths.clone(),
            windows_update: Default::default(),
            sources: Default::default(),
        });
        let store = FsBackupStore::new(state_root.join("backups"));
        let mut system = crate::platform::linux::tests::laptop_report(&laptop_backend(
            Arc::new(laptop_runner()),
            FixedToolLocator::all(),
        ))
        .await
        .system;
        system.platform = Platform::Windows;
        let executor = Executor {
            backend: &backend,
            runner: &*runner,
            store: &store,
            paths: &paths,
            system: &system,
            audit: None,
        };

        let slot = BackupSlotName::from_str("20261127T120000Z-0193a3f2").unwrap();
        let inf_path = SafePath::from_str(&inf_file.to_string_lossy()).unwrap();
        let wrong_digest = Sha256Digest::from_str(&"ab".repeat(32)).unwrap();
        let hex = wrong_digest.to_string();
        let expected_staged_dir = state_root.join("runs").join("packages").join(&hex[..16]);

        let now = Timestamp::now();
        let plan = ExecutionPlan {
            schema_version: SCHEMA_VERSION,
            id: PlanId(uuid::Uuid::now_v7()),
            created_at: now,
            expires_at: now.checked_add(ExecutionPlan::DEFAULT_TTL).unwrap(),
            platform: Platform::Windows,
            host: system.host.clone(),
            actions: vec![
                PlannedAction {
                    id: 0,
                    target: None,
                    action: PrivilegedAction::Windows(WindowsAction::SnapshotChoco {
                        slot: slot.clone(),
                        packages: vec![PackageName::from_str("git").unwrap()],
                    }),
                    on_failure: OnFailure::AbortPlan,
                },
                PlannedAction {
                    id: 1,
                    target: None,
                    action: PrivilegedAction::Common(CommonAction::CommitBackup { slot }),
                    on_failure: OnFailure::AbortPlan,
                },
                PlannedAction {
                    id: 2,
                    target: Some(0),
                    action: PrivilegedAction::Windows(WindowsAction::VerifyDriverPackage {
                        inf: inf_path.clone(),
                        inf_sha256: wrong_digest,
                        policy: SignaturePolicy::RequireWhql,
                    }),
                    on_failure: OnFailure::AbortPlan,
                },
                PlannedAction {
                    id: 3,
                    target: Some(0),
                    action: PrivilegedAction::Windows(WindowsAction::InstallDriverPackage {
                        inf: inf_path,
                        inf_sha256: wrong_digest,
                    }),
                    on_failure: OnFailure::SkipTarget,
                },
            ],
        };

        let report = executor.run(&plan, &OpContext::detached()).await;
        assert!(matches!(report.outcome, PlanOutcome::Aborted { .. }));
        assert_eq!(report.actions[2].status, ActionStatus::Failed);
        assert_eq!(report.actions[3].status, ActionStatus::NotRun);
        assert!(
            !expected_staged_dir.exists(),
            "pasta staged não verificada deveria ter sido removida"
        );
        assert!(
            !runner.calls().iter().any(|c| c.key.0 == "win.pnputil"),
            "pnputil nunca deve rodar se a verificação falhou"
        );
    }

    #[tokio::test]
    async fn verified_driver_package_installs_and_cleans_staged_dir_after_plan() {
        use crate::plan::{SignaturePolicy, WindowsAction};
        use crate::platform::BackendEnv;
        use crate::platform::windows::WindowsBackend;
        use crate::validate::Sha256Digest;

        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("pkg-src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let inf_file = src_dir.join("driver.inf");
        let inf_bytes = b"[Version]\nSignature=\"$Windows NT$\"\nCatalogFile=driver.cat\n";
        std::fs::write(&inf_file, inf_bytes).unwrap();
        std::fs::write(src_dir.join("driver.cat"), b"fake-signed-catalog").unwrap();
        let real_digest = Sha256Digest::of(inf_bytes);

        let state_root = tmp.path().join("state");
        let paths = SystemPaths {
            platform: Platform::current().unwrap_or(Platform::Linux),
            root: state_root.to_string_lossy().into_owned(),
            backups: state_root.join("backups").to_string_lossy().into_owned(),
            audit: state_root.join("audit").to_string_lossy().into_owned(),
            runs: state_root.join("runs").to_string_lossy().into_owned(),
        };
        let whql_json = r#"{"schema":1,"ok":true,"data":{"signature":{"status":"Valid","isCatalog":true,"signer":"CN=Microsoft Windows Hardware Compatibility Publisher, O=Microsoft Corporation","issuer":"CN=Microsoft Windows Third Party Component CA 2014, O=Microsoft Corporation","rootSubject":"CN=Microsoft Root Certificate Authority 2010, O=Microsoft Corporation","notAfter":null,"error":null}},"errors":[]}"#;
        let runner = Arc::new(
            FakeRunner::new()
                .on("win.icacls", FakeResponse::ok(""))
                .on("choco.list", FakeResponse::ok("git|2.45.0\n"))
                .on("win.verify-signature", FakeResponse::ok(whql_json))
                .on("win.pnputil", FakeResponse::ok("")),
        );
        let backend = WindowsBackend::new(BackendEnv {
            runner: runner.clone(),
            locator: Arc::new(FixedToolLocator::all()),
            system_paths: paths.clone(),
            windows_update: Default::default(),
            sources: Default::default(),
        });
        let store = FsBackupStore::new(state_root.join("backups"));
        let mut system = crate::platform::linux::tests::laptop_report(&laptop_backend(
            Arc::new(laptop_runner()),
            FixedToolLocator::all(),
        ))
        .await
        .system;
        system.platform = Platform::Windows;
        let executor = Executor {
            backend: &backend,
            runner: &*runner,
            store: &store,
            paths: &paths,
            system: &system,
            audit: None,
        };

        let slot = BackupSlotName::from_str("20261127T120000Z-0193a3f2").unwrap();
        let inf_path = SafePath::from_str(&inf_file.to_string_lossy()).unwrap();
        let hex = real_digest.to_string();
        let expected_staged_dir = state_root.join("runs").join("packages").join(&hex[..16]);

        let now = Timestamp::now();
        let plan = ExecutionPlan {
            schema_version: SCHEMA_VERSION,
            id: PlanId(uuid::Uuid::now_v7()),
            created_at: now,
            expires_at: now.checked_add(ExecutionPlan::DEFAULT_TTL).unwrap(),
            platform: Platform::Windows,
            host: system.host.clone(),
            actions: vec![
                PlannedAction {
                    id: 0,
                    target: None,
                    action: PrivilegedAction::Windows(WindowsAction::SnapshotChoco {
                        slot: slot.clone(),
                        packages: vec![PackageName::from_str("git").unwrap()],
                    }),
                    on_failure: OnFailure::AbortPlan,
                },
                PlannedAction {
                    id: 1,
                    target: None,
                    action: PrivilegedAction::Common(CommonAction::CommitBackup { slot }),
                    on_failure: OnFailure::AbortPlan,
                },
                PlannedAction {
                    id: 2,
                    target: Some(0),
                    action: PrivilegedAction::Windows(WindowsAction::VerifyDriverPackage {
                        inf: inf_path.clone(),
                        inf_sha256: real_digest,
                        policy: SignaturePolicy::RequireWhql,
                    }),
                    on_failure: OnFailure::SkipTarget,
                },
                PlannedAction {
                    id: 3,
                    target: Some(0),
                    action: PrivilegedAction::Windows(WindowsAction::InstallDriverPackage {
                        inf: inf_path,
                        inf_sha256: real_digest,
                    }),
                    on_failure: OnFailure::SkipTarget,
                },
            ],
        };

        let report = executor.run(&plan, &OpContext::detached()).await;
        assert_eq!(report.outcome, PlanOutcome::Completed);
        assert_eq!(report.actions[2].status, ActionStatus::Succeeded);
        assert_eq!(report.actions[3].status, ActionStatus::Succeeded);
        assert!(
            runner.calls().iter().any(|c| c.key.0 == "win.pnputil"),
            "pnputil deveria rodar usando o pacote staged após VerifyDriverPackage"
        );
        assert!(
            !expected_staged_dir.exists(),
            "pasta staged deveria ser removida ao concluir Executor::run"
        );
    }

    #[tokio::test]
    async fn delete_backup_removes_directory_and_records_audit() {
        let tmp = tempfile::tempdir().unwrap();
        let slot = BackupSlotName::from_str("20261127T120000Z-0193a3f2").unwrap();
        let runner = Arc::new(laptop_runner().on(
            "pkg.snapshot",
            FakeResponse::ok("linux-firmware\t1.0\tamd64\tinstall ok installed\n"),
        ));
        let backend = laptop_backend(runner.clone(), FixedToolLocator::all());
        let store = FsBackupStore::new(tmp.path().join("backups"));
        let mut paths = SystemPaths::linux();
        paths.root = tmp.path().to_string_lossy().into_owned();
        paths.backups = tmp.path().join("backups").to_string_lossy().into_owned();
        let system = crate::platform::linux::tests::laptop_report(&backend)
            .await
            .system;
        let audit = MemoryAuditSink::default();
        let executor = Executor {
            backend: &backend,
            runner: &*runner,
            store: &store,
            paths: &paths,
            system: &system,
            audit: Some(&audit),
        };
        // Cria um backup real primeiro.
        let create = plan(vec![
            (
                PrivilegedAction::Linux(LinuxAction::SnapshotState {
                    slot: slot.clone(),
                    manager: Some(PackageManagerKind::Apt),
                    packages: vec![PackageName::from_str("linux-firmware").unwrap()],
                    firmware: false,
                    snaps: Vec::new(),
                    flatpaks: Vec::new(),
                }),
                None,
                OnFailure::AbortPlan,
            ),
            (
                PrivilegedAction::Common(CommonAction::CommitBackup { slot }),
                None,
                OnFailure::AbortPlan,
            ),
        ]);
        let created = executor.run(&create, &OpContext::detached()).await;
        let id = created.backup.expect("backup criado");
        assert_eq!(store.list().unwrap().len(), 1);

        // Agora apaga o backup via CommonAction::DeleteBackup.
        let delete = plan(vec![(
            PrivilegedAction::Common(CommonAction::DeleteBackup { backup: id.clone() }),
            None,
            OnFailure::SkipTarget,
        )]);
        let deleted = executor.run(&delete, &OpContext::detached()).await;
        assert_eq!(deleted.outcome, PlanOutcome::Completed);
        assert!(store.list().unwrap().is_empty());
        assert!(audit.records().iter().any(|r| {
            matches!(&r.event, AuditEvent::BackupDeleted { backup } if backup == &id)
        }));
    }
}
