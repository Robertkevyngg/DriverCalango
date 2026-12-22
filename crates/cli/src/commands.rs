//! Implementação dos subcomandos.

use std::fmt;
use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use serde_json::json;

use calango_core::audit::{AuditSink, JsonlAuditSink};
use calango_core::backup::{BackupId, BackupStore, FsBackupStore, export_kit, verify_kit};
use calango_core::config::UserConfig;
use calango_core::diagnostics;
use calango_core::diff::diff_scans;
use calango_core::engine::{
    Engine, EngineConfig, PlanPreview, Selection, SelectionOutcome, UpdateOutcome, UpdatePlan,
    UpdatePreview,
};
use calango_core::exec::{
    AuditingRunner, CommandRunner, DryRunRunner, Elevator, ElevatorOptions, ProcessRunner,
    SystemToolLocator, ToolLocator, native_elevator,
};
use calango_core::history::load_history;
use calango_core::model::{DriverOrigin, ScanReport, SourceKind, UpdateTarget};
use calango_core::paths::{SystemPaths, UserPaths};
use calango_core::plan::{ExecutionReport, PlanOutcome};
use calango_core::platform::windows::WindowsUpdateOptions;
use calango_core::platform::{BackendEnv, ScanOptions, SourceOptions, native_backend};
use calango_core::progress::OpContext;
use calango_core::schedule::{self, ScheduleInterval};
use calango_core::validate::{BackupSlotName, OemInf};

use crate::args::{
    ApplyArgs, BackupArgs, BackupsArgs, CleanupArgs, DiffArgs, HistoryArgs, IgnoreArgs,
    RepairDkmsArgs, RestoreKitArgs, RollbackArgs, ScanArgs, ScheduleArgs, ScheduleCommand,
    SourceArg, SourceArgs, UpdateArgs, UpdatesArgs,
};
use crate::render;

/// Erro de uso (vira exit code 2, como os erros do clap).
#[derive(Debug)]
pub struct UsageError(pub String);

impl fmt::Display for UsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UsageError {}

/// Como um comando terminou (o `main` transforma em exit code).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Success,
    /// Plano recusado ou interrompido antes de concluir (exit code 1).
    Failed,
    /// Algumas ações falharam, outras concluíram (exit code 3).
    Partial,
    /// Cancelado (exit code 4).
    Cancelled,
}

impl Outcome {
    fn of(reports: &[&ExecutionReport]) -> Self {
        if reports.iter().any(|r| r.outcome == PlanOutcome::Cancelled) {
            Self::Cancelled
        } else if reports.iter().any(|r| {
            matches!(
                r.outcome,
                PlanOutcome::Aborted { .. } | PlanOutcome::Rejected { .. }
            )
        }) {
            Self::Failed
        } else if reports.iter().all(|r| r.outcome == PlanOutcome::Completed) {
            Self::Success
        } else {
            Self::Partial
        }
    }
}

pub struct Session {
    pub json: bool,
    pub quiet: bool,
    pub ctx: OpContext,
    pub user_paths: Option<UserPaths>,
}

#[derive(Default)]
struct EngineBuildOpts<'a> {
    sources: Option<&'a SourceArgs>,
    restore_mode: bool,
    allow_without_restore_point: bool,
    allow_firmware_on_battery: bool,
    retention: calango_core::backup::RetentionPolicy,
    record: Option<&'a std::path::Path>,
}

impl Session {
    fn config_dir(&self) -> Option<&std::path::Path> {
        self.user_paths.as_ref().map(|p| p.config.as_path())
    }

    fn load_config(&self) -> UserConfig {
        UserConfig::load(self.config_dir())
    }

    fn audit_sink(&self) -> Option<Arc<dyn AuditSink>> {
        self.user_paths
            .as_ref()
            .map(|p| Arc::new(JsonlAuditSink::new(&p.audit)) as Arc<dyn AuditSink>)
    }

    /// Runner real com auditoria — **só** para o que roda sem elevação de propósito: o
    /// PowerShell que pede o UAC e os apps por usuário (winget, Flatpak do usuário).
    fn real_runner(&self, locator: &Arc<dyn ToolLocator>) -> Arc<dyn CommandRunner> {
        let runner: Arc<dyn CommandRunner> = Arc::new(ProcessRunner::new(Arc::clone(locator)));
        match self.audit_sink() {
            Some(sink) => Arc::new(AuditingRunner::new(runner, sink)),
            None => runner,
        }
    }

    /// Engine cujo runner fica atrás do `DryRunRunner`: scan, busca, planos e preview nunca
    /// executam nada que altere o sistema. A aplicação passa pelo worker elevado.
    fn engine(
        &self,
        sources: Option<&SourceArgs>,
        allow_without_restore_point: bool,
    ) -> Result<Engine> {
        self.engine_full(EngineBuildOpts {
            sources,
            allow_without_restore_point,
            ..EngineBuildOpts::default()
        })
    }

    /// Igual a [`Self::engine`], gravando a saída de cada comando em `record` (se houver).
    fn engine_recording(
        &self,
        sources: Option<&SourceArgs>,
        allow_without_restore_point: bool,
        record: Option<&std::path::Path>,
    ) -> Result<Engine> {
        self.engine_full(EngineBuildOpts {
            sources,
            allow_without_restore_point,
            record,
            ..EngineBuildOpts::default()
        })
    }

    fn engine_full(&self, opts: EngineBuildOpts<'_>) -> Result<Engine> {
        let locator: Arc<dyn ToolLocator> = Arc::new(SystemToolLocator::new());
        let mut real = self.real_runner(&locator);
        if let Some(dir) = opts.record {
            real = Arc::new(calango_core::exec::RecordingRunner::new(real, dir));
        }
        let runner: Arc<dyn CommandRunner> = Arc::new(DryRunRunner::new(real));
        let wants_local_inf = opts
            .sources
            .is_some_and(|s| s.sources.contains(&SourceArg::LocalInf));
        let local_inf_dir =
            match opts.sources.and_then(|s| s.inf_dir.as_ref()) {
                Some(dir) => Some(std::path::absolute(dir).with_context(|| {
                    format!("caminho inválido para --inf-dir: {}", dir.display())
                })?),
                None if wants_local_inf => {
                    return Err(UsageError(
                        "--source local-inf exige informar --inf-dir <PASTA>".into(),
                    )
                    .into());
                }
                None => None,
            };
        let vendor_tools = opts
            .sources
            .is_some_and(|s| s.vendor_tools || s.sources.contains(&SourceArg::Vendor));
        let backend = native_backend(BackendEnv {
            runner,
            locator,
            system_paths: SystemPaths::native(),
            windows_update: WindowsUpdateOptions {
                query_microsoft_directly: opts.sources.is_some_and(|s| s.windows_update_direct),
            },
            sources: SourceOptions {
                local_inf_dir,
                restore_mode: opts.restore_mode,
                vendor_tools,
                winget_include_unknown: !opts.sources.is_some_and(|s| s.no_unknown_apps),
            },
        })?;
        let engine = Engine::new(
            backend,
            EngineConfig {
                allow_without_restore_point: opts.allow_without_restore_point,
                allow_firmware_on_battery: opts.allow_firmware_on_battery,
                retention: opts.retention,
                ..EngineConfig::default()
            },
        );
        Ok(match self.audit_sink() {
            Some(sink) => engine.with_audit(sink),
            None => engine,
        })
    }

    fn data_dir(&self) -> Result<PathBuf> {
        self.user_paths
            .as_ref()
            .map(|p| p.data.clone())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "pasta de dados do usuário indisponível (defina HOME, XDG_DATA_HOME ou LOCALAPPDATA)"
                )
            })
    }

    fn elevator(&self, report: &ScanReport) -> Result<Arc<dyn Elevator>> {
        let locator: Arc<dyn ToolLocator> = Arc::new(SystemToolLocator::new());
        let exe = std::env::current_exe().context("não foi possível localizar o executável")?;
        Ok(native_elevator(
            ElevatorOptions {
                exe,
                prefer_graphical: false,
                plan_dir: self.data_dir()?.join("plans"),
                runner: self.real_runner(&locator),
            },
            &*locator,
            report.system.elevated,
            &SystemPaths::native(),
        )?)
    }

    fn print_json(value: &impl serde::Serialize) -> Result<()> {
        println!("{}", serde_json::to_string_pretty(value)?);
        Ok(())
    }

    /// Guarda o último scan na pasta de dados (preservando o anterior em `previous-scan.json`),
    /// sempre de forma atômica e sem seguir links simbólicos.
    fn save_report(&self, report: &ScanReport) {
        let Some(paths) = &self.user_paths else {
            return;
        };
        let last = paths.data.join("last-scan.json");
        let prev = paths.data.join("previous-scan.json");
        let payload = match serde_json::to_vec_pretty(report) {
            Ok(bytes) => bytes,
            Err(err) => {
                tracing::warn!(error = %err, "não foi possível serializar o relatório do scan");
                return;
            }
        };
        if let Err(err) = calango_core::fsutil::ensure_user_dir_nolink(&paths.data) {
            tracing::warn!(error = %err, "não foi possível preparar a pasta de dados do scan");
            return;
        }
        if let Ok(prev_bytes) = calango_core::fsutil::read_limited(&last, 32 * 1024 * 1024) {
            let _ = calango_core::fsutil::write_atomic(&prev, &prev_bytes);
        }
        if let Err(err) = calango_core::fsutil::write_atomic(&last, &payload) {
            tracing::warn!(error = %err, "não foi possível salvar o relatório do scan");
        }
    }

    fn load_last_report(&self) -> Option<ScanReport> {
        let path = self.user_paths.as_ref()?.data.join("last-scan.json");
        let data = calango_core::fsutil::read_limited(&path, 32 * 1024 * 1024).ok()?;
        serde_json::from_slice(&data).ok()
    }

    /// Pergunta antes de alterar o sistema. Sem terminal, só com `--yes`.
    fn confirm(&self, apply: &ApplyArgs) -> Result<bool> {
        if apply.yes {
            return Ok(true);
        }
        if self.json || !std::io::stdin().is_terminal() {
            return Err(UsageError(
                "sem terminal interativo nada é aplicado sem confirmação: use --yes (ou --dry-run)"
                    .into(),
            )
            .into());
        }
        eprint!("\nAplicar estas alterações? [s/N] ");
        std::io::stderr().flush().ok();
        let mut answer = String::new();
        std::io::stdin().lock().read_line(&mut answer)?;
        Ok(matches!(
            answer.trim().to_lowercase().as_str(),
            "s" | "sim" | "y" | "yes"
        ))
    }

    /// Scan somente-leitura (não sobrescreve `last-scan.json` nem `previous-scan.json`).
    async fn scan_readonly(&self, engine: &Engine) -> Result<ScanReport> {
        engine
            .scan(&ScanOptions::default(), &self.ctx)
            .await
            .context("falha no scan")
    }

    /// Salva `report` como linha de base antes de mutar o sistema (ignora relatórios mínimos de `probe()`).
    fn save_baseline_if_full(&self, report: &ScanReport) {
        let inv = &report.inventory;
        let has_inventory = !inv.devices.is_empty()
            || !inv.driver_packages.is_empty()
            || !inv.system_packages.is_empty()
            || !inv.applications.is_empty()
            || !inv.firmware.is_empty();
        if has_inventory {
            self.save_report(report);
        }
    }

    pub async fn scan(&self, args: &ScanArgs) -> Result<Outcome> {
        let engine = self.engine(None, false)?;
        let options = ScanOptions {
            include_usb: !args.no_usb,
            include_firmware: !args.no_firmware,
            include_kernel_modules: !args.no_modules,
            include_virtual: args.all_devices,
            ..ScanOptions::default()
        };
        let report = engine
            .scan(&options, &self.ctx)
            .await
            .context("falha no scan")?;
        self.save_report(&report);
        if let Some(html_path) = &args.html {
            if let Some(parent) = html_path.parent()
                && !parent.as_os_str().is_empty()
            {
                calango_core::fsutil::ensure_user_dir_nolink(parent)?;
            }
            let html = diagnostics::render_html_report(&report, None);
            calango_core::fsutil::write_nofollow(html_path, html.as_bytes())?;
            if !self.json && !self.quiet {
                eprintln!("Relatório HTML gravado em {}", html_path.display());
            }
        }
        if self.json {
            Self::print_json(&report)?;
        } else {
            render::scan(&report);
        }
        Ok(Outcome::Success)
    }

    fn only_sources(args: &SourceArgs) -> Vec<SourceKind> {
        let mut only: Vec<SourceKind> = args.sources.iter().map(|&s| s.into()).collect();
        if args.drivers_only {
            if only.is_empty() {
                only = [
                    SourceKind::WindowsUpdate,
                    SourceKind::LocalInfRepository,
                    SourceKind::Fwupd,
                    SourceKind::DistroPackages,
                    SourceKind::UbuntuDrivers,
                ]
                .into();
            }
            only.retain(|k| !k.is_app_source());
        } else if args.apps_only {
            if only.is_empty() {
                only = [
                    SourceKind::SystemPackages,
                    SourceKind::Snap,
                    SourceKind::Flatpak,
                    SourceKind::Brew,
                    SourceKind::Winget,
                    SourceKind::Chocolatey,
                    SourceKind::Scoop,
                    SourceKind::VendorTools,
                ]
                .into();
            }
            only.retain(|k| k.is_app_source());
        }
        only
    }

    pub async fn updates(&self, args: &UpdatesArgs) -> Result<Outcome> {
        let engine = self.engine(Some(&args.sources), false)?;
        let report = self.scan_readonly(&engine).await?;
        let mut search = engine
            .find_updates(&report, &Self::only_sources(&args.sources), &self.ctx)
            .await;
        let cfg = self.load_config();
        let mut hidden_ignored = 0usize;
        if !args.include_ignored && !cfg.ignored_updates.is_empty() {
            let before = search.candidates.len();
            search.candidates.retain(|c| !cfg.is_ignored(&c.id));
            hidden_ignored = before.saturating_sub(search.candidates.len());
            for src in &mut search.sources {
                src.found = search
                    .candidates
                    .iter()
                    .filter(|c| c.locator.kind() == src.kind)
                    .count();
            }
        }
        if self.json {
            #[derive(serde::Serialize)]
            struct UpdatesJson<'a> {
                #[serde(flatten)]
                search: &'a calango_core::engine::UpdateSearch,
                hidden_ignored: usize,
            }
            Self::print_json(&UpdatesJson {
                search: &search,
                hidden_ignored,
            })?;
        } else {
            render::updates(&search);
            if hidden_ignored > 0 {
                println!(
                    "{hidden_ignored} atualização(ões) ignorada(s) oculta(s); use --include-ignored ou `calango ignore`."
                );
            }
        }
        Ok(Outcome::Success)
    }

    pub async fn update(&self, args: &UpdateArgs) -> Result<Outcome> {
        let engine = self.engine_full(EngineBuildOpts {
            sources: Some(&args.sources),
            restore_mode: false,
            allow_without_restore_point: args.allow_without_restore_point,
            allow_firmware_on_battery: args.allow_firmware_on_battery,
            retention: args.retention.policy(),
            record: None,
        })?;
        let report = self.scan_readonly(&engine).await?;
        let search = engine
            .find_updates(&report, &Self::only_sources(&args.sources), &self.ctx)
            .await;
        let failed_sources: Vec<(SourceKind, String)> = search
            .sources
            .iter()
            .filter_map(|s| s.error.as_ref().map(|e| (s.kind, e.clone())))
            .collect();
        let attempted = search
            .sources
            .iter()
            .filter(|s| {
                !matches!(
                    s.availability,
                    calango_core::platform::Availability::Unavailable { .. }
                )
            })
            .count();
        let all_failed = attempted > 0 && failed_sources.len() == attempted;
        for (kind, err) in &failed_sources {
            tracing::warn!("fonte {} falhou: {err}", render::source_name(*kind));
        }

        let cfg = self.load_config();
        let mut skipped_ignored = 0usize;
        let mut outcome = if args.all {
            let mut all = Engine::select(&search.candidates, &Selection::AllSafe);
            if !args.include_ignored && !cfg.ignored_updates.is_empty() {
                let before = all.selected.len();
                all.selected.retain(|c| !cfg.is_ignored(&c.id));
                skipped_ignored = before.saturating_sub(all.selected.len());
                all.excluded_high_risk.retain(|c| !cfg.is_ignored(&c.id));
            }
            all
        } else {
            SelectionOutcome::default()
        };
        for extra in [
            (!args.candidate.is_empty()).then(|| Selection::Candidates(args.candidate.clone())),
            (!args.target.is_empty()).then(|| Selection::Targets(args.target.clone())),
        ]
        .into_iter()
        .flatten()
        {
            let extra = Engine::select(&search.candidates, &extra);
            outcome.selected.extend(extra.selected);
            outcome.unknown.extend(extra.unknown);
        }
        let mut seen = std::collections::BTreeSet::new();
        outcome.selected.retain(|c| seen.insert(c.id.clone()));
        outcome
            .excluded_high_risk
            .retain(|c| !outcome.selected.iter().any(|s| s.id == c.id));
        if !outcome.unknown.is_empty() {
            return Err(UsageError(format!(
                "não encontrado entre as atualizações disponíveis: {} (veja `calango updates`)",
                outcome.unknown.join(", ")
            ))
            .into());
        }
        let errors_json: Vec<serde_json::Value> = failed_sources
            .iter()
            .map(|(kind, e)| json!({ "source": kind, "error": e }))
            .collect();
        if outcome.selected.is_empty() {
            if self.json {
                Self::print_json(&json!({
                    "preview": null,
                    "excluded_high_risk": outcome.excluded_high_risk,
                    "skipped_ignored": skipped_ignored,
                    "errors": errors_json,
                }))?;
            } else if !failed_sources.is_empty() {
                println!(
                    "Não foi possível consultar {} fonte(s) (0 atualizações confirmadas):",
                    failed_sources.len()
                );
                for (kind, err) in &failed_sources {
                    println!("  • {}: {err}", render::source_name(*kind));
                }
            } else {
                println!("Nada a atualizar.");
                if skipped_ignored > 0 {
                    println!(
                        "{skipped_ignored} atualização(ões) ignorada(s) ficaram de fora (use --include-ignored ou `calango ignore`)."
                    );
                }
                if !outcome.excluded_high_risk.is_empty() {
                    println!(
                        "Há atualizações de risco alto fora de --all; veja `calango updates`."
                    );
                }
            }
            return Ok(if all_failed {
                Outcome::Failed
            } else if !failed_sources.is_empty() {
                Outcome::Partial
            } else {
                Outcome::Success
            });
        }
        if !self.json && !self.quiet {
            for (kind, err) in &failed_sources {
                eprintln!("aviso: fonte {} falhou: {err}", render::source_name(*kind));
            }
        }
        if skipped_ignored > 0 && !self.json {
            println!(
                "Ignorando {skipped_ignored} atualização(ões) configurada(s) em `calango ignore`."
            );
        }

        let plan = engine.plan_update(&report, &outcome.selected)?;
        let preview = engine.preview_update(&plan, &self.ctx).await?;
        let (exit, _) = self
            .run_update_with_backup(
                &engine,
                &report,
                &plan,
                &preview,
                Some(&outcome),
                Some(skipped_ignored),
                &errors_json,
                &args.apply,
            )
            .await?;
        Ok(if exit == Outcome::Success && !failed_sources.is_empty() {
            Outcome::Partial
        } else {
            exit
        })
    }

    /// Mostra o plano e, sem `--dry-run`, confirma e aplica: worker (uma elevação) e depois
    /// os aplicativos sem elevação. Devolve também o `BackupId` criado, se houver.
    #[allow(clippy::too_many_arguments)]
    async fn run_update_with_backup(
        &self,
        engine: &Engine,
        report: &ScanReport,
        plan: &UpdatePlan,
        preview: &UpdatePreview,
        selection: Option<&SelectionOutcome>,
        skipped_ignored: Option<usize>,
        source_errors: &[serde_json::Value],
        apply: &ApplyArgs,
    ) -> Result<(Outcome, Option<BackupId>)> {
        let excluded = selection.map(|s| &s.excluded_high_risk);
        let secure_boot = report.capabilities.secure_boot == Some(true);
        if apply.dry_run {
            if self.json {
                let mut obj = serde_json::Map::new();
                obj.insert("preview".into(), serde_json::to_value(preview)?);
                if let Some(ex) = excluded {
                    obj.insert("excluded_high_risk".into(), serde_json::to_value(ex)?);
                }
                if let Some(skipped) = skipped_ignored {
                    obj.insert("skipped_ignored".into(), json!(skipped));
                }
                if !source_errors.is_empty() {
                    obj.insert("errors".into(), json!(source_errors));
                }
                Self::print_json(&serde_json::Value::Object(obj))?;
            } else {
                render::preview(
                    preview,
                    selection,
                    true,
                    report.system.elevated,
                    secure_boot,
                );
                println!("\nNada foi alterado (--dry-run).");
            }
            return Ok((Outcome::Success, None));
        }
        if !self.json {
            render::preview(
                preview,
                selection,
                false,
                report.system.elevated,
                secure_boot,
            );
        }
        if !self.confirm(apply)? {
            println!("Nada foi alterado.");
            return Ok((Outcome::Cancelled, None));
        }
        self.save_baseline_if_full(report);

        let mut result = UpdateOutcome {
            elevated: None,
            user: None,
        };
        if let Some(elevated) = &plan.elevated {
            let elevator = self.elevator(report)?;
            if !self.json && !self.quiet {
                match elevator.method() {
                    calango_core::exec::ElevationMethod::AlreadyElevated => {
                        eprintln!("\nIniciando o worker (já elevado)…");
                    }
                    method => eprintln!("\nPedindo elevação ({method})…"),
                }
            }
            let executed = engine
                .apply(elevated, &*elevator, &self.ctx)
                .await
                .context("a parte elevada não foi aplicada")?;
            let stop = executed.outcome != PlanOutcome::Completed
                && executed.outcome != PlanOutcome::PartiallyCompleted;
            result.elevated = Some(executed);
            if stop && plan.user.is_some() && !self.json {
                println!(
                    "Os aplicativos não foram atualizados porque a parte elevada não terminou."
                );
            }
            if stop {
                let backup = result.elevated.as_ref().and_then(|r| r.backup.clone());
                let out =
                    self.finish(preview, &result, excluded, skipped_ignored, source_errors)?;
                return Ok((out, backup));
            }
        }
        if let Some(user) = &plan.user {
            let locator: Arc<dyn ToolLocator> = Arc::new(SystemToolLocator::new());
            let runner = self.real_runner(&locator);
            let data_dir = self.data_dir()?;
            result.user = Some(
                engine
                    .apply_user(user, &*runner, Some(&data_dir), &self.ctx)
                    .await?,
            );
        }
        let backup = result.elevated.as_ref().and_then(|r| r.backup.clone());
        let out = self.finish(preview, &result, excluded, skipped_ignored, source_errors)?;
        Ok((out, backup))
    }

    fn finish(
        &self,
        preview: &UpdatePreview,
        result: &UpdateOutcome,
        excluded: Option<&Vec<calango_core::model::UpdateCandidate>>,
        skipped_ignored: Option<usize>,
        source_errors: &[serde_json::Value],
    ) -> Result<Outcome> {
        if self.json {
            let mut obj = serde_json::Map::new();
            obj.insert("preview".into(), serde_json::to_value(preview)?);
            obj.insert("result".into(), serde_json::to_value(result)?);
            if let Some(ex) = excluded {
                obj.insert("excluded_high_risk".into(), serde_json::to_value(ex)?);
            }
            if let Some(skipped) = skipped_ignored {
                obj.insert("skipped_ignored".into(), json!(skipped));
            }
            if !source_errors.is_empty() {
                obj.insert("errors".into(), json!(source_errors));
            }
            Self::print_json(&serde_json::Value::Object(obj))?;
        } else {
            if let (Some(report), Some(p)) = (&result.elevated, &preview.elevated) {
                render::report("Sistema (worker elevado)", report, &summaries(p));
            }
            if let (Some(report), Some(p)) = (&result.user, &preview.user) {
                let list: Vec<(u32, String)> = p
                    .actions
                    .iter()
                    .map(|a| (a.id, a.summary.clone()))
                    .collect();
                render::report("Aplicativos", report, &list);
            }
        }
        let reports: Vec<&ExecutionReport> = [&result.elevated, &result.user]
            .into_iter()
            .flatten()
            .collect();
        Ok(Outcome::of(&reports))
    }

    pub async fn backup(&self, args: &BackupArgs) -> Result<Outcome> {
        let engine = self.engine_full(EngineBuildOpts {
            allow_without_restore_point: args.allow_without_restore_point,
            retention: args.retention.policy(),
            ..EngineBuildOpts::default()
        })?;
        let report = self.scan_readonly(&engine).await?;
        let targets = if args.all {
            all_backup_targets(&report)
        } else {
            resolve_targets(&report, &args.target)?
        };
        if targets.is_empty() {
            if self.json {
                Self::print_json(&json!({ "preview": null, "targets": 0 }))?;
            } else {
                println!(
                    "Nada para fazer backup (nenhum driver de terceiro ou pacote de driver encontrado)."
                );
            }
            return Ok(Outcome::Success);
        }
        let plan = engine.plan_backup(&report, &targets)?;
        let preview = engine.preview(&plan, &self.ctx).await?;
        let wrapped = UpdatePreview {
            elevated: Some(preview.clone()),
            user: None,
        };
        if args.apply.dry_run {
            let secure_boot = report.capabilities.secure_boot == Some(true);
            if self.json {
                Self::print_json(&json!({
                    "preview": wrapped,
                    "export_destination": args.export,
                }))?;
            } else {
                render::preview(&wrapped, None, true, report.system.elevated, secure_boot);
                if let Some(dest) = &args.export {
                    println!(
                        "\nApós o backup, o Kit de Formatação seria exportado para {}.",
                        dest.display()
                    );
                }
                println!("\nNada foi alterado (--dry-run).");
            }
            return Ok(Outcome::Success);
        }
        if !self.json {
            let secure_boot = report.capabilities.secure_boot == Some(true);
            render::preview(&wrapped, None, false, report.system.elevated, secure_boot);
        }
        if !self.confirm(&args.apply)? {
            println!("Nada foi alterado.");
            return Ok(Outcome::Cancelled);
        }
        self.save_baseline_if_full(&report);
        let elevator = self.elevator(&report)?;
        if !self.json && !self.quiet {
            match elevator.method() {
                calango_core::exec::ElevationMethod::AlreadyElevated => {
                    eprintln!("\nIniciando o worker (já elevado)…");
                }
                method => eprintln!("\nPedindo elevação ({method})…"),
            }
        }
        let executed = engine
            .apply(&preview.plan, &*elevator, &self.ctx)
            .await
            .context("o backup não foi concluído")?;
        let backup_id = executed.backup.clone();
        let mut outcome = Outcome::of(&[&executed]);
        let mut export_res = None;
        let mut export_err: Option<String> = None;
        if let (Some(dest), Some(id)) = (&args.export, backup_id.clone()) {
            let store = FsBackupStore::new(&SystemPaths::native().backups);
            match export_kit(&store, &id, dest, Some(&report)) {
                Ok(summary) => export_res = Some(summary),
                Err(err) => {
                    export_err = Some(format!(
                        "backup {id} criado com sucesso, mas a exportação do Kit de Formatação para {} falhou: {err}",
                        dest.display()
                    ));
                    if outcome == Outcome::Success {
                        outcome = Outcome::Partial;
                    }
                }
            }
        }
        if self.json {
            Self::print_json(&json!({
                "preview": wrapped,
                "result": UpdateOutcome { elevated: Some(executed), user: None },
                "backup_id": backup_id,
                "export": export_res,
                "export_error": export_err,
            }))?;
        } else {
            render::report("Sistema (worker elevado)", &executed, &summaries(&preview));
            if let Some(summary) = &export_res {
                println!();
                render::export_summary(summary);
            }
            if let Some(err) = &export_err {
                eprintln!("\nerro na exportação: {err}");
            }
        }
        Ok(outcome)
    }

    /// Plano só elevado (backup, rollback, limpeza).
    async fn run_elevated(
        &self,
        engine: &Engine,
        report: &ScanReport,
        preview: &PlanPreview,
        apply: &ApplyArgs,
    ) -> Result<Outcome> {
        let (outcome, _) = self
            .run_elevated_with_backup(engine, report, preview, apply)
            .await?;
        Ok(outcome)
    }

    async fn run_elevated_with_backup(
        &self,
        engine: &Engine,
        report: &ScanReport,
        preview: &PlanPreview,
        apply: &ApplyArgs,
    ) -> Result<(Outcome, Option<BackupId>)> {
        let wrapped = UpdatePreview {
            elevated: Some(preview.clone()),
            user: None,
        };
        let plan = UpdatePlan {
            elevated: Some(preview.plan.clone()),
            user: None,
        };
        self.run_update_with_backup(engine, report, &plan, &wrapped, None, None, &[], apply)
            .await
    }

    pub async fn backups(&self, args: &BackupsArgs) -> Result<Outcome> {
        let paths = SystemPaths::native();
        let store = FsBackupStore::new(&paths.backups);
        if let Some(id) = &args.verify {
            let id = parse_backup_id(id)?;
            let verified = store
                .verify(&id)
                .with_context(|| format!("o backup {id} não passou na conferência"))?;
            if self.json {
                return Self::print_json(&json!({ "backup": id, "evidence": verified.evidence() }))
                    .map(|()| Outcome::Success);
            }
            println!(
                "Backup {id}: íntegro ({} arquivo(s) conferidos por SHA-256).",
                verified.get().file_count()
            );
            return Ok(Outcome::Success);
        }
        if let (Some(id), Some(dest)) = (&args.export, &args.to) {
            let id = parse_backup_id(id)?;
            if args.apply.dry_run {
                let verified = store
                    .verify(&id)
                    .with_context(|| format!("o backup {id} não passou na conferência"))?;
                let manifest = verified.get();
                if self.json {
                    Self::print_json(&json!({
                        "dry_run": true,
                        "backup_id": id,
                        "destination": dest,
                        "files": manifest.file_count(),
                    }))?;
                } else {
                    println!(
                        "Simulação (--dry-run): o backup {id} está íntegro ({} arquivo(s)) e seria exportado para {}.",
                        manifest.file_count(),
                        dest.display()
                    );
                }
                return Ok(Outcome::Success);
            }
            let last_scan = self.load_last_report();
            let summary = export_kit(&store, &id, dest, last_scan.as_ref())
                .with_context(|| format!("não foi possível exportar o backup {id}"))?;
            if self.json {
                Self::print_json(&summary)?;
            } else {
                render::export_summary(&summary);
            }
            return Ok(Outcome::Success);
        }
        let list = store.list()?;
        if !args.delete.is_empty() || args.delete_old {
            let to_delete: Vec<BackupId> = if args.delete_old {
                let keep = args.keep.max(1);
                list.iter().skip(keep).map(|b| b.id.clone()).collect()
            } else {
                let mut ids = Vec::with_capacity(args.delete.len());
                for raw in &args.delete {
                    let id = parse_backup_id(raw)?;
                    if !list.iter().any(|b| b.id == id) {
                        return Err(UsageError(format!(
                            "backup não encontrado: {id} (veja `calango backups`)"
                        ))
                        .into());
                    }
                    ids.push(id);
                }
                ids
            };
            if to_delete.is_empty() {
                if self.json {
                    Self::print_json(&json!({ "deleted": [], "kept": list.len() }))?;
                } else {
                    println!("Nenhum backup antigo para apagar.");
                }
                return Ok(Outcome::Success);
            }
            let engine = self.engine(None, false)?;
            let report = engine.probe(&self.ctx).await?.into_minimal_report();
            let plan = engine.plan_delete_backups(&report, &to_delete)?;
            let preview = engine.preview(&plan, &self.ctx).await?;
            return self
                .run_elevated(&engine, &report, &preview, &args.apply)
                .await;
        }
        if self.json {
            Self::print_json(&list)?;
        } else {
            render::backups(&list, &paths.backups);
        }
        Ok(Outcome::Success)
    }

    pub async fn refresh(&self, args: &crate::args::RefreshArgs) -> Result<Outcome> {
        let engine = self.engine(None, false)?;
        let report = engine.probe(&self.ctx).await?.into_minimal_report();
        let plan = engine.plan_refresh_index(&report)?;
        let preview = engine.preview(&plan, &self.ctx).await?;
        self.run_elevated(&engine, &report, &preview, &args.apply)
            .await
    }

    pub async fn check(&self, args: &crate::args::CheckArgs) -> Result<Outcome> {
        let engine = self.engine(Some(&args.sources), false)?;
        let report = self.scan_readonly(&engine).await?;
        let mut search = engine
            .find_updates(&report, &Self::only_sources(&args.sources), &self.ctx)
            .await;
        if !args.include_ignored {
            let cfg = self.load_config();
            if !cfg.ignored_updates.is_empty() {
                search.candidates.retain(|c| !cfg.is_ignored(&c.id));
            }
        }
        let (apps, drivers): (Vec<_>, Vec<_>) = search
            .candidates
            .iter()
            .partition(|c| c.locator.kind().is_app_source());
        let total = search.candidates.len();
        if args.notify && total > 0 {
            let title = format!("DriverCalango: {total} atualização(ões) disponível(is)");
            let body = format!(
                "{} driver(s)/firmware e {} aplicativo(s). Abra o DriverCalango ou rode `calango updates`.",
                drivers.len(),
                apps.len()
            );
            let locator: Arc<dyn ToolLocator> = Arc::new(SystemToolLocator::new());
            if locator
                .locate(calango_core::exec::Tool::NotifySend)
                .is_some()
            {
                let runner = self.real_runner(&locator);
                let spec = calango_core::exec::CommandSpec::read_only(
                    "desktop.notify",
                    calango_core::exec::Tool::NotifySend,
                    "Enviar notificação na área de trabalho",
                )
                .args(["-a", "DriverCalango", "--", &title, &body]);
                let _ = runner.run(&spec, &self.ctx).await;
            } else if locator
                .locate(calango_core::exec::Tool::WindowsPowerShell)
                .is_some()
            {
                // Windows: notificação nativa (balão do sistema via WinForms, passando texto por env).
                let runner = self.real_runner(&locator);
                let ps_script = "Add-Type -AssemblyName System.Windows.Forms; \
                    $n = New-Object System.Windows.Forms.NotifyIcon; \
                    $n.Icon = [System.Drawing.SystemIcons]::Information; \
                    $n.BalloonTipTitle = $env:DRIVERCALANGO_NOTIFY_TITLE; \
                    $n.BalloonTipText = $env:DRIVERCALANGO_NOTIFY_BODY; \
                    $n.Visible = $true; $n.ShowBalloonTip(5000); \
                    Start-Sleep -Seconds 5; $n.Dispose()";
                let spec = calango_core::exec::CommandSpec::read_only(
                    "desktop.notify",
                    calango_core::exec::Tool::WindowsPowerShell,
                    "Enviar notificação na área de trabalho (Windows)",
                )
                .args([
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    ps_script,
                ])
                .env("DRIVERCALANGO_NOTIFY_TITLE", &title)
                .env("DRIVERCALANGO_NOTIFY_BODY", &body);
                let _ = runner.run(&spec, &self.ctx).await;
            }
        }
        let failed_sources: Vec<(SourceKind, String)> = search
            .sources
            .iter()
            .filter_map(|s| s.error.as_ref().map(|e| (s.kind, e.clone())))
            .collect();
        let attempted = search
            .sources
            .iter()
            .filter(|s| {
                !matches!(
                    s.availability,
                    calango_core::platform::Availability::Unavailable { .. }
                )
            })
            .count();
        let all_failed = attempted > 0 && failed_sources.len() == attempted;

        if self.json {
            Self::print_json(&json!({
                "total": total,
                "drivers": drivers.len(),
                "apps": apps.len(),
                "candidates": search.candidates,
                "errors": failed_sources
                    .iter()
                    .map(|(kind, e)| json!({ "source": kind, "error": e }))
                    .collect::<Vec<_>>(),
            }))?;
        } else if total == 0 && !failed_sources.is_empty() {
            println!(
                "DriverCalango: não foi possível consultar {} fonte(s) (0 atualizações confirmadas):",
                failed_sources.len()
            );
            for (kind, err) in &failed_sources {
                println!("  • {}: {err}", render::source_name(*kind));
            }
        } else if total == 0 {
            println!("DriverCalango: tudo em dia (0 atualizações pendentes).");
        } else {
            println!(
                "DriverCalango: {total} atualização(ões) — {} driver(s)/firmware, {} aplicativo(s). Veja `calango updates`.",
                drivers.len(),
                apps.len()
            );
            if !self.quiet {
                for (kind, err) in &failed_sources {
                    eprintln!("aviso: fonte {} falhou: {err}", render::source_name(*kind));
                }
            }
        }
        Ok(if all_failed {
            Outcome::Failed
        } else if !failed_sources.is_empty() {
            Outcome::Partial
        } else {
            Outcome::Success
        })
    }

    pub async fn find_driver(&self, args: &crate::args::FindDriverArgs) -> Result<Outcome> {
        let engine = self.engine(None, false)?;
        let report = engine
            .scan(&ScanOptions::default(), &self.ctx)
            .await
            .context("falha ao ler o sistema")?;
        let devices: Vec<&calango_core::model::Device> = match &args.device {
            Some(wanted) => {
                let found: Vec<_> = report
                    .inventory
                    .devices
                    .iter()
                    .filter(|d| {
                        d.id.0.eq_ignore_ascii_case(wanted)
                            || d.name
                                .to_ascii_lowercase()
                                .contains(&wanted.to_ascii_lowercase())
                    })
                    .collect();
                if found.is_empty() {
                    return Err(UsageError(format!(
                        "dispositivo não encontrado: {wanted} (veja `calango scan`)"
                    ))
                    .into());
                }
                found
            }
            None => report
                .inventory
                .devices
                .iter()
                .filter(|d| {
                    matches!(
                        d.status,
                        calango_core::model::DeviceStatus::NoDriver
                            | calango_core::model::DeviceStatus::Error { .. }
                    )
                })
                .collect(),
        };
        let lookups: Vec<_> = devices
            .into_iter()
            .map(|d| calango_core::driver_lookup::lookup(report.system.platform, d))
            .collect();
        if self.json {
            Self::print_json(&lookups)?;
        } else {
            render::driver_lookups(&lookups);
        }
        Ok(Outcome::Success)
    }

    pub async fn rollback(&self, args: &RollbackArgs) -> Result<Outcome> {
        let id = parse_backup_id(&args.backup)?;
        let store = FsBackupStore::new(&SystemPaths::native().backups);
        let verified = store
            .verify(&id)
            .with_context(|| format!("o backup {id} não passou na conferência de SHA-256"))?;
        let engine = self.engine_full(EngineBuildOpts {
            allow_without_restore_point: args.allow_without_restore_point,
            allow_firmware_on_battery: args.allow_firmware_on_battery,
            retention: args.retention.policy(),
            ..EngineBuildOpts::default()
        })?;
        let report = self.scan_readonly(&engine).await?;
        let plan = engine
            .plan_rollback(&report, &verified)
            .with_context(|| format!("não foi possível planejar o rollback para {id}"))?;
        let preview = engine.preview(&plan, &self.ctx).await?;
        self.run_elevated(&engine, &report, &preview, &args.apply)
            .await
    }

    /// `doctor --collect-fixtures <pasta>`: scan + busca gravando as saídas reais.
    pub async fn collect_fixtures(&self, args: &crate::args::DoctorArgs) -> Result<Outcome> {
        let Some(dir) = &args.collect_fixtures else {
            return self.doctor().await;
        };
        if dir.exists()
            && std::fs::read_dir(dir)
                .map(|mut d| d.next().is_some())
                .unwrap_or(true)
        {
            return Err(UsageError(format!(
                "{} já existe e não está vazia; escolha uma pasta nova",
                dir.display()
            ))
            .into());
        }
        calango_core::fsutil::ensure_user_dir_nolink(dir)
            .with_context(|| format!("não foi possível criar {}", dir.display()))?;
        let engine = self.engine_recording(None, false, Some(dir))?;
        let report = engine
            .scan(&ScanOptions::default(), &self.ctx)
            .await
            .context("falha no scan")?;
        let search = engine.find_updates(&report, &[], &self.ctx).await;
        calango_core::fsutil::write_nofollow(
            &dir.join("scan.json"),
            &serde_json::to_vec_pretty(&report)?,
        )?;
        calango_core::fsutil::write_nofollow(
            &dir.join("updates.json"),
            &serde_json::to_vec_pretty(&search)?,
        )?;
        let files = std::fs::read_dir(dir).map(Iterator::count).unwrap_or(0);
        if self.json {
            Self::print_json(&json!({ "dir": dir, "files": files }))?;
        } else {
            println!("{files} arquivo(s) gravado(s) em {}.", dir.display());
            println!(
                "Revise antes de compartilhar: MachineGuid e números de série foram removidos das saídas JSON, \
                 mas nomes de dispositivos e pacotes continuam lá."
            );
        }
        Ok(Outcome::Success)
    }

    pub async fn doctor(&self) -> Result<Outcome> {
        let engine = self.engine(None, false)?;
        let probe = engine.probe(&self.ctx).await?;
        let system_paths = SystemPaths::native();
        if self.json {
            Self::print_json(&json!({
                "system": probe.system,
                "capabilities": probe.capabilities,
                "warnings": probe.warnings,
                "user_paths": self.user_paths.as_ref().map(|p| json!({
                    "data": p.data, "config": p.config, "cache": p.cache, "logs": p.logs, "audit": p.audit,
                })),
                "system_paths": { "backups": system_paths.backups, "audit": system_paths.audit },
            }))?;
            return Ok(Outcome::Success);
        }
        render::doctor(&probe.system, &probe.capabilities, &probe.warnings);
        println!();
        if let Some(paths) = &self.user_paths {
            println!("Logs:       {}", paths.logs.display());
            println!("Auditoria:  {}", paths.audit.display());
            println!("Dados:      {}", paths.data.display());
        }
        println!(
            "Backups:    {} (só administrador/root escreve)",
            system_paths.backups
        );
        println!("Auditoria do worker: {}", system_paths.audit);
        Ok(Outcome::Success)
    }

    pub fn history(&self, args: &HistoryArgs) -> Result<Outcome> {
        let sys = SystemPaths::native();
        let sys_audit = PathBuf::from(&sys.audit);
        let mut dirs: Vec<&std::path::Path> = vec![sys_audit.as_path()];
        if let Some(paths) = &self.user_paths {
            dirs.push(paths.audit.as_path());
        }
        let entries = load_history(&dirs, args.limit, args.include_dry_run);
        if self.json {
            Self::print_json(&entries)?;
        } else {
            render::history(&entries);
        }
        Ok(Outcome::Success)
    }

    fn read_scan_file(path: &std::path::Path, not_found_msg: String) -> Result<ScanReport> {
        let bytes = match calango_core::fsutil::read_limited(path, 32 * 1024 * 1024) {
            Ok(bytes) => bytes,
            Err(calango_core::CoreError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                return Err(UsageError(not_found_msg).into());
            }
            Err(err) => return Err(err.into()),
        };
        serde_json::from_slice(&bytes)
            .with_context(|| format!("arquivo de scan inválido: {}", path.display()))
    }

    pub async fn diff(&self, args: &DiffArgs) -> Result<Outcome> {
        let (before, after) = if args.saved {
            let data_dir = self.data_dir()?;
            let prev_path = data_dir.join("previous-scan.json");
            let last_path = data_dir.join("last-scan.json");
            let before = Self::read_scan_file(
                &prev_path,
                format!(
                    "scan anterior não encontrado em {}; são necessários pelo menos dois `calango scan` salvos",
                    prev_path.display()
                ),
            )?;
            let after = Self::read_scan_file(
                &last_path,
                format!(
                    "último scan não encontrado em {}; rode `calango scan` primeiro",
                    last_path.display()
                ),
            )?;
            (before, after)
        } else {
            let before_path = match &args.against {
                Some(path) => path.clone(),
                None => self.data_dir()?.join("last-scan.json"),
            };
            let before = Self::read_scan_file(
                &before_path,
                format!(
                    "scan anterior não encontrado em {}; rode `calango scan` primeiro ou informe `--against <arquivo>`",
                    before_path.display()
                ),
            )?;

            // `calango diff` é estritamente somente-leitura: nunca sobrescreve `last-scan.json`
            // para que rodá-lo duas vezes produza sempre o mesmo diff.
            let engine = self.engine(None, false)?;
            let after = engine
                .scan(&ScanOptions::default(), &self.ctx)
                .await
                .context("falha no scan atual")?;
            (before, after)
        };

        let diff = diff_scans(&before, &after);
        let regressions = diagnostics::detect_regressions(&diff, &after);
        if self.json {
            #[derive(serde::Serialize)]
            struct DiffJson<'a> {
                #[serde(flatten)]
                diff: &'a calango_core::diff::ScanDiff,
                regressions: &'a [diagnostics::RegressionFinding],
            }
            Self::print_json(&DiffJson {
                diff: &diff,
                regressions: &regressions,
            })?;
        } else {
            render::diff(&diff, &regressions);
        }
        Ok(if args.fail_on_regression && !regressions.is_empty() {
            Outcome::Partial
        } else {
            Outcome::Success
        })
    }

    pub fn ignore(&self, args: &IgnoreArgs) -> Result<Outcome> {
        let mut cfg = self.load_config();
        if args.clear {
            let removed = cfg.clear_ignored();
            cfg.save(self.config_dir())?;
            if self.json {
                Self::print_json(&json!({ "cleared": removed, "ignored": cfg.ignored_updates }))?;
            } else {
                println!("{removed} atualização(ões) removida(s) da lista de ignoradas.");
            }
            return Ok(Outcome::Success);
        }
        if args.ids.is_empty() {
            if self.json {
                Self::print_json(&cfg.ignored_updates)?;
            } else {
                render::ignored(&cfg.ignored_updates);
            }
            return Ok(Outcome::Success);
        }
        let mut changed = 0usize;
        if args.remove {
            for id in &args.ids {
                if cfg.unignore(id) {
                    changed += 1;
                }
            }
        } else {
            for id in &args.ids {
                if cfg.ignore(id.clone()) {
                    changed += 1;
                }
            }
        }
        cfg.save(self.config_dir())?;
        if self.json {
            Self::print_json(&json!({
                "changed": changed,
                "ignored": cfg.ignored_updates,
            }))?;
        } else if args.remove {
            println!("{changed} atualização(ões) reexibida(s).");
        } else {
            println!("{changed} atualização(ões) marcada(s) como ignorada(s).");
        }
        Ok(Outcome::Success)
    }

    pub async fn schedule(&self, args: &ScheduleArgs) -> Result<Outcome> {
        let locator: Arc<dyn ToolLocator> = Arc::new(SystemToolLocator::new());
        let runner = self.real_runner(&locator);
        let status = match args.action {
            ScheduleCommand::Status => schedule::status(&*runner, &self.ctx).await?,
            ScheduleCommand::Enable { interval } => {
                let exe =
                    std::env::current_exe().context("não foi possível localizar o executável")?;
                let cli_exe = schedule::resolve_cli_binary(&exe)?;
                schedule::enable(
                    &*runner,
                    &cli_exe,
                    ScheduleInterval::from(interval),
                    &self.ctx,
                )
                .await?
            }
            ScheduleCommand::Disable => schedule::disable(&*runner, &self.ctx).await?,
        };
        if self.json {
            Self::print_json(&status)?;
        } else {
            render::schedule(&status);
        }
        Ok(Outcome::Success)
    }

    pub async fn cleanup(&self, args: &CleanupArgs) -> Result<Outcome> {
        let engine = self.engine_full(EngineBuildOpts {
            allow_without_restore_point: args.allow_without_restore_point,
            retention: args.retention.policy(),
            ..EngineBuildOpts::default()
        })?;
        let packages = engine.list_driver_store(&self.ctx).await?;
        let selected: Vec<OemInf> = if !args.packages.is_empty() {
            let mut wanted = Vec::with_capacity(args.packages.len());
            for raw in &args.packages {
                let inf = OemInf::from_str(raw).map_err(|_| {
                    UsageError(format!(
                        "nome de pacote inválido: {raw} (esperado oemNN.inf)"
                    ))
                })?;
                if let Some(pkg) = packages
                    .iter()
                    .find(|p| p.published_name.eq_ignore_ascii_case(inf.as_str()))
                {
                    if pkg.in_use {
                        return Err(UsageError(format!(
                            "{inf} está em uso por um dispositivo ativo e não pode ser removido"
                        ))
                        .into());
                    }
                    wanted.push(inf);
                } else {
                    return Err(UsageError(format!("{inf} não encontrado no Driver Store")).into());
                }
            }
            wanted
        } else {
            packages
                .iter()
                .filter(|p| !p.in_use && !p.disconnected && (args.all_unused || p.superseded))
                .filter_map(|p| OemInf::from_str(&p.published_name).ok())
                .collect()
        };

        if selected.is_empty() {
            if self.json {
                Self::print_json(&json!({ "packages": packages, "selected": [] }))?;
            } else {
                render::driver_store(&packages, &selected);
                if args.all_unused {
                    println!("Nenhum pacote sem uso encontrado para limpeza no Driver Store.");
                } else {
                    println!(
                        "Nenhum pacote antigo substituído encontrado para limpeza (use --all-unused para incluir pacotes sem dispositivo ativo)."
                    );
                }
            }
            return Ok(Outcome::Success);
        }

        if !self.json {
            render::driver_store(&packages, &selected);
            println!();
        }
        let report = engine.probe(&self.ctx).await?.into_minimal_report();
        let plan = engine.plan_cleanup(&report, &selected)?;
        let preview = engine.preview(&plan, &self.ctx).await?;
        self.run_elevated(&engine, &report, &preview, &args.apply)
            .await
    }

    pub async fn restore_kit(&self, args: &RestoreKitArgs) -> Result<Outcome> {
        let abs_kit = std::path::absolute(&args.kit_dir)
            .with_context(|| format!("caminho inválido para o kit: {}", args.kit_dir.display()))?;
        let kit = verify_kit(&abs_kit).with_context(|| {
            format!(
                "o Kit de Formatação em {} não passou na conferência de integridade SHA-256",
                abs_kit.display()
            )
        })?;
        if !self.json {
            println!(
                "✔ Kit verificado: backup {} ({} arquivo(s), {} driver(s) exportado(s)).",
                kit.manifest.id, kit.verified_files, kit.exported_drivers
            );
        }

        let Some(drivers_dir) = kit.drivers_dir.clone() else {
            // Linux: restauração automatizada de pacotes da distro, Snaps e Flatpaks do kit.
            if calango_core::model::Platform::current()
                == Some(calango_core::model::Platform::Linux)
                && kit.manifest.system.platform == calango_core::model::Platform::Linux
            {
                let engine = self.engine_full(EngineBuildOpts {
                    retention: args.retention.policy(),
                    ..EngineBuildOpts::default()
                })?;
                let report = self.scan_readonly(&engine).await?;
                match engine.plan_restore_kit_linux(&report, &kit)? {
                    Some(plan) => {
                        let preview = engine.preview(&plan, &self.ctx).await?;
                        return self
                            .run_elevated(&engine, &report, &preview, &args.apply)
                            .await;
                    }
                    None => {
                        let msg = "Todos os pacotes, Snaps e Flatpaks registrados no kit já estão instalados neste sistema.";
                        if self.json {
                            Self::print_json(&json!({
                                "verified": true,
                                "kit": kit,
                                "restored": false,
                                "note": msg,
                            }))?;
                        } else {
                            println!("{msg}");
                        }
                        return Ok(Outcome::Success);
                    }
                }
            }
            if self.json {
                Self::print_json(&json!({
                    "verified": true,
                    "kit": kit,
                    "restored": false,
                    "note": "Kit não contém subpasta drivers/ (snapshot de lista de pacotes/firmware).",
                }))?;
            } else {
                println!(
                    "Este kit registra {} item(ns) de snapshot (sem subpasta `drivers/` para Windows):",
                    kit.manifest.entries.len()
                );
                for entry in &kit.manifest.entries {
                    println!("  • {}", entry.summary());
                }
                println!(
                    "Consulte {} para a lista completa de versões.",
                    kit.root.join("HARDWARE-REPORT.md").display()
                );
            }
            return Ok(Outcome::Success);
        };

        if calango_core::model::Platform::current() != Some(calango_core::model::Platform::Windows)
        {
            if self.json {
                Self::print_json(&json!({
                    "verified": true,
                    "kit": kit,
                    "restored": false,
                    "note": "Instalação de drivers .inf do Kit de Formatação é suportada no Windows.",
                }))?;
            } else {
                println!(
                    "Integridade OK! A restauração automática dos {} driver(s) em {} deve ser executada no Windows.",
                    kit.exported_drivers,
                    drivers_dir.display()
                );
            }
            return Ok(Outcome::Success);
        }

        let sources = SourceArgs {
            sources: vec![crate::args::SourceArg::LocalInf],
            drivers_only: false,
            apps_only: false,
            windows_update_direct: false,
            no_unknown_apps: true,
            inf_dir: Some(drivers_dir),
            vendor_tools: false,
        };
        let engine = self.engine_full(EngineBuildOpts {
            sources: Some(&sources),
            restore_mode: true,
            allow_without_restore_point: args.allow_without_restore_point,
            retention: args.retention.policy(),
            ..EngineBuildOpts::default()
        })?;
        let report = self.scan_readonly(&engine).await?;
        let search = engine
            .find_updates(&report, &[SourceKind::LocalInfRepository], &self.ctx)
            .await;
        let source_errors: Vec<serde_json::Value> = search
            .sources
            .iter()
            .filter_map(|src| {
                src.error
                    .as_ref()
                    .map(|e| json!({ "source": src.kind, "error": e }))
            })
            .collect();
        if !self.json && !self.quiet {
            for src in &search.sources {
                if let Some(err) = &src.error {
                    eprintln!("aviso: fonte do kit falhou: {err}");
                }
                for w in &src.warnings {
                    eprintln!("aviso [{}]: {}", w.origin, w.message);
                }
            }
        }
        if search.candidates.is_empty() {
            if self.json {
                Self::print_json(&json!({
                    "verified": true,
                    "kit": kit,
                    "candidates": [],
                    "sources": search.sources,
                    "errors": source_errors,
                }))?;
            } else if !source_errors.is_empty() {
                println!(
                    "Não foi possível ler os drivers do kit (veja os erros acima; nenhum driver foi instalado)."
                );
            } else {
                println!(
                    "Nenhum driver do kit precisa ser instalado (todos já estão atualizados ou sem hardware correspondente nesta máquina)."
                );
            }
            return Ok(if source_errors.is_empty() {
                Outcome::Success
            } else {
                Outcome::Failed
            });
        }
        let plan = engine.plan_update(&report, &search.candidates)?;
        let preview = engine.preview_update(&plan, &self.ctx).await?;
        let (exit, _) = self
            .run_update_with_backup(
                &engine,
                &report,
                &plan,
                &preview,
                None,
                None,
                &source_errors,
                &args.apply,
            )
            .await?;
        Ok(exit)
    }

    pub async fn repair_dkms(&self, args: &RepairDkmsArgs) -> Result<Outcome> {
        if calango_core::model::Platform::current() != Some(calango_core::model::Platform::Linux) {
            return Err(calango_core::CoreError::Unsupported(
                "reparo de módulos DKMS só se aplica ao Linux".into(),
            )
            .into());
        }
        let engine = self.engine_full(EngineBuildOpts {
            retention: args.retention.policy(),
            ..EngineBuildOpts::default()
        })?;
        let report = self.scan_readonly(&engine).await?;
        let broken = Engine::broken_dkms_modules(&report);
        if broken.is_empty() && !args.force {
            if self.json {
                Self::print_json(&json!({
                    "broken_dkms_modules": [],
                    "repaired": false,
                }))?;
            } else {
                println!(
                    "Nenhum módulo DKMS pendente para o kernel atual (use --force para executar `dkms autoinstall` mesmo assim)."
                );
            }
            return Ok(Outcome::Success);
        }
        if !self.json && !broken.is_empty() {
            println!(
                "Módulo(s) DKMS ausente(s) no kernel em uso: {}",
                broken.join(", ")
            );
            println!();
        }
        let plan = engine.plan_dkms_repair(&report)?;
        let preview = engine.preview(&plan, &self.ctx).await?;
        self.run_elevated(&engine, &report, &preview, &args.apply)
            .await
    }
}

impl Session {
    /// Procura versão nova no GitHub; instala só com assinatura minisign válida.
    pub async fn self_update(&self, args: &crate::args::SelfUpdateArgs) -> Result<Outcome> {
        use calango_updater::{BinaryKind, Updater};
        let current = env!("CARGO_PKG_VERSION");
        let (updater, release) = tokio::task::spawn_blocking(move || {
            let updater = Updater::new(current, BinaryKind::Cli)?;
            let release = updater.check()?;
            Ok::<_, calango_updater::UpdateError>((updater, release))
        })
        .await?
        .context("não foi possível verificar se há versão nova")?;
        let Some(release) = release else {
            if self.json {
                Self::print_json(&json!({ "current": current, "latest": null }))?;
            } else {
                println!("Você já tem a versão mais nova ({current}).");
            }
            return Ok(Outcome::Success);
        };
        let installable = updater.can_install(&release);
        if self.json && (args.check || installable.is_err()) {
            Self::print_json(&json!({
                "current": current,
                "latest": release.version.to_string(),
                "page": release.page,
                "notes": release.notes,
                "can_install": installable.is_ok(),
                "cannot_install_reason": installable.as_ref().err().map(ToString::to_string),
            }))?;
            return Ok(if !args.check && installable.is_err() {
                Outcome::Failed
            } else {
                Outcome::Success
            });
        }
        if !self.json {
            println!(
                "DriverCalango {} disponível (você tem {current}).",
                release.version
            );
            println!("Notas e downloads: {}", release.page);
            if let Some(notes) = &release.notes {
                println!("\n--- Notas da versão ---\n{notes}\n-----------------------");
            }
        }
        if args.check {
            if !self.json
                && let Err(reason) = &installable
            {
                println!("Instalação automática indisponível: {reason}");
            }
            return Ok(Outcome::Success);
        }
        installable.map_err(|e| anyhow::anyhow!("{e}"))?;
        let apply = ApplyArgs {
            dry_run: false,
            yes: args.yes,
        };
        if !self.confirm(&apply)? {
            println!("Nada foi alterado.");
            return Ok(Outcome::Cancelled);
        }
        let show_progress = !self.json && !self.quiet;
        let installed = tokio::task::spawn_blocking(move || {
            updater.install(&release, &|done, total| {
                if show_progress && let Some(percent) = (done * 100).checked_div(total) {
                    eprint!("\rbaixando… {percent}%");
                }
            })
        })
        .await?;
        if show_progress {
            eprintln!();
        }
        let installed = installed.context("a atualização não foi instalada")?;
        if self.json {
            Self::print_json(&json!({ "installed": installed.message() }))?;
        } else {
            println!("{}", installed.message());
        }
        Ok(Outcome::Success)
    }
}

fn summaries(preview: &PlanPreview) -> Vec<(u32, String)> {
    preview
        .actions
        .iter()
        .map(|a| (a.id, a.summary.clone()))
        .collect()
}

fn parse_backup_id(text: &str) -> Result<BackupId> {
    BackupSlotName::from_str(text).map(BackupId).map_err(|_| {
        UsageError(format!(
            "id de backup inválido: {text} (veja `calango backups`)"
        ))
        .into()
    })
}

/// Windows: dispositivos com driver de terceiro. Linux: pacotes de driver + firmware atualizável.
fn all_backup_targets(report: &ScanReport) -> Vec<UpdateTarget> {
    let devices = report
        .inventory
        .devices
        .iter()
        .filter(|d| {
            matches!(
                d.driver.as_ref().map(|x| &x.origin),
                Some(DriverOrigin::WindowsOem)
            )
        })
        .map(|d| UpdateTarget::Device(d.id.clone()));
    let packages = report
        .inventory
        .driver_packages
        .iter()
        .map(|p| UpdateTarget::Package {
            name: p.name.clone(),
        });
    let firmware = report
        .inventory
        .firmware
        .iter()
        .filter(|f| f.flags.iter().any(|flag| flag == "updatable"))
        .map(|f| UpdateTarget::Firmware {
            device_id: f.id.clone(),
        });
    devices.chain(packages).chain(firmware).collect()
}

fn resolve_targets(report: &ScanReport, wanted: &[String]) -> Result<Vec<UpdateTarget>> {
    let mut targets = Vec::new();
    let mut unknown = Vec::new();
    for item in wanted {
        let inventory = &report.inventory;
        if let Some(device) = inventory
            .devices
            .iter()
            .find(|d| d.id.0.eq_ignore_ascii_case(item))
        {
            targets.push(UpdateTarget::Device(device.id.clone()));
        } else if inventory.firmware.iter().any(|f| &f.id == item) {
            targets.push(UpdateTarget::Firmware {
                device_id: item.clone(),
            });
        } else if inventory
            .driver_packages
            .iter()
            .chain(&inventory.system_packages)
            .any(|p| &p.name == item)
        {
            targets.push(UpdateTarget::Package { name: item.clone() });
        } else if let Some(app) = inventory.applications.iter().find(|a| &a.id == item) {
            targets.push(UpdateTarget::App { id: app.id.clone() });
        } else {
            unknown.push(item.as_str());
        }
    }
    if unknown.is_empty() {
        Ok(targets)
    } else {
        Err(UsageError(format!(
            "não encontrado no scan: {} (veja `calango scan`)",
            unknown.join(", ")
        ))
        .into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use calango_core::model::SCHEMA_VERSION;
    use calango_core::plan::PlanId;

    fn report(outcome: PlanOutcome) -> ExecutionReport {
        ExecutionReport {
            schema_version: SCHEMA_VERSION,
            plan_id: PlanId(Default::default()),
            started_at: Default::default(),
            finished_at: Default::default(),
            outcome,
            actions: Vec::new(),
            backup: None,
            reboot_required: false,
        }
    }

    #[test]
    fn aborted_and_rejected_plans_exit_as_failed_not_partial() {
        assert_eq!(
            Outcome::of(&[&report(PlanOutcome::Completed)]),
            Outcome::Success
        );
        assert_eq!(
            Outcome::of(&[&report(PlanOutcome::PartiallyCompleted)]),
            Outcome::Partial
        );
        assert_eq!(
            Outcome::of(&[&report(PlanOutcome::Aborted {
                reason: "backup falhou".into(),
            })]),
            Outcome::Failed
        );
        assert_eq!(
            Outcome::of(&[&report(PlanOutcome::Rejected {
                reason: "expirado".into(),
            })]),
            Outcome::Failed
        );
        assert_eq!(
            Outcome::of(&[&report(PlanOutcome::Cancelled)]),
            Outcome::Cancelled
        );
    }

    #[test]
    fn read_scan_file_distinguishes_missing_from_policy_errors() {
        let dir = std::env::temp_dir().join(format!(
            "calango-cli-test-{}-{}",
            std::process::id(),
            calango_core::plan::PlanId(Default::default())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let missing = dir.join("nao-existe.json");
        let err = Session::read_scan_file(&missing, "ausente".into()).unwrap_err();
        assert!(err.downcast_ref::<UsageError>().is_some());

        #[cfg(unix)]
        {
            let target = dir.join("real.json");
            std::fs::write(&target, b"{}").unwrap();
            let link = dir.join("link.json");
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let err = Session::read_scan_file(&link, "ausente".into()).unwrap_err();
            assert!(
                err.downcast_ref::<UsageError>().is_none(),
                "symlink recusado não deve ser mascarado como 'não encontrado'"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn data_dir_fails_cleanly_without_user_paths() {
        let session = Session {
            json: false,
            quiet: true,
            ctx: OpContext::detached(),
            user_paths: None,
        };
        assert!(session.data_dir().is_err());
    }
}
