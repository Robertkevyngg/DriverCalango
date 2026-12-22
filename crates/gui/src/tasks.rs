//! Operações em background. Cada uma roda no runtime tokio e devolve uma [`Msg`] pelo canal;
//! a interface nunca espera por elas (não congela) — só redesenha quando chega mensagem.

use std::future::Future;
use std::io::Read as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::Sender;
use std::time::Duration;

use anyhow::{Context as _, Result};
use tokio_util::sync::CancellationToken;

use calango_core::audit::{AuditSink, JsonlAuditSink};
use calango_core::backup::{
    BackupId, BackupStore, BackupSummary, FsBackupStore, VerifiedKit, export_kit, verify_kit,
};
use calango_core::diagnostics;
use calango_core::diff::{ScanDiff, diff_scans};
use calango_core::engine::{
    Engine, EngineConfig, UpdateOutcome, UpdatePlan, UpdatePreview, UpdateSearch,
};
use calango_core::exec::{
    AuditingRunner, CommandRunner, DryRunRunner, Elevator, ElevatorOptions, ProcessRunner,
    SystemToolLocator, ToolLocator, native_elevator,
};
use calango_core::history::{HistoryEntry, load_history};
use calango_core::model::{
    DriverOrigin, DriverStorePackage, ScanReport, SourceKind, UpdateCandidate, UpdateTarget,
};
use calango_core::paths::{SystemPaths, UserPaths};
use calango_core::plan::PlanOutcome;
use calango_core::platform::windows::WindowsUpdateOptions;
use calango_core::platform::{BackendEnv, ScanOptions, SourceOptions, native_backend};
use calango_core::progress::{OpContext, ProgressEvent, ProgressSink};
use calango_core::schedule::{self, ScheduleInterval, ScheduleStatus};
use calango_core::validate::OemInf;

use crate::i18n::{ResolvedLang, tr};
use crate::settings::Settings;

/// Plano revisado pelo usuário antes de aplicar.
#[derive(Debug, Clone)]
pub struct Planned {
    pub kind: PlanKind,
    pub plan: UpdatePlan,
    pub preview: UpdatePreview,
    pub report: ScanReport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanKind {
    Update,
    Backup,
    Rollback(BackupId),
    DeleteBackups(Vec<BackupId>),
    Refresh,
    Cleanup(Vec<String>),
    RepairDkms,
    RestoreKitLinux(BackupId),
}

/// Release mais nova encontrada no GitHub + se pode ser instalada automaticamente aqui.
#[derive(Debug, Clone)]
pub struct AvailableRelease {
    pub release: calango_updater::Release,
    pub can_install: std::result::Result<(), String>,
}

#[derive(Debug)]
pub enum Msg {
    Scanned {
        result: std::result::Result<Box<ScanReport>, String>,
        post_apply: Option<(Option<BackupId>, Vec<diagnostics::RegressionFinding>)>,
    },
    Updates(std::result::Result<Box<(ScanReport, UpdateSearch)>, String>),
    Planned(std::result::Result<Box<Planned>, String>),
    Progress(ProgressEvent),
    Applied {
        kind: PlanKind,
        result: std::result::Result<UpdateOutcome, String>,
    },
    Backups(std::result::Result<Vec<BackupSummary>, String>),
    Verified(std::result::Result<String, String>),
    SelfUpdate {
        manual: bool,
        result: std::result::Result<Option<AvailableRelease>, String>,
    },
    SelfUpdateProgress(u64, u64),
    SelfUpdateInstalled(std::result::Result<calango_updater::Installed, String>),
    Info(std::result::Result<String, String>),
    ExportFinished(std::result::Result<String, String>),
    FolderPicked(Option<String>),
    ExportTargetPicked(BackupId, Option<String>),
    DriversStaged(std::result::Result<PathBuf, String>),
    History(Vec<HistoryEntry>),
    Schedule {
        manual: bool,
        result: std::result::Result<ScheduleStatus, String>,
    },
    DriverStore(std::result::Result<Vec<DriverStorePackage>, String>),
    Diff(std::result::Result<Box<ScanDiff>, String>),
    KitVerified(std::result::Result<Option<Box<VerifiedKit>>, String>),
    TaskPanicked(String),
}

/// Progresso das operações → canal da interface.
#[derive(Debug)]
struct GuiProgress {
    tx: Sender<Msg>,
    egui: eframe::egui::Context,
}

impl ProgressSink for GuiProgress {
    fn emit(&self, event: ProgressEvent) {
        let _ = self.tx.send(Msg::Progress(event));
        self.egui.request_repaint();
    }
}

/// Executor das tarefas da interface.
pub struct Tasks {
    runtime: Option<tokio::runtime::Runtime>,
    tx: Sender<Msg>,
    egui: eframe::egui::Context,
}

impl Drop for Tasks {
    fn drop(&mut self) {
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_timeout(Duration::from_millis(300));
        }
    }
}

impl Tasks {
    pub fn new(tx: Sender<Msg>, egui: eframe::egui::Context) -> Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .context("runtime de background")?;
        Ok(Self {
            runtime: Some(runtime),
            tx,
            egui,
        })
    }

    pub fn op_context(&self, cancel: CancellationToken) -> OpContext {
        OpContext::new(
            cancel,
            Arc::new(GuiProgress {
                tx: self.tx.clone(),
                egui: self.egui.clone(),
            }),
        )
    }

    pub fn spawn<F>(&self, task: F)
    where
        F: Future<Output = Msg> + Send + 'static,
    {
        let Some(rt) = &self.runtime else {
            return;
        };
        let (tx, egui) = (self.tx.clone(), self.egui.clone());
        let handle = rt.spawn(task);
        rt.spawn(async move {
            let msg = match handle.await {
                Ok(msg) => msg,
                Err(err) => Msg::TaskPanicked(format!("background task panicked: {err}")),
            };
            let _ = tx.send(msg);
            egui.request_repaint();
        });
    }

    /// Tarefa bloqueante com acesso ao canal de mensagens (para progresso incremental),
    /// protegida contra pânicos para nunca deixar a interface travada em estado `busy`.
    pub fn spawn_blocking_with_tx<F>(&self, task: F)
    where
        F: FnOnce(Sender<Msg>, eframe::egui::Context) -> Msg + Send + 'static,
    {
        let Some(rt) = &self.runtime else {
            return;
        };
        let (tx, egui) = (self.tx.clone(), self.egui.clone());
        let (tx_inner, egui_inner) = (tx.clone(), egui.clone());
        let handle = rt.spawn_blocking(move || task(tx_inner, egui_inner));
        rt.spawn(async move {
            let msg = match handle.await {
                Ok(msg) => msg,
                Err(err) => Msg::TaskPanicked(format!("background worker panicked: {err}")),
            };
            let _ = tx.send(msg);
            egui.request_repaint();
        });
    }

    /// Tarefa bloqueante (rede, disco) fora das threads do runtime, protegida contra pânicos.
    pub fn spawn_blocking<F>(&self, task: F)
    where
        F: FnOnce() -> Msg + Send + 'static,
    {
        let Some(rt) = &self.runtime else {
            return;
        };
        let (tx, egui) = (self.tx.clone(), self.egui.clone());
        let handle = rt.spawn_blocking(task);
        rt.spawn(async move {
            let msg = match handle.await {
                Ok(msg) => msg,
                Err(err) => Msg::TaskPanicked(format!("background worker panicked: {err}")),
            };
            let _ = tx.send(msg);
            egui.request_repaint();
        });
    }
}

/// Monta engine, runners e elevador conforme as configurações atuais.
#[derive(Debug, Clone)]
pub struct Services {
    pub user_paths: Option<UserPaths>,
    pub settings: Settings,
}

impl Services {
    fn audit(&self) -> Option<Arc<dyn AuditSink>> {
        self.user_paths
            .as_ref()
            .map(|p| Arc::new(JsonlAuditSink::new(&p.audit)) as Arc<dyn AuditSink>)
    }

    fn real_runner(&self, locator: &Arc<dyn ToolLocator>) -> Arc<dyn CommandRunner> {
        let runner: Arc<dyn CommandRunner> = Arc::new(ProcessRunner::new(Arc::clone(locator)));
        match self.audit() {
            Some(sink) => Arc::new(AuditingRunner::new(runner, sink)),
            None => runner,
        }
    }

    /// Runner atrás do `DryRunRunner`: a interface nunca executa nada que altere o sistema;
    /// isso só acontece no worker elevado (ou nas ações de apps sem elevação).
    pub fn engine(&self) -> Result<Engine> {
        self.engine_with_options(false, None)
    }

    pub fn engine_with_options(
        &self,
        restore_mode: bool,
        inf_dir_override: Option<PathBuf>,
    ) -> Result<Engine> {
        let locator: Arc<dyn ToolLocator> = Arc::new(SystemToolLocator::new());
        let runner: Arc<dyn CommandRunner> =
            Arc::new(DryRunRunner::new(self.real_runner(&locator)));
        let settings = &self.settings;
        let local_inf_dir = inf_dir_override.or_else(|| {
            (!settings.inf_dir.trim().is_empty()).then(|| PathBuf::from(settings.inf_dir.trim()))
        });
        let backend = native_backend(BackendEnv {
            runner,
            locator,
            system_paths: SystemPaths::native(),
            windows_update: WindowsUpdateOptions {
                query_microsoft_directly: settings.windows_update_direct,
            },
            sources: SourceOptions {
                local_inf_dir,
                restore_mode,
                vendor_tools: settings.vendor_tools,
                winget_include_unknown: settings.winget_include_unknown,
            },
        })?;
        let engine = Engine::new(
            backend,
            EngineConfig {
                allow_without_restore_point: settings.allow_without_restore_point,
                allow_firmware_on_battery: settings.allow_firmware_on_battery,
                retention: settings.retention_policy(),
                ..EngineConfig::default()
            },
        );
        Ok(match self.audit() {
            Some(sink) => engine.with_audit(sink),
            None => engine,
        })
    }

    fn data_dir(&self) -> PathBuf {
        self.user_paths
            .as_ref()
            .map_or_else(std::env::temp_dir, |p| p.data.clone())
    }

    fn elevator(&self, report: &ScanReport) -> Result<Arc<dyn Elevator>> {
        let locator: Arc<dyn ToolLocator> = Arc::new(SystemToolLocator::new());
        Ok(native_elevator(
            ElevatorOptions {
                exe: std::env::current_exe().context("executável não encontrado")?,
                prefer_graphical: true,
                plan_dir: self.data_dir().join("plans"),
                runner: self.real_runner(&locator),
            },
            &*locator,
            report.system.elevated,
            &SystemPaths::native(),
        )?)
    }

    fn save_report(&self, report: &ScanReport) {
        if let Some(paths) = &self.user_paths {
            let last = paths.data.join("last-scan.json");
            let prev = paths.data.join("previous-scan.json");
            let _ = calango_core::fsutil::ensure_user_dir_nolink(&paths.data).and_then(|()| {
                if let Ok(existing) = calango_core::fsutil::read_limited(&last, 32 * 1024 * 1024) {
                    let _ = calango_core::fsutil::write_atomic(&prev, &existing);
                }
                let data = serde_json::to_vec_pretty(report).unwrap_or_default();
                calango_core::fsutil::write_atomic(&last, &data)
            });
        }
    }
}

fn text(err: &anyhow::Error) -> String {
    format!("{err:#}")
}

pub async fn scan(services: Services, ctx: OpContext) -> Msg {
    let result = async {
        let engine = services.engine()?;
        let report = engine.scan(&ScanOptions::default(), &ctx).await?;
        services.save_report(&report);
        anyhow::Ok(report)
    }
    .await;
    Msg::Scanned {
        result: result.map(Box::new).map_err(|e| text(&e)),
        post_apply: None,
    }
}

pub async fn scan_after_apply(
    services: Services,
    before: Option<ScanReport>,
    backup_id: Option<BackupId>,
    ctx: OpContext,
) -> Msg {
    let result = async {
        let engine = services.engine()?;
        let report = engine.scan(&ScanOptions::default(), &ctx).await?;
        services.save_report(&report);
        let regressions = before
            .as_ref()
            .map(|prev| {
                let diff = diff_scans(prev, &report);
                diagnostics::detect_regressions(&diff, &report)
            })
            .unwrap_or_default();
        anyhow::Ok((report, regressions))
    }
    .await;
    match result {
        Ok((report, regressions)) => Msg::Scanned {
            result: Ok(Box::new(report)),
            post_apply: Some((backup_id, regressions)),
        },
        Err(err) => Msg::Scanned {
            result: Err(text(&err)),
            post_apply: None,
        },
    }
}

pub async fn find_updates(services: Services, ctx: OpContext) -> Msg {
    let result = async {
        let engine = services.engine()?;
        let report = engine.scan(&ScanOptions::default(), &ctx).await?;
        let only: &[SourceKind] = if services.settings.include_apps {
            &[]
        } else {
            &[
                SourceKind::WindowsUpdate,
                SourceKind::LocalInfRepository,
                SourceKind::Fwupd,
                SourceKind::DistroPackages,
                SourceKind::UbuntuDrivers,
            ]
        };
        let search = engine.find_updates(&report, only, &ctx).await;
        anyhow::Ok((report, search))
    }
    .await;
    Msg::Updates(result.map(Box::new).map_err(|e| text(&e)))
}

/// Busca drivers exclusivamente na pasta `drivers/` do Kit de Formatação (100% offline, sem
/// sobrescrever `settings.inf_dir` nem consultar fontes de rede).
pub async fn find_updates_restore_kit(
    services: Services,
    kit_drivers_dir: PathBuf,
    ctx: OpContext,
) -> Msg {
    let result = async {
        let engine = services.engine_with_options(true, Some(kit_drivers_dir))?;
        let report = engine.scan(&ScanOptions::default(), &ctx).await?;
        let search = engine
            .find_updates(&report, &[SourceKind::LocalInfRepository], &ctx)
            .await;
        anyhow::Ok((report, search))
    }
    .await;
    Msg::Updates(result.map(Box::new).map_err(|e| text(&e)))
}

/// Linux: monta um plano para reinstalar pacotes da distro, Snaps e Flatpaks ausentes de um
/// Kit de Formatação verificado por SHA-256 (com backup prévio obrigatório).
pub async fn plan_restore_kit_linux(services: Services, kit: VerifiedKit, ctx: OpContext) -> Msg {
    let lang = services.settings.language.resolve();
    let result = async {
        let engine = services.engine()?;
        let report = engine.scan(&ScanOptions::default(), &ctx).await?;
        let backup_id = kit.manifest.id.clone();
        let Some(plan) = engine.plan_restore_kit_linux(&report, &kit)? else {
            return anyhow::Ok(None);
        };
        let preview = engine.preview(&plan, &ctx).await?;
        anyhow::Ok(Some(Planned {
            kind: PlanKind::RestoreKitLinux(backup_id),
            plan: UpdatePlan {
                elevated: Some(plan),
                user: None,
            },
            preview: UpdatePreview {
                elevated: Some(preview),
                user: None,
            },
            report,
        }))
    }
    .await;
    match result {
        Ok(Some(planned)) => Msg::Planned(Ok(Box::new(planned))),
        Ok(None) => Msg::Info(Ok(crate::i18n::tr(
            lang,
            "Todos os pacotes, Snaps e Flatpaks registrados no kit já estão instalados neste sistema.",
            "All packages, Snaps, and Flatpaks recorded in the kit are already installed on this system.",
        )
        .into())),
        Err(err) => Msg::Planned(Err(text(&err))),
    }
}

pub async fn plan_dkms_repair(services: Services, report: ScanReport, ctx: OpContext) -> Msg {
    let result = async {
        let engine = services.engine()?;
        let plan = engine.plan_dkms_repair(&report)?;
        let preview = engine.preview(&plan, &ctx).await?;
        anyhow::Ok(Planned {
            kind: PlanKind::RepairDkms,
            plan: UpdatePlan {
                elevated: Some(plan),
                user: None,
            },
            preview: UpdatePreview {
                elevated: Some(preview),
                user: None,
            },
            report,
        })
    }
    .await;
    Msg::Planned(result.map(Box::new).map_err(|e| text(&e)))
}

pub async fn plan_update(
    services: Services,
    report: ScanReport,
    selected: Vec<UpdateCandidate>,
    kit_inf_dir: Option<PathBuf>,
    ctx: OpContext,
) -> Msg {
    let result = async {
        let restore_mode = kit_inf_dir.is_some();
        let engine = services.engine_with_options(restore_mode, kit_inf_dir)?;
        let plan = engine.plan_update(&report, &selected)?;
        let preview = engine.preview_update(&plan, &ctx).await?;
        anyhow::Ok(Planned {
            kind: PlanKind::Update,
            plan,
            preview,
            report,
        })
    }
    .await;
    Msg::Planned(result.map(Box::new).map_err(|e| text(&e)))
}

/// Windows: drivers de terceiros; Linux: pacotes de driver e firmware atualizável.
fn backup_targets(report: &ScanReport) -> Vec<UpdateTarget> {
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

pub async fn plan_backup(services: Services, ctx: OpContext) -> Msg {
    let result = async {
        let engine = services.engine()?;
        let report = engine.scan(&ScanOptions::default(), &ctx).await?;
        let targets = backup_targets(&report);
        anyhow::ensure!(
            !targets.is_empty(),
            "nada para fazer backup (nenhum driver de terceiro ou pacote de driver encontrado)"
        );
        let plan = engine.plan_backup(&report, &targets)?;
        let preview = engine.preview(&plan, &ctx).await?;
        anyhow::Ok(Planned {
            kind: PlanKind::Backup,
            plan: UpdatePlan {
                elevated: Some(plan),
                user: None,
            },
            preview: UpdatePreview {
                elevated: Some(preview),
                user: None,
            },
            report,
        })
    }
    .await;
    Msg::Planned(result.map(Box::new).map_err(|e| text(&e)))
}

pub async fn plan_rollback(services: Services, id: BackupId, ctx: OpContext) -> Msg {
    let result = async {
        let store = FsBackupStore::new(&SystemPaths::native().backups);
        let verified = store
            .verify(&id)
            .with_context(|| format!("o backup {id} não passou na conferência de SHA-256"))?;
        let engine = services.engine()?;
        let report = engine.scan(&ScanOptions::default(), &ctx).await?;
        let plan = engine.plan_rollback(&report, &verified)?;
        let preview = engine.preview(&plan, &ctx).await?;
        anyhow::Ok(Planned {
            kind: PlanKind::Rollback(id),
            plan: UpdatePlan {
                elevated: Some(plan),
                user: None,
            },
            preview: UpdatePreview {
                elevated: Some(preview),
                user: None,
            },
            report,
        })
    }
    .await;
    Msg::Planned(result.map(Box::new).map_err(|e| text(&e)))
}

pub async fn plan_delete_backups(
    services: Services,
    backups: Vec<BackupId>,
    ctx: OpContext,
) -> Msg {
    let result = async {
        let engine = services.engine()?;
        let report = engine.probe(&ctx).await?.into_minimal_report();
        let plan = engine.plan_delete_backups(&report, &backups)?;
        let preview = engine.preview(&plan, &ctx).await?;
        anyhow::Ok(Planned {
            kind: PlanKind::DeleteBackups(backups),
            plan: UpdatePlan {
                elevated: Some(plan),
                user: None,
            },
            preview: UpdatePreview {
                elevated: Some(preview),
                user: None,
            },
            report,
        })
    }
    .await;
    Msg::Planned(result.map(Box::new).map_err(|e| text(&e)))
}

/// Parte elevada (um pedido de elevação) e, se ela terminar, os apps sem elevação.
pub async fn apply(services: Services, planned: Planned, ctx: OpContext) -> Msg {
    let kind = planned.kind.clone();
    let result = async {
        let engine = services.engine()?;
        let mut outcome = UpdateOutcome {
            elevated: None,
            user: None,
        };
        if let Some(plan) = &planned.plan.elevated {
            let elevator = services.elevator(&planned.report)?;
            let report = engine.apply(plan, &*elevator, &ctx).await?;
            let stop = !matches!(
                report.outcome,
                PlanOutcome::Completed | PlanOutcome::PartiallyCompleted
            );
            outcome.elevated = Some(report);
            if stop {
                return anyhow::Ok(outcome);
            }
        }
        if let Some(plan) = &planned.plan.user {
            let locator: Arc<dyn ToolLocator> = Arc::new(SystemToolLocator::new());
            let runner = services.real_runner(&locator);
            outcome.user = Some(
                engine
                    .apply_user(plan, &*runner, Some(&services.data_dir()), &ctx)
                    .await?,
            );
        }
        anyhow::Ok(outcome)
    }
    .await;
    Msg::Applied {
        kind,
        result: result.map_err(|e| text(&e)),
    }
}

pub fn list_backups() -> Msg {
    let store = FsBackupStore::new(&SystemPaths::native().backups);
    Msg::Backups(store.list().map_err(|e| e.to_string()))
}

pub fn verify_backup(id: BackupId, lang: ResolvedLang) -> Msg {
    let store = FsBackupStore::new(&SystemPaths::native().backups);
    Msg::Verified(
        store
            .verify(&id)
            .map(|v| {
                format!(
                    "Backup {id}: {} ({} {}).",
                    tr(lang, "íntegro", "intact"),
                    v.get().file_count(),
                    tr(
                        lang,
                        "arquivo(s) conferidos por SHA-256",
                        "file(s) verified by SHA-256"
                    )
                )
            })
            .map_err(|e| format!("Backup {id}: {e}")),
    )
}

pub async fn plan_refresh(services: Services, ctx: OpContext) -> Msg {
    let result = async {
        let engine = services.engine()?;
        let report = engine.probe(&ctx).await?.into_minimal_report();
        let plan = engine.plan_refresh_index(&report)?;
        let preview = engine.preview(&plan, &ctx).await?;
        anyhow::Ok(Planned {
            kind: PlanKind::Refresh,
            plan: UpdatePlan {
                elevated: Some(plan),
                user: None,
            },
            preview: UpdatePreview {
                elevated: Some(preview),
                user: None,
            },
            report,
        })
    }
    .await;
    Msg::Planned(result.map(Box::new).map_err(|e| text(&e)))
}

fn md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace(['\r', '\n'], " ")
}

pub fn export_markdown_report(
    user_paths: Option<UserPaths>,
    report: ScanReport,
    search: Option<UpdateSearch>,
    lang: ResolvedLang,
) -> Msg {
    let res: Result<String> = (|| {
        let base = user_paths
            .map(|p| p.data.join("reports"))
            .unwrap_or_else(|| std::env::temp_dir().join("drivercalango-reports"));
        calango_core::fsutil::ensure_user_dir_nolink(&base).context(tr(
            lang,
            "não foi possível criar pasta de relatórios",
            "failed to create reports directory",
        ))?;
        let ts = report.finished_at.strftime("%Y%m%d-%H%M%SZ");
        let path = base.join(format!("report-{ts}.md"));
        let mut md = String::new();
        use std::fmt::Write as _;
        let _ = writeln!(
            md,
            "# {}",
            tr(lang, "Relatório DriverCalango", "DriverCalango Report")
        );
        let _ = writeln!(md);
        let _ = writeln!(
            md,
            "- **{}:** {} {} ({})",
            tr(lang, "Sistema", "System"),
            report.system.os_name,
            report.system.os_version,
            report.system.arch
        );
        if let Some(k) = &report.system.kernel {
            let _ = writeln!(md, "- **Kernel:** {k}");
        }
        if let Some(sb) = report.capabilities.secure_boot {
            let _ = writeln!(
                md,
                "- **Secure Boot (UEFI):** {}",
                if sb {
                    tr(lang, "ativo", "enabled")
                } else {
                    tr(lang, "desativado", "disabled")
                }
            );
        }
        if let Some(power) = report.capabilities.power {
            let pct = power
                .battery_percent
                .map(|p| format!(" ({p}%)"))
                .unwrap_or_default();
            let _ = writeln!(
                md,
                "- **{}:** {}{pct}",
                tr(lang, "Energia", "Power"),
                if power.on_ac {
                    tr(lang, "Tomada (AC)", "AC power")
                } else {
                    tr(lang, "Bateria", "Battery")
                }
            );
        }
        if report.capabilities.reboot_required == Some(true) {
            let _ = writeln!(
                md,
                "- **{}:** {}",
                tr(lang, "Reinício", "Reboot"),
                tr(lang, "Pendente", "Required")
            );
        }
        let _ = writeln!(
            md,
            "- **{}:** {} · **Firmware:** {} · **{}:** {}",
            tr(lang, "Dispositivos", "Devices"),
            report.inventory.devices.len(),
            report.inventory.firmware.len(),
            tr(lang, "Apps inventariados", "Inventoried apps"),
            report.inventory.system_packages.len() + report.inventory.applications.len()
        );
        if !report.inventory.broken_dkms_modules.is_empty() {
            let _ = writeln!(
                md,
                "- **{}:** {}",
                tr(lang, "Módulos DKMS pendentes", "Pending DKMS modules"),
                report.inventory.broken_dkms_modules.join(", ")
            );
        }
        let old_drivers =
            diagnostics::find_old_drivers(&report, diagnostics::current_utc_date(), 2);
        if !old_drivers.is_empty() {
            let _ = writeln!(
                md,
                "- **{}:** {}",
                tr(lang, "Drivers antigos (>2 anos)", "Old drivers (>2 years)"),
                old_drivers.len()
            );
        }
        let _ = writeln!(md);
        let _ = writeln!(md, "## {}", tr(lang, "Dispositivos", "Devices"));
        let _ = writeln!(
            md,
            "| {} | {} | Driver | {} | Status |",
            tr(lang, "Classe", "Class"),
            tr(lang, "Dispositivo", "Device"),
            tr(lang, "Versão", "Version")
        );
        let _ = writeln!(md, "|---|---|---|---|---|");
        for dev in &report.inventory.devices {
            let drv = dev.driver.as_ref();
            let _ = writeln!(
                md,
                "| {:?} | {} | {} | {} | {:?} |",
                dev.class,
                md_cell(&dev.name),
                md_cell(drv.map(|d| d.name.as_str()).unwrap_or("-")),
                md_cell(drv.and_then(|d| d.version.as_deref()).unwrap_or("-")),
                dev.status
            );
        }
        if let Some(search) = search {
            let _ = writeln!(md);
            let _ = writeln!(
                md,
                "## {} ({})",
                tr(lang, "Atualizações", "Updates"),
                search.candidates.len()
            );
            if !search.candidates.is_empty() {
                let _ = writeln!(
                    md,
                    "| ID | {} | {} | {} |",
                    tr(lang, "Título", "Title"),
                    tr(lang, "Atual → Nova", "Current → New"),
                    tr(lang, "Risco", "Risk")
                );
                let _ = writeln!(md, "|---|---|---|---|");
                for c in &search.candidates {
                    let _ = writeln!(
                        md,
                        "| `{}` | {} | {} → {} | {:?} |",
                        md_cell(&c.id),
                        md_cell(&c.title),
                        md_cell(c.current_version.as_deref().unwrap_or("?")),
                        md_cell(c.available_version.as_deref().unwrap_or("?")),
                        c.risk
                    );
                }
            }
        }
        calango_core::fsutil::write_nofollow(&path, md.as_bytes()).context(tr(
            lang,
            "falha ao gravar relatório",
            "failed to write report",
        ))?;
        Ok(format!(
            "{} {}",
            tr(lang, "Relatório salvo em:", "Report saved to:"),
            path.display()
        ))
    })();
    Msg::Info(res.map_err(|e| text(&e)))
}

pub fn install_linux_desktop_shortcut(lang: ResolvedLang) -> Msg {
    let res: Result<String> = (|| {
        let exe = std::env::var_os("APPIMAGE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or(std::env::current_exe().context(tr(
                lang,
                "executável atual não encontrado",
                "current executable not found",
            ))?);
        let home = std::env::var_os("HOME").map(PathBuf::from).context(tr(
            lang,
            "variável HOME indisponível",
            "HOME environment variable unavailable",
        ))?;
        let apps_dir = home.join(".local/share/applications");
        let icons_dir = home.join(".local/share/icons/hicolor/scalable/apps");
        calango_core::fsutil::ensure_user_dir_nolink(&apps_dir)?;
        calango_core::fsutil::ensure_user_dir_nolink(&icons_dir)?;
        let icon_path = icons_dir.join("drivercalango.svg");
        calango_core::fsutil::write_atomic(
            &icon_path,
            include_bytes!("../../../packaging/linux/drivercalango.svg"),
        )?;
        let desktop_path = apps_dir.join("drivercalango.desktop");
        // Spec Freedesktop Desktop Entry: dentro de aspas, escapar `\`, `"`, `` ` ``, `$` e `%`.
        let mut exec_escaped = String::new();
        for ch in exe.to_string_lossy().chars() {
            match ch {
                '\\' | '"' | '`' | '$' => {
                    exec_escaped.push('\\');
                    exec_escaped.push(ch);
                }
                '%' => exec_escaped.push_str("%%"),
                _ => exec_escaped.push(ch),
            }
        }
        let desktop = format!(
            "[Desktop Entry]\n\
Type=Application\n\
Name=DriverCalango\n\
GenericName=Driver, Firmware & App Updater\n\
GenericName[pt_BR]=Atualizador de drivers, firmware e apps\n\
Comment=Inspect, back up, and update drivers, firmware, and apps via official channels\n\
Comment[pt_BR]=Detecta, faz backup e atualiza drivers, firmware e aplicativos por canais oficiais\n\
Exec=\"{exec_escaped}\"\n\
Icon=drivercalango\n\
Terminal=false\n\
Categories=Settings;HardwareSettings;\n\
Keywords=driver;firmware;fwupd;update;atualização;\n\
StartupWMClass=drivercalango\n"
        );
        calango_core::fsutil::write_atomic(&desktop_path, desktop.as_bytes())?;
        Ok(format!(
            "{} {}",
            tr(
                lang,
                "Atalho instalado no menu do sistema:",
                "Desktop shortcut installed:"
            ),
            desktop_path.display()
        ))
    })();
    Msg::Info(res.map_err(|e| text(&e)))
}

/// Seletor de pasta nativo via `rfd` (Win32 `IFileDialog` no Windows; XDG Desktop Portal no Linux).
fn pick_native_folder(title: &str) -> Option<PathBuf> {
    rfd::FileDialog::new().set_title(title).pick_folder()
}

pub fn pick_driver_folder(lang: ResolvedLang) -> Msg {
    let title = tr(
        lang,
        "Selecione a pasta com drivers (.inf, .zip ou .cab)",
        "Select folder with drivers (.inf, .zip, or .cab)",
    );
    let picked = pick_native_folder(title).map(|p| p.to_string_lossy().into_owned());
    Msg::FolderPicked(picked)
}

pub fn check_self_update(manual: bool) -> Msg {
    let result =
        calango_updater::Updater::new(env!("CARGO_PKG_VERSION"), calango_updater::BinaryKind::Gui)
            .and_then(|u| {
                let release = u.check()?;
                Ok(release.map(|rel| {
                    let can_install = u.can_install(&rel).map_err(|e| e.to_string());
                    AvailableRelease {
                        release: rel,
                        can_install,
                    }
                }))
            })
            .map_err(|e| e.to_string());
    Msg::SelfUpdate { manual, result }
}

pub fn open_folder(path: PathBuf, lang: ResolvedLang) -> Msg {
    let res: Result<String> = (|| {
        if !path.exists() {
            anyhow::bail!(
                "{} {}",
                tr(
                    lang,
                    "pasta ainda não foi criada:",
                    "folder does not exist yet:"
                ),
                path.display()
            );
        }
        #[cfg(target_os = "windows")]
        {
            std::process::Command::new("explorer.exe")
                .arg(&path)
                .spawn()
                .with_context(|| format!("failed to open {}", path.display()))?;
        }
        #[cfg(target_os = "macos")]
        {
            std::process::Command::new("open")
                .arg(&path)
                .spawn()
                .with_context(|| format!("failed to open {}", path.display()))?;
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            std::process::Command::new("xdg-open")
                .arg(&path)
                .spawn()
                .with_context(|| format!("failed to open {}", path.display()))?;
        }
        Ok(format!(
            "{} {}",
            tr(lang, "Abrindo pasta:", "Opening folder:"),
            path.display()
        ))
    })();
    Msg::Info(res.map_err(|e| text(&e)))
}

pub fn install_self_update(
    release: calango_updater::Release,
    tx: Sender<Msg>,
    egui: eframe::egui::Context,
) -> Msg {
    Msg::SelfUpdateInstalled(
        calango_updater::Updater::new(env!("CARGO_PKG_VERSION"), calango_updater::BinaryKind::Gui)
            .and_then(|u| {
                u.install(&release, &|done, total| {
                    let _ = tx.send(Msg::SelfUpdateProgress(done, total));
                    egui.request_repaint();
                })
            })
            .map_err(|e| e.to_string()),
    )
}

pub fn load_audit_history(user_paths: Option<UserPaths>) -> Msg {
    let sys = SystemPaths::native();
    let sys_dir = PathBuf::from(&sys.audit);
    let mut dirs: Vec<&std::path::Path> = vec![sys_dir.as_path()];
    if let Some(paths) = &user_paths {
        dirs.push(paths.audit.as_path());
    }
    Msg::History(load_history(&dirs, 50, false))
}

pub async fn schedule_status(services: Services, ctx: OpContext) -> Msg {
    let locator: Arc<dyn ToolLocator> = Arc::new(SystemToolLocator::new());
    let runner = services.real_runner(&locator);
    Msg::Schedule {
        manual: false,
        result: schedule::status(&*runner, &ctx)
            .await
            .map_err(|e| e.to_string()),
    }
}

pub async fn schedule_enable(
    services: Services,
    interval: ScheduleInterval,
    ctx: OpContext,
) -> Msg {
    let res = async {
        let locator: Arc<dyn ToolLocator> = Arc::new(SystemToolLocator::new());
        let runner = services.real_runner(&locator);
        let exe = std::env::current_exe().context("executável atual não encontrado")?;
        let cli_exe = schedule::resolve_cli_binary(&exe)?;
        Ok::<_, anyhow::Error>(schedule::enable(&*runner, &cli_exe, interval, &ctx).await?)
    }
    .await;
    Msg::Schedule {
        manual: true,
        result: res.map_err(|e| text(&e)),
    }
}

pub async fn schedule_disable(services: Services, ctx: OpContext) -> Msg {
    let locator: Arc<dyn ToolLocator> = Arc::new(SystemToolLocator::new());
    let runner = services.real_runner(&locator);
    Msg::Schedule {
        manual: true,
        result: schedule::disable(&*runner, &ctx)
            .await
            .map_err(|e| e.to_string()),
    }
}

pub async fn list_driver_store(services: Services, ctx: OpContext) -> Msg {
    let res = async {
        let engine = services.engine()?;
        anyhow::Ok(engine.list_driver_store(&ctx).await?)
    }
    .await;
    Msg::DriverStore(res.map_err(|e| text(&e)))
}

pub async fn plan_cleanup(services: Services, packages: Vec<OemInf>, ctx: OpContext) -> Msg {
    let result = async {
        let engine = services.engine()?;
        let report = engine.probe(&ctx).await?.into_minimal_report();
        let names: Vec<String> = packages.iter().map(ToString::to_string).collect();
        let plan = engine.plan_cleanup(&report, &packages)?;
        let preview = engine.preview(&plan, &ctx).await?;
        anyhow::Ok(Planned {
            kind: PlanKind::Cleanup(names),
            plan: UpdatePlan {
                elevated: Some(plan),
                user: None,
            },
            preview: UpdatePreview {
                elevated: Some(preview),
                user: None,
            },
            report,
        })
    }
    .await;
    Msg::Planned(result.map(Box::new).map_err(|e| text(&e)))
}

pub fn compute_diff(user_paths: Option<UserPaths>, current: ScanReport, lang: ResolvedLang) -> Msg {
    let res: Result<ScanDiff> = (|| {
        let paths = user_paths.context(tr(
            lang,
            "pasta de dados do usuário indisponível",
            "user data directory unavailable",
        ))?;
        let prev_path = paths.data.join("previous-scan.json");
        let fallback_path = paths.data.join("last-scan.json");
        let chosen = if prev_path.is_file() {
            prev_path
        } else if fallback_path.is_file() {
            fallback_path
        } else {
            anyhow::bail!(
                "{}",
                tr(
                    lang,
                    "nenhum scan anterior encontrado; faça um novo scan para comparar",
                    "no previous scan found; run a new scan to compare"
                )
            );
        };
        let bytes = calango_core::fsutil::read_limited(&chosen, 32 * 1024 * 1024)
            .with_context(|| format!("failed to read {}", chosen.display()))?;
        let previous: ScanReport = serde_json::from_slice(&bytes)
            .with_context(|| format!("invalid previous scan at {}", chosen.display()))?;
        if previous.id == current.id {
            anyhow::bail!(
                "{}",
                tr(
                    lang,
                    "ainda não há um segundo scan distinto para comparar; clique em Escanear ou aplique atualizações primeiro",
                    "no second distinct scan to compare yet; click Scan or apply updates first"
                )
            );
        }
        Ok(diff_scans(&previous, &current))
    })();
    Msg::Diff(res.map(Box::new).map_err(|e| text(&e)))
}

pub fn pick_export_folder(id: BackupId, lang: ResolvedLang) -> Msg {
    let title = tr(
        lang,
        "Escolha a pasta ou pendrive para o Kit de Formatação",
        "Choose a folder or USB drive for the Formatting Kit",
    );
    let picked = pick_native_folder(title).map(|p| p.to_string_lossy().into_owned());
    Msg::ExportTargetPicked(id, picked)
}

pub fn export_backup_kit(
    id: BackupId,
    dest: PathBuf,
    report: Option<ScanReport>,
    lang: ResolvedLang,
) -> Msg {
    let res: Result<String> = (|| {
        let store = FsBackupStore::new(&SystemPaths::native().backups);
        let target = if dest
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.contains(id.0.as_str()))
        {
            dest
        } else {
            dest.join(format!("DriverCalango-Kit-{id}"))
        };
        let summary = export_kit(&store, &id, &target, report.as_ref())
            .with_context(|| format!("failed to export backup {id}"))?;
        Ok(format!(
            "{} {} ({} {}, {} {}).",
            tr(
                lang,
                "Kit de Formatação exportado para",
                "Formatting Kit exported to"
            ),
            summary.destination.display(),
            summary.files_copied,
            tr(lang, "arquivo(s)", "file(s)"),
            summary.exported_drivers,
            tr(lang, "driver(s)", "driver(s)"),
        ))
    })();
    Msg::ExportFinished(res.map_err(|e| text(&e)))
}

pub fn export_html_report(
    user_paths: Option<UserPaths>,
    report: ScanReport,
    search: Option<UpdateSearch>,
    lang: ResolvedLang,
) -> Msg {
    let res: Result<String> = (|| {
        let base = user_paths
            .map(|p| p.data.join("reports"))
            .unwrap_or_else(|| std::env::temp_dir().join("drivercalango-reports"));
        calango_core::fsutil::ensure_user_dir_nolink(&base)?;
        let ts = report.finished_at.strftime("%Y%m%d-%H%M%SZ");
        let path = base.join(format!("report-{ts}.html"));
        let html = diagnostics::render_html_report(&report, search.as_ref());
        calango_core::fsutil::write_nofollow(&path, html.as_bytes())?;
        Ok(format!(
            "{} {}",
            tr(lang, "Relatório HTML salvo em", "HTML report saved to"),
            path.display()
        ))
    })();
    Msg::Info(res.map_err(|e| text(&e)))
}

pub fn clear_temp_caches(
    user_paths: Option<UserPaths>,
    inf_dir: Option<PathBuf>,
    lang: ResolvedLang,
) -> Msg {
    let res: Result<String> = (|| {
        let mut dirs = Vec::new();
        if let Some(paths) = &user_paths {
            dirs.push(paths.cache.join("dropped-drivers"));
            dirs.push(paths.cache.join(".calango-extracted"));
        }
        if let Some(inf) = &inf_dir
            && !inf.as_os_str().is_empty()
        {
            dirs.push(inf.join(".calango-extracted"));
        }
        dirs.push(std::env::temp_dir().join("drivercalango-dropped"));

        let mut removed_dirs = 0usize;
        let mut freed_bytes = 0u64;
        for dir in dirs {
            if !dir.exists() {
                continue;
            }
            freed_bytes = freed_bytes.saturating_add(dir_size_bytes(&dir));
            calango_core::fsutil::remove_tree(&dir)?;
            removed_dirs += 1;
        }
        if removed_dirs == 0 {
            Ok(tr(
                lang,
                "Nenhum cache temporário pendente para limpar.",
                "No temporary caches to clear.",
            )
            .into())
        } else {
            let mib = freed_bytes as f64 / (1024.0 * 1024.0);
            Ok(format!(
                "{} ({removed_dirs} {}, {mib:.1} MiB {}).",
                tr(
                    lang,
                    "Caches temporários limpos",
                    "Temporary caches cleared"
                ),
                tr(lang, "pasta(s)", "folder(s)"),
                tr(lang, "liberados", "freed"),
            ))
        }
    })();
    Msg::Info(res.map_err(|e| text(&e)))
}

fn dir_size_bytes(root: &std::path::Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if calango_core::fsutil::is_link(&meta) {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

pub fn pick_and_verify_kit(lang: ResolvedLang) -> Msg {
    let title = tr(
        lang,
        "Selecione a pasta do Kit de Formatação (contendo manifest.json)",
        "Select the Formatting Kit folder (containing manifest.json)",
    );
    let Some(dir) = pick_native_folder(title) else {
        return Msg::KitVerified(Ok(None));
    };
    verify_kit_dir(dir)
}

pub fn verify_kit_dir(dir: PathBuf) -> Msg {
    Msg::KitVerified(
        verify_kit(&dir)
            .map(|kit| Some(Box::new(kit)))
            .map_err(|e| text(&e.into())),
    )
}

/// Prepara arquivos ou pastas arrastados para a janela (Drag & Drop de `.zip`/`.cab`/`.inf`),
/// com limites de quantidade/tamanho e recusa de links simbólicos.
pub fn stage_dropped_drivers(
    user_paths: Option<&UserPaths>,
    dropped: &[PathBuf],
) -> std::result::Result<PathBuf, String> {
    const MAX_ARCHIVES: usize = 20;
    const MAX_ARCHIVE_BYTES: u64 = 1024 * 1024 * 1024;
    const MAX_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;

    if dropped.is_empty() {
        return Err("nenhum arquivo recebido".into());
    }
    if dropped.len() == 1 {
        let meta = std::fs::symlink_metadata(&dropped[0])
            .map_err(|e| format!("não foi possível inspecionar {}: {e}", dropped[0].display()))?;
        if calango_core::fsutil::is_link(&meta) {
            return Err("links simbólicos e junções são recusados por segurança".into());
        }
        if meta.is_dir() {
            return Ok(dropped[0].clone());
        }
        if meta.is_file()
            && dropped[0]
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("inf"))
            && let Some(parent) = dropped[0].parent()
        {
            return Ok(parent.to_path_buf());
        }
    }

    // Se o usuário selecionou múltiplos arquivos de uma mesma pasta (ex.: `.inf` + `.cat` + `.sys`),
    // usamos diretamente essa pasta sem copiar gigabytes de arquivos.
    let mut shared_parent: Option<&std::path::Path> = None;
    let mut has_inf = false;
    let mut all_regular_same_parent = true;
    for path in dropped {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            all_regular_same_parent = false;
            break;
        };
        if calango_core::fsutil::is_link(&meta) {
            return Err(format!(
                "link simbólico recusado por segurança: {}",
                path.display()
            ));
        }
        if !meta.is_file() {
            all_regular_same_parent = false;
            break;
        }
        if path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("inf"))
        {
            has_inf = true;
        }
        match (shared_parent, path.parent()) {
            (None, Some(parent)) => shared_parent = Some(parent),
            (Some(a), Some(b)) if a == b => {}
            _ => {
                all_regular_same_parent = false;
                break;
            }
        }
    }
    if all_regular_same_parent
        && has_inf
        && let Some(parent) = shared_parent
    {
        return Ok(parent.to_path_buf());
    }

    let mut archives = Vec::new();
    let mut total_bytes = 0u64;
    for path in dropped {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            continue;
        };
        if calango_core::fsutil::is_link(&meta) {
            return Err(format!(
                "link simbólico recusado por segurança: {}",
                path.display()
            ));
        }
        if meta.is_file()
            && path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("zip") || e.eq_ignore_ascii_case("cab"))
        {
            if meta.len() > MAX_ARCHIVE_BYTES {
                return Err(format!(
                    "{} excede o limite de 1 GiB por arquivo",
                    path.display()
                ));
            }
            total_bytes = total_bytes.saturating_add(meta.len());
            if total_bytes > MAX_TOTAL_BYTES {
                return Err("conjunto de arquivos arrastados excede o limite de 2 GiB".into());
            }
            archives.push(path);
            if archives.len() > MAX_ARCHIVES {
                return Err(format!(
                    "muitos arquivos arrastados de uma vez (máximo {MAX_ARCHIVES})"
                ));
            }
        }
    }
    if archives.is_empty() {
        return Err(
            "formato não suportado: arraste uma pasta ou arquivo .inf, .zip ou .cab oficial".into(),
        );
    }

    let base = user_paths
        .map(|p| p.cache.join("dropped-drivers"))
        .unwrap_or_else(|| std::env::temp_dir().join("drivercalango-dropped"));
    if let Some(parent) = base.parent() {
        calango_core::fsutil::ensure_user_dir_nolink(parent)
            .map_err(|e| format!("falha ao preparar pasta de cache: {e}"))?;
    }
    let _ = calango_core::fsutil::remove_tree(&base);
    calango_core::fsutil::create_dir_checked(&base, true)
        .map_err(|e| format!("falha ao preparar pasta temporária: {e}"))?;
    let mut copied_total = 0u64;
    for (idx, src) in archives.into_iter().enumerate() {
        let Some(name) = src.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let mut dst = base.join(name);
        if dst.exists() {
            dst = base.join(format!("{idx:02}-{name}"));
        }
        let input = calango_core::fsutil::open_nofollow(src)
            .map_err(|e| format!("não foi possível ler {}: {e}", src.display()))?;
        let mut bounded = input.take(MAX_ARCHIVE_BYTES + 1);
        let mut output = calango_core::fsutil::create_file_nofollow(&dst)
            .map_err(|e| format!("não foi possível criar {}: {e}", dst.display()))?;
        let copied = std::io::copy(&mut bounded, &mut output)
            .map_err(|e| format!("não foi possível copiar {}: {e}", src.display()))?;
        if copied > MAX_ARCHIVE_BYTES {
            let _ = calango_core::fsutil::remove_tree(&base);
            return Err(format!(
                "{} excede o limite de 1 GiB durante a cópia",
                src.display()
            ));
        }
        copied_total = copied_total.saturating_add(copied);
        if copied_total > MAX_TOTAL_BYTES {
            let _ = calango_core::fsutil::remove_tree(&base);
            return Err("conjunto de arquivos arrastados excede o limite de 2 GiB".into());
        }
    }
    Ok(base)
}
