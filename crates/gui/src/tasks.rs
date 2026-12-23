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
    BackupAuditSummary, BackupId, BackupManifest, BackupStore, BackupSummary, FsBackupStore,
    VerifiedKit, export_kit, verify_all_backups, verify_kit,
};
use calango_core::diagnostics::{self, HealthSeverity};
use calango_core::diff::{ScanDiff, diff_scans};
use calango_core::engine::{
    Engine, EngineConfig, UpdateOutcome, UpdatePlan, UpdatePreview, UpdateSearch,
};
use calango_core::exec::{
    AuditingRunner, CommandRunner, DryRunRunner, Elevator, ElevatorOptions, ProcessRunner,
    SystemToolLocator, ToolLocator, native_elevator,
};
use calango_core::history::{
    HistoryEntry, SavedScanSummary, archive_scan, export_history_csv, export_history_json,
    list_saved_scans, load_history, load_saved_scan,
};
use calango_core::model::{
    DriverOrigin, DriverStorePackage, InstalledKernel, OrphanReport, RiskLevel, ScanReport,
    SourceKind, UpdateCandidate, UpdateKind, UpdateTarget,
};
use calango_core::notify::{NotifyUrgency, send_desktop_notification};
use calango_core::paths::{SystemPaths, UserPaths};
use calango_core::plan::{PlanOutcome, SnapRemoval};
use calango_core::platform::windows::WindowsUpdateOptions;
use calango_core::platform::{BackendEnv, ScanOptions, SourceOptions, native_backend};
use calango_core::profile::{MachineProfile, ProfileDiff, compare_profile};
use calango_core::progress::{OpContext, ProgressEvent, ProgressSink};
use calango_core::schedule::{self, ScheduleInterval, ScheduleStatus};
use calango_core::support_bundle::export_support_bundle;
use calango_core::validate::{OemInf, PackageName};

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
    RollbackSelective {
        id: BackupId,
        pin_after: bool,
        targets: Vec<UpdateTarget>,
    },
    PinPackages {
        packages: Vec<String>,
        pin: bool,
    },
    DeleteBackups(Vec<BackupId>),
    Refresh,
    Cleanup(Vec<String>),
    CleanupKernels(Vec<String>),
    CleanupOrphans,
    ProfileSync(String),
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
    BackupManifestLoaded(std::result::Result<Box<BackupManifest>, String>),
    BackupsAudited(std::result::Result<BackupAuditSummary, String>),
    Verified(std::result::Result<String, String>),
    LinuxMaintenance(std::result::Result<(Vec<InstalledKernel>, OrphanReport), String>),
    SavedScans(Vec<SavedScanSummary>),
    ProfilePicked(Option<PathBuf>),
    ProfileLoaded(std::result::Result<Box<(MachineProfile, ProfileDiff)>, String>),
    BackgroundWatchFinished(Option<String>),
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
    KitFolderPicked(Option<PathBuf>),
    KitVerified(std::result::Result<Option<Box<VerifiedKit>>, String>),
    Cancelled,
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
        Ok(native_elevator(
            ElevatorOptions {
                exe: std::env::current_exe().context("executável não encontrado")?,
                prefer_graphical: true,
                plan_dir: self.data_dir()?.join("plans"),
                runner: self.real_runner(&locator),
            },
            &*locator,
            report.system.elevated,
            &SystemPaths::native(),
        )?)
    }

    fn save_report(&self, report: &ScanReport) {
        let Some(paths) = &self.user_paths else {
            return;
        };
        let Ok(data) = serde_json::to_vec_pretty(report) else {
            return;
        };
        let last = paths.data.join("last-scan.json");
        let prev = paths.data.join("previous-scan.json");
        let _ = calango_core::fsutil::ensure_user_dir_nolink(&paths.data).and_then(|()| {
            if let Ok(existing) = calango_core::fsutil::read_limited(&last, 32 * 1024 * 1024) {
                let _ = calango_core::fsutil::write_atomic(&prev, &existing);
            }
            calango_core::fsutil::write_atomic(&last, &data)
        });
        let _ = archive_scan(&paths.data, report);
    }
}

fn text(err: &anyhow::Error) -> String {
    format!("{err:#}")
}

fn is_cancelled(err: &anyhow::Error, ctx: &OpContext) -> bool {
    ctx.cancel.is_cancelled()
        || err.chain().any(|cause| {
            matches!(
                cause.downcast_ref::<calango_core::CoreError>(),
                Some(
                    calango_core::CoreError::Cancelled
                        | calango_core::CoreError::Exec(calango_core::exec::ExecError::Cancelled)
                )
            ) || matches!(
                cause.downcast_ref::<calango_core::exec::ExecError>(),
                Some(calango_core::exec::ExecError::Cancelled)
            )
        })
}

/// Retorna o caminho do `.AppImage` somente quando este processo está realmente executando
/// dentro da montagem FUSE (`$APPDIR` ou `/tmp/.mount_`) e o arquivo existe.
pub fn resolved_appimage_path() -> Option<PathBuf> {
    if cfg!(windows) {
        return None;
    }
    let path = std::env::var_os("APPIMAGE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)?;
    if !path.is_absolute()
        || !std::fs::symlink_metadata(&path)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
    {
        return None;
    }
    let exe = std::env::current_exe().ok()?;
    let inside_mount = std::env::var_os("APPDIR")
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
        .is_some_and(|dir| exe.starts_with(dir))
        || exe.to_string_lossy().starts_with("/tmp/.mount_");
    inside_mount.then_some(path)
}

fn format_update_error(err: &calango_updater::UpdateError, lang: ResolvedLang) -> String {
    use calango_updater::UpdateError;
    if lang == ResolvedLang::PtBr {
        return err.to_string();
    }
    match err {
        UpdateError::Network(detail) => format!("network error: {detail}"),
        UpdateError::NotFound => {
            "no public GitHub release found (for private repos, set CALANGO_GITHUB_TOKEN)".into()
        }
        UpdateError::Parse(detail) => format!("unexpected GitHub response: {detail}"),
        UpdateError::NoSigningKey(page) => {
            format!("this build has no embedded signing key; download the release at {page}")
        }
        UpdateError::Signature(detail) => format!("invalid SHA-256 signature: {detail}"),
        UpdateError::Digest(name) => format!("SHA-256 mismatch for {name}"),
        UpdateError::MissingAsset(name) => format!("release does not contain asset {name}"),
        UpdateError::ManagedInstall(detail) => format!("externally managed install: {detail}"),
        UpdateError::Io(io_err) => format!("I/O error: {io_err}"),
        _ => err.to_string(),
    }
}

pub async fn scan(services: Services, ctx: OpContext) -> Msg {
    let result = async {
        let engine = services.engine()?;
        let report = engine.scan(&ScanOptions::default(), &ctx).await?;
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
        services.save_report(&report);
        anyhow::Ok(report)
    }
    .await;
    match result {
        Ok(report) => Msg::Scanned {
            result: Ok(Box::new(report)),
            post_apply: None,
        },
        Err(err) if is_cancelled(&err, &ctx) => Msg::Cancelled,
        Err(err) => Msg::Scanned {
            result: Err(text(&err)),
            post_apply: None,
        },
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
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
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
        Err(err) if is_cancelled(&err, &ctx) => Msg::Cancelled,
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
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
        let mut only: Vec<SourceKind> = if services.settings.include_apps {
            Vec::new()
        } else {
            vec![
                SourceKind::WindowsUpdate,
                SourceKind::LocalInfRepository,
                SourceKind::Fwupd,
                SourceKind::DistroPackages,
                SourceKind::UbuntuDrivers,
            ]
        };
        if !only.is_empty() && services.settings.vendor_tools {
            only.push(SourceKind::VendorTools);
        }
        let search = engine.find_updates(&report, &only, &ctx).await;
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
        anyhow::Ok((report, search))
    }
    .await;
    match result {
        Ok(found) => Msg::Updates(Ok(Box::new(found))),
        Err(err) if is_cancelled(&err, &ctx) => Msg::Cancelled,
        Err(err) => Msg::Updates(Err(text(&err))),
    }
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
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
        let search = engine
            .find_updates(&report, &[SourceKind::LocalInfRepository], &ctx)
            .await;
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
        anyhow::Ok((report, search))
    }
    .await;
    match result {
        Ok(found) => Msg::Updates(Ok(Box::new(found))),
        Err(err) if is_cancelled(&err, &ctx) => Msg::Cancelled,
        Err(err) => Msg::Updates(Err(text(&err))),
    }
}

/// Linux: monta um plano para reinstalar pacotes da distro, Snaps e Flatpaks ausentes de um
/// Kit de Formatação verificado por SHA-256 (com backup prévio obrigatório).
pub async fn plan_restore_kit_linux(services: Services, kit: VerifiedKit, ctx: OpContext) -> Msg {
    let lang = services.settings.language.resolve();
    let result = async {
        let engine = services.engine()?;
        let report = engine.scan(&ScanOptions::default(), &ctx).await?;
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
        let backup_id = kit.manifest.id.clone();
        let Some(plan) = engine.plan_restore_kit_linux(&report, &kit)? else {
            return anyhow::Ok(None);
        };
        let preview = engine.preview(&plan, &ctx).await?;
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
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
        Ok(None) => Msg::Info(Ok(tr(
            lang,
            "Todos os pacotes, Snaps e Flatpaks registrados no kit já estão instalados neste sistema.",
            "All packages, Snaps, and Flatpaks recorded in the kit are already installed on this system.",
        )
        .into())),
        Err(err) if is_cancelled(&err, &ctx) => Msg::Cancelled,
        Err(err) => Msg::Planned(Err(text(&err))),
    }
}

pub async fn plan_dkms_repair(services: Services, report: ScanReport, ctx: OpContext) -> Msg {
    let result = async {
        let engine = services.engine()?;
        let plan = engine.plan_dkms_repair(&report)?;
        let preview = engine.preview(&plan, &ctx).await?;
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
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
    match result {
        Ok(planned) => Msg::Planned(Ok(Box::new(planned))),
        Err(err) if is_cancelled(&err, &ctx) => Msg::Cancelled,
        Err(err) => Msg::Planned(Err(text(&err))),
    }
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
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
        anyhow::Ok(Planned {
            kind: PlanKind::Update,
            plan,
            preview,
            report,
        })
    }
    .await;
    match result {
        Ok(planned) => Msg::Planned(Ok(Box::new(planned))),
        Err(err) if is_cancelled(&err, &ctx) => Msg::Cancelled,
        Err(err) => Msg::Planned(Err(text(&err))),
    }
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
    let lang = services.settings.language.resolve();
    let result = async {
        let engine = services.engine()?;
        let report = engine.scan(&ScanOptions::default(), &ctx).await?;
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
        let targets = backup_targets(&report);
        anyhow::ensure!(
            !targets.is_empty(),
            "{}",
            tr(
                lang,
                "nada para fazer backup (nenhum driver de terceiro ou pacote de driver encontrado)",
                "nothing to back up (no third-party drivers or driver packages found)"
            )
        );
        let plan = engine.plan_backup(&report, &targets)?;
        let preview = engine.preview(&plan, &ctx).await?;
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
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
    match result {
        Ok(planned) => Msg::Planned(Ok(Box::new(planned))),
        Err(err) if is_cancelled(&err, &ctx) => Msg::Cancelled,
        Err(err) => Msg::Planned(Err(text(&err))),
    }
}

pub async fn plan_rollback(services: Services, id: BackupId, ctx: OpContext) -> Msg {
    plan_rollback_selected(services, id, None, false, ctx).await
}

pub fn load_backup_manifest(id: BackupId, lang: ResolvedLang) -> Msg {
    let store = FsBackupStore::new(&SystemPaths::native().backups);
    Msg::BackupManifestLoaded(
        store
            .verify(&id)
            .map(|v| Box::new(v.get().clone()))
            .map_err(|e| {
                format!(
                    "{} {id} {}: {e}",
                    tr(lang, "o backup", "backup"),
                    tr(
                        lang,
                        "não passou na conferência de SHA-256",
                        "failed SHA-256 verification"
                    )
                )
            }),
    )
}

pub async fn plan_rollback_selected(
    services: Services,
    id: BackupId,
    targets: Option<Vec<UpdateTarget>>,
    pin_after: bool,
    ctx: OpContext,
) -> Msg {
    let lang = services.settings.language.resolve();
    let result = async {
        let store = FsBackupStore::new(&SystemPaths::native().backups);
        let verified = store.verify(&id).with_context(|| {
            format!(
                "{} {id} {}",
                tr(lang, "o backup", "backup"),
                tr(
                    lang,
                    "não passou na conferência de SHA-256",
                    "failed SHA-256 verification"
                )
            )
        })?;
        let engine = services.engine()?;
        let report = engine.scan(&ScanOptions::default(), &ctx).await?;
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
        let plan =
            engine.plan_rollback_selected(&report, &verified, targets.as_deref(), pin_after)?;
        let preview = engine.preview(&plan, &ctx).await?;
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
        let kind = match targets {
            Some(sel) => PlanKind::RollbackSelective {
                id,
                pin_after,
                targets: sel,
            },
            None if pin_after => PlanKind::RollbackSelective {
                id,
                pin_after: true,
                targets: verified
                    .get()
                    .restorable_entries()
                    .into_iter()
                    .map(|e| e.target.clone())
                    .collect(),
            },
            None => PlanKind::Rollback(id),
        };
        anyhow::Ok(Planned {
            kind,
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
    match result {
        Ok(planned) => Msg::Planned(Ok(Box::new(planned))),
        Err(err) if is_cancelled(&err, &ctx) => Msg::Cancelled,
        Err(err) => Msg::Planned(Err(text(&err))),
    }
}

pub async fn plan_pin_os(
    services: Services,
    packages: Vec<PackageName>,
    pin: bool,
    ctx: OpContext,
) -> Msg {
    let result = async {
        let engine = services.engine()?;
        let report = engine.probe(&ctx).await?.into_minimal_report();
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
        let names: Vec<String> = packages.iter().map(ToString::to_string).collect();
        let plan = engine.plan_pin_packages(&report, &packages, pin)?;
        let preview = engine.preview(&plan, &ctx).await?;
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
        anyhow::Ok(Planned {
            kind: PlanKind::PinPackages {
                packages: names,
                pin,
            },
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
    match result {
        Ok(planned) => Msg::Planned(Ok(Box::new(planned))),
        Err(err) if is_cancelled(&err, &ctx) => Msg::Cancelled,
        Err(err) => Msg::Planned(Err(text(&err))),
    }
}

pub fn verify_all_backups_task() -> Msg {
    let store = FsBackupStore::new(&SystemPaths::native().backups);
    Msg::BackupsAudited(verify_all_backups(&store).map_err(|e| e.to_string()))
}

pub async fn analyze_linux_maintenance(
    services: Services,
    report: ScanReport,
    ctx: OpContext,
) -> Msg {
    let result = async {
        let engine = services.engine()?;
        let kernels = engine.list_old_kernels(&report, &ctx).await?;
        let orphans = engine.check_orphans(&report, &ctx).await?;
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
        anyhow::Ok((kernels, orphans))
    }
    .await;
    match result {
        Ok(pair) => Msg::LinuxMaintenance(Ok(pair)),
        Err(err) if is_cancelled(&err, &ctx) => Msg::Cancelled,
        Err(err) => Msg::LinuxMaintenance(Err(text(&err))),
    }
}

pub async fn plan_kernel_cleanup(
    services: Services,
    report: ScanReport,
    installed: Vec<InstalledKernel>,
    packages: Vec<PackageName>,
    ctx: OpContext,
) -> Msg {
    let result = async {
        let engine = services.engine()?;
        let names: Vec<String> = packages.iter().map(ToString::to_string).collect();
        let plan = engine.plan_kernel_cleanup(&report, &installed, &packages)?;
        let preview = engine.preview(&plan, &ctx).await?;
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
        anyhow::Ok(Planned {
            kind: PlanKind::CleanupKernels(names),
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
    match result {
        Ok(planned) => Msg::Planned(Ok(Box::new(planned))),
        Err(err) if is_cancelled(&err, &ctx) => Msg::Cancelled,
        Err(err) => Msg::Planned(Err(text(&err))),
    }
}

pub async fn plan_orphan_cleanup(
    services: Services,
    report: ScanReport,
    autoremove: bool,
    snaps: Vec<SnapRemoval>,
    ctx: OpContext,
) -> Msg {
    let result = async {
        let engine = services.engine()?;
        let plan = engine.plan_orphan_cleanup(&report, autoremove, &snaps)?;
        let preview = engine.preview(&plan, &ctx).await?;
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
        anyhow::Ok(Planned {
            kind: PlanKind::CleanupOrphans,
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
    match result {
        Ok(planned) => Msg::Planned(Ok(Box::new(planned))),
        Err(err) if is_cancelled(&err, &ctx) => Msg::Cancelled,
        Err(err) => Msg::Planned(Err(text(&err))),
    }
}

pub fn list_saved_scans_task(user_paths: Option<UserPaths>) -> Msg {
    let scans = user_paths
        .map(|p| list_saved_scans(&p.data))
        .unwrap_or_default();
    Msg::SavedScans(scans)
}

pub fn compute_diff_between(
    before_path: PathBuf,
    after_path: Option<PathBuf>,
    current: ScanReport,
    lang: ResolvedLang,
) -> Msg {
    let res: Result<ScanDiff> = (|| {
        let before = load_saved_scan(&before_path).with_context(|| {
            format!(
                "{} {}",
                tr(lang, "falha ao ler scan", "failed to read scan"),
                before_path.display()
            )
        })?;
        let after = match after_path {
            Some(path) => load_saved_scan(&path).with_context(|| {
                format!(
                    "{} {}",
                    tr(lang, "falha ao ler scan", "failed to read scan"),
                    path.display()
                )
            })?,
            None => current,
        };
        Ok(diff_scans(&before, &after))
    })();
    Msg::Diff(res.map(Box::new).map_err(|e| text(&e)))
}

pub fn export_history_file(
    user_paths: Option<UserPaths>,
    entries: Vec<HistoryEntry>,
    as_csv: bool,
    lang: ResolvedLang,
) -> Msg {
    let res: Result<String> = (|| {
        let base = user_paths
            .map(|p| p.data.join("reports"))
            .unwrap_or_else(|| std::env::temp_dir().join("drivercalango-reports"));
        calango_core::fsutil::ensure_user_dir_nolink(&base)?;
        let ts = jiff::Timestamp::now().strftime("%Y%m%d-%H%M%SZ");
        let (ext, content) = if as_csv {
            ("csv", export_history_csv(&entries))
        } else {
            ("json", export_history_json(&entries)?)
        };
        let path = base.join(format!("history-{ts}.{ext}"));
        calango_core::fsutil::write_nofollow(&path, content.as_bytes())?;
        Ok(format!(
            "{} {}",
            tr(lang, "Histórico exportado para:", "History exported to:"),
            path.display()
        ))
    })();
    Msg::Info(res.map_err(|e| text(&e)))
}

pub fn export_machine_profile(
    user_paths: Option<UserPaths>,
    report: ScanReport,
    lang: ResolvedLang,
) -> Msg {
    let res: Result<String> = (|| {
        let base = user_paths
            .map(|p| p.data.join("profiles"))
            .unwrap_or_else(|| std::env::temp_dir().join("drivercalango-profiles"));
        calango_core::fsutil::ensure_user_dir_nolink(&base)?;
        let ts = jiff::Timestamp::now().strftime("%Y%m%d-%H%M%SZ");
        let path = base.join(format!("profile-{ts}.json"));
        let profile = MachineProfile::from_report(&report, None);
        profile.save(&path)?;
        Ok(format!(
            "{} {} ({} {}, {} {}).",
            tr(lang, "Perfil salvo em:", "Profile saved to:"),
            path.display(),
            profile.driver_packages.len(),
            tr(lang, "pacote(s)", "package(s)"),
            profile.applications.len(),
            tr(lang, "app(s)", "app(s)")
        ))
    })();
    Msg::Info(res.map_err(|e| text(&e)))
}

pub fn pick_profile_file(lang: ResolvedLang) -> Msg {
    let title = tr(
        lang,
        "Selecione um arquivo de perfil (.json) para comparar",
        "Select a machine profile file (.json) to compare",
    );
    let picked = rfd::FileDialog::new()
        .set_title(title)
        .add_filter("DriverCalango Profile (JSON)", &["json"])
        .pick_file();
    Msg::ProfilePicked(picked)
}

pub fn load_and_diff_profile(path: PathBuf, current: ScanReport, lang: ResolvedLang) -> Msg {
    let res: Result<(MachineProfile, ProfileDiff)> = (|| {
        let profile = MachineProfile::load(&path).with_context(|| {
            format!(
                "{} {}",
                tr(lang, "perfil inválido em", "invalid profile at"),
                path.display()
            )
        })?;
        let diff = compare_profile(&profile, &current);
        Ok((profile, diff))
    })();
    Msg::ProfileLoaded(res.map(Box::new).map_err(|e| text(&e)))
}

pub async fn plan_profile_sync(
    services: Services,
    report: ScanReport,
    profile: MachineProfile,
    ctx: OpContext,
) -> Msg {
    let lang = services.settings.language.resolve();
    let result = async {
        let engine = services.engine()?;
        let name = profile.name.clone();
        let Some(plan) = engine.plan_profile_sync(&report, &profile)? else {
            return anyhow::Ok(None);
        };
        let preview = engine.preview_update(&plan, &ctx).await?;
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
        anyhow::Ok(Some(Planned {
            kind: PlanKind::ProfileSync(name),
            plan,
            preview,
            report,
        }))
    }
    .await;
    match result {
        Ok(Some(planned)) => Msg::Planned(Ok(Box::new(planned))),
        Ok(None) => Msg::Info(Ok(tr(
            lang,
            "Todos os pacotes e aplicativos compatíveis deste perfil já estão instalados.",
            "All compatible packages and applications from this profile are already installed.",
        )
        .into())),
        Err(err) if is_cancelled(&err, &ctx) => Msg::Cancelled,
        Err(err) => Msg::Planned(Err(text(&err))),
    }
}

pub fn export_support_bundle_task(
    user_paths: Option<UserPaths>,
    report: ScanReport,
    search: Option<UpdateSearch>,
    lang: ResolvedLang,
) -> Msg {
    let res: Result<String> = (|| {
        let base = user_paths
            .as_ref()
            .map(|p| p.data.join("reports"))
            .unwrap_or_else(|| std::env::temp_dir().join("drivercalango-reports"));
        calango_core::fsutil::ensure_user_dir_nolink(&base)?;
        let ts = jiff::Timestamp::now().strftime("%Y%m%d-%H%M%SZ");
        let path = base.join(format!("support-bundle-{ts}.zip"));
        let summary = export_support_bundle(
            &report,
            search.as_ref(),
            user_paths.as_ref(),
            &SystemPaths::native(),
            &path,
        )?;
        Ok(format!(
            "{} {} ({} {}).",
            tr(
                lang,
                "Pacote de suporte anonimizado salvo em:",
                "Anonymized support bundle saved to:"
            ),
            summary.destination.display(),
            summary.files_included.len(),
            tr(lang, "arquivo(s)", "file(s)")
        ))
    })();
    Msg::Info(res.map_err(|e| text(&e)))
}

/// Checagem silenciosa periódica do modo monitoramento em segundo plano.
pub async fn background_watch_tick(services: Services, lang: ResolvedLang, ctx: OpContext) -> Msg {
    let result = async {
        let engine = services.engine()?;
        let report = engine.scan(&ScanOptions::default(), &ctx).await?;
        let mut search = engine.find_updates(&report, &[], &ctx).await;
        search.candidates.retain(|c| {
            !services.settings.ignored_updates.contains(&c.id)
                && (!services.settings.is_pinned(&c.id)
                    || services
                        .settings
                        .has_newer_than_pin(&c.id, c.available_version.as_deref()))
        });
        let health = diagnostics::run_health_diagnostics(&report);
        let crit_health: Vec<_> = health
            .iter()
            .filter(|f| f.severity == HealthSeverity::Critical)
            .collect();
        let crit_updates: Vec<_> = search
            .candidates
            .iter()
            .filter(|c| c.risk == RiskLevel::High || c.kind == UpdateKind::Firmware)
            .collect();

        let should_notify = if services.settings.notify_critical_only {
            !crit_health.is_empty() || !crit_updates.is_empty()
        } else {
            !crit_health.is_empty() || !search.candidates.is_empty()
        };

        if should_notify {
            let (title, body, urgency) = if !crit_health.is_empty() {
                (
                    format!(
                        "DriverCalango: {} {}",
                        crit_health.len(),
                        tr(lang, "alerta(s) crítico(s)", "critical health alert(s)")
                    ),
                    crit_health
                        .iter()
                        .take(2)
                        .map(|f| {
                            if lang == ResolvedLang::PtBr {
                                f.title_pt.as_str()
                            } else {
                                f.title_en.as_str()
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(" · "),
                    NotifyUrgency::Critical,
                )
            } else {
                let count = if services.settings.notify_critical_only {
                    crit_updates.len()
                } else {
                    search.candidates.len()
                };
                (
                    format!(
                        "DriverCalango: {count} {}",
                        tr(lang, "atualização(ões) pendente(s)", "pending update(s)")
                    ),
                    tr(
                        lang,
                        "Abra o DriverCalango para revisar e aplicar com backup.",
                        "Open DriverCalango to review and apply with backup.",
                    )
                    .to_owned(),
                    if services.settings.notify_critical_only {
                        NotifyUrgency::Critical
                    } else {
                        NotifyUrgency::Normal
                    },
                )
            };
            let locator: Arc<dyn ToolLocator> = Arc::new(SystemToolLocator::new());
            let runner = services.real_runner(&locator);
            let _ =
                send_desktop_notification(&*runner, &*locator, &title, &body, urgency, &ctx).await;
            return anyhow::Ok(Some(format!("{title} — {body}")));
        }
        anyhow::Ok(None)
    }
    .await;
    Msg::BackgroundWatchFinished(result.ok().flatten())
}

pub async fn plan_delete_backups(
    services: Services,
    backups: Vec<BackupId>,
    ctx: OpContext,
) -> Msg {
    let result = async {
        let engine = services.engine()?;
        let report = engine.probe(&ctx).await?.into_minimal_report();
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
        let plan = engine.plan_delete_backups(&report, &backups)?;
        let preview = engine.preview(&plan, &ctx).await?;
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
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
    match result {
        Ok(planned) => Msg::Planned(Ok(Box::new(planned))),
        Err(err) if is_cancelled(&err, &ctx) => Msg::Cancelled,
        Err(err) => Msg::Planned(Err(text(&err))),
    }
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
            let data_dir = services.data_dir()?;
            outcome.user = Some(
                engine
                    .apply_user(plan, &*runner, Some(&data_dir), &ctx)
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
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
        let plan = engine.plan_refresh_index(&report)?;
        let preview = engine.preview(&plan, &ctx).await?;
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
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
    match result {
        Ok(planned) => Msg::Planned(Ok(Box::new(planned))),
        Err(err) if is_cancelled(&err, &ctx) => Msg::Cancelled,
        Err(err) => Msg::Planned(Err(text(&err))),
    }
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
        let exe = match resolved_appimage_path() {
            Some(path) => path,
            None => std::env::current_exe().context(tr(
                lang,
                "executável atual não encontrado",
                "current executable not found",
            ))?,
        };
        let exe_text = exe.to_string_lossy();
        anyhow::ensure!(
            !exe_text.chars().any(|c| matches!(c, '\n' | '\r' | '\0')),
            "{}",
            tr(
                lang,
                "caminho do executável contém caracteres de controle inválidos",
                "executable path contains invalid control characters"
            )
        );
        let data_home = std::env::var_os("XDG_DATA_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|h| PathBuf::from(h).join(".local/share"))
            })
            .context(tr(
                lang,
                "variável HOME/XDG_DATA_HOME indisponível",
                "HOME/XDG_DATA_HOME environment variable unavailable",
            ))?;
        let apps_dir = data_home.join("applications");
        let icons_dir = data_home.join("icons/hicolor/scalable/apps");
        calango_core::fsutil::ensure_user_dir_nolink(&apps_dir)?;
        calango_core::fsutil::ensure_user_dir_nolink(&icons_dir)?;
        let icon_path = icons_dir.join("drivercalango.svg");
        calango_core::fsutil::write_atomic(
            &icon_path,
            include_bytes!("../../../packaging/linux/drivercalango.svg"),
        )?;
        let desktop_path = apps_dir.join("drivercalango.desktop");
        // Spec Freedesktop Desktop Entry: primeiro escapa caracteres reservados no Exec (dentro
        // de aspas: `"`, `` ` ``, `$`, `\`) e depois escapa `\` para o parser de string do .desktop.
        let mut exec_escaped = String::new();
        for ch in exe_text.chars() {
            match ch {
                '\\' => exec_escaped.push_str(r"\\\\"),
                '"' | '`' | '$' => {
                    exec_escaped.push_str(r"\\");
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

pub fn check_self_update(manual: bool, lang: ResolvedLang) -> Msg {
    let result =
        calango_updater::Updater::new(env!("CARGO_PKG_VERSION"), calango_updater::BinaryKind::Gui)
            .and_then(|u| {
                let release = u.check()?;
                Ok(release.map(|rel| {
                    let can_install = u
                        .can_install(&rel)
                        .map_err(|e| format_update_error(&e, lang));
                    AvailableRelease {
                        release: rel,
                        can_install,
                    }
                }))
            })
            .map_err(|e| format_update_error(&e, lang));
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
        let open_err = || {
            format!(
                "{} {}",
                tr(lang, "falha ao abrir pasta", "failed to open folder"),
                path.display()
            )
        };
        #[cfg(target_os = "windows")]
        {
            let explorer = PathBuf::from(SystemPaths::trusted_windows_dir(
                std::env::var("SystemRoot").ok(),
                r"C:\Windows",
            ))
            .join("explorer.exe");
            std::process::Command::new(explorer)
                .arg(&path)
                .spawn()
                .with_context(open_err)?;
        }
        #[cfg(target_os = "macos")]
        {
            std::process::Command::new("open")
                .arg(&path)
                .spawn()
                .with_context(open_err)?;
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            std::process::Command::new("xdg-open")
                .arg(&path)
                .spawn()
                .with_context(open_err)?;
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
    lang: ResolvedLang,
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
            .map_err(|e| format_update_error(&e, lang)),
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
    let lang = services.settings.language.resolve();
    let res = async {
        let locator: Arc<dyn ToolLocator> = Arc::new(SystemToolLocator::new());
        let runner = services.real_runner(&locator);
        let exe = std::env::current_exe().context(tr(
            lang,
            "executável atual não encontrado",
            "current executable not found",
        ))?;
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
        let list = engine.list_driver_store(&ctx).await?;
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
        anyhow::Ok(list)
    }
    .await;
    match res {
        Ok(list) => Msg::DriverStore(Ok(list)),
        Err(err) if is_cancelled(&err, &ctx) => Msg::Cancelled,
        Err(err) => Msg::DriverStore(Err(text(&err))),
    }
}

pub async fn plan_cleanup(services: Services, packages: Vec<OemInf>, ctx: OpContext) -> Msg {
    let result = async {
        let engine = services.engine()?;
        let report = engine.probe(&ctx).await?.into_minimal_report();
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
        let names: Vec<String> = packages.iter().map(ToString::to_string).collect();
        let plan = engine.plan_cleanup(&report, &packages)?;
        let preview = engine.preview(&plan, &ctx).await?;
        if ctx.cancel.is_cancelled() {
            return Err(calango_core::CoreError::Cancelled.into());
        }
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
    match result {
        Ok(planned) => Msg::Planned(Ok(Box::new(planned))),
        Err(err) if is_cancelled(&err, &ctx) => Msg::Cancelled,
        Err(err) => Msg::Planned(Err(text(&err))),
    }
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
        let bytes =
            calango_core::fsutil::read_limited(&chosen, 32 * 1024 * 1024).with_context(|| {
                format!(
                    "{} {}",
                    tr(lang, "falha ao ler", "failed to read"),
                    chosen.display()
                )
            })?;
        let previous: ScanReport = serde_json::from_slice(&bytes).with_context(|| {
            format!(
                "{} {}",
                tr(
                    lang,
                    "scan anterior inválido em",
                    "invalid previous scan at"
                ),
                chosen.display()
            )
        })?;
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
        let summary = export_kit(&store, &id, &target, report.as_ref()).with_context(|| {
            format!(
                "{} {id}",
                tr(lang, "falha ao exportar backup", "failed to export backup")
            )
        })?;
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

pub fn pick_kit_folder(lang: ResolvedLang) -> Msg {
    let title = tr(
        lang,
        "Selecione a pasta do Kit de Formatação (contendo manifest.json)",
        "Select the Formatting Kit folder (containing manifest.json)",
    );
    Msg::KitFolderPicked(pick_native_folder(title))
}

pub async fn verify_kit_dir_async(dir: PathBuf, ctx: OpContext) -> Msg {
    let res = tokio::task::spawn_blocking(move || verify_kit(&dir)).await;
    if ctx.cancel.is_cancelled() {
        return Msg::Cancelled;
    }
    match res {
        Ok(Ok(kit)) => Msg::KitVerified(Ok(Some(Box::new(kit)))),
        Ok(Err(err)) => Msg::KitVerified(Err(text(&err.into()))),
        Err(err) => Msg::TaskPanicked(format!("background worker panicked: {err}")),
    }
}

/// Prepara arquivos ou pastas arrastados para a janela (Drag & Drop de `.zip`/`.cab`/`.inf`),
/// com limites de quantidade/tamanho e recusa de links simbólicos.
pub fn stage_dropped_drivers(
    user_paths: Option<&UserPaths>,
    dropped: &[PathBuf],
    lang: ResolvedLang,
) -> std::result::Result<PathBuf, String> {
    const MAX_ARCHIVES: usize = 20;
    const MAX_ARCHIVE_BYTES: u64 = 1024 * 1024 * 1024;
    const MAX_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;

    if dropped.is_empty() {
        return Err(tr(lang, "nenhum arquivo recebido", "no files received").into());
    }
    if dropped.len() == 1 {
        let meta = std::fs::symlink_metadata(&dropped[0]).map_err(|e| {
            format!(
                "{} {}: {e}",
                tr(lang, "não foi possível inspecionar", "failed to inspect"),
                dropped[0].display()
            )
        })?;
        if calango_core::fsutil::is_link(&meta) {
            return Err(tr(
                lang,
                "links simbólicos e junções são recusados por segurança",
                "symbolic links and junctions are rejected for security",
            )
            .into());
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
                "{}: {}",
                tr(
                    lang,
                    "link simbólico recusado por segurança",
                    "symbolic link rejected for security"
                ),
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
                "{}: {}",
                tr(
                    lang,
                    "link simbólico recusado por segurança",
                    "symbolic link rejected for security"
                ),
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
                    "{} {}",
                    path.display(),
                    tr(
                        lang,
                        "excede o limite de 1 GiB por arquivo",
                        "exceeds the 1 GiB per-file limit"
                    )
                ));
            }
            total_bytes = total_bytes.saturating_add(meta.len());
            if total_bytes > MAX_TOTAL_BYTES {
                return Err(tr(
                    lang,
                    "conjunto de arquivos arrastados excede o limite de 2 GiB",
                    "dropped files exceed the 2 GiB total limit",
                )
                .into());
            }
            archives.push(path);
            if archives.len() > MAX_ARCHIVES {
                return Err(format!(
                    "{} ({MAX_ARCHIVES})",
                    tr(
                        lang,
                        "muitos arquivos arrastados de uma vez; máximo",
                        "too many dropped files at once; maximum"
                    )
                ));
            }
        }
    }
    if archives.is_empty() {
        return Err(tr(
            lang,
            "formato não suportado: arraste uma pasta ou arquivo .inf, .zip ou .cab oficial",
            "unsupported format: drop an official folder or .inf, .zip, or .cab file",
        )
        .into());
    }

    let base = user_paths
        .map(|p| p.cache.join("dropped-drivers"))
        .unwrap_or_else(|| std::env::temp_dir().join("drivercalango-dropped"));
    if let Some(parent) = base.parent() {
        calango_core::fsutil::ensure_user_dir_nolink(parent).map_err(|e| {
            format!(
                "{}: {e}",
                tr(
                    lang,
                    "falha ao preparar pasta de cache",
                    "failed to prepare cache folder"
                )
            )
        })?;
    }
    let _ = calango_core::fsutil::remove_tree(&base);
    calango_core::fsutil::create_dir_checked(&base, true).map_err(|e| {
        format!(
            "{}: {e}",
            tr(
                lang,
                "falha ao preparar pasta temporária",
                "failed to prepare temporary folder"
            )
        )
    })?;
    let mut copied_total = 0u64;
    let mut copied_count = 0usize;
    for (idx, src) in archives.into_iter().enumerate() {
        let Some(name) = src.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let dst = base.join(format!("{idx:02}-{name}"));
        let input = calango_core::fsutil::open_nofollow(src).map_err(|e| {
            format!(
                "{} {}: {e}",
                tr(lang, "não foi possível ler", "failed to read"),
                src.display()
            )
        })?;
        let mut bounded = input.take(MAX_ARCHIVE_BYTES + 1);
        let mut output = calango_core::fsutil::create_file_nofollow(&dst).map_err(|e| {
            format!(
                "{} {}: {e}",
                tr(lang, "não foi possível criar", "failed to create"),
                dst.display()
            )
        })?;
        let copied = std::io::copy(&mut bounded, &mut output).map_err(|e| {
            format!(
                "{} {}: {e}",
                tr(lang, "não foi possível copiar", "failed to copy"),
                src.display()
            )
        })?;
        if copied > MAX_ARCHIVE_BYTES {
            let _ = calango_core::fsutil::remove_tree(&base);
            return Err(format!(
                "{} {}",
                src.display(),
                tr(
                    lang,
                    "excede o limite de 1 GiB durante a cópia",
                    "exceeded the 1 GiB limit while copying"
                )
            ));
        }
        copied_total = copied_total.saturating_add(copied);
        if copied_total > MAX_TOTAL_BYTES {
            let _ = calango_core::fsutil::remove_tree(&base);
            return Err(tr(
                lang,
                "conjunto de arquivos arrastados excede o limite de 2 GiB",
                "dropped files exceed the 2 GiB total limit",
            )
            .into());
        }
        copied_count += 1;
    }
    if copied_count == 0 {
        let _ = calango_core::fsutil::remove_tree(&base);
        return Err(tr(
            lang,
            "nenhum arquivo com nome válido pôde ser preparado",
            "no archive with a valid filename could be staged",
        )
        .into());
    }
    Ok(base)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage_dropped_drivers_never_collides_on_duplicate_basenames() {
        let tmp = tempfile::tempdir().unwrap();
        let d1 = tmp.path().join("a");
        let d2 = tmp.path().join("b");
        std::fs::create_dir_all(&d1).unwrap();
        std::fs::create_dir_all(&d2).unwrap();
        let f1 = d1.join("driver.zip");
        let f2 = d2.join("driver.zip");
        std::fs::write(&f1, b"archive-one").unwrap();
        std::fs::write(&f2, b"archive-two").unwrap();
        let cache = tmp.path().join("cache");
        let user_paths = UserPaths {
            config: tmp.path().join("cfg"),
            data: tmp.path().join("data"),
            cache,
            logs: tmp.path().join("logs"),
            audit: tmp.path().join("audit"),
        };
        let staged = stage_dropped_drivers(Some(&user_paths), &[f1, f2], ResolvedLang::EnUs)
            .expect("should stage both duplicate-named archives");
        assert_eq!(
            std::fs::read(staged.join("00-driver.zip")).unwrap(),
            b"archive-one"
        );
        assert_eq!(
            std::fs::read(staged.join("01-driver.zip")).unwrap(),
            b"archive-two"
        );
    }
}
