//! Operações em background. Cada uma roda no runtime tokio e devolve uma [`Msg`] pelo canal;
//! a interface nunca espera por elas (não congela) — só redesenha quando chega mensagem.

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::Sender;

use anyhow::{Context as _, Result};
use tokio_util::sync::CancellationToken;

use calango_core::audit::{AuditSink, JsonlAuditSink};
use calango_core::backup::{BackupId, BackupStore, BackupSummary, FsBackupStore};
use calango_core::engine::{
    Engine, EngineConfig, UpdateOutcome, UpdatePlan, UpdatePreview, UpdateSearch,
};
use calango_core::exec::{
    AuditingRunner, CommandRunner, DryRunRunner, Elevator, ElevatorOptions, ProcessRunner,
    SystemToolLocator, ToolLocator, native_elevator,
};
use calango_core::model::{DriverOrigin, ScanReport, UpdateCandidate, UpdateTarget};
use calango_core::paths::{SystemPaths, UserPaths};
use calango_core::plan::PlanOutcome;
use calango_core::platform::windows::WindowsUpdateOptions;
use calango_core::platform::{BackendEnv, ScanOptions, SourceOptions, native_backend};
use calango_core::progress::{OpContext, ProgressEvent, ProgressSink};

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
}

#[derive(Debug)]
pub enum Msg {
    Scanned(Result<Box<ScanReport>, String>),
    Updates(Result<Box<(ScanReport, UpdateSearch)>, String>),
    Planned(Result<Box<Planned>, String>),
    Progress(ProgressEvent),
    Applied(Result<UpdateOutcome, String>),
    Backups(Result<Vec<BackupSummary>, String>),
    Verified(Result<String, String>),
    SelfUpdate(Result<Option<calango_updater::Release>, String>),
    SelfUpdateProgress(u64, u64),
    SelfUpdateInstalled(Result<String, String>),
    Info(Result<String, String>),
    FolderPicked(Option<String>),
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
    runtime: tokio::runtime::Runtime,
    tx: Sender<Msg>,
    egui: eframe::egui::Context,
}

impl Tasks {
    pub fn new(tx: Sender<Msg>, egui: eframe::egui::Context) -> Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .context("runtime de background")?;
        Ok(Self { runtime, tx, egui })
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
        let (tx, egui) = (self.tx.clone(), self.egui.clone());
        self.runtime.spawn(async move {
            let msg = task.await;
            let _ = tx.send(msg);
            egui.request_repaint();
        });
    }

    /// Tarefa bloqueante com acesso ao canal de mensagens (para progresso incremental).
    pub fn spawn_blocking_with_tx<F>(&self, task: F)
    where
        F: FnOnce(Sender<Msg>, eframe::egui::Context) -> Msg + Send + 'static,
    {
        let (tx, egui) = (self.tx.clone(), self.egui.clone());
        self.runtime.spawn_blocking(move || {
            let msg = task(tx.clone(), egui.clone());
            let _ = tx.send(msg);
            egui.request_repaint();
        });
    }

    /// Tarefa bloqueante (rede, disco) fora das threads do runtime.
    pub fn spawn_blocking<F>(&self, task: F)
    where
        F: FnOnce() -> Msg + Send + 'static,
    {
        let (tx, egui) = (self.tx.clone(), self.egui.clone());
        self.runtime.spawn_blocking(move || {
            let _ = tx.send(task());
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
        let locator: Arc<dyn ToolLocator> = Arc::new(SystemToolLocator::new());
        let runner: Arc<dyn CommandRunner> =
            Arc::new(DryRunRunner::new(self.real_runner(&locator)));
        let settings = &self.settings;
        let backend = native_backend(BackendEnv {
            runner,
            locator,
            system_paths: SystemPaths::native(),
            windows_update: WindowsUpdateOptions {
                query_microsoft_directly: settings.windows_update_direct,
            },
            sources: SourceOptions {
                local_inf_dir: (!settings.inf_dir.trim().is_empty())
                    .then(|| PathBuf::from(settings.inf_dir.trim())),
                vendor_tools: settings.vendor_tools,
                winget_include_unknown: settings.winget_include_unknown,
            },
        })?;
        let engine = Engine::new(
            backend,
            EngineConfig {
                allow_without_restore_point: settings.allow_without_restore_point,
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
            let _ = std::fs::create_dir_all(&paths.data).and_then(|()| {
                std::fs::write(
                    paths.data.join("last-scan.json"),
                    serde_json::to_vec_pretty(report).unwrap_or_default(),
                )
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
    Msg::Scanned(result.map(Box::new).map_err(|e| text(&e)))
}

pub async fn find_updates(services: Services, ctx: OpContext) -> Msg {
    let result = async {
        let engine = services.engine()?;
        let report = engine.scan(&ScanOptions::default(), &ctx).await?;
        services.save_report(&report);
        let mut search = engine.find_updates(&report, &[], &ctx).await;
        if !services.settings.include_apps {
            search
                .candidates
                .retain(|c| !c.locator.kind().is_app_source());
            search.sources.retain(|s| !s.kind.is_app_source());
        }
        anyhow::Ok((report, search))
    }
    .await;
    Msg::Updates(result.map(Box::new).map_err(|e| text(&e)))
}

pub async fn plan_update(
    services: Services,
    report: ScanReport,
    selected: Vec<UpdateCandidate>,
    ctx: OpContext,
) -> Msg {
    let result = async {
        let engine = services.engine()?;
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
    Msg::Applied(result.map_err(|e| text(&e)))
}

pub fn list_backups() -> Msg {
    let store = FsBackupStore::new(&SystemPaths::native().backups);
    Msg::Backups(store.list().map_err(|e| e.to_string()))
}

pub fn verify_backup(id: BackupId) -> Msg {
    let store = FsBackupStore::new(&SystemPaths::native().backups);
    Msg::Verified(
        store
            .verify(&id)
            .map(|v| {
                format!(
                    "Backup {id}: íntegro ({} arquivo(s) conferidos por SHA-256).",
                    v.get().file_count()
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

pub fn export_markdown_report(
    user_paths: Option<UserPaths>,
    report: ScanReport,
    search: Option<UpdateSearch>,
) -> Msg {
    let res: Result<String> = (|| {
        let base = user_paths
            .map(|p| p.data.join("reports"))
            .unwrap_or_else(|| std::env::temp_dir().join("drivercalango-reports"));
        std::fs::create_dir_all(&base).context("não foi possível criar pasta de relatórios")?;
        let ts = report.finished_at.strftime("%Y%m%d-%H%M%SZ");
        let path = base.join(format!("relatorio-{ts}.md"));
        let mut md = String::new();
        use std::fmt::Write as _;
        let _ = writeln!(md, "# Relatório DriverCalango");
        let _ = writeln!(md);
        let _ = writeln!(
            md,
            "- **Sistema:** {} {} ({})",
            report.system.os_name, report.system.os_version, report.system.arch
        );
        if let Some(k) = &report.system.kernel {
            let _ = writeln!(md, "- **Kernel:** {k}");
        }
        if let Some(sb) = report.capabilities.secure_boot {
            let _ = writeln!(
                md,
                "- **Secure Boot (UEFI):** {}",
                if sb { "ativo" } else { "desativado" }
            );
        }
        let _ = writeln!(
            md,
            "- **Dispositivos:** {} · **Firmware:** {} · **Apps inventariados:** {}",
            report.inventory.devices.len(),
            report.inventory.firmware.len(),
            report.inventory.system_packages.len() + report.inventory.applications.len()
        );
        let _ = writeln!(md);
        let _ = writeln!(md, "## Dispositivos");
        let _ = writeln!(md, "| Classe | Dispositivo | Driver | Versão | Status |");
        let _ = writeln!(md, "|---|---|---|---|---|");
        for dev in &report.inventory.devices {
            let drv = dev.driver.as_ref();
            let _ = writeln!(
                md,
                "| {:?} | {} | {} | {} | {:?} |",
                dev.class,
                dev.name.replace('|', "/"),
                drv.map(|d| d.name.as_str()).unwrap_or("-"),
                drv.and_then(|d| d.version.as_deref()).unwrap_or("-"),
                dev.status
            );
        }
        if let Some(search) = search {
            let _ = writeln!(md);
            let _ = writeln!(md, "## Atualizações ({})", search.candidates.len());
            if !search.candidates.is_empty() {
                let _ = writeln!(md, "| ID | Título | Atual → Nova | Risco |");
                let _ = writeln!(md, "|---|---|---|---|");
                for c in &search.candidates {
                    let _ = writeln!(
                        md,
                        "| `{}` | {} | {} → {} | {:?} |",
                        c.id,
                        c.title.replace('|', "/"),
                        c.current_version.as_deref().unwrap_or("?"),
                        c.available_version.as_deref().unwrap_or("?"),
                        c.risk
                    );
                }
            }
        }
        std::fs::write(&path, md).context("falha ao gravar relatório")?;
        Ok(format!("Relatório salvo em: {}", path.display()))
    })();
    Msg::Info(res.map_err(|e| text(&e)))
}

pub fn install_linux_desktop_shortcut() -> Msg {
    let res: Result<String> = (|| {
        let exe = std::env::current_exe().context("executável atual não encontrado")?;
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .context("variável HOME indisponível")?;
        let apps_dir = home.join(".local/share/applications");
        let icons_dir = home.join(".local/share/icons/hicolor/scalable/apps");
        std::fs::create_dir_all(&apps_dir)?;
        std::fs::create_dir_all(&icons_dir)?;
        let icon_path = icons_dir.join("drivercalango.svg");
        std::fs::write(
            &icon_path,
            include_str!("../../../packaging/linux/drivercalango.svg"),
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
GenericName=Atualizador de drivers e apps\n\
Comment=Detecta, faz backup e atualiza drivers, firmware e aplicativos por canais oficiais\n\
Exec=\"{exec_escaped}\"\n\
Icon=drivercalango\n\
Terminal=false\n\
Categories=System;Settings;HardwareSettings;\n\
Keywords=driver;firmware;fwupd;update;atualização;\n\
StartupWMClass=drivercalango\n"
        );
        std::fs::write(&desktop_path, desktop)?;
        Ok(format!(
            "Atalho instalado no menu do sistema: {}",
            desktop_path.display()
        ))
    })();
    Msg::Info(res.map_err(|e| text(&e)))
}

#[cfg(windows)]
pub fn pick_folder_windows() -> Msg {
    use std::process::Command;
    let ps = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let script = "Add-Type -AssemblyName System.Windows.Forms; \
        $d = New-Object System.Windows.Forms.FolderBrowserDialog; \
        $d.Description = 'Selecione a pasta com drivers (.inf, .zip ou .cab)'; \
        if ($d.ShowDialog() -eq 'OK') { [Console]::Write($d.SelectedPath) }";
    let picked = Command::new(ps)
        .args(["-NoLogo", "-NoProfile", "-STA", "-Command", script])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty());
    Msg::FolderPicked(picked)
}

#[cfg(not(windows))]
pub fn pick_folder_windows() -> Msg {
    Msg::FolderPicked(None)
}

pub fn check_self_update() -> Msg {
    Msg::SelfUpdate(
        calango_updater::Updater::new(env!("CARGO_PKG_VERSION"))
            .and_then(|u| u.check())
            .map_err(|e| e.to_string()),
    )
}

pub fn install_self_update(
    release: calango_updater::Release,
    tx: Sender<Msg>,
    egui: eframe::egui::Context,
) -> Msg {
    Msg::SelfUpdateInstalled(
        calango_updater::Updater::new(env!("CARGO_PKG_VERSION"))
            .and_then(|u| {
                u.install(&release, &|done, total| {
                    let _ = tx.send(Msg::SelfUpdateProgress(done, total));
                    egui.request_repaint();
                })
            })
            .map(|installed| installed.message())
            .map_err(|e| e.to_string()),
    )
}
