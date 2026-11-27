//! Estado e desenho da janela. Nada aqui bloqueia: cada botão dispara uma tarefa em
//! background ([`crate::tasks`]) e o resultado chega pelo canal.

use std::collections::BTreeSet;
use std::sync::mpsc::{Receiver, Sender, channel};

use eframe::egui::{self, Color32, RichText, Ui};
use egui_extras::{Column, TableBuilder};
use tokio_util::sync::CancellationToken;

use calango_core::backup::{BackupId, BackupSummary, RestorePointStatus};
use calango_core::engine::{ActionPreview, PlanPreview, UpdateOutcome, UpdateSearch};
use calango_core::exec::command_line;
use calango_core::model::{
    DeviceClass, DeviceStatus, DriverOrigin, Platform, RebootRequirement, RiskLevel, ScanReport,
    SourceKind, UpdateCandidate,
};
use calango_core::paths::{SystemPaths, UserPaths};
use calango_core::plan::{
    ActionStatus, ExecutionReport, PlanOutcome, RecordOp, Step, StepKind, Verification,
};
use calango_core::platform::Availability;
use calango_core::progress::ProgressEvent;

use crate::settings::Settings;
use crate::tasks::{self, Msg, PlanKind, Planned, Services, Tasks};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Devices,
    Updates,
    Backups,
    Log,
    Settings,
}

impl Tab {
    const ALL: [(Self, &'static str); 6] = [
        (Self::Overview, "Visão geral"),
        (Self::Devices, "Dispositivos"),
        (Self::Updates, "Atualizações"),
        (Self::Backups, "Backups"),
        (Self::Log, "Registro"),
        (Self::Settings, "Configurações"),
    ];
}

pub struct App {
    tasks: Tasks,
    rx: Receiver<Msg>,
    user_paths: Option<UserPaths>,
    settings: Settings,
    tab: Tab,
    /// Operação em andamento (rótulo) e como cancelá-la.
    busy: Option<(String, CancellationToken)>,
    report: Option<ScanReport>,
    search: Option<UpdateSearch>,
    selected: BTreeSet<String>,
    updates_filter: String,
    planned: Option<Planned>,
    outcome: Option<UpdateOutcome>,
    backups: Vec<BackupSummary>,
    log: Vec<String>,
    notice: Option<(bool, String)>,
    release: Option<calango_updater::Release>,
}

fn source_name(kind: SourceKind) -> &'static str {
    match kind {
        SourceKind::WindowsUpdate => "Windows Update",
        SourceKind::LocalInfRepository => "pasta local",
        SourceKind::Fwupd => "fwupd/LVFS",
        SourceKind::DistroPackages => "pacotes da distro",
        SourceKind::UbuntuDrivers => "ubuntu-drivers",
        SourceKind::SystemPackages => "pacotes do sistema",
        SourceKind::Snap => "Snap",
        SourceKind::Flatpak => "Flatpak",
        SourceKind::Brew => "Homebrew",
        SourceKind::Winget => "winget",
        SourceKind::Chocolatey => "Chocolatey",
        SourceKind::VendorTools => "fabricante",
        _ => "outra",
    }
}

fn class_name(class: &DeviceClass) -> String {
    match class {
        DeviceClass::Display => "Vídeo".into(),
        DeviceClass::Network => "Rede".into(),
        DeviceClass::Wireless => "Wi-Fi".into(),
        DeviceClass::Bluetooth => "Bluetooth".into(),
        DeviceClass::Audio => "Áudio".into(),
        DeviceClass::Storage => "Armazenamento".into(),
        DeviceClass::UsbController => "USB".into(),
        DeviceClass::Input => "Entrada".into(),
        DeviceClass::Camera => "Câmera".into(),
        DeviceClass::Printer => "Impressora".into(),
        DeviceClass::Firmware => "Firmware".into(),
        DeviceClass::System => "Sistema".into(),
        DeviceClass::Other(other) => other.clone(),
        _ => "Outro".into(),
    }
}

fn status_text(status: &DeviceStatus) -> RichText {
    match status {
        DeviceStatus::Ok => RichText::new("ok"),
        DeviceStatus::NoDriver => RichText::new("SEM DRIVER").color(Color32::from_rgb(220, 120, 0)),
        DeviceStatus::Disabled => RichText::new("desativado"),
        DeviceStatus::Error { code } => {
            RichText::new(format!("erro {code}")).color(Color32::from_rgb(200, 40, 40))
        }
        DeviceStatus::Unknown => RichText::new("?"),
    }
}

fn outcome_text(outcome: &PlanOutcome) -> String {
    match outcome {
        PlanOutcome::Completed => "concluído".into(),
        PlanOutcome::PartiallyCompleted => "concluído em parte".into(),
        PlanOutcome::Aborted { reason } => format!("interrompido: {reason}"),
        PlanOutcome::Cancelled => "cancelado".into(),
        PlanOutcome::Rejected { reason } => format!("recusado: {reason}"),
    }
}

fn restore_point_text(status: &RestorePointStatus) -> String {
    match status {
        RestorePointStatus::NotApplicable => "-".into(),
        RestorePointStatus::Created { sequence_number } => format!("criado (nº {sequence_number})"),
        RestorePointStatus::SkippedFrequencyLimit => "não criado (limite de 24 h)".into(),
        RestorePointStatus::Disabled => "desativado".into(),
        RestorePointStatus::Failed { message } => format!("falhou: {message}"),
    }
}

fn size_text(bytes: u64) -> String {
    if bytes == 0 {
        return "-".into();
    }
    let mib = bytes as f64 / (1024.0 * 1024.0);
    if mib >= 1024.0 {
        format!("{:.1} GiB", mib / 1024.0)
    } else if mib >= 0.1 {
        format!("{mib:.1} MiB")
    } else {
        format!("{} KiB", bytes.div_ceil(1024))
    }
}

fn step_text(platform: Platform, step: &Step) -> String {
    match &step.kind {
        StepKind::Run(spec) => format!("$ {}", command_line(platform, spec)),
        StepKind::Verify(check) => format!(
            "✓ {}",
            match check {
                Verification::Sha256 { path, expected } =>
                    format!("SHA-256 de {path} = {expected}"),
                Verification::Authenticode { path, policy } =>
                    format!("assinatura ({policy}) de {path}"),
                Verification::DriverPackageSignature { inf, policy } => {
                    format!("assinatura ({policy}) do catálogo de {inf}")
                }
                Verification::BackupIntact { backup } => format!("SHA-256 do backup {backup}"),
            }
        ),
        StepKind::Record(op) => format!(
            "• {}",
            match op {
                RecordOp::CreateDir { path, .. } => format!("criar {path}"),
                RecordOp::EnsureNoLinks { path } => format!("recusar links dentro de {path}"),
                RecordOp::StateSnapshot { slot } => format!("registrar versões no backup {slot}"),
                RecordOp::StagePackage { inf, dest } =>
                    format!("copiar o pacote de {inf} para {dest}"),
                RecordOp::CommitBackup { slot } =>
                    format!("publicar o backup {slot} (SHA-256 de cada arquivo)"),
            }
        ),
    }
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> anyhow::Result<Self> {
        let (tx, rx): (Sender<Msg>, Receiver<Msg>) = channel();
        let tasks = Tasks::new(tx, cc.egui_ctx.clone())?;
        let user_paths = UserPaths::discover();
        let settings = Settings::load(user_paths.as_ref().map(|p| p.config.as_path()));
        let mut app = Self {
            tasks,
            rx,
            user_paths,
            settings,
            tab: Tab::Overview,
            busy: None,
            report: None,
            search: None,
            selected: BTreeSet::new(),
            updates_filter: String::new(),
            planned: None,
            outcome: None,
            backups: Vec::new(),
            log: Vec::new(),
            notice: None,
            release: None,
        };
        app.start("Lendo dispositivos e drivers…", tasks::scan);
        app.tasks.spawn_blocking(tasks::list_backups);
        if app.settings.check_self_update {
            app.tasks.spawn_blocking(tasks::check_self_update);
        }
        Ok(app)
    }

    fn services(&self) -> Services {
        Services {
            user_paths: self.user_paths.clone(),
            settings: self.settings.clone(),
        }
    }

    /// Inicia uma operação longa (uma por vez), com cancelamento.
    fn start<F, Fut>(&mut self, label: &str, task: F)
    where
        F: FnOnce(Services, calango_core::progress::OpContext) -> Fut,
        Fut: std::future::Future<Output = Msg> + Send + 'static,
    {
        if self.busy.is_some() {
            return;
        }
        let cancel = CancellationToken::new();
        let ctx = self.tasks.op_context(cancel.clone());
        self.log.push(format!("— {label}"));
        self.busy = Some((label.to_owned(), cancel));
        self.tasks.spawn(task(self.services(), ctx));
    }

    fn handle(&mut self, msg: Msg) {
        let finished = !matches!(
            msg,
            Msg::Progress(_)
                | Msg::Backups(_)
                | Msg::Verified(_)
                | Msg::SelfUpdate(_)
                | Msg::SelfUpdateInstalled(_)
        );
        if finished {
            self.busy = None;
        }
        match msg {
            Msg::Scanned(Ok(report)) => {
                let report = *report;
                self.log.push(format!(
                    "Scan: {} dispositivo(s), {} aviso(s)",
                    report.inventory.devices.len(),
                    report.warnings.len()
                ));
                self.report = Some(report);
            }
            Msg::Updates(Ok(found)) => {
                let (report, search) = *found;
                self.selected = search
                    .candidates
                    .iter()
                    .filter(|c| c.risk != RiskLevel::High)
                    .map(|c| c.id.clone())
                    .collect();
                self.log.push(format!(
                    "Atualizações: {} encontrada(s)",
                    search.candidates.len()
                ));
                self.report = Some(report);
                self.search = Some(search);
                self.tab = Tab::Updates;
            }
            Msg::Planned(Ok(planned)) => self.planned = Some(*planned),
            Msg::Progress(event) => match event {
                ProgressEvent::ScanPhase { name } => self.log.push(format!("· {name}")),
                ProgressEvent::ActionStarted {
                    action_id,
                    description,
                } => {
                    self.log
                        .push(format!("▶ {:>3}  {description}", action_id + 1));
                }
                ProgressEvent::Output { line, .. } => self.log.push(format!("      │ {line}")),
                ProgressEvent::ActionFinished { action_id, status } => {
                    self.log
                        .push(format!("  {:>3}  {}", action_id + 1, status_label(status)));
                }
                ProgressEvent::Warning { message } => self.log.push(format!("aviso: {message}")),
            },
            Msg::Applied(Ok(outcome)) => {
                for (title, report) in [
                    ("Sistema", &outcome.elevated),
                    ("Aplicativos", &outcome.user),
                ] {
                    if let Some(report) = report {
                        self.log
                            .push(format!("{title}: {}", outcome_text(&report.outcome)));
                    }
                }
                self.notice = Some((outcome.succeeded(), summary(&outcome)));
                self.outcome = Some(outcome);
                self.planned = None;
                self.tasks.spawn_blocking(tasks::list_backups);
                self.start("Atualizando o inventário…", tasks::scan);
            }
            Msg::Backups(Ok(list)) => self.backups = list,
            Msg::Verified(result) | Msg::SelfUpdateInstalled(result) => {
                self.notice = Some((result.is_ok(), result.unwrap_or_else(|e| e)));
            }
            Msg::SelfUpdate(Ok(release)) => self.release = release,
            Msg::SelfUpdate(Err(err)) => {
                tracing::info!(error = %err, "verificação de versão nova falhou")
            }
            Msg::Scanned(Err(err))
            | Msg::Updates(Err(err))
            | Msg::Planned(Err(err))
            | Msg::Applied(Err(err))
            | Msg::Backups(Err(err)) => {
                self.log.push(format!("erro: {err}"));
                self.notice = Some((false, err));
            }
        }
        // O registro não cresce sem limite.
        if self.log.len() > 5_000 {
            self.log.drain(..1_000);
        }
    }

    fn top_bar(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.heading("DriverCalango");
            ui.separator();
            if let Some(report) = &self.report {
                let system = &report.system;
                ui.label(format!(
                    "{} · {}{}",
                    system.os_name,
                    system.arch,
                    system
                        .kernel
                        .as_ref()
                        .map(|k| format!(" · kernel {k}"))
                        .unwrap_or_default()
                ));
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if let Some((label, cancel)) = &self.busy {
                    if ui.button("Cancelar").clicked() {
                        cancel.cancel();
                    }
                    ui.label(label.as_str());
                    ui.spinner();
                } else {
                    if ui.button("Buscar atualizações").clicked() {
                        self.start(
                            "Buscando atualizações nas fontes oficiais…",
                            tasks::find_updates,
                        );
                    }
                    if ui.button("Escanear").clicked() {
                        self.start("Lendo dispositivos e drivers…", tasks::scan);
                    }
                }
            });
        });
        if let Some(release) = self.release.clone() {
            ui.horizontal(|ui| {
                ui.colored_label(
                    Color32::from_rgb(30, 130, 200),
                    format!("DriverCalango {} disponível.", release.version),
                );
                if ui.button("Instalar").clicked() {
                    self.release = None;
                    self.log
                        .push("— Instalando a versão nova do DriverCalango…".into());
                    self.tasks
                        .spawn_blocking(move || tasks::install_self_update(release));
                }
                if ui.button("Depois").clicked() {
                    self.release = None;
                }
            });
        }
        if let Some((ok, text)) = self.notice.clone() {
            ui.horizontal(|ui| {
                let color = if ok {
                    Color32::from_rgb(40, 150, 70)
                } else {
                    Color32::from_rgb(200, 50, 50)
                };
                ui.colored_label(color, text);
                if ui.small_button("Fechar").clicked() {
                    self.notice = None;
                }
            });
        }
    }

    fn overview(&mut self, ui: &mut Ui) {
        let Some(report) = &self.report else {
            ui.label("Lendo o sistema…");
            return;
        };
        let devices = &report.inventory.devices;
        let without_driver = devices
            .iter()
            .filter(|d| d.status == DeviceStatus::NoDriver)
            .count();
        let errors = devices
            .iter()
            .filter(|d| matches!(d.status, DeviceStatus::Error { .. }))
            .count();
        egui::Grid::new("overview")
            .num_columns(2)
            .spacing([24.0, 6.0])
            .show(ui, |ui| {
                ui.label("Sistema");
                ui.label(format!(
                    "{} {}",
                    report.system.os_name, report.system.os_version
                ));
                ui.end_row();
                ui.label("Dispositivos");
                ui.label(devices.len().to_string());
                ui.end_row();
                ui.label("Sem driver");
                ui.label(without_driver.to_string());
                ui.end_row();
                ui.label("Com erro");
                ui.label(errors.to_string());
                ui.end_row();
                if !report.inventory.firmware.is_empty() {
                    ui.label("Firmware (fwupd)");
                    ui.label(report.inventory.firmware.len().to_string());
                    ui.end_row();
                }
                if let Some(sb) = report.capabilities.secure_boot {
                    ui.label("Secure Boot (UEFI)");
                    ui.label(if sb { "ativo" } else { "desativado" });
                    ui.end_row();
                }
                if !report.inventory.system_packages.is_empty()
                    || !report.inventory.applications.is_empty()
                {
                    ui.label("Aplicativos inventariados");
                    ui.label(format!(
                        "{} pacote(s) · {} Snap/Flatpak",
                        report.inventory.system_packages.len(),
                        report.inventory.applications.len()
                    ));
                    ui.end_row();
                }
                if let Some(search) = &self.search {
                    let (apps, drivers): (Vec<&UpdateCandidate>, Vec<&UpdateCandidate>) = search
                        .candidates
                        .iter()
                        .partition(|c| c.locator.kind().is_app_source());
                    ui.label("Atualizações de drivers/firmware");
                    ui.label(drivers.len().to_string());
                    ui.end_row();
                    ui.label("Atualizações de aplicativos");
                    ui.label(apps.len().to_string());
                    ui.end_row();
                }
                ui.label("Último backup");
                ui.label(self.backups.first().map_or_else(
                    || "nenhum".into(),
                    |b| b.created_at.strftime("%Y-%m-%d %H:%M UTC").to_string(),
                ));
                ui.end_row();
            });
        ui.add_space(12.0);
        let search_clicked = self.search.is_none()
            && self.busy.is_none()
            && ui.button("Buscar atualizações").clicked();
        if !report.warnings.is_empty() {
            ui.add_space(12.0);
            ui.label(RichText::new("Avisos do scan").strong());
            for warning in &report.warnings {
                ui.label(format!("• [{}] {}", warning.origin, warning.message));
            }
        }
        if search_clicked {
            self.start(
                "Buscando atualizações nas fontes oficiais…",
                tasks::find_updates,
            );
        }
    }

    fn devices(&self, ui: &mut Ui) {
        let Some(report) = &self.report else {
            ui.label("Faça um scan primeiro.");
            return;
        };
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .column(Column::auto())
            .column(Column::initial(280.0).clip(true))
            .column(Column::initial(160.0).clip(true))
            .column(Column::auto())
            .column(Column::auto())
            .column(Column::auto())
            .column(Column::remainder())
            .header(20.0, |mut header| {
                for title in [
                    "Classe",
                    "Dispositivo",
                    "Driver",
                    "Origem",
                    "Versão",
                    "Data",
                    "Status",
                ] {
                    header.col(|ui| {
                        ui.strong(title);
                    });
                }
            })
            .body(|mut body| {
                for device in &report.inventory.devices {
                    let driver = device.driver.as_ref();
                    body.row(20.0, |mut row| {
                        row.col(|ui| {
                            ui.label(class_name(&device.class));
                        });
                        row.col(|ui| {
                            ui.label(&device.name).on_hover_text(&device.id.0);
                        });
                        row.col(|ui| {
                            ui.label(driver.map(|d| d.name.as_str()).unwrap_or(""));
                        });
                        row.col(|ui| {
                            ui.label(driver.map_or("", |d| match d.origin {
                                DriverOrigin::WindowsInbox => "Windows",
                                DriverOrigin::WindowsOem => "terceiro",
                                DriverOrigin::KernelInTree => "kernel",
                                DriverOrigin::KernelBuiltin => "embutido",
                                DriverOrigin::KernelOutOfTree { dkms: true } => "DKMS",
                                DriverOrigin::KernelOutOfTree { dkms: false } => "fora da árvore",
                                DriverOrigin::Unknown => "",
                            }));
                        });
                        row.col(|ui| {
                            ui.label(driver.and_then(|d| d.version.clone()).unwrap_or_default());
                        });
                        row.col(|ui| {
                            ui.label(
                                driver
                                    .and_then(|d| d.date)
                                    .map(|d| d.to_string())
                                    .unwrap_or_default(),
                            );
                        });
                        row.col(|ui| {
                            ui.label(status_text(&device.status));
                        });
                    });
                }
            });
    }

    fn candidates_table(
        ui: &mut Ui,
        id: &str,
        candidates: &[&UpdateCandidate],
        selected: &mut BTreeSet<String>,
    ) {
        ui.push_id(id, |ui| {
            TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .max_scroll_height(320.0)
                .column(Column::auto())
                .column(Column::initial(300.0).clip(true))
                .column(Column::initial(140.0).clip(true))
                .column(Column::initial(220.0).clip(true))
                .column(Column::auto())
                .column(Column::remainder())
                .header(20.0, |mut header| {
                    for title in [
                        "",
                        "Atualização",
                        "Fonte",
                        "Atual -> nova",
                        "Risco",
                        "Reinício",
                    ] {
                        header.col(|ui| {
                            ui.strong(title);
                        });
                    }
                })
                .body(|mut body| {
                    for candidate in candidates {
                        body.row(20.0, |mut row| {
                            row.col(|ui| {
                                let mut checked = selected.contains(&candidate.id);
                                if ui.checkbox(&mut checked, "").changed() {
                                    if checked {
                                        selected.insert(candidate.id.clone());
                                    } else {
                                        selected.remove(&candidate.id);
                                    }
                                }
                            });
                            row.col(|ui| {
                                let response = ui.label(&candidate.title);
                                if let Some(description) = &candidate.description {
                                    response
                                        .on_hover_text(format!("{}\n{description}", candidate.id));
                                } else {
                                    response.on_hover_text(&candidate.id);
                                }
                            });
                            row.col(|ui| {
                                ui.label(source_name(candidate.locator.kind()));
                            });
                            row.col(|ui| {
                                ui.label(format!(
                                    "{} -> {}",
                                    candidate.current_version.as_deref().unwrap_or("?"),
                                    candidate.available_version.as_deref().unwrap_or("?")
                                ));
                            });
                            row.col(|ui| {
                                ui.label(match candidate.risk {
                                    RiskLevel::Low => RichText::new("baixo"),
                                    RiskLevel::Medium => RichText::new("médio"),
                                    RiskLevel::High => {
                                        RichText::new("ALTO").color(Color32::from_rgb(200, 50, 50))
                                    }
                                });
                            });
                            row.col(|ui| {
                                ui.label(match candidate.reboot {
                                    RebootRequirement::No => "não",
                                    RebootRequirement::Possible => "talvez",
                                    RebootRequirement::Required => "sim",
                                });
                            });
                        });
                    }
                });
        });
    }

    fn updates(&mut self, ui: &mut Ui) {
        let Some(search) = &self.search else {
            ui.label("Nenhuma busca ainda.");
            if ui.button("Buscar atualizações").clicked() {
                self.start(
                    "Buscando atualizações nas fontes oficiais…",
                    tasks::find_updates,
                );
            }
            return;
        };
        ui.collapsing(
            format!("Fontes consultadas ({})", search.sources.len()),
            |ui| {
                for source in &search.sources {
                    let state = match (&source.error, &source.availability) {
                        (Some(error), _) => format!("falhou: {error}"),
                        (None, Availability::Unavailable { reason }) => {
                            format!("indisponível: {reason}")
                        }
                        (None, Availability::Degraded { reason }) => {
                            format!("{} — limitado: {reason}", source.found)
                        }
                        (None, Availability::Ready) => format!("{} encontrada(s)", source.found),
                    };
                    ui.label(format!("{}: {state}", source_name(source.kind)));
                    for w in &source.warnings {
                        ui.label(
                            RichText::new(format!("   aviso: {}", w.message))
                                .color(Color32::from_rgb(200, 130, 0)),
                        );
                    }
                }
            },
        );
        let source_warnings: Vec<String> = search
            .sources
            .iter()
            .flat_map(|s| {
                s.warnings
                    .iter()
                    .map(move |w| format!("[{}] {}", source_name(s.kind), w.message))
            })
            .collect();
        if !source_warnings.is_empty() {
            for line in &source_warnings {
                ui.colored_label(Color32::from_rgb(200, 130, 0), format!("⚠ {line}"));
            }
        }
        if search.candidates.is_empty() {
            ui.label("Tudo em dia: nenhuma atualização disponível.");
            return;
        }
        let mut filter = std::mem::take(&mut self.updates_filter);
        ui.horizontal(|ui| {
            ui.label("Filtrar:");
            ui.text_edit_singleline(&mut filter);
            if !filter.is_empty() && ui.small_button("Limpar").clicked() {
                filter.clear();
            }
        });
        let needle = filter.trim().to_ascii_lowercase();
        let matches_filter = |c: &&UpdateCandidate| {
            needle.is_empty()
                || c.title.to_ascii_lowercase().contains(&needle)
                || c.id.to_ascii_lowercase().contains(&needle)
                || source_name(c.locator.kind())
                    .to_ascii_lowercase()
                    .contains(&needle)
        };
        let (apps, drivers): (Vec<&UpdateCandidate>, Vec<&UpdateCandidate>) = search
            .candidates
            .iter()
            .filter(matches_filter)
            .partition(|c| c.locator.kind().is_app_source());
        let mut selected = std::mem::take(&mut self.selected);
        egui::ScrollArea::vertical().show(ui, |ui| {
            if !drivers.is_empty() {
                ui.label(RichText::new(format!("Drivers e firmware ({})", drivers.len())).strong());
                Self::candidates_table(ui, "drivers", &drivers, &mut selected);
                if drivers.iter().any(|c| c.risk == RiskLevel::High) {
                    ui.label("Itens de risco ALTO (firmware de sistema) ficam desmarcados: marque só se souber o que está fazendo.");
                }
                ui.add_space(8.0);
            }
            if !apps.is_empty() {
                ui.label(RichText::new(format!("Aplicativos ({})", apps.len())).strong());
                Self::candidates_table(ui, "apps", &apps, &mut selected);
            }
            if drivers.is_empty() && apps.is_empty() {
                ui.label("Nenhuma atualização corresponde ao filtro.");
            }
        });
        let all_safe: Vec<String> = search
            .candidates
            .iter()
            .filter(|c| c.risk != RiskLevel::High)
            .map(|c| c.id.clone())
            .collect();
        let drivers_safe: Vec<String> = search
            .candidates
            .iter()
            .filter(|c| !c.locator.kind().is_app_source() && c.risk != RiskLevel::High)
            .map(|c| c.id.clone())
            .collect();
        let apps_safe: Vec<String> = search
            .candidates
            .iter()
            .filter(|c| c.locator.kind().is_app_source() && c.risk != RiskLevel::High)
            .map(|c| c.id.clone())
            .collect();
        let chosen: Vec<UpdateCandidate> = search
            .candidates
            .iter()
            .filter(|c| selected.contains(&c.id))
            .cloned()
            .collect();
        self.updates_filter = filter;
        self.selected = selected;
        ui.separator();
        ui.horizontal(|ui| {
            if ui.button("Marcar todos (seguros)").clicked() {
                self.selected = all_safe.into_iter().collect();
            }
            if ui.button("Só drivers").clicked() {
                self.selected = drivers_safe.into_iter().collect();
            }
            if ui.button("Só apps").clicked() {
                self.selected = apps_safe.into_iter().collect();
            }
            if ui.button("Desmarcar todos").clicked() {
                self.selected.clear();
            }
            let enabled = !chosen.is_empty() && self.busy.is_none();
            if ui
                .add_enabled(
                    enabled,
                    egui::Button::new(format!("Revisar e atualizar ({})…", chosen.len())),
                )
                .clicked()
                && let Some(report) = self.report.clone()
            {
                self.start(
                    "Montando o plano (backup + atualização)…",
                    move |services, ctx| tasks::plan_update(services, report, chosen, ctx),
                );
            }
        });
    }

    fn backups_tab(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    self.busy.is_none(),
                    egui::Button::new("Fazer backup agora…"),
                )
                .clicked()
            {
                self.start("Montando o plano de backup…", tasks::plan_backup);
            }
            if ui.button("Recarregar").clicked() {
                self.tasks.spawn_blocking(tasks::list_backups);
            }
            ui.label(format!("Pasta: {}", SystemPaths::native().backups));
        });
        ui.separator();
        if self.backups.is_empty() {
            ui.label("Nenhum backup ainda. Toda atualização faz um backup antes, automaticamente.");
            return;
        }
        let mut action: Option<(bool, BackupId)> = None;
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .column(Column::initial(250.0))
            .column(Column::initial(120.0))
            .column(Column::initial(300.0).clip(true))
            .column(Column::initial(70.0))
            .column(Column::initial(150.0).clip(true))
            .column(Column::remainder())
            .header(20.0, |mut header| {
                for title in [
                    "ID",
                    "Criado em (UTC)",
                    "Itens",
                    "Tamanho",
                    "Ponto de restauração",
                    "",
                ] {
                    header.col(|ui| {
                        ui.strong(title);
                    });
                }
            })
            .body(|mut body| {
                for backup in &self.backups {
                    body.row(22.0, |mut row| {
                        row.col(|ui| {
                            ui.monospace(backup.id.to_string());
                        });
                        row.col(|ui| {
                            ui.label(backup.created_at.strftime("%Y-%m-%d %H:%M").to_string());
                        });
                        row.col(|ui| {
                            ui.label(backup.items.join(", "));
                        });
                        row.col(|ui| {
                            ui.label(size_text(backup.total_bytes));
                        });
                        row.col(|ui| {
                            ui.label(restore_point_text(&backup.restore_point));
                        });
                        row.col(|ui| {
                            ui.horizontal(|ui| {
                                if ui.small_button("Verificar").clicked() {
                                    action = Some((false, backup.id.clone()));
                                }
                                if ui.small_button("Restaurar…").clicked() {
                                    action = Some((true, backup.id.clone()));
                                }
                            });
                        });
                    });
                }
            });
        match action {
            Some((false, id)) => self.tasks.spawn_blocking(move || tasks::verify_backup(id)),
            Some((true, id)) => self.start(
                "Conferindo o backup e montando o rollback…",
                move |services, ctx| tasks::plan_rollback(services, id, ctx),
            ),
            None => {}
        }
    }

    fn log_tab(&self, ui: &mut Ui) {
        egui::ScrollArea::vertical()
            .stick_to_bottom(true)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for line in &self.log {
                    ui.monospace(line);
                }
            });
    }

    fn settings_tab(&mut self, ui: &mut Ui) {
        let before = self.settings.clone();
        ui.checkbox(
            &mut self.settings.include_apps,
            "Mostrar e atualizar aplicativos (winget, Snap, Flatpak, pacotes do sistema)",
        );
        ui.checkbox(
            &mut self.settings.check_self_update,
            "Procurar versão nova do DriverCalango ao abrir",
        );
        if Platform::current() == Some(Platform::Windows) {
            ui.add_space(8.0);
            ui.label(RichText::new("Windows").strong());
            ui.horizontal(|ui| {
                ui.label("Pasta de drivers baixados do fabricante (.inf):");
                ui.text_edit_singleline(&mut self.settings.inf_dir);
            });
            ui.label("Só pacotes com assinatura WHQL/atestação da Microsoft são instalados; o DriverCalango copia o pacote para uma pasta protegida e verifica a cópia.");
            ui.checkbox(&mut self.settings.vendor_tools, "Oferecer a ferramenta oficial de drivers do fabricante da GPU (NVIDIA/Intel, via winget)");
            ui.checkbox(
                &mut self.settings.windows_update_direct,
                "Consultar o Windows Update da Microsoft mesmo com WSUS/política da empresa",
            );
            ui.checkbox(
                &mut self.settings.allow_without_restore_point,
                "Seguir sem ponto de restauração novo (o Windows cria no máximo 1 a cada 24 h)",
            );
            ui.checkbox(
                &mut self.settings.winget_include_unknown,
                "Incluir aplicativos cuja versão instalada o winget não identifica (--include-unknown)",
            );
        }
        if self.settings != before {
            self.settings
                .save(self.user_paths.as_ref().map(|p| p.config.as_path()));
        }
        ui.add_space(12.0);
        ui.label(RichText::new("Pastas").strong());
        if let Some(paths) = &self.user_paths {
            ui.label(format!("Logs: {}", paths.logs.display()));
            ui.label(format!("Auditoria: {}", paths.audit.display()));
            ui.label(format!("Dados: {}", paths.data.display()));
        }
        let system = SystemPaths::native();
        ui.label(format!(
            "Backups (só administrador/root escreve): {}",
            system.backups
        ));
        ui.label(format!("Auditoria do worker elevado: {}", system.audit));
        ui.add_space(12.0);
        ui.label(format!(
            "DriverCalango {} · MIT OR Apache-2.0",
            env!("CARGO_PKG_VERSION")
        ));
    }

    /// Janela de revisão: exatamente o que será executado, antes de pedir a elevação.
    fn review(&mut self, ctx: &egui::Context) {
        let Some(planned) = &self.planned else {
            return;
        };
        let mut decision: Option<bool> = None;
        let title = match &planned.kind {
            PlanKind::Update => "Revisar a atualização".to_owned(),
            PlanKind::Backup => "Revisar o backup".to_owned(),
            PlanKind::Rollback(id) => format!("Revisar a restauração do backup {id}"),
        };
        let response = egui::Modal::new(egui::Id::unique("drivercalango-review")).show(ctx, |ui| {
            ui.set_width(ctx.content_rect().width().min(900.0) - 80.0);
            ui.heading(title);
            ui.label("Nada foi alterado ainda. Isto é exatamente o que será executado:");
            egui::ScrollArea::vertical().max_height(ctx.content_rect().height() * 0.6).show(ui, |ui| {
                if let Some(elevated) = &planned.preview.elevated {
                    plan_section(ui, elevated);
                    if elevated.plan.actions.iter().any(|a| {
                        matches!(
                            a.action,
                            calango_core::plan::PrivilegedAction::Linux(
                                calango_core::plan::LinuxAction::FwupdUpdate { .. }
                            )
                        )
                    }) {
                        ui.colored_label(
                            Color32::from_rgb(200, 130, 0),
                            "Aviso (firmware): não há cópia do firmware; voltar à versão anterior depende de o LVFS ainda publicá-la e de o dispositivo aceitar downgrade.",
                        );
                    }
                    if elevated.plan.actions.iter().any(|a| {
                        matches!(
                            a.action,
                            calango_core::plan::PrivilegedAction::Windows(
                                calango_core::plan::WindowsAction::RestoreDriver { .. }
                            )
                        )
                    }) {
                        ui.colored_label(
                            Color32::from_rgb(200, 130, 0),
                            "Aviso (rollback): após restaurar, o Windows Update pode voltar a oferecer o driver novo.",
                        );
                    }
                }
                if let Some(user) = &planned.preview.user {
                    ui.add_space(8.0);
                    ui.label(RichText::new("Aplicativos, sem elevação (as versões atuais são registradas antes)").strong());
                    let platform = Platform::current().unwrap_or(Platform::Linux);
                    for action in &user.actions {
                        action_section(ui, platform, action);
                    }
                }
            });
            ui.separator();
            if planned.preview.elevated.as_ref().is_some_and(|p| p.elevation_required) {
                ui.label(match (planned.report.system.elevated, Platform::current()) {
                    (true, _) => "Rodando como administrador: nenhuma senha será pedida.",
                    (false, Some(Platform::Windows)) => {
                        "O Windows vai pedir permissão de administrador (UAC) uma única vez."
                    }
                    (false, _) => "O sistema vai pedir sua senha (polkit) uma única vez.",
                });
            }
            ui.horizontal(|ui| {
                if ui.button(RichText::new("Aplicar").strong()).clicked() {
                    decision = Some(true);
                }
                if ui.button("Cancelar").clicked() {
                    decision = Some(false);
                }
            });
        });
        if response.should_close() && decision.is_none() {
            decision = Some(false);
        }
        match decision {
            Some(true) => {
                if let Some(planned) = self.planned.take() {
                    self.tab = Tab::Log;
                    self.start("Aplicando (backup primeiro)…", move |services, ctx| {
                        tasks::apply(services, planned, ctx)
                    });
                }
            }
            Some(false) => self.planned = None,
            None => {}
        }
    }
}

fn status_label(status: ActionStatus) -> &'static str {
    match status {
        ActionStatus::Succeeded => "ok",
        ActionStatus::SucceededRebootRequired => "ok (reinício pendente)",
        ActionStatus::SucceededWithWarning => "ok, com aviso",
        ActionStatus::Failed => "FALHOU",
        ActionStatus::NotRun => "não executada",
    }
}

fn summary(outcome: &UpdateOutcome) -> String {
    let part = |title: &str, report: &ExecutionReport| {
        let failed = report
            .actions
            .iter()
            .filter(|a| a.status == ActionStatus::Failed)
            .count();
        let mut text = format!("{title}: {}", outcome_text(&report.outcome));
        if failed > 0 {
            text.push_str(&format!(" ({failed} falha(s); veja o Registro)"));
        }
        if let Some(backup) = &report.backup {
            text.push_str(&format!(" · backup {backup}"));
        }
        text
    };
    let mut parts: Vec<String> = Vec::new();
    if let Some(report) = &outcome.elevated {
        parts.push(part("Sistema", report));
    }
    if let Some(report) = &outcome.user {
        parts.push(part("Aplicativos", report));
    }
    if outcome.reboot_required() {
        parts.push("reinicie o computador para concluir".into());
    }
    parts.join(" — ")
}

fn action_section(ui: &mut Ui, platform: Platform, action: &ActionPreview) {
    ui.label(format!(
        "{:>2}. [{}] {}",
        action.id + 1,
        action.phase,
        action.summary
    ));
    if let Some(trust) = action.trust {
        ui.label(RichText::new(format!("      - {trust}")).weak());
    }
    for step in &action.steps {
        ui.monospace(format!("     {}", step_text(platform, step)));
    }
    if let Some(simulation) = &action.simulation {
        ui.label(RichText::new(format!("     {}:", simulation.title)).weak());
        for line in &simulation.lines {
            ui.monospace(format!("       {line}"));
        }
    }
}

fn plan_section(ui: &mut Ui, preview: &PlanPreview) {
    let platform = preview.plan.platform;
    ui.collapsing(
        "Preparação da pasta protegida (sempre, antes do plano)",
        |ui| {
            for step in &preview.bootstrap {
                ui.monospace(step_text(platform, step));
            }
        },
    );
    for action in &preview.actions {
        action_section(ui, platform, action);
    }
    ui.label(
        RichText::new(format!(
            "Plano {} · válido até {}",
            preview.plan.id,
            preview.plan.expires_at.strftime("%H:%M:%S UTC")
        ))
        .weak(),
    );
}

impl eframe::App for App {
    fn logic(&mut self, _ctx: &egui::Context, _frame: &mut eframe::Frame) {
        while let Ok(msg) = self.rx.try_recv() {
            self.handle(msg);
        }
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        egui::Panel::top("top").show(ui, |ui| self.top_bar(ui));
        egui::Panel::left("tabs").resizable(false).show(ui, |ui| {
            ui.add_space(6.0);
            for (tab, label) in Tab::ALL {
                if ui.selectable_label(self.tab == tab, label).clicked() {
                    self.tab = tab;
                }
            }
        });
        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::Overview => self.overview(ui),
            Tab::Devices => self.devices(ui),
            Tab::Updates => self.updates(ui),
            Tab::Backups => self.backups_tab(ui),
            Tab::Log => self.log_tab(ui),
            Tab::Settings => self.settings_tab(ui),
        });
        self.review(&ctx);
        if self.busy.is_some() {
            // Mantém o spinner animado enquanto algo roda em background.
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
    }
}
