//! Estado e desenho da janela. Nada aqui bloqueia: cada botão dispara uma tarefa em
//! background ([`crate::tasks`]) e o resultado chega pelo canal.

use std::collections::BTreeSet;
use std::sync::mpsc::{Receiver, Sender, channel};

use eframe::egui::{self, Color32, CornerRadius, Frame, Margin, Pos2, Rect, RichText, Stroke, Ui};
use egui_extras::{Column, TableBuilder};
use tokio_util::sync::CancellationToken;

use calango_core::backup::{BackupId, BackupSummary, RestorePointStatus};
use calango_core::driver_lookup::{self, DriverLookup};
use calango_core::engine::{ActionPreview, PlanPreview, UpdateOutcome, UpdateSearch};
use calango_core::exec::command_line;
use calango_core::model::{
    DeviceClass, DeviceStatus, DriverOrigin, Platform, RebootRequirement, RiskLevel, ScanReport,
    SourceKind, UpdateCandidate,
};
use calango_core::paths::{SystemPaths, UserPaths};
use calango_core::plan::{
    ActionStatus, ExecutionReport, Phase, PlanOutcome, RecordOp, Step, StepKind, Verification,
};
use calango_core::platform::Availability;
use calango_core::progress::ProgressEvent;

use crate::settings::Settings;
use crate::tasks::{self, Msg, PlanKind, Planned, Services, Tasks};
use crate::theme::{self, ThemeMode};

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
    devices_filter: String,
    devices_only_problems: bool,
    lookup_modal: Option<DriverLookup>,
    lookup_copied: bool,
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
        SourceKind::Scoop => "Scoop",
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

fn status_badge(ui: &mut Ui, status: &DeviceStatus, vice: bool) {
    let (label, color) = match status {
        DeviceStatus::Ok => ("OK", theme::PALM_MINT),
        DeviceStatus::NoDriver => ("SEM DRIVER", theme::SUNSET_GOLD),
        DeviceStatus::Disabled => ("desativado", theme::TEXT_DIM),
        DeviceStatus::Error { code } => {
            let text = format!("ERRO {code}");
            theme::pill(
                ui,
                &text,
                theme::HEAT_RED,
                theme::HEAT_RED.gamma_multiply(0.18),
                theme::HEAT_RED.gamma_multiply(0.75),
            );
            return;
        }
        DeviceStatus::Unknown => ("?", theme::TEXT_MUTED),
    };
    if vice {
        theme::pill(
            ui,
            label,
            color,
            color.gamma_multiply(0.16),
            color.gamma_multiply(0.65),
        );
    } else {
        ui.label(RichText::new(label).color(color));
    }
}

fn risk_badge(ui: &mut Ui, risk: RiskLevel, vice: bool) {
    let (label, color) = match risk {
        RiskLevel::Low => ("baixo", theme::PALM_MINT),
        RiskLevel::Medium => ("médio", theme::SUNSET_GOLD),
        RiskLevel::High => ("ALTO", theme::HEAT_RED),
    };
    if vice {
        theme::pill(
            ui,
            label,
            color,
            color.gamma_multiply(0.16),
            color.gamma_multiply(0.65),
        );
    } else {
        ui.label(RichText::new(label).color(color));
    }
}

fn reboot_badge(ui: &mut Ui, reboot: RebootRequirement, vice: bool) {
    match reboot {
        RebootRequirement::No => {
            ui.label(RichText::new("não").color(if vice {
                theme::TEXT_DIM
            } else {
                Color32::GRAY
            }));
        }
        RebootRequirement::Possible => {
            if vice {
                theme::pill(
                    ui,
                    "talvez",
                    theme::SUNSET_GOLD,
                    theme::SUNSET_GOLD.gamma_multiply(0.15),
                    theme::SUNSET_GOLD.gamma_multiply(0.55),
                );
            } else {
                ui.label("talvez");
            }
        }
        RebootRequirement::Required => {
            if vice {
                theme::pill(
                    ui,
                    "sim",
                    theme::SUNSET_CORAL,
                    theme::SUNSET_CORAL.gamma_multiply(0.18),
                    theme::SUNSET_CORAL.gamma_multiply(0.75),
                );
            } else {
                ui.label(RichText::new("sim").color(theme::SUNSET_CORAL));
            }
        }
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
                RecordOp::CommitBackup { slot } => {
                    format!("publicar o backup {slot} (SHA-256 de cada arquivo)")
                }
                RecordOp::DeleteBackup { backup } => {
                    format!("apagar permanentemente o backup {backup}")
                }
                RecordOp::SetRetention { keep_last, .. } => {
                    format!("aplicar retenção (manter últimos {keep_last} backup(s))")
                }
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
        theme::apply(&cc.egui_ctx, settings.theme);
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
            devices_filter: String::new(),
            devices_only_problems: false,
            lookup_modal: None,
            lookup_copied: false,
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

    const fn is_vice(&self) -> bool {
        matches!(self.settings.theme, ThemeMode::ViceSunset)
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
        let vice = self.is_vice();
        ui.horizontal(|ui| {
            theme::brand_logo(ui, vice);
            ui.add_space(12.0);
            if let Some(report) = &self.report {
                let system = &report.system;
                let os_label = format!("{} · {}", system.os_name, system.arch);
                if vice {
                    theme::pill(
                        ui,
                        &os_label,
                        theme::TEXT_MUTED,
                        theme::BG_CARD,
                        theme::BORDER_SUBTLE,
                    );
                    if let Some(kernel) = &system.kernel {
                        theme::pill(
                            ui,
                            &format!("kernel {kernel}"),
                            theme::VICE_CYAN,
                            theme::VICE_CYAN.gamma_multiply(0.10),
                            theme::VICE_CYAN.gamma_multiply(0.40),
                        );
                    }
                } else {
                    ui.label(os_label);
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if let Some((label, cancel)) = &self.busy {
                    if ui.button("Cancelar").clicked() {
                        cancel.cancel();
                    }
                    ui.label(RichText::new(label.as_str()).color(if vice {
                        theme::SUNSET_GOLD
                    } else {
                        Color32::LIGHT_GRAY
                    }));
                    ui.spinner();
                } else {
                    if theme::gradient_button(ui, "Buscar atualizações", true, vice).clicked() {
                        self.start(
                            "Buscando atualizações nas fontes oficiais…",
                            tasks::find_updates,
                        );
                    }
                    if theme::cyan_button(ui, "Escanear", vice).clicked() {
                        self.start("Lendo dispositivos e drivers…", tasks::scan);
                    }
                }
            });
        });

        if let Some(release) = self.release.clone() {
            ui.add_space(6.0);
            Frame::new()
                .fill(theme::VICE_CYAN.gamma_multiply(0.12))
                .stroke(Stroke::new(1.0, theme::VICE_CYAN.gamma_multiply(0.55)))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(12, 6))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "✦ DriverCalango {} disponível!",
                                release.version
                            ))
                            .strong()
                            .color(theme::VICE_CYAN),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Depois").clicked() {
                                self.release = None;
                            }
                            if theme::gradient_button(ui, "Instalar atualização", true, vice)
                                .clicked()
                            {
                                self.release = None;
                                self.log
                                    .push("— Instalando a versão nova do DriverCalango…".into());
                                self.tasks
                                    .spawn_blocking(move || tasks::install_self_update(release));
                            }
                        });
                    });
                });
        }

        if let Some((ok, text)) = self.notice.clone() {
            ui.add_space(6.0);
            let accent = if ok {
                theme::PALM_MINT
            } else {
                theme::HEAT_RED
            };
            Frame::new()
                .fill(accent.gamma_multiply(0.13))
                .stroke(Stroke::new(1.0, accent.gamma_multiply(0.65)))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(12, 6))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(text).strong().color(accent));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Fechar").clicked() {
                                self.notice = None;
                            }
                        });
                    });
                });
        }
    }

    fn overview(&mut self, ui: &mut Ui) {
        let vice = self.is_vice();
        let Some(report) = &self.report else {
            theme::card_frame(vice).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new("Lendo hardware, drivers e aplicativos…").strong());
                });
            });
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
        let problems = without_driver + errors;

        let headline = format!("{} {}", report.system.os_name, report.system.os_version);
        let subtitle = match &report.system.kernel {
            Some(k) => format!(
                "Arquitetura {} · kernel {} · canais oficiais com backup obrigatório",
                report.system.arch, k
            ),
            None => format!(
                "Arquitetura {} · canais oficiais com backup obrigatório",
                report.system.arch
            ),
        };
        let sb_badge = report.capabilities.secure_boot.map(|sb| {
            if sb {
                ("SECURE BOOT ATIVO", theme::SUNSET_GOLD)
            } else {
                ("SECURE BOOT OFF", theme::TEXT_MUTED)
            }
        });
        let priv_badge = if report.system.elevated {
            ("ADMINISTRADOR", theme::SUNSET_CORAL)
        } else {
            ("MODO SEGURO (SEM ROOT)", theme::PALM_MINT)
        };
        let mut badges: Vec<(&str, Color32)> = vec![priv_badge];
        if let Some(sb) = sb_badge {
            badges.push(sb);
        }
        let cta =
            (self.search.is_none() && self.busy.is_none()).then_some("Buscar atualizações agora");

        let mut trigger_search = false;
        let mut jump_to_problems = false;
        egui::ScrollArea::vertical().show(ui, |ui| {
            if theme::paint_hero_banner(ui, vice, &headline, &subtitle, &badges, cta) {
                trigger_search = true;
            }
            ui.add_space(14.0);

            // Cartões KPI responsivos em linha.
            let total_apps =
                report.inventory.system_packages.len() + report.inventory.applications.len();
            let (updates_val, updates_sub, updates_color) = match &self.search {
                Some(search) => {
                    let (apps, drivers): (Vec<&UpdateCandidate>, Vec<&UpdateCandidate>) = search
                        .candidates
                        .iter()
                        .partition(|c| c.locator.kind().is_app_source());
                    (
                        search.candidates.len().to_string(),
                        format!("{} driver(s) · {} app(s)", drivers.len(), apps.len()),
                        if search.candidates.is_empty() {
                            theme::PALM_MINT
                        } else {
                            theme::VICE_PINK
                        },
                    )
                }
                None => (
                    "—".into(),
                    "clique em Buscar atualizações".into(),
                    theme::LEONIDA_VIOLET,
                ),
            };

            let problem_color = if errors > 0 {
                theme::HEAT_RED
            } else if without_driver > 0 {
                theme::SUNSET_GOLD
            } else {
                theme::PALM_MINT
            };
            let problem_sub = if problems == 0 {
                "todos os dispositivos ok".into()
            } else {
                format!("{without_driver} sem driver · {errors} com erro")
            };

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(12.0, 12.0);
                theme::kpi_card(
                    ui,
                    theme::VICE_CYAN,
                    "Dispositivos",
                    &devices.len().to_string(),
                    &format!("{} firmware(s) LVFS", report.inventory.firmware.len()),
                    vice,
                );
                theme::kpi_card(
                    ui,
                    problem_color,
                    "Atenção",
                    &problems.to_string(),
                    &problem_sub,
                    vice,
                );
                theme::kpi_card(
                    ui,
                    theme::LEONIDA_VIOLET,
                    "Apps inventariados",
                    &total_apps.to_string(),
                    &format!(
                        "{} pacotes · {} Snap/Flatpak",
                        report.inventory.system_packages.len(),
                        report.inventory.applications.len()
                    ),
                    vice,
                );
                theme::kpi_card(
                    ui,
                    updates_color,
                    "Atualizações",
                    &updates_val,
                    &updates_sub,
                    vice,
                );
            });

            ui.add_space(14.0);

            // Cartão de resumo técnico + último backup.
            theme::card_frame(vice).show(ui, |ui| {
                theme::section_heading(ui, "Resumo do sistema", theme::VICE_CYAN, vice);
                ui.add_space(8.0);
                egui::Grid::new("overview-details")
                    .num_columns(2)
                    .spacing([28.0, 6.0])
                    .show(ui, |ui| {
                        let key = |ui: &mut Ui, k: &str| {
                            ui.label(RichText::new(k).color(if vice {
                                theme::TEXT_MUTED
                            } else {
                                Color32::GRAY
                            }));
                        };
                        key(ui, "Sistema operacional");
                        ui.label(format!(
                            "{} {}",
                            report.system.os_name, report.system.os_version
                        ));
                        ui.end_row();
                        if let Some(sb) = report.capabilities.secure_boot {
                            key(ui, "Secure Boot (UEFI)");
                            ui.label(if sb {
                                "ativo (módulos DKMS precisam de assinatura MOK)"
                            } else {
                                "desativado"
                            });
                            ui.end_row();
                        }
                        key(ui, "Pacotes de driver/kernel");
                        ui.label(report.inventory.driver_packages.len().to_string());
                        ui.end_row();
                        key(ui, "Último backup");
                        ui.label(self.backups.first().map_or_else(
                            || "nenhum (criado automaticamente antes de atualizar)".into(),
                            |b| {
                                format!(
                                    "{} · {}",
                                    b.created_at.strftime("%Y-%m-%d %H:%M UTC"),
                                    b.id
                                )
                            },
                        ));
                        ui.end_row();
                    });
                if problems > 0 {
                    ui.add_space(10.0);
                    if theme::cyan_button(
                        ui,
                        &format!("Ver {problems} dispositivo(s) sem driver / encontrar download →"),
                        vice,
                    )
                    .clicked()
                    {
                        jump_to_problems = true;
                    }
                }
            });

            if !report.warnings.is_empty() {
                ui.add_space(12.0);
                Frame::new()
                    .fill(theme::SUNSET_GOLD.gamma_multiply(0.08))
                    .stroke(Stroke::new(1.0, theme::SUNSET_GOLD.gamma_multiply(0.50)))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(14))
                    .show(ui, |ui| {
                        theme::section_heading(ui, "Avisos do scan", theme::SUNSET_GOLD, vice);
                        ui.add_space(6.0);
                        for warning in &report.warnings {
                            ui.label(
                                RichText::new(format!(
                                    "• [{}] {}",
                                    warning.origin, warning.message
                                ))
                                .color(theme::SUNSET_GOLD),
                            );
                        }
                    });
            }
        });

        if trigger_search {
            self.start(
                "Buscando atualizações nas fontes oficiais…",
                tasks::find_updates,
            );
        }
        if jump_to_problems {
            self.devices_only_problems = true;
            self.tab = Tab::Devices;
        }
    }

    fn devices(&mut self, ui: &mut Ui) {
        let vice = self.is_vice();
        if self.report.is_none() {
            ui.label("Faça um scan primeiro.");
            return;
        }
        let mut filter = std::mem::take(&mut self.devices_filter);
        let mut only_problems = self.devices_only_problems;

        theme::card_frame(vice)
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Filtrar dispositivos:").color(if vice {
                        theme::TEXT_MUTED
                    } else {
                        Color32::GRAY
                    }));
                    ui.add(
                        egui::TextEdit::singleline(&mut filter)
                            .hint_text("GPU, rede, USB, driver…")
                            .desired_width(240.0),
                    );
                    if !filter.is_empty() && ui.small_button("Limpar").clicked() {
                        filter.clear();
                    }
                    ui.separator();
                    ui.checkbox(&mut only_problems, "Só com problema / sem driver");
                });
            });
        ui.add_space(10.0);

        let needle = filter.trim().to_ascii_lowercase();
        let mut open_lookup: Option<DriverLookup> = None;
        if let Some(report) = &self.report {
            let platform = report.system.platform;
            let filtered: Vec<_> = report
                .inventory
                .devices
                .iter()
                .filter(|d| {
                    if only_problems && matches!(d.status, DeviceStatus::Ok) {
                        return false;
                    }
                    if needle.is_empty() {
                        return true;
                    }
                    d.name.to_ascii_lowercase().contains(&needle)
                        || class_name(&d.class).to_ascii_lowercase().contains(&needle)
                        || d.driver
                            .as_ref()
                            .is_some_and(|drv| drv.name.to_ascii_lowercase().contains(&needle))
                })
                .collect();

            theme::card_frame(vice)
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    TableBuilder::new(ui)
                        .striped(true)
                        .resizable(true)
                        .column(Column::auto())
                        .column(Column::initial(250.0).clip(true))
                        .column(Column::initial(130.0).clip(true))
                        .column(Column::auto())
                        .column(Column::auto())
                        .column(Column::auto())
                        .column(Column::auto())
                        .column(Column::remainder())
                        .header(24.0, |mut header| {
                            for title in [
                                "Classe",
                                "Dispositivo",
                                "Driver",
                                "Origem",
                                "Versão",
                                "Data",
                                "Status",
                                "Download / Ajuda",
                            ] {
                                header.col(|ui| {
                                    ui.label(RichText::new(title).strong().color(if vice {
                                        theme::VICE_CYAN
                                    } else {
                                        Color32::WHITE
                                    }));
                                });
                            }
                        })
                        .body(|mut body| {
                            for device in filtered {
                                let driver = device.driver.as_ref();
                                let needs_attention = matches!(
                                    device.status,
                                    DeviceStatus::NoDriver | DeviceStatus::Error { .. }
                                );
                                body.row(28.0, |mut row| {
                                    row.col(|ui| {
                                        ui.label(RichText::new(class_name(&device.class)).color(
                                            if vice {
                                                theme::TEXT_MUTED
                                            } else {
                                                Color32::LIGHT_GRAY
                                            },
                                        ));
                                    });
                                    row.col(|ui| {
                                        ui.label(&device.name).on_hover_text(&device.id.0);
                                    });
                                    row.col(|ui| {
                                        ui.monospace(driver.map(|d| d.name.as_str()).unwrap_or(""));
                                    });
                                    row.col(|ui| {
                                        ui.label(driver.map_or("", |d| match d.origin {
                                            DriverOrigin::WindowsInbox => "Windows",
                                            DriverOrigin::WindowsOem => "terceiro",
                                            DriverOrigin::KernelInTree => "kernel",
                                            DriverOrigin::KernelBuiltin => "embutido",
                                            DriverOrigin::KernelOutOfTree { dkms: true } => "DKMS",
                                            DriverOrigin::KernelOutOfTree { dkms: false } => {
                                                "fora da árvore"
                                            }
                                            DriverOrigin::Unknown => "",
                                        }));
                                    });
                                    row.col(|ui| {
                                        ui.monospace(
                                            driver
                                                .and_then(|d| d.version.clone())
                                                .unwrap_or_default(),
                                        );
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
                                        status_badge(ui, &device.status, vice);
                                    });
                                    row.col(|ui| {
                                        let btn_text = if needs_attention {
                                            RichText::new("Encontrar driver ↗")
                                                .strong()
                                                .color(theme::VICE_PINK)
                                        } else {
                                            RichText::new("Links ↗").color(if vice {
                                                theme::TEXT_MUTED
                                            } else {
                                                Color32::LIGHT_GRAY
                                            })
                                        };
                                        if ui
                                            .add(egui::Button::new(btn_text).small())
                                            .on_hover_text(
                                                "Abre diagnóstico e links oficiais de download por Hardware ID",
                                            )
                                            .clicked()
                                        {
                                            open_lookup = Some(driver_lookup::lookup(platform, device));
                                        }
                                    });
                                });
                            }
                        });
                });
        }

        if let Some(found) = open_lookup {
            self.lookup_modal = Some(found);
            self.lookup_copied = false;
        }
        self.devices_filter = filter;
        self.devices_only_problems = only_problems;
    }

    fn candidates_table(
        ui: &mut Ui,
        id: &str,
        candidates: &[&UpdateCandidate],
        selected: &mut BTreeSet<String>,
        vice: bool,
    ) {
        ui.push_id(id, |ui| {
            TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .max_scroll_height(310.0)
                .column(Column::auto())
                .column(Column::initial(290.0).clip(true))
                .column(Column::initial(135.0).clip(true))
                .column(Column::initial(230.0).clip(true))
                .column(Column::auto())
                .column(Column::remainder())
                .header(24.0, |mut header| {
                    for title in [
                        "",
                        "Atualização",
                        "Fonte",
                        "Atual → nova",
                        "Risco",
                        "Reinício",
                    ] {
                        header.col(|ui| {
                            ui.label(RichText::new(title).strong().color(if vice {
                                theme::VICE_CYAN
                            } else {
                                Color32::WHITE
                            }));
                        });
                    }
                })
                .body(|mut body| {
                    for candidate in candidates {
                        body.row(24.0, |mut row| {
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
                                let name = source_name(candidate.locator.kind());
                                if vice {
                                    theme::pill(
                                        ui,
                                        name,
                                        theme::TEXT_MUTED,
                                        theme::BG_CARD_ALT,
                                        theme::BORDER_SUBTLE,
                                    );
                                } else {
                                    ui.label(name);
                                }
                            });
                            row.col(|ui| {
                                ui.monospace(format!(
                                    "{} → {}",
                                    candidate.current_version.as_deref().unwrap_or("?"),
                                    candidate.available_version.as_deref().unwrap_or("?")
                                ));
                            });
                            row.col(|ui| {
                                risk_badge(ui, candidate.risk, vice);
                            });
                            row.col(|ui| {
                                reboot_badge(ui, candidate.reboot, vice);
                            });
                        });
                    }
                });
        });
    }

    fn updates(&mut self, ui: &mut Ui) {
        let vice = self.is_vice();
        let Some(search) = &self.search else {
            theme::card_frame(vice).show(ui, |ui| {
                ui.vertical(|ui| {
                    theme::section_heading(
                        ui,
                        "Nenhuma busca executada ainda",
                        theme::VICE_PINK,
                        vice,
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Consulte os canais oficiais de drivers, firmware e aplicativos para ver o que há disponível.")
                            .color(if vice { theme::TEXT_MUTED } else { Color32::GRAY }),
                    );
                    ui.add_space(8.0);
                    if theme::gradient_button(ui, "Buscar atualizações", true, vice).clicked() {
                        self.start(
                            "Buscando atualizações nas fontes oficiais…",
                            tasks::find_updates,
                        );
                    }
                });
            });
            return;
        };

        // Faixa visual de status das fontes consultadas.
        theme::card_frame(vice)
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    for source in &search.sources {
                        let (text, color) = match (&source.error, &source.availability) {
                            (Some(_), _) => (
                                format!("{}: erro", source_name(source.kind)),
                                theme::HEAT_RED,
                            ),
                            (None, Availability::Unavailable { .. }) => (
                                format!("{}: indisponível", source_name(source.kind)),
                                theme::TEXT_DIM,
                            ),
                            (None, Availability::Degraded { .. }) => (
                                format!(
                                    "{}: {} (limitado)",
                                    source_name(source.kind),
                                    source.found
                                ),
                                theme::SUNSET_GOLD,
                            ),
                            (None, Availability::Ready) => (
                                format!("{}: {}", source_name(source.kind), source.found),
                                if source.found > 0 {
                                    theme::VICE_PINK
                                } else {
                                    theme::PALM_MINT
                                },
                            ),
                        };
                        theme::pill(
                            ui,
                            &text,
                            color,
                            color.gamma_multiply(0.14),
                            color.gamma_multiply(0.55),
                        );
                    }
                });
                ui.collapsing(
                    RichText::new(format!("Detalhes das {} fontes", search.sources.len()))
                        .small()
                        .color(if vice {
                            theme::TEXT_MUTED
                        } else {
                            Color32::GRAY
                        }),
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
                                (None, Availability::Ready) => {
                                    format!("{} encontrada(s)", source.found)
                                }
                            };
                            ui.label(format!("{}: {state}", source_name(source.kind)));
                        }
                    },
                );
            });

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
            ui.add_space(8.0);
            Frame::new()
                .fill(theme::SUNSET_GOLD.gamma_multiply(0.10))
                .stroke(Stroke::new(1.0, theme::SUNSET_GOLD.gamma_multiply(0.55)))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    for line in &source_warnings {
                        ui.label(RichText::new(format!("⚠ {line}")).color(theme::SUNSET_GOLD));
                    }
                });
        }

        if search.candidates.is_empty() {
            ui.add_space(12.0);
            theme::card_frame(vice).show(ui, |ui| {
                ui.label(
                    RichText::new("✓ Tudo em dia: nenhuma atualização disponível.")
                        .strong()
                        .color(theme::PALM_MINT),
                );
            });
            return;
        }

        ui.add_space(10.0);
        let mut filter = std::mem::take(&mut self.updates_filter);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Filtrar:").color(if vice {
                theme::TEXT_MUTED
            } else {
                Color32::GRAY
            }));
            ui.add(
                egui::TextEdit::singleline(&mut filter)
                    .hint_text("nome, ID ou fonte (snap, winget, choco, apt…) ")
                    .desired_width(300.0),
            );
            if !filter.is_empty() && ui.small_button("Limpar").clicked() {
                filter.clear();
            }
        });
        ui.add_space(8.0);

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

        let dock_height = 56.0;
        let scroll_h = (ui.available_height() - dock_height).max(160.0);
        egui::ScrollArea::vertical()
            .max_height(scroll_h)
            .show(ui, |ui| {
                if !drivers.is_empty() {
                    theme::card_frame(vice).show(ui, |ui| {
                        theme::section_heading(
                            ui,
                            &format!("Drivers e firmware ({})", drivers.len()),
                            theme::SUNSET_CORAL,
                            vice,
                        );
                        ui.add_space(6.0);
                        Self::candidates_table(ui, "drivers", &drivers, &mut selected, vice);
                        if drivers.iter().any(|c| c.risk == RiskLevel::High) {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(
                                    "⚠ Itens de risco ALTO (firmware de sistema) ficam desmarcados por padrão.",
                                )
                                .small()
                                .color(theme::SUNSET_GOLD),
                            );
                        }
                    });
                    ui.add_space(10.0);
                }
                if !apps.is_empty() {
                    theme::card_frame(vice).show(ui, |ui| {
                        theme::section_heading(
                            ui,
                            &format!("Aplicativos ({})", apps.len()),
                            theme::VICE_CYAN,
                            vice,
                        );
                        ui.add_space(6.0);
                        Self::candidates_table(ui, "apps", &apps, &mut selected, vice);
                    });
                }
                if drivers.is_empty() && apps.is_empty() {
                    theme::card_frame(vice).show(ui, |ui| {
                        ui.label("Nenhuma atualização corresponde ao filtro.");
                    });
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

        ui.add_space(8.0);
        // Barra inferior de ações em destaque.
        theme::card_frame(vice)
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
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
                    if ui.button("Desmarcar").clicked() {
                        self.selected.clear();
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let enabled = !chosen.is_empty() && self.busy.is_none();
                        let label = format!("Revisar e atualizar ({})…", chosen.len());
                        if theme::gradient_button(ui, &label, enabled, vice).clicked()
                            && let Some(report) = self.report.clone()
                        {
                            self.start(
                                "Montando o plano (backup + atualização)…",
                                move |services, ctx| {
                                    tasks::plan_update(services, report, chosen, ctx)
                                },
                            );
                        }
                    });
                });
            });
    }

    fn backups_tab(&mut self, ui: &mut Ui) {
        let vice = self.is_vice();
        let old_backups: Vec<BackupId> =
            self.backups.iter().skip(1).map(|b| b.id.clone()).collect();
        let mut delete_old_clicked = false;
        theme::card_frame(vice)
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if theme::gradient_button(ui, "Fazer backup agora…", self.busy.is_none(), vice)
                        .clicked()
                    {
                        self.start("Montando o plano de backup…", tasks::plan_backup);
                    }
                    if theme::cyan_button(ui, "Recarregar", vice).clicked() {
                        self.tasks.spawn_blocking(tasks::list_backups);
                    }
                    let can_prune = !old_backups.is_empty() && self.busy.is_none();
                    let prune_label = if old_backups.is_empty() {
                        "Apagar antigos".to_owned()
                    } else {
                        format!("Apagar antigos ({})…", old_backups.len())
                    };
                    if theme::danger_button(ui, &prune_label, can_prune, vice)
                        .on_hover_text(
                            "Apaga todos os backups antigos mantendo o mais recente (abre a revisão antes)",
                        )
                        .clicked()
                    {
                        delete_old_clicked = true;
                    }
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(format!(
                            "Pasta protegida: {}",
                            SystemPaths::native().backups
                        ))
                        .small()
                        .color(if vice {
                            theme::TEXT_MUTED
                        } else {
                            Color32::GRAY
                        }),
                    );
                });
            });
        if delete_old_clicked {
            self.start(
                "Montando o plano de remoção de backups antigos…",
                move |services, ctx| tasks::plan_delete_backups(services, old_backups, ctx),
            );
        }
        ui.add_space(10.0);

        if self.backups.is_empty() {
            theme::card_frame(vice).show(ui, |ui| {
                ui.label(
                    RichText::new(
                        "Nenhum backup ainda. Toda atualização faz um backup antes, automaticamente.",
                    )
                    .color(if vice {
                        theme::TEXT_MUTED
                    } else {
                        Color32::GRAY
                    }),
                );
            });
            return;
        }
        enum RowAction {
            Verify(BackupId),
            Restore(BackupId),
            Delete(BackupId),
        }
        let mut action: Option<RowAction> = None;
        let can_mutate = self.busy.is_none();
        theme::card_frame(vice)
            .inner_margin(Margin::same(10))
            .show(ui, |ui| {
                TableBuilder::new(ui)
                    .striped(true)
                    .resizable(true)
                    .column(Column::initial(260.0))
                    .column(Column::initial(125.0))
                    .column(Column::initial(250.0).clip(true))
                    .column(Column::initial(75.0))
                    .column(Column::initial(135.0).clip(true))
                    .column(Column::remainder())
                    .header(24.0, |mut header| {
                        for title in [
                            "ID",
                            "Criado em (UTC)",
                            "Itens",
                            "Tamanho",
                            "Ponto de restauração",
                            "Ações",
                        ] {
                            header.col(|ui| {
                                ui.label(RichText::new(title).strong().color(if vice {
                                    theme::VICE_CYAN
                                } else {
                                    Color32::WHITE
                                }));
                            });
                        }
                    })
                    .body(|mut body| {
                        for (index, backup) in self.backups.iter().enumerate() {
                            body.row(28.0, |mut row| {
                                row.col(|ui| {
                                    ui.horizontal(|ui| {
                                        ui.monospace(backup.id.to_string());
                                        if index == 0 && vice {
                                            theme::pill(
                                                ui,
                                                "NOVO",
                                                theme::PALM_MINT,
                                                theme::PALM_MINT.gamma_multiply(0.16),
                                                theme::PALM_MINT.gamma_multiply(0.65),
                                            );
                                        }
                                    });
                                });
                                row.col(|ui| {
                                    ui.label(
                                        backup.created_at.strftime("%Y-%m-%d %H:%M").to_string(),
                                    );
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
                                            action = Some(RowAction::Verify(backup.id.clone()));
                                        }
                                        if ui
                                            .add_enabled(
                                                can_mutate,
                                                egui::Button::new("Restaurar…").small(),
                                            )
                                            .clicked()
                                        {
                                            action = Some(RowAction::Restore(backup.id.clone()));
                                        }
                                        if ui
                                            .add_enabled(
                                                can_mutate,
                                                egui::Button::new(
                                                    RichText::new("Apagar…").color(theme::HEAT_RED),
                                                )
                                                .small(),
                                            )
                                            .on_hover_text("Apagar permanentemente este backup")
                                            .clicked()
                                        {
                                            action = Some(RowAction::Delete(backup.id.clone()));
                                        }
                                    });
                                });
                            });
                        }
                    });
            });
        match action {
            Some(RowAction::Verify(id)) => {
                self.tasks.spawn_blocking(move || tasks::verify_backup(id));
            }
            Some(RowAction::Restore(id)) => self.start(
                "Conferindo o backup e montando o rollback…",
                move |services, ctx| tasks::plan_rollback(services, id, ctx),
            ),
            Some(RowAction::Delete(id)) => self.start(
                "Montando o plano de remoção do backup…",
                move |services, ctx| tasks::plan_delete_backups(services, vec![id], ctx),
            ),
            None => {}
        }
    }

    fn log_tab(&self, ui: &mut Ui) {
        let vice = self.is_vice();
        theme::section_heading(ui, "Registro de execução", theme::VICE_CYAN, vice);
        ui.add_space(8.0);
        theme::terminal_frame(vice).show(ui, |ui| {
            egui::ScrollArea::vertical()
                .stick_to_bottom(true)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if self.log.is_empty() {
                        ui.monospace(RichText::new("Aguardando eventos…").color(theme::TEXT_DIM));
                    }
                    for line in &self.log {
                        let color = if !vice {
                            Color32::LIGHT_GRAY
                        } else if line.starts_with('—') {
                            theme::VICE_PINK
                        } else if line.starts_with('▶') {
                            theme::VICE_CYAN
                        } else if line.starts_with("erro:") || line.contains("FALHOU") {
                            theme::HEAT_RED
                        } else if line.starts_with("aviso:") {
                            theme::SUNSET_GOLD
                        } else if line.trim_end().ends_with("ok")
                            || line.starts_with("Scan:")
                            || line.starts_with("Atualizações:")
                        {
                            theme::PALM_MINT
                        } else {
                            theme::TEXT_MUTED
                        };
                        ui.label(RichText::new(line).monospace().color(color));
                    }
                });
        });
    }

    fn settings_tab(&mut self, ui: &mut Ui) {
        let vice = self.is_vice();
        let before = self.settings.clone();

        egui::ScrollArea::vertical().show(ui, |ui| {
            // Cartão de Aparência / Tema.
            theme::card_frame(vice).show(ui, |ui| {
                theme::section_heading(ui, "Aparência", theme::VICE_PINK, vice);
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label("Tema da interface:");
                    for mode in [ThemeMode::ViceSunset, ThemeMode::Classic] {
                        ui.selectable_value(&mut self.settings.theme, mode, mode.label());
                    }
                });
            });
            ui.add_space(10.0);

            // Cartão Geral.
            theme::card_frame(vice).show(ui, |ui| {
                theme::section_heading(ui, "Geral", theme::VICE_CYAN, vice);
                ui.add_space(6.0);
                ui.checkbox(
                    &mut self.settings.include_apps,
                    "Mostrar e atualizar aplicativos (winget, Chocolatey, Snap, Flatpak, Homebrew, pacotes do sistema)",
                );
                ui.checkbox(
                    &mut self.settings.check_self_update,
                    "Procurar versão nova do DriverCalango ao abrir",
                );
            });

            if Platform::current() == Some(Platform::Windows) {
                ui.add_space(10.0);
                theme::card_frame(vice).show(ui, |ui| {
                    theme::section_heading(ui, "Windows", theme::SUNSET_CORAL, vice);
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label("Pasta de drivers baixados do fabricante (.inf):");
                        ui.text_edit_singleline(&mut self.settings.inf_dir);
                    });
                    ui.label(
                        RichText::new("Só pacotes com assinatura WHQL/atestação da Microsoft são instalados; o DriverCalango copia o pacote para uma pasta protegida e verifica a cópia.")
                            .small()
                            .color(if vice { theme::TEXT_MUTED } else { Color32::GRAY }),
                    );
                    ui.checkbox(
                        &mut self.settings.vendor_tools,
                        "Oferecer a ferramenta oficial de drivers do fabricante da GPU (NVIDIA/Intel, via winget)",
                    );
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
                });
            }

            ui.add_space(10.0);
            theme::card_frame(vice).show(ui, |ui| {
                theme::section_heading(ui, "Pastas e versão", theme::LEONIDA_VIOLET, vice);
                ui.add_space(6.0);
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
                ui.add_space(8.0);
                ui.label(
                    RichText::new(format!(
                        "DriverCalango {} · MIT OR Apache-2.0",
                        env!("CARGO_PKG_VERSION")
                    ))
                    .small()
                    .color(if vice {
                        theme::SUNSET_GOLD
                    } else {
                        Color32::GRAY
                    }),
                );
            });
        });

        if self.settings != before {
            if self.settings.theme != before.theme {
                theme::apply(ui.ctx(), self.settings.theme);
            }
            self.settings
                .save(self.user_paths.as_ref().map(|p| p.config.as_path()));
        }
    }

    /// Janela de revisão: exatamente o que será executado, antes de pedir a elevação.
    fn review(&mut self, ctx: &egui::Context) {
        let vice = self.is_vice();
        let Some(planned) = &self.planned else {
            return;
        };
        let mut decision: Option<bool> = None;
        let is_delete = matches!(planned.kind, PlanKind::DeleteBackups(_));
        let title = match &planned.kind {
            PlanKind::Update => "Revisar a atualização".to_owned(),
            PlanKind::Backup => "Revisar o backup".to_owned(),
            PlanKind::Rollback(id) => format!("Revisar a restauração do backup {id}"),
            PlanKind::DeleteBackups(ids) => {
                if ids.len() == 1 {
                    format!("Apagar backup {}", ids[0])
                } else {
                    format!("Apagar {} backups antigos", ids.len())
                }
            }
        };
        let response = egui::Modal::new(egui::Id::unique("drivercalango-review")).show(ctx, |ui| {
            ui.set_width(ctx.content_rect().width().min(920.0) - 80.0);
            if vice {
                let (stripe, _) =
                    ui.allocate_exact_size(egui::vec2(ui.available_width(), 3.0), egui::Sense::hover());
                theme::paint_sunset_stripe(ui.painter(), stripe);
                ui.add_space(6.0);
            }
            ui.heading(RichText::new(title).strong().color(if vice {
                theme::SUNSET_GOLD
            } else {
                Color32::WHITE
            }));
            ui.label(
                RichText::new("Nada foi alterado ainda. Isto é exatamente o que será executado:")
                    .color(if vice {
                        theme::TEXT_MUTED
                    } else {
                        Color32::LIGHT_GRAY
                    }),
            );
            ui.add_space(6.0);
            egui::ScrollArea::vertical()
                .max_height(ctx.content_rect().height() * 0.58)
                .show(ui, |ui| {
                    if let Some(elevated) = &planned.preview.elevated {
                        plan_section(ui, elevated, vice);
                        if elevated.plan.actions.iter().any(|a| {
                            matches!(
                                a.action,
                                calango_core::plan::PrivilegedAction::Linux(
                                    calango_core::plan::LinuxAction::FwupdUpdate { .. }
                                )
                            )
                        }) {
                            ui.add_space(6.0);
                            ui.colored_label(
                                theme::SUNSET_GOLD,
                                "⚠ Aviso (firmware): não há cópia do firmware; voltar à versão anterior depende de o LVFS ainda publicá-la e de o dispositivo aceitar downgrade.",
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
                            ui.add_space(6.0);
                            ui.colored_label(
                                theme::SUNSET_GOLD,
                                "⚠ Aviso (rollback): após restaurar, o Windows Update pode voltar a oferecer o driver novo.",
                            );
                        }
                    }
                    if let Some(user) = &planned.preview.user {
                        ui.add_space(8.0);
                        theme::section_heading(
                            ui,
                            "Aplicativos, sem elevação (versões atuais registradas antes)",
                            theme::VICE_CYAN,
                            vice,
                        );
                        let platform = Platform::current().unwrap_or(Platform::Linux);
                        for action in &user.actions {
                            action_section(ui, platform, action, vice);
                        }
                    }
                    if is_delete {
                        ui.add_space(6.0);
                        ui.colored_label(
                            theme::HEAT_RED,
                            "⚠ Atenção: esta ação apaga o(s) backup(s) permanentemente; não será mais possível restaurar esse estado.",
                        );
                    }
                });
            ui.add_space(8.0);
            ui.separator();
            if planned
                .preview
                .elevated
                .as_ref()
                .is_some_and(|p| p.elevation_required)
            {
                ui.label(
                    RichText::new(match (planned.report.system.elevated, Platform::current()) {
                        (true, _) => "Rodando como administrador: nenhuma senha será pedida.",
                        (false, Some(Platform::Windows)) => {
                            "O Windows vai pedir permissão de administrador (UAC) uma única vez."
                        }
                        (false, _) => "O sistema vai pedir sua senha (polkit) uma única vez.",
                    })
                    .color(if vice {
                        theme::VICE_CYAN
                    } else {
                        Color32::LIGHT_GRAY
                    }),
                );
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let confirm_clicked = if is_delete {
                    theme::danger_button(ui, "Apagar permanentemente", true, vice).clicked()
                } else {
                    theme::gradient_button(ui, "Aplicar agora", true, vice).clicked()
                };
                if confirm_clicked {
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
                    let busy_label = if matches!(planned.kind, PlanKind::DeleteBackups(_)) {
                        "Apagando backup(s)…"
                    } else {
                        "Aplicando (backup primeiro)…"
                    };
                    self.tab = Tab::Log;
                    self.start(busy_label, move |services, ctx| {
                        tasks::apply(services, planned, ctx)
                    });
                }
            }
            Some(false) => self.planned = None,
            None => {}
        }
    }

    /// Modal de busca oficial de driver para um dispositivo (links oficiais por Hardware ID).
    fn driver_lookup_modal(&mut self, ctx: &egui::Context) {
        let vice = self.is_vice();
        let Some(item) = self.lookup_modal.clone() else {
            return;
        };
        let mut close = false;
        let mut run_official_search = false;
        let response =
            egui::Modal::new(egui::Id::unique("drivercalango-driver-lookup")).show(ctx, |ui| {
                ui.set_width(ctx.content_rect().width().min(760.0) - 60.0);
                if vice {
                    let (stripe, _) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width(), 3.0),
                        egui::Sense::hover(),
                    );
                    theme::paint_sunset_stripe(ui.painter(), stripe);
                    ui.add_space(6.0);
                }
                ui.heading(
                    RichText::new(format!("Encontrar driver — {}", item.device_name))
                        .strong()
                        .color(if vice {
                            theme::SUNSET_GOLD
                        } else {
                            Color32::WHITE
                        }),
                );
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    if item.likely_optional {
                        theme::pill(
                            ui,
                            "OPCIONAL NESTE SISTEMA",
                            theme::VICE_CYAN,
                            theme::VICE_CYAN.gamma_multiply(0.16),
                            theme::VICE_CYAN.gamma_multiply(0.65),
                        );
                    } else {
                        theme::pill(
                            ui,
                            "BUSCA OFICIAL POR HARDWARE ID",
                            theme::VICE_PINK,
                            theme::VICE_PINK.gamma_multiply(0.16),
                            theme::VICE_PINK.gamma_multiply(0.65),
                        );
                    }
                    if let Some(vendor) = &item.vendor_name {
                        theme::pill(
                            ui,
                            vendor,
                            theme::TEXT_MAIN,
                            theme::BG_CARD_ALT,
                            theme::BORDER_SUBTLE,
                        );
                    }
                    if let Some(oem) = &item.oem_name {
                        theme::pill(
                            ui,
                            &format!("OEM: {oem}"),
                            theme::SUNSET_GOLD,
                            theme::SUNSET_GOLD.gamma_multiply(0.14),
                            theme::SUNSET_GOLD.gamma_multiply(0.55),
                        );
                    }
                });

                ui.add_space(8.0);
                if let Some(hw_id) = &item.primary_hardware_id {
                    theme::card_frame(vice)
                        .inner_margin(Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new("Hardware ID:").color(if vice {
                                    theme::TEXT_MUTED
                                } else {
                                    Color32::GRAY
                                }));
                                ui.monospace(RichText::new(hw_id).strong().color(if vice {
                                    theme::VICE_CYAN
                                } else {
                                    Color32::WHITE
                                }));
                                if let Some(vp) = &item.vid_pid {
                                    ui.label(
                                        RichText::new(format!("({vp})"))
                                            .small()
                                            .color(theme::TEXT_DIM),
                                    );
                                }
                                if ui.small_button("Copiar ID").clicked() {
                                    ui.ctx().copy_text(hw_id.clone());
                                    self.lookup_copied = true;
                                }
                                if self.lookup_copied {
                                    ui.label(
                                        RichText::new("Copiado ✓").small().color(theme::PALM_MINT),
                                    );
                                }
                            });
                        });
                    ui.add_space(8.0);
                }

                // Diagnóstico e instruções.
                let advice_accent = if item.likely_optional {
                    theme::VICE_CYAN
                } else {
                    theme::SUNSET_GOLD
                };
                Frame::new()
                    .fill(advice_accent.gamma_multiply(0.09))
                    .stroke(Stroke::new(1.0, advice_accent.gamma_multiply(0.45)))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.label(RichText::new(&item.advice).color(if vice {
                            theme::TEXT_MAIN
                        } else {
                            Color32::WHITE
                        }));
                    });

                ui.add_space(10.0);
                theme::section_heading(
                    ui,
                    "Links oficiais de download e diagnóstico",
                    theme::VICE_PINK,
                    vice,
                );
                ui.add_space(6.0);

                egui::ScrollArea::vertical()
                    .max_height(ctx.content_rect().height() * 0.42)
                    .show(ui, |ui| {
                        if item.links.is_empty() {
                            ui.label("Nenhum link oficial disponível para este identificador.");
                        }
                        for link in &item.links {
                            theme::card_frame(vice)
                                .inner_margin(Margin::symmetric(12, 10))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.vertical(|ui| {
                                            ui.label(RichText::new(&link.label).strong().color(
                                                if vice {
                                                    theme::TEXT_MAIN
                                                } else {
                                                    Color32::WHITE
                                                },
                                            ));
                                            ui.label(RichText::new(&link.note).small().color(
                                                if vice {
                                                    theme::TEXT_MUTED
                                                } else {
                                                    Color32::GRAY
                                                },
                                            ));
                                            ui.label(
                                                RichText::new(&link.url).small().monospace().color(
                                                    if vice {
                                                        theme::TEXT_DIM
                                                    } else {
                                                        Color32::GRAY
                                                    },
                                                ),
                                            );
                                        });
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if theme::cyan_button(ui, "Abrir ↗", vice).clicked()
                                                {
                                                    ui.ctx().open_url(egui::OpenUrl::new_tab(
                                                        &link.url,
                                                    ));
                                                }
                                            },
                                        );
                                    });
                                });
                            ui.add_space(6.0);
                        }
                    });

                ui.add_space(8.0);
                ui.separator();
                ui.horizontal(|ui| {
                    if theme::gradient_button(
                        ui,
                        "Buscar nos canais oficiais",
                        self.busy.is_none(),
                        vice,
                    )
                    .clicked()
                    {
                        run_official_search = true;
                        close = true;
                    }
                    if ui.button("Fechar").clicked() {
                        close = true;
                    }
                });
            });
        if response.should_close() || close {
            self.lookup_modal = None;
            self.lookup_copied = false;
        }
        if run_official_search {
            self.start(
                "Buscando atualizações nas fontes oficiais…",
                tasks::find_updates,
            );
        }
    }

    fn tab_badge(&self, tab: Tab) -> Option<(String, Color32)> {
        match tab {
            Tab::Devices => {
                let problems = self
                    .report
                    .as_ref()?
                    .inventory
                    .devices
                    .iter()
                    .filter(|d| {
                        matches!(
                            d.status,
                            DeviceStatus::NoDriver | DeviceStatus::Error { .. }
                        )
                    })
                    .count();
                if problems > 0 {
                    Some((problems.to_string(), theme::SUNSET_GOLD))
                } else {
                    Some((
                        self.report.as_ref()?.inventory.devices.len().to_string(),
                        theme::VICE_CYAN,
                    ))
                }
            }
            Tab::Updates => {
                let count = self.search.as_ref()?.candidates.len();
                Some((
                    count.to_string(),
                    if count > 0 {
                        theme::VICE_PINK
                    } else {
                        theme::PALM_MINT
                    },
                ))
            }
            Tab::Backups if !self.backups.is_empty() => {
                Some((self.backups.len().to_string(), theme::VICE_CYAN))
            }
            _ => None,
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

fn phase_color(phase: Phase) -> Color32 {
    match phase {
        Phase::Prepare => theme::LEONIDA_VIOLET,
        Phase::Backup => theme::VICE_CYAN,
        Phase::Verify => theme::SUNSET_GOLD,
        Phase::Apply => theme::VICE_PINK,
    }
}

fn action_section(ui: &mut Ui, platform: Platform, action: &ActionPreview, vice: bool) {
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        ui.label(
            RichText::new(format!("{:>2}.", action.id + 1))
                .strong()
                .color(if vice {
                    theme::TEXT_MUTED
                } else {
                    Color32::GRAY
                }),
        );
        let color = phase_color(action.phase);
        if vice {
            theme::pill(
                ui,
                &action.phase.to_string(),
                color,
                color.gamma_multiply(0.16),
                color.gamma_multiply(0.60),
            );
        } else {
            ui.label(format!("[{}]", action.phase));
        }
        ui.label(RichText::new(&action.summary).strong());
    });
    if let Some(trust) = action.trust {
        ui.label(
            RichText::new(format!("      ↳ {trust}"))
                .small()
                .color(if vice {
                    theme::PALM_MINT
                } else {
                    Color32::GRAY
                }),
        );
    }
    for step in &action.steps {
        ui.label(
            RichText::new(format!("     {}", step_text(platform, step)))
                .monospace()
                .color(if vice {
                    theme::TEXT_MUTED
                } else {
                    Color32::LIGHT_GRAY
                }),
        );
    }
    if let Some(simulation) = &action.simulation {
        ui.label(
            RichText::new(format!("     {}:", simulation.title))
                .small()
                .color(if vice {
                    theme::VICE_CYAN
                } else {
                    Color32::GRAY
                }),
        );
        for line in &simulation.lines {
            ui.monospace(format!("       {line}"));
        }
    }
}

fn plan_section(ui: &mut Ui, preview: &PlanPreview, vice: bool) {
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
        action_section(ui, platform, action, vice);
    }
    ui.add_space(4.0);
    ui.label(
        RichText::new(format!(
            "Plano {} · válido até {}",
            preview.plan.id,
            preview.plan.expires_at.strftime("%H:%M:%S UTC")
        ))
        .small()
        .color(if vice { theme::TEXT_DIM } else { Color32::GRAY }),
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
        let vice = self.is_vice();

        let top_frame = if vice {
            Frame::new()
                .fill(theme::BG_PANEL)
                .inner_margin(Margin::symmetric(16, 10))
        } else {
            Frame::side_top_panel(ui.style())
        };
        let top_resp = egui::Panel::top("top")
            .frame(top_frame)
            .show(ui, |ui| self.top_bar(ui));
        if vice {
            let r = top_resp.response.rect;
            let stripe = Rect::from_min_max(Pos2::new(r.left(), r.bottom() - 3.0), r.max);
            let painter = ui.painter_at(r);
            theme::paint_sunset_stripe(&painter, stripe);
        }

        let side_frame = if vice {
            Frame::new()
                .fill(theme::BG_PANEL)
                .stroke(Stroke::new(1.0, theme::BORDER_SUBTLE))
                .inner_margin(Margin::symmetric(10, 12))
        } else {
            Frame::side_top_panel(ui.style())
        };
        egui::Panel::left("tabs")
            .resizable(false)
            .default_size(198.0)
            .frame(side_frame)
            .show(ui, |ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 6.0;
                    for (tab, label) in Tab::ALL {
                        let badge = self.tab_badge(tab);
                        let badge_ref = badge.as_ref().map(|(s, c)| (s.as_str(), *c));
                        if theme::sidebar_tab(ui, self.tab == tab, label, badge_ref, vice).clicked()
                        {
                            self.tab = tab;
                        }
                    }
                    ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                        theme::paint_sidebar_footer(ui, env!("CARGO_PKG_VERSION"), vice);
                    });
                });
            });

        let central_frame = if vice {
            Frame::new()
                .fill(theme::BG_DEEP)
                .inner_margin(Margin::same(16))
        } else {
            Frame::central_panel(ui.style())
        };
        egui::CentralPanel::default()
            .frame(central_frame)
            .show(ui, |ui| match self.tab {
                Tab::Overview => self.overview(ui),
                Tab::Devices => self.devices(ui),
                Tab::Updates => self.updates(ui),
                Tab::Backups => self.backups_tab(ui),
                Tab::Log => self.log_tab(ui),
                Tab::Settings => self.settings_tab(ui),
            });

        self.review(&ctx);
        self.driver_lookup_modal(&ctx);
        if self.busy.is_some() {
            // Mantém o spinner animado enquanto algo roda em background.
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
    }
}
