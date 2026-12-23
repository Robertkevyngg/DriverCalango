//! Estado e desenho da janela. Nada aqui bloqueia: cada botão dispara uma tarefa em
//! background ([`crate::tasks`]) e o resultado chega pelo canal.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Color32, CornerRadius, CursorIcon, Frame, Margin, Pos2, Rect, RichText, Stroke, Ui,
};
use egui_extras::{Column, TableBuilder};
use tokio_util::sync::CancellationToken;

use calango_core::backup::{
    BackupAuditSummary, BackupId, BackupManifest, BackupSummary, RestorePointStatus,
};
use calango_core::diagnostics::{self, HealthSeverity};
use calango_core::diff::ScanDiff;
use calango_core::driver_lookup::{self, DriverLookup};
use calango_core::engine::{ActionPreview, PlanPreview, UpdateOutcome, UpdateSearch};
use calango_core::exec::command_line;
use calango_core::history::{HistoryEntry, SavedScanSummary, filter_history};
use calango_core::model::{
    DeviceClass, DeviceStatus, DriverOrigin, DriverStorePackage, InstalledKernel, OrphanReport,
    Platform, RebootRequirement, RiskLevel, ScanReport, SourceKind, UpdateCandidate, UpdateTarget,
};
use calango_core::paths::{SystemPaths, UserPaths};
use calango_core::plan::{
    ActionStatus, ExecutionReport, Phase, PlanOutcome, RecordOp, SnapRemoval, Step, StepKind,
    Verification,
};
use calango_core::platform::Availability;
use calango_core::preflight::{PreflightSeverity, evaluate_preflight};
use calango_core::profile::{MachineProfile, ProfileDiff};
use calango_core::progress::{OpContext, ProgressEvent};
use calango_core::schedule::{ScheduleInterval, ScheduleStatus};
use calango_core::validate::{OemInf, PackageName, SnapName, SnapRevision};

use crate::i18n::{Language, ResolvedLang, tr};
use crate::settings::Settings;
use crate::tasks::{self, AvailableRelease, Msg, PlanKind, Planned, Services, Tasks};
use crate::theme::{self, DeviceIcon, TabIcon, ThemeMode, UiScale};

const TOAST_OK_TTL_SECS: f32 = 6.0;
const TOAST_ERR_TTL_SECS: f32 = 12.0;
const MAX_TOASTS: usize = 3;
const SETTINGS_DEBOUNCE: Duration = Duration::from_millis(450);

#[derive(Debug, Clone, Default)]
pub struct LaunchOptions {
    pub start_minimized: bool,
    pub initial_tab: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HistoryOutcomeFilter {
    All,
    Completed,
    Partial,
    Failed,
    Cancelled,
}

impl HistoryOutcomeFilter {
    const ALL: [Self; 5] = [
        Self::All,
        Self::Completed,
        Self::Partial,
        Self::Failed,
        Self::Cancelled,
    ];

    const fn key(self) -> Option<&'static str> {
        match self {
            Self::All => None,
            Self::Completed => Some("completed"),
            Self::Partial => Some("partial"),
            Self::Failed => Some("failed"),
            Self::Cancelled => Some("cancelled"),
        }
    }

    const fn label(self, lang: ResolvedLang) -> &'static str {
        match self {
            Self::All => tr(lang, "Todos", "All"),
            Self::Completed => tr(lang, "Concluídos", "Completed"),
            Self::Partial => tr(lang, "Parciais", "Partial"),
            Self::Failed => tr(lang, "Falhas", "Failed"),
            Self::Cancelled => tr(lang, "Cancelados", "Cancelled"),
        }
    }
}

#[derive(Debug, Clone)]
struct RollbackPickerState {
    manifest: BackupManifest,
    selected_indices: BTreeSet<usize>,
    pin_after: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Tab {
    Overview,
    Devices,
    Updates,
    Backups,
    History,
    Log,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogLevel {
    Section,
    Step,
    Output,
    Ok,
    Warn,
    Error,
    Info,
}

#[derive(Debug, Clone)]
struct LogEntry {
    level: LogLevel,
    text: String,
}

#[derive(Debug, Clone)]
struct Toast {
    id: u64,
    ok: bool,
    text: String,
    remaining_secs: f32,
    total_secs: f32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeviceClassFilter {
    Display,
    Network,
    Audio,
    Storage,
    Usb,
    System,
}

impl DeviceClassFilter {
    const ALL: [Self; 6] = [
        Self::Display,
        Self::Network,
        Self::Audio,
        Self::Storage,
        Self::Usb,
        Self::System,
    ];

    const fn label(self, lang: ResolvedLang) -> &'static str {
        match self {
            Self::Display => tr(lang, "Vídeo", "Display"),
            Self::Network => tr(lang, "Rede / Wi-Fi", "Network / Wi-Fi"),
            Self::Audio => tr(lang, "Áudio", "Audio"),
            Self::Storage => tr(lang, "Armazenamento", "Storage"),
            Self::Usb => "USB",
            Self::System => tr(lang, "Sistema", "System"),
        }
    }

    fn matches(self, class: &DeviceClass) -> bool {
        match self {
            Self::Display => matches!(class, DeviceClass::Display),
            Self::Network => matches!(
                class,
                DeviceClass::Network | DeviceClass::Wireless | DeviceClass::Bluetooth
            ),
            Self::Audio => matches!(class, DeviceClass::Audio),
            Self::Storage => matches!(class, DeviceClass::Storage),
            Self::Usb => matches!(class, DeviceClass::UsbController),
            Self::System => matches!(
                class,
                DeviceClass::System
                    | DeviceClass::Firmware
                    | DeviceClass::Input
                    | DeviceClass::Camera
                    | DeviceClass::Printer
                    | DeviceClass::Other(_)
            ),
        }
    }
}

enum CandidateRowAction {
    Details(String),
    Ignore(String),
    Pin { id: String, version: Option<String> },
}

impl Tab {
    const ALL: [Self; 7] = [
        Self::Overview,
        Self::Devices,
        Self::Updates,
        Self::Backups,
        Self::History,
        Self::Log,
        Self::Settings,
    ];

    const fn icon(self) -> TabIcon {
        match self {
            Self::Overview => TabIcon::Overview,
            Self::Devices => TabIcon::Devices,
            Self::Updates => TabIcon::Updates,
            Self::Backups => TabIcon::Backups,
            Self::History => TabIcon::History,
            Self::Log => TabIcon::Log,
            Self::Settings => TabIcon::Settings,
        }
    }

    const fn label(self, lang: ResolvedLang) -> &'static str {
        match self {
            Self::Overview => tr(lang, "Visão geral", "Overview"),
            Self::Devices => tr(lang, "Dispositivos", "Devices"),
            Self::Updates => tr(lang, "Atualizações", "Updates"),
            Self::Backups => tr(lang, "Backups", "Backups"),
            Self::History => tr(lang, "Histórico", "History"),
            Self::Log => tr(lang, "Registro", "Log"),
            Self::Settings => tr(lang, "Configurações", "Settings"),
        }
    }
}

#[derive(Debug, Default)]
struct ScanMetrics {
    without_driver: usize,
    optional_helpers: usize,
    errors: usize,
    old_drivers: Vec<diagnostics::OldDriverFinding>,
    health_findings: Vec<diagnostics::HealthFinding>,
}

impl ScanMetrics {
    fn from_report(report: &ScanReport) -> Self {
        let platform = report.system.platform;
        let mut without_driver = 0usize;
        let mut optional_helpers = 0usize;
        let mut errors = 0usize;
        for d in &report.inventory.devices {
            match d.status {
                DeviceStatus::NoDriver => {
                    if driver_lookup::is_likely_optional(platform, d) {
                        optional_helpers += 1;
                    } else {
                        without_driver += 1;
                    }
                }
                DeviceStatus::Error { .. } => errors += 1,
                _ => {}
            }
        }
        let old_drivers = diagnostics::find_old_drivers(report, diagnostics::current_utc_date(), 2);
        let health_findings = diagnostics::run_health_diagnostics(report);
        Self {
            without_driver,
            optional_helpers,
            errors,
            old_drivers,
            health_findings,
        }
    }

    const fn problems(&self) -> usize {
        self.without_driver + self.errors
    }
}

pub struct App {
    tasks: Tasks,
    rx: Receiver<Msg>,
    user_paths: Option<UserPaths>,
    settings: Settings,
    /// Salvamento diferido (debounce) das preferências: `(desde, ignored_changed)`.
    settings_dirty: Option<(Instant, bool)>,
    tab: Tab,
    /// Operação em andamento (rótulo) e como cancelá-la.
    busy: Option<(String, CancellationToken)>,
    /// Progresso de ações concluídas / total no plano em execução.
    progress_steps: Option<(usize, usize)>,
    /// Progresso de download da autoatualização (`baixado`, `total`).
    self_update_progress: Option<(u64, u64)>,
    /// Evita empilhar checagens manuais de autoatualização.
    self_update_checking: bool,
    /// Versão instalada via `self_replace` que exige reiniciar o app antes de elevar.
    restart_required_after_self_update: Option<String>,
    /// Evita empilhar alterações de agendamento do SO.
    schedule_busy: bool,
    /// Evita empilhar exportações de Kit de Formatação.
    exporting_kit: bool,
    /// Evita empilhar staging de arquivos arrastados (Drag & Drop).
    staging_in_flight: bool,
    /// Evita empilhar diálogos nativos de seleção de pasta.
    picker_open: bool,
    /// Diretório `drivers/` de um Kit de Formatação ativo nesta sessão (sem sobrescrever `settings.inf_dir`).
    kit_inf_dir: Option<PathBuf>,
    report: Option<ScanReport>,
    metrics: ScanMetrics,
    /// Regressões detectadas automaticamente após uma atualização (`backup_id`, lista, `reboot_pendente`).
    regressions: Option<(Option<BackupId>, Vec<diagnostics::RegressionFinding>, bool)>,
    search: Option<UpdateSearch>,
    selected: BTreeSet<String>,
    updates_filter: String,
    updates_source_filter: Option<SourceKind>,
    show_ignored: bool,
    detail_candidate: Option<String>,
    devices_filter: String,
    devices_class_filter: Option<DeviceClassFilter>,
    devices_only_problems: bool,
    devices_include_optional: bool,
    lookup_modal: Option<DriverLookup>,
    lookup_copied: bool,
    log_copied: bool,
    copied_path: Option<String>,
    planned: Option<Planned>,
    backups: Vec<BackupSummary>,
    backup_audit: Option<BackupAuditSummary>,
    verifying_all_backups: bool,
    rollback_picker: Option<RollbackPickerState>,
    history: Vec<HistoryEntry>,
    history_search: String,
    history_outcome_filter: HistoryOutcomeFilter,
    schedule_status: Option<ScheduleStatus>,
    driver_store: Option<Vec<DriverStorePackage>>,
    linux_kernels: Option<Vec<InstalledKernel>>,
    linux_orphans: Option<OrphanReport>,
    saved_scans: Vec<SavedScanSummary>,
    diff_before_idx: usize,
    diff_after_idx: Option<usize>,
    diff_modal: Option<ScanDiff>,
    profile_modal: Option<(MachineProfile, ProfileDiff)>,
    last_watch_tick: Instant,
    watch_in_flight: bool,
    force_quit: bool,
    log: Vec<LogEntry>,
    toasts: Vec<Toast>,
    next_toast_id: u64,
    last_toast_tick: Instant,
    release: Option<AvailableRelease>,
    show_release_notes: bool,
    brand_icon: egui::TextureHandle,
}

fn source_name(kind: SourceKind, lang: ResolvedLang) -> &'static str {
    match kind {
        SourceKind::WindowsUpdate => "Windows Update",
        SourceKind::LocalInfRepository => tr(lang, "pasta local", "local folder"),
        SourceKind::Fwupd => "fwupd/LVFS",
        SourceKind::DistroPackages => tr(lang, "pacotes da distro", "distro packages"),
        SourceKind::UbuntuDrivers => "ubuntu-drivers",
        SourceKind::SystemPackages => tr(lang, "pacotes do sistema", "system packages"),
        SourceKind::Snap => "Snap",
        SourceKind::Flatpak => "Flatpak",
        SourceKind::Brew => "Homebrew",
        SourceKind::Winget => "winget",
        SourceKind::Chocolatey => "Chocolatey",
        SourceKind::Scoop => "Scoop",
        SourceKind::VendorTools => tr(lang, "fabricante", "vendor"),
        _ => tr(lang, "outra", "other"),
    }
}

fn class_name(class: &DeviceClass, lang: ResolvedLang) -> String {
    match class {
        DeviceClass::Display => tr(lang, "Vídeo", "Display").into(),
        DeviceClass::Network => tr(lang, "Rede", "Network").into(),
        DeviceClass::Wireless => "Wi-Fi".into(),
        DeviceClass::Bluetooth => "Bluetooth".into(),
        DeviceClass::Audio => tr(lang, "Áudio", "Audio").into(),
        DeviceClass::Storage => tr(lang, "Armazenamento", "Storage").into(),
        DeviceClass::UsbController => "USB".into(),
        DeviceClass::Input => tr(lang, "Entrada", "Input").into(),
        DeviceClass::Camera => tr(lang, "Câmera", "Camera").into(),
        DeviceClass::Printer => tr(lang, "Impressora", "Printer").into(),
        DeviceClass::Firmware => "Firmware".into(),
        DeviceClass::System => tr(lang, "Sistema", "System").into(),
        DeviceClass::Other(other) => other.clone(),
        _ => tr(lang, "Outro", "Other").into(),
    }
}

fn device_icon(class: &DeviceClass) -> DeviceIcon {
    match class {
        DeviceClass::Display => DeviceIcon::Display,
        DeviceClass::Network => DeviceIcon::Network,
        DeviceClass::Wireless => DeviceIcon::Wireless,
        DeviceClass::Bluetooth => DeviceIcon::Bluetooth,
        DeviceClass::Audio => DeviceIcon::Audio,
        DeviceClass::Storage => DeviceIcon::Storage,
        DeviceClass::UsbController => DeviceIcon::Usb,
        DeviceClass::Input => DeviceIcon::Input,
        DeviceClass::Camera => DeviceIcon::Camera,
        DeviceClass::Printer => DeviceIcon::Printer,
        DeviceClass::Firmware => DeviceIcon::Firmware,
        DeviceClass::System | DeviceClass::Other(_) | _ => DeviceIcon::System,
    }
}

fn device_icon_color(class: &DeviceClass, mode: ThemeMode) -> Color32 {
    let p = mode.palette();
    if !mode.is_stylized() {
        return p.text_muted;
    }
    match class {
        DeviceClass::Display => p.accent_primary,
        DeviceClass::Network | DeviceClass::Wireless | DeviceClass::Bluetooth => p.accent_secondary,
        DeviceClass::Audio => p.violet,
        DeviceClass::Storage => p.warn,
        DeviceClass::UsbController => p.ok,
        DeviceClass::Firmware => p.warn_strong,
        _ => p.text_muted,
    }
}

fn regression_detail(kind: &diagnostics::RegressionKind, lang: ResolvedLang) -> String {
    match kind {
        diagnostics::RegressionKind::DeviceError { code } => {
            if let Some(hint) =
                diagnostics::windows_error_explanation(*code, lang == ResolvedLang::PtBr)
            {
                format!(
                    "{} {code}: {hint}",
                    tr(lang, "erro de dispositivo", "device error")
                )
            } else {
                format!("{} {code}", tr(lang, "erro de dispositivo", "device error"))
            }
        }
        diagnostics::RegressionKind::LostDriver => tr(
            lang,
            "estava OK e ficou sem driver após a atualização",
            "was OK and lost its driver after updating",
        )
        .into(),
        diagnostics::RegressionKind::DeviceRemoved => tr(
            lang,
            "hardware crítico desapareceu do sistema após a atualização",
            "critical hardware disappeared from the system after updating",
        )
        .into(),
    }
}

fn device_status_text(status: &DeviceStatus, lang: ResolvedLang) -> String {
    match status {
        DeviceStatus::Ok => "OK".into(),
        DeviceStatus::NoDriver => tr(lang, "sem driver", "no driver").into(),
        DeviceStatus::Disabled => tr(lang, "desativado", "disabled").into(),
        DeviceStatus::Error { code } => format!("{} {code}", tr(lang, "erro", "error")),
        DeviceStatus::Unknown => tr(lang, "desconhecido", "unknown").into(),
    }
}

fn status_badge(
    ui: &mut Ui,
    status: &DeviceStatus,
    optional: bool,
    mode: ThemeMode,
    lang: ResolvedLang,
) {
    let p = mode.palette();
    let vice = mode.is_stylized();
    let (label, color) = match status {
        DeviceStatus::Ok => ("OK", p.ok),
        DeviceStatus::NoDriver if optional => (tr(lang, "AUXILIAR", "HELPER"), p.info),
        DeviceStatus::NoDriver => (tr(lang, "SEM DRIVER", "NO DRIVER"), p.warn),
        DeviceStatus::Disabled => (tr(lang, "desativado", "disabled"), p.text_dim),
        DeviceStatus::Error { code } => {
            let text = format!("{} {code}", tr(lang, "ERRO", "ERROR"));
            let resp = ui
                .horizontal(|ui| {
                    theme::pill(
                        ui,
                        &text,
                        p.error,
                        p.error.gamma_multiply(if p.is_light { 0.12 } else { 0.18 }),
                        p.error.gamma_multiply(0.75),
                    );
                })
                .response;
            if let Some(hint) =
                diagnostics::windows_error_explanation(*code, lang == ResolvedLang::PtBr)
            {
                resp.on_hover_text(hint);
            }
            return;
        }
        DeviceStatus::Unknown => ("?", p.text_muted),
    };
    if vice {
        theme::pill(
            ui,
            label,
            color,
            color.gamma_multiply(if p.is_light { 0.12 } else { 0.16 }),
            color.gamma_multiply(0.65),
        );
    } else {
        ui.label(RichText::new(label).color(color));
    }
}

fn risk_badge(ui: &mut Ui, risk: RiskLevel, mode: ThemeMode, lang: ResolvedLang) {
    let p = mode.palette();
    let (label, color) = match risk {
        RiskLevel::Low => (tr(lang, "baixo", "low"), p.ok),
        RiskLevel::Medium => (tr(lang, "médio", "medium"), p.warn),
        RiskLevel::High => (tr(lang, "ALTO", "HIGH"), p.error),
    };
    if mode.is_stylized() {
        theme::pill(
            ui,
            label,
            color,
            color.gamma_multiply(if p.is_light { 0.12 } else { 0.16 }),
            color.gamma_multiply(0.65),
        );
    } else {
        ui.label(RichText::new(label).color(color));
    }
}

fn reboot_badge(ui: &mut Ui, reboot: RebootRequirement, mode: ThemeMode, lang: ResolvedLang) {
    let p = mode.palette();
    let vice = mode.is_stylized();
    match reboot {
        RebootRequirement::No => {
            ui.label(RichText::new(tr(lang, "não", "no")).color(p.text_dim));
        }
        RebootRequirement::Possible => {
            let label = tr(lang, "talvez", "maybe");
            if vice {
                theme::pill(
                    ui,
                    label,
                    p.warn,
                    p.warn.gamma_multiply(if p.is_light { 0.12 } else { 0.15 }),
                    p.warn.gamma_multiply(0.55),
                );
            } else {
                ui.label(label);
            }
        }
        RebootRequirement::Required => {
            let label = tr(lang, "sim", "yes");
            if vice {
                theme::pill(
                    ui,
                    label,
                    p.warn_strong,
                    p.warn_strong
                        .gamma_multiply(if p.is_light { 0.12 } else { 0.18 }),
                    p.warn_strong.gamma_multiply(0.75),
                );
            } else {
                ui.label(RichText::new(label).color(p.warn_strong));
            }
        }
    }
}

fn outcome_text(outcome: &PlanOutcome, lang: ResolvedLang) -> String {
    match outcome {
        PlanOutcome::Completed => tr(lang, "concluído", "completed").into(),
        PlanOutcome::PartiallyCompleted => {
            tr(lang, "concluído em parte", "partially completed").into()
        }
        PlanOutcome::Aborted { reason } => {
            format!("{}: {reason}", tr(lang, "interrompido", "aborted"))
        }
        PlanOutcome::Cancelled => tr(lang, "cancelado", "cancelled").into(),
        PlanOutcome::Rejected { reason } => {
            format!("{}: {reason}", tr(lang, "recusado", "rejected"))
        }
    }
}

fn restore_point_text(status: &RestorePointStatus, lang: ResolvedLang) -> String {
    match status {
        RestorePointStatus::NotApplicable => "-".into(),
        RestorePointStatus::Created { sequence_number } => format!(
            "{} ({}{sequence_number})",
            tr(lang, "criado", "created"),
            tr(lang, "nº ", "#")
        ),
        RestorePointStatus::SkippedFrequencyLimit => {
            tr(lang, "não criado (limite de 24 h)", "skipped (24h limit)").into()
        }
        RestorePointStatus::Disabled => tr(lang, "desativado", "disabled").into(),
        RestorePointStatus::Failed { message } => {
            format!("{}: {message}", tr(lang, "falhou", "failed"))
        }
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

fn phase_label(phase: Phase, lang: ResolvedLang) -> &'static str {
    match phase {
        Phase::Prepare => tr(lang, "preparar", "prepare"),
        Phase::Backup => "backup",
        Phase::Verify => tr(lang, "verificar", "verify"),
        Phase::Apply => tr(lang, "aplicar", "apply"),
    }
}

fn step_text(platform: Platform, step: &Step, lang: ResolvedLang) -> String {
    match &step.kind {
        StepKind::Run(spec) => format!("$ {}", command_line(platform, spec)),
        StepKind::Verify(check) => format!(
            "✓ {}",
            match check {
                Verification::Sha256 { path, expected } => format!(
                    "{} {path} = {expected}",
                    tr(lang, "SHA-256 de", "SHA-256 of")
                ),
                Verification::Authenticode { path, policy } => format!(
                    "{} ({policy}) {} {path}",
                    tr(lang, "assinatura", "signature"),
                    tr(lang, "de", "of")
                ),
                Verification::DriverPackageSignature { inf, policy } => format!(
                    "{} ({policy}) {} {inf}",
                    tr(lang, "assinatura", "signature"),
                    tr(lang, "do catálogo de", "of catalog for")
                ),
                Verification::BackupIntact { backup } => format!(
                    "{} {backup}",
                    tr(lang, "SHA-256 do backup", "SHA-256 of backup")
                ),
            }
        ),
        StepKind::Record(op) => format!(
            "• {}",
            match op {
                RecordOp::CreateDir { path, .. } => {
                    format!("{} {path}", tr(lang, "criar", "create"))
                }
                RecordOp::EnsureNoLinks { path } => format!(
                    "{} {path}",
                    tr(lang, "recusar links dentro de", "reject symlinks inside")
                ),
                RecordOp::StateSnapshot { slot } => format!(
                    "{} {slot}",
                    tr(
                        lang,
                        "registrar versões no backup",
                        "record versions in backup"
                    )
                ),
                RecordOp::StagePackage { inf, dest } => format!(
                    "{} {inf} {} {dest}",
                    tr(lang, "copiar o pacote de", "stage package from"),
                    tr(lang, "para", "to")
                ),
                RecordOp::CommitBackup { slot } => format!(
                    "{} {slot} ({})",
                    tr(lang, "publicar o backup", "commit backup"),
                    tr(lang, "SHA-256 de cada arquivo", "SHA-256 of every file")
                ),
                RecordOp::DeleteBackup { backup } => format!(
                    "{} {backup}",
                    tr(
                        lang,
                        "apagar permanentemente o backup",
                        "permanently delete backup"
                    )
                ),
                RecordOp::SetRetention { keep_last, .. } => format!(
                    "{} {keep_last} backup(s))",
                    tr(
                        lang,
                        "aplicar retenção (manter últimos",
                        "apply retention (keep latest"
                    )
                ),
            }
        ),
    }
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, launch: LaunchOptions) -> anyhow::Result<Self> {
        let (tx, rx): (Sender<Msg>, Receiver<Msg>) = channel();
        let tasks = Tasks::new(tx, cc.egui_ctx.clone())?;
        let user_paths = UserPaths::discover();
        let settings = Settings::load(user_paths.as_ref().map(|p| p.config.as_path()));
        theme::apply(&cc.egui_ctx, settings.theme, settings.ui_scale);
        let brand_icon = cc.egui_ctx.load_texture(
            "drivercalango-brand-icon",
            egui::ColorImage::from_rgba_unmultiplied(
                [64, 64],
                include_bytes!("../assets/icon-64.rgba"),
            ),
            egui::TextureOptions::LINEAR,
        );
        let initial_tab = match launch
            .initial_tab
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("devices" | "dispositivos") => Tab::Devices,
            Some("updates" | "atualizacoes") => Tab::Updates,
            Some("backups") => Tab::Backups,
            Some("history" | "historico") => Tab::History,
            Some("log" | "registro") => Tab::Log,
            Some("settings" | "configuracoes") => Tab::Settings,
            _ => Tab::Overview,
        };
        let mut app = Self {
            tasks,
            rx,
            user_paths,
            settings,
            settings_dirty: None,
            tab: initial_tab,
            busy: None,
            progress_steps: None,
            self_update_progress: None,
            self_update_checking: false,
            restart_required_after_self_update: None,
            schedule_busy: false,
            exporting_kit: false,
            staging_in_flight: false,
            picker_open: false,
            kit_inf_dir: None,
            report: None,
            metrics: ScanMetrics::default(),
            regressions: None,
            search: None,
            selected: BTreeSet::new(),
            updates_filter: String::new(),
            updates_source_filter: None,
            show_ignored: false,
            detail_candidate: None,
            devices_filter: String::new(),
            devices_class_filter: None,
            devices_only_problems: false,
            devices_include_optional: false,
            lookup_modal: None,
            lookup_copied: false,
            log_copied: false,
            copied_path: None,
            planned: None,
            backups: Vec::new(),
            backup_audit: None,
            verifying_all_backups: false,
            rollback_picker: None,
            history: Vec::new(),
            history_search: String::new(),
            history_outcome_filter: HistoryOutcomeFilter::All,
            schedule_status: None,
            driver_store: None,
            linux_kernels: None,
            linux_orphans: None,
            saved_scans: Vec::new(),
            diff_before_idx: 0,
            diff_after_idx: None,
            diff_modal: None,
            profile_modal: None,
            last_watch_tick: Instant::now(),
            watch_in_flight: false,
            force_quit: false,
            log: Vec::new(),
            toasts: Vec::new(),
            next_toast_id: 1,
            last_toast_tick: Instant::now(),
            release: None,
            show_release_notes: false,
            brand_icon,
        };
        if launch.start_minimized {
            cc.egui_ctx
                .send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        }
        let lang = app.lang();
        app.start(
            tr(
                lang,
                "Lendo dispositivos e drivers…",
                "Scanning devices and drivers…",
            ),
            tasks::scan,
        );
        app.tasks.spawn_blocking(tasks::list_backups);
        let history_paths = app.user_paths.clone();
        app.tasks
            .spawn_blocking(move || tasks::load_audit_history(history_paths));
        let scans_paths = app.user_paths.clone();
        app.tasks
            .spawn_blocking(move || tasks::list_saved_scans_task(scans_paths));
        let sched_services = app.services();
        app.tasks.spawn(tasks::schedule_status(
            sched_services,
            OpContext::detached(),
        ));
        if app.settings.check_self_update {
            app.tasks
                .spawn_blocking(move || tasks::check_self_update(false, lang));
        }
        Ok(app)
    }

    fn set_report(&mut self, report: ScanReport) {
        self.metrics = ScanMetrics::from_report(&report);
        self.report = Some(report);
    }

    const fn theme_mode(&self) -> ThemeMode {
        self.settings.theme
    }

    const fn is_vice(&self) -> bool {
        self.settings.theme.is_stylized()
    }

    fn push_log(&mut self, level: LogLevel, text: impl Into<String>) {
        self.log.push(LogEntry {
            level,
            text: text.into(),
        });
        if self.log.len() > 5_000 {
            self.log.drain(..1_000);
        }
    }

    fn set_notice(&mut self, ok: bool, text: String) {
        if self.toasts.is_empty() {
            self.last_toast_tick = Instant::now();
        }
        let id = self.next_toast_id;
        self.next_toast_id = self.next_toast_id.wrapping_add(1).max(1);
        let ttl = if ok {
            TOAST_OK_TTL_SECS
        } else {
            TOAST_ERR_TTL_SECS
        };
        self.toasts.push(Toast {
            id,
            ok,
            text,
            remaining_secs: ttl,
            total_secs: ttl,
        });
        while self.toasts.len() > MAX_TOASTS {
            if let Some(pos) = self.toasts.iter().position(|t| t.ok) {
                self.toasts.remove(pos);
            } else {
                self.toasts.remove(0);
            }
        }
    }

    fn mark_settings_dirty(&mut self, ignored_changed: bool) {
        let merged_ignored = ignored_changed || self.settings_dirty.is_some_and(|(_, prev)| prev);
        self.settings_dirty = Some((Instant::now(), merged_ignored));
    }

    fn flush_settings(&mut self) {
        if let Some((_, ignored_changed)) = self.settings_dirty.take() {
            let cfg_dir = self.user_paths.as_ref().map(|p| p.config.as_path());
            if ignored_changed {
                self.settings.save(cfg_dir);
            } else {
                self.settings.save_gui_only(cfg_dir);
            }
        }
    }

    fn switch_tab(&mut self, target: Tab) {
        if self.tab == Tab::Settings && target != Tab::Settings {
            self.flush_settings();
        }
        self.tab = target;
    }

    const fn can_run_elevated(&self) -> bool {
        self.busy.is_none()
            && self.self_update_progress.is_none()
            && self.restart_required_after_self_update.is_none()
    }

    fn restart_self_after_update(&mut self, ctx: &egui::Context) {
        let lang = self.lang();
        self.flush_settings();
        let target = tasks::resolved_appimage_path().or_else(|| {
            std::env::current_exe().ok().map(|exe| {
                let s = exe.to_string_lossy();
                if let Some(stripped) = s.strip_suffix(" (deleted)") {
                    PathBuf::from(stripped)
                } else {
                    exe
                }
            })
        });
        let Some(exe) = target else {
            self.set_notice(
                false,
                tr(
                    lang,
                    "Não foi possível localizar o executável atualizado; feche e abra o DriverCalango manualmente.",
                    "Could not locate the updated executable; please close and reopen DriverCalango manually.",
                )
                .into(),
            );
            return;
        };
        match std::process::Command::new(&exe).spawn() {
            Ok(_) => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Err(err) => {
                self.set_notice(
                    false,
                    format!(
                        "{}: {err}",
                        tr(
                            lang,
                            "Falha ao reiniciar o DriverCalango",
                            "Failed to restart DriverCalango"
                        )
                    ),
                );
            }
        }
    }

    fn lang(&self) -> ResolvedLang {
        self.settings.language.resolve()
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
        self.push_log(LogLevel::Section, format!("— {label}"));
        self.busy = Some((label.to_owned(), cancel));
        self.tasks.spawn(task(self.services(), ctx));
    }

    fn handle(&mut self, msg: Msg) {
        let lang = self.lang();
        let finished = !matches!(
            msg,
            Msg::Progress(_)
                | Msg::Backups(_)
                | Msg::BackupManifestLoaded(_)
                | Msg::BackupsAudited(_)
                | Msg::Verified(_)
                | Msg::SavedScans(_)
                | Msg::ProfilePicked(_)
                | Msg::ProfileLoaded(_)
                | Msg::BackgroundWatchFinished(_)
                | Msg::SelfUpdate { .. }
                | Msg::SelfUpdateProgress(_, _)
                | Msg::SelfUpdateInstalled(_)
                | Msg::Info(_)
                | Msg::ExportFinished(_)
                | Msg::FolderPicked(_)
                | Msg::ExportTargetPicked(_, _)
                | Msg::DriversStaged(_)
                | Msg::History(_)
                | Msg::Schedule { .. }
                | Msg::Diff(_)
                | Msg::KitFolderPicked(_)
                | Msg::TaskPanicked(_)
        );
        if finished {
            self.busy = None;
            self.progress_steps = None;
        }
        match msg {
            Msg::Cancelled => {
                if self.search.is_none() {
                    self.kit_inf_dir = None;
                }
                let notice = tr(lang, "Operação cancelada.", "Operation cancelled.").to_owned();
                self.push_log(LogLevel::Info, notice.clone());
                self.set_notice(true, notice);
            }
            Msg::TaskPanicked(err) => {
                self.busy = None;
                self.progress_steps = None;
                self.picker_open = false;
                self.self_update_checking = false;
                self.schedule_busy = false;
                self.exporting_kit = false;
                self.staging_in_flight = false;
                self.self_update_progress = None;
                self.push_log(
                    LogLevel::Error,
                    format!("{}: {err}", tr(lang, "erro interno", "internal error")),
                );
                self.set_notice(false, err);
            }
            Msg::Scanned {
                result: Ok(report),
                post_apply,
            } => {
                let report = *report;
                let reboot_required = report.capabilities.reboot_required == Some(true);
                self.push_log(
                    LogLevel::Ok,
                    format!(
                        "Scan: {} {}, {} {}",
                        report.inventory.devices.len(),
                        tr(lang, "dispositivo(s)", "device(s)"),
                        report.warnings.len(),
                        tr(lang, "aviso(s)", "warning(s)"),
                    ),
                );
                self.set_report(report);
                let scans_paths = self.user_paths.clone();
                self.tasks
                    .spawn_blocking(move || tasks::list_saved_scans_task(scans_paths));
                if let Some((backup_id, regressions)) = post_apply {
                    if regressions.is_empty() {
                        self.regressions = None;
                    } else {
                        let count = regressions.len();
                        for r in &regressions {
                            self.push_log(
                                LogLevel::Warn,
                                format!(
                                    "{}: {} {}: {}",
                                    tr(lang, "aviso", "warning"),
                                    tr(
                                        lang,
                                        "regressão pós-atualização em",
                                        "post-update regression on"
                                    ),
                                    r.device_name,
                                    regression_detail(&r.kind, lang)
                                ),
                            );
                        }
                        self.regressions = Some((backup_id, regressions, reboot_required));
                        self.switch_tab(Tab::Overview);
                        self.set_notice(
                            false,
                            format!(
                                "{count} {}",
                                tr(
                                    lang,
                                    "regressão(ões) detectada(s) após a atualização — veja o alerta na Visão geral para desfazer.",
                                    "regression(s) detected after updating — check Overview to roll back."
                                )
                            ),
                        );
                    }
                } else if let Some((_, findings, _)) = &self.regressions {
                    // Só limpa o alerta de regressão quando TODOS os dispositivos afetados
                    // voltaram a aparecer no inventário com status OK (evita ocultar um dispositivo desaparecido).
                    let all_recovered = self.report.as_ref().is_some_and(|rep| {
                        findings.iter().all(|f| {
                            rep.inventory
                                .devices
                                .iter()
                                .any(|d| d.id == f.device_id && d.status == DeviceStatus::Ok)
                        })
                    });
                    if all_recovered {
                        self.regressions = None;
                    }
                }
            }
            Msg::Updates(Ok(found)) => {
                let (report, search) = *found;
                self.settings
                    .reload_ignored(self.user_paths.as_ref().map(|p| p.config.as_path()));
                self.selected = search
                    .candidates
                    .iter()
                    .filter(|c| {
                        c.risk != RiskLevel::High
                            && !self.settings.ignored_updates.contains(&c.id)
                            && !self.settings.is_pinned(&c.id)
                    })
                    .map(|c| c.id.clone())
                    .collect();
                self.updates_source_filter = None;
                self.detail_candidate = None;
                self.push_log(
                    LogLevel::Ok,
                    format!(
                        "{}: {} {}",
                        tr(lang, "Atualizações", "Updates"),
                        search.candidates.len(),
                        tr(lang, "encontrada(s)", "found"),
                    ),
                );
                self.set_report(report);
                let scans_paths = self.user_paths.clone();
                self.tasks
                    .spawn_blocking(move || tasks::list_saved_scans_task(scans_paths));
                self.search = Some(search);
                self.switch_tab(Tab::Updates);
            }
            Msg::Planned(Ok(planned)) => self.planned = Some(*planned),
            Msg::Progress(event) => match event {
                ProgressEvent::ScanPhase { name } => {
                    self.push_log(LogLevel::Info, format!("· {name}"));
                }
                ProgressEvent::ActionStarted {
                    action_id,
                    description,
                } => {
                    self.push_log(
                        LogLevel::Step,
                        format!("▶ {:>3}  {description}", action_id + 1),
                    );
                }
                ProgressEvent::Output { line, .. } => {
                    self.push_log(LogLevel::Output, format!("      │ {line}"));
                }
                ProgressEvent::ActionFinished { action_id, status } => {
                    if let Some((done, total)) = &mut self.progress_steps {
                        *done = (*done + 1).min(*total);
                    }
                    let level = match status {
                        ActionStatus::Failed => LogLevel::Error,
                        ActionStatus::SucceededWithWarning => LogLevel::Warn,
                        ActionStatus::Succeeded | ActionStatus::SucceededRebootRequired => {
                            LogLevel::Ok
                        }
                        ActionStatus::NotRun => LogLevel::Info,
                    };
                    self.push_log(
                        level,
                        format!("  {:>3}  {}", action_id + 1, status_label(status, lang)),
                    );
                }
                ProgressEvent::Warning { message } => {
                    self.push_log(
                        LogLevel::Warn,
                        format!("{}: {message}", tr(lang, "aviso", "warning")),
                    );
                }
            },
            Msg::Applied {
                kind,
                result: Ok(outcome),
            } => {
                for (title, report) in [
                    (tr(lang, "Sistema", "System"), &outcome.elevated),
                    (tr(lang, "Aplicativos", "Apps"), &outcome.user),
                ] {
                    if let Some(report) = report {
                        let level = match report.outcome {
                            PlanOutcome::Completed => LogLevel::Ok,
                            PlanOutcome::PartiallyCompleted | PlanOutcome::Cancelled => {
                                LogLevel::Warn
                            }
                            PlanOutcome::Aborted { .. } | PlanOutcome::Rejected { .. } => {
                                LogLevel::Error
                            }
                        };
                        self.push_log(
                            level,
                            format!("{title}: {}", outcome_text(&report.outcome, lang)),
                        );
                    }
                }
                let backup_id = outcome.elevated.as_ref().and_then(|r| r.backup.clone());
                let pre_apply_report = self.report.clone();
                let check_regressions = matches!(
                    kind,
                    PlanKind::Update
                        | PlanKind::RepairDkms
                        | PlanKind::RestoreKitLinux(_)
                        | PlanKind::ProfileSync(_)
                ) && outcome.elevated.is_some();
                if let PlanKind::RollbackSelective {
                    ref id,
                    pin_after: true,
                    ref targets,
                } = kind
                    && outcome.succeeded()
                {
                    let cfg_dir = self.user_paths.as_ref().map(|p| p.config.as_path());
                    for target in targets {
                        let pin_id = match target {
                            UpdateTarget::Package { name } => format!("pkg:{name}"),
                            UpdateTarget::Firmware { device_id } => format!("fwupd:{device_id}"),
                            UpdateTarget::App { id } => id.clone(),
                            UpdateTarget::Device(dev) => dev.0.clone(),
                        };
                        self.settings.add_pin(
                            cfg_dir,
                            pin_id,
                            None,
                            Some(format!("Rollback {id}")),
                        );
                    }
                }
                self.set_notice(outcome.succeeded(), summary(&outcome, lang));
                self.planned = None;
                self.search = None;
                self.kit_inf_dir = None;
                self.selected.clear();
                self.detail_candidate = None;
                self.driver_store = None;
                self.linux_kernels = None;
                self.linux_orphans = None;
                self.backup_audit = None;
                self.tasks.spawn_blocking(tasks::list_backups);
                let history_paths = self.user_paths.clone();
                self.tasks
                    .spawn_blocking(move || tasks::load_audit_history(history_paths));
                if check_regressions {
                    self.start(
                        tr(
                            lang,
                            "Atualizando inventário e checando regressões…",
                            "Refreshing inventory and checking for regressions…",
                        ),
                        move |services, ctx| {
                            tasks::scan_after_apply(services, pre_apply_report, backup_id, ctx)
                        },
                    );
                } else {
                    self.regressions = None;
                    self.start(
                        tr(
                            lang,
                            "Atualizando inventário do sistema…",
                            "Refreshing system inventory…",
                        ),
                        tasks::scan,
                    );
                }
            }
            Msg::Backups(Ok(list)) => self.backups = list,
            Msg::BackupManifestLoaded(Ok(manifest)) => {
                let manifest = *manifest;
                let selected_indices: BTreeSet<usize> = manifest
                    .entries
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| e.is_restorable())
                    .map(|(i, _)| i)
                    .collect();
                if selected_indices.is_empty() {
                    self.set_notice(
                        false,
                        tr(
                            lang,
                            "Este backup não contém itens restauráveis.",
                            "This backup contains no restorable entries.",
                        )
                        .to_owned(),
                    );
                } else {
                    self.rollback_picker = Some(RollbackPickerState {
                        manifest,
                        selected_indices,
                        pin_after: false,
                    });
                }
            }
            Msg::BackupManifestLoaded(Err(err)) => {
                self.push_log(
                    LogLevel::Error,
                    format!("{}: {err}", tr(lang, "erro", "error")),
                );
                self.set_notice(false, err);
            }
            Msg::BackupsAudited(Ok(audit)) => {
                self.verifying_all_backups = false;
                let ok = audit.corrupt_count == 0;
                let msg = format!(
                    "{}: {} {} · {} {} · {}",
                    tr(lang, "Auditoria SHA-256", "SHA-256 audit"),
                    audit.intact_count,
                    tr(lang, "íntegro(s)", "intact"),
                    audit.corrupt_count,
                    tr(lang, "corrompido(s)", "corrupted"),
                    size_text(audit.total_bytes),
                );
                self.push_log(if ok { LogLevel::Ok } else { LogLevel::Error }, msg.clone());
                self.set_notice(ok, msg);
                self.backup_audit = Some(audit);
            }
            Msg::BackupsAudited(Err(err)) => {
                self.verifying_all_backups = false;
                self.set_notice(false, err);
            }
            Msg::LinuxMaintenance(Ok((kernels, orphans))) => {
                let rem = kernels.iter().filter(|k| k.removable).count();
                self.push_log(
                    LogLevel::Ok,
                    format!(
                        "Linux: {} {} ({} {}), {} {}",
                        kernels.len(),
                        tr(lang, "kernel(s)", "kernel(s)"),
                        rem,
                        tr(lang, "removível(is)", "removable"),
                        orphans.total_items(),
                        tr(lang, "órfão(s)", "orphan(s)"),
                    ),
                );
                self.linux_kernels = Some(kernels);
                self.linux_orphans = Some(orphans);
            }
            Msg::LinuxMaintenance(Err(err)) => {
                self.push_log(
                    LogLevel::Error,
                    format!("{}: {err}", tr(lang, "erro", "error")),
                );
                self.set_notice(false, err);
            }
            Msg::SavedScans(scans) => {
                if self.diff_before_idx >= scans.len() {
                    self.diff_before_idx = scans.len().saturating_sub(1).min(1);
                }
                if self.diff_after_idx.is_some_and(|idx| idx >= scans.len()) {
                    self.diff_after_idx = None;
                }
                self.saved_scans = scans;
            }
            Msg::ProfilePicked(picked) => {
                self.picker_open = false;
                if let Some(path) = picked
                    && let Some(report) = self.report.clone()
                {
                    self.tasks
                        .spawn_blocking(move || tasks::load_and_diff_profile(path, report, lang));
                }
            }
            Msg::ProfileLoaded(Ok(pair)) => {
                self.profile_modal = Some(*pair);
            }
            Msg::ProfileLoaded(Err(err)) => {
                self.set_notice(false, err);
            }
            Msg::BackgroundWatchFinished(note) => {
                self.watch_in_flight = false;
                self.last_watch_tick = Instant::now();
                if let Some(msg) = note {
                    self.push_log(LogLevel::Warn, format!("[watch] {msg}"));
                }
            }
            Msg::History(entries) => self.history = entries,
            Msg::Schedule {
                manual,
                result: Ok(status),
            } => {
                self.schedule_busy = false;
                if manual {
                    let msg = if status.enabled {
                        status.detail.clone().unwrap_or_else(|| {
                            tr(
                                lang,
                                "Agendamento automático ativado.",
                                "Automatic schedule enabled.",
                            )
                            .into()
                        })
                    } else {
                        tr(
                            lang,
                            "Agendamento automático desativado.",
                            "Automatic schedule disabled.",
                        )
                        .into()
                    };
                    self.set_notice(true, msg);
                }
                self.schedule_status = Some(status);
            }
            Msg::Schedule {
                manual,
                result: Err(err),
            } => {
                self.schedule_busy = false;
                tracing::info!(error = %err, "agendamento indisponível");
                if manual {
                    self.set_notice(false, err);
                }
            }
            Msg::DriverStore(Ok(list)) => {
                self.push_log(
                    LogLevel::Ok,
                    format!(
                        "Driver Store: {} {}",
                        list.len(),
                        tr(
                            lang,
                            "pacote(s) de terceiros analisado(s)",
                            "third-party package(s) analyzed"
                        ),
                    ),
                );
                self.driver_store = Some(list);
            }
            Msg::Diff(Ok(diff)) => self.diff_modal = Some(*diff),
            Msg::Diff(Err(err)) => self.set_notice(false, err),
            Msg::KitFolderPicked(picked) => {
                self.picker_open = false;
                if let Some(dir) = picked {
                    if self.busy.is_none() && self.planned.is_none() {
                        self.start(
                            tr(
                                lang,
                                "Verificando integridade SHA-256 do Kit de Formatação…",
                                "Verifying Formatting Kit SHA-256 integrity…",
                            ),
                            move |_services, ctx| tasks::verify_kit_dir_async(dir, ctx),
                        );
                    } else {
                        self.set_notice(
                            false,
                            tr(
                                lang,
                                "Aguarde a operação ou revisão atual terminar antes de restaurar um Kit.",
                                "Wait for the current operation or review dialog to finish before restoring a Kit.",
                            )
                            .to_owned(),
                        );
                    }
                }
            }
            Msg::KitVerified(Ok(None)) => {
                self.picker_open = false;
            }
            Msg::KitVerified(Ok(Some(kit))) => {
                self.picker_open = false;
                self.push_log(
                    LogLevel::Ok,
                    format!(
                        "{} (SHA-256 OK): {} ({} {}, {} {})",
                        tr(
                            lang,
                            "Kit de Formatação verificado",
                            "Formatting Kit verified"
                        ),
                        kit.manifest.id,
                        kit.verified_files,
                        tr(lang, "arquivo(s)", "file(s)"),
                        kit.exported_drivers,
                        tr(lang, "driver(s)", "driver(s)"),
                    ),
                );
                if Platform::current() == Some(Platform::Windows)
                    && let Some(drivers_dir) = kit.drivers_dir.clone()
                {
                    if self.busy.is_none() && self.planned.is_none() {
                        self.kit_inf_dir = Some(drivers_dir.clone());
                        self.set_notice(
                            true,
                            format!(
                                "{} {} {} {}. {}",
                                tr(
                                    lang,
                                    "Kit verificado (SHA-256 OK):",
                                    "Kit verified (SHA-256 OK):"
                                ),
                                kit.exported_drivers,
                                tr(lang, "driver(s) pronto(s) em", "driver(s) ready in"),
                                drivers_dir.display(),
                                tr(
                                    lang,
                                    "Buscando correspondências WHQL (offline)…",
                                    "Matching WHQL drivers (offline)…"
                                ),
                            ),
                        );
                        self.start(
                            tr(
                                lang,
                                "Analisando drivers do Kit de Formatação (WHQL)…",
                                "Scanning Formatting Kit drivers (WHQL)…",
                            ),
                            move |services, ctx| {
                                tasks::find_updates_restore_kit(services, drivers_dir, ctx)
                            },
                        );
                    } else {
                        self.set_notice(
                            false,
                            tr(
                                lang,
                                "Kit verificado (SHA-256 OK), mas outra operação ou revisão está aberta; feche-a e tente novamente.",
                                "Kit verified (SHA-256 OK), but another operation or review dialog is open; close it and try again.",
                            )
                            .to_owned(),
                        );
                    }
                } else if Platform::current() == Some(Platform::Linux)
                    && kit.manifest.system.platform == Platform::Linux
                {
                    for entry in &kit.manifest.entries {
                        self.push_log(LogLevel::Info, format!("  • {}", entry.summary()));
                    }
                    if self.can_run_elevated() && self.planned.is_none() {
                        let kit_box = *kit;
                        self.set_notice(
                            true,
                            format!(
                                "{} {} ({} {}). {}",
                                tr(
                                    lang,
                                    "Kit Linux verificado (SHA-256 OK):",
                                    "Linux Kit verified (SHA-256 OK):"
                                ),
                                kit_box.manifest.id,
                                kit_box.verified_files,
                                tr(lang, "arquivo(s)", "file(s)"),
                                tr(
                                    lang,
                                    "Montando plano de restauração de pacotes/Snaps/Flatpaks…",
                                    "Building package/Snap/Flatpak restore plan…"
                                ),
                            ),
                        );
                        self.start(
                            tr(
                                lang,
                                "Montando plano de restauração do Kit Linux…",
                                "Building Linux Formatting Kit restore plan…",
                            ),
                            move |services, ctx| {
                                tasks::plan_restore_kit_linux(services, kit_box, ctx)
                            },
                        );
                    } else {
                        self.set_notice(
                            false,
                            format!(
                                "{} {} — {}",
                                tr(
                                    lang,
                                    "Kit Linux verificado (SHA-256 OK):",
                                    "Linux Kit verified (SHA-256 OK):"
                                ),
                                kit.manifest.id,
                                tr(
                                    lang,
                                    "não foi possível iniciar a restauração agora (reinicie após atualização ou conclua a operação em andamento).",
                                    "could not start restoration right now (restart after self-update or finish the active operation)."
                                ),
                            ),
                        );
                    }
                } else {
                    for entry in &kit.manifest.entries {
                        self.push_log(LogLevel::Info, format!("  • {}", entry.summary()));
                    }
                    self.set_notice(
                        true,
                        format!(
                            "{} {} ({} {}, {} {} — {}).",
                            tr(
                                lang,
                                "Kit verificado (SHA-256 OK): backup",
                                "Kit verified (SHA-256 OK): backup"
                            ),
                            kit.manifest.id,
                            kit.verified_files,
                            tr(lang, "arquivo(s)", "file(s)"),
                            kit.manifest.entries.len(),
                            tr(lang, "item(ns) íntegros", "intact item(s)"),
                            tr(lang, "detalhes no Registro", "details in Log"),
                        ),
                    );
                }
            }
            Msg::KitVerified(Err(err)) => {
                self.picker_open = false;
                self.set_notice(false, err);
            }
            Msg::DriversStaged(Ok(dir)) => {
                self.staging_in_flight = false;
                self.kit_inf_dir = None;
                self.settings.inf_dir = dir.to_string_lossy().into_owned();
                self.settings
                    .save_gui_only(self.user_paths.as_ref().map(|p| p.config.as_path()));
                self.set_notice(
                    true,
                    format!(
                        "{} {}",
                        tr(lang, "Pasta de drivers carregada:", "Driver folder loaded:"),
                        dir.display()
                    ),
                );
                if self.busy.is_none() && self.planned.is_none() {
                    self.start(
                        tr(
                            lang,
                            "Analisando drivers arrastados (WHQL)…",
                            "Scanning dropped drivers (WHQL)…",
                        ),
                        tasks::find_updates,
                    );
                }
            }
            Msg::DriversStaged(Err(err)) => {
                self.staging_in_flight = false;
                self.set_notice(false, err);
            }
            Msg::SelfUpdateProgress(done, total) => {
                self.self_update_progress = Some((done, total));
            }
            Msg::SelfUpdateInstalled(result) => {
                self.self_update_progress = None;
                match result {
                    Ok(installed) => {
                        self.release = None;
                        self.show_release_notes = false;
                        match installed {
                            calango_updater::Installed::Replaced { version } => {
                                let ver = version.to_string();
                                self.restart_required_after_self_update = Some(ver.clone());
                                self.push_log(
                                    LogLevel::Ok,
                                    format!(
                                        "DriverCalango {ver} {}",
                                        tr(
                                            lang,
                                            "instalado — reinicie o programa para concluir.",
                                            "installed — restart the app to finish."
                                        )
                                    ),
                                );
                                self.set_notice(
                                    true,
                                    format!(
                                        "DriverCalango {ver} {}",
                                        tr(
                                            lang,
                                            "instalado! Clique em Reiniciar DriverCalango no topo.",
                                            "installed! Click Restart DriverCalango at the top."
                                        )
                                    ),
                                );
                            }
                            calango_updater::Installed::InstallerStarted { version } => {
                                let ver = version.to_string();
                                self.restart_required_after_self_update = Some(ver.clone());
                                self.push_log(
                                    LogLevel::Ok,
                                    format!(
                                        "{} DriverCalango {ver}.",
                                        tr(
                                            lang,
                                            "Instalador iniciado para",
                                            "Installer started for"
                                        )
                                    ),
                                );
                                self.set_notice(
                                    true,
                                    format!(
                                        "{} DriverCalango {ver} {}",
                                        tr(lang, "Instalador do", "Installer for"),
                                        tr(
                                            lang,
                                            "iniciado; feche o DriverCalango para concluir a atualização.",
                                            "started; close DriverCalango to finish updating."
                                        )
                                    ),
                                );
                            }
                        }
                    }
                    Err(err) => {
                        self.push_log(
                            LogLevel::Error,
                            format!("{}: {err}", tr(lang, "erro", "error")),
                        );
                        self.set_notice(false, err);
                    }
                }
            }
            Msg::ExportFinished(result) => {
                self.exporting_kit = false;
                match &result {
                    Ok(msg) => self.push_log(LogLevel::Ok, msg.clone()),
                    Err(err) => self.push_log(
                        LogLevel::Error,
                        format!("{}: {err}", tr(lang, "erro", "error")),
                    ),
                }
                self.set_notice(result.is_ok(), result.unwrap_or_else(|e| e));
            }
            Msg::Verified(result) | Msg::Info(result) => {
                self.set_notice(result.is_ok(), result.unwrap_or_else(|e| e));
            }
            Msg::FolderPicked(picked) => {
                self.picker_open = false;
                if let Some(path) = picked {
                    self.settings.inf_dir = path;
                    self.settings
                        .save_gui_only(self.user_paths.as_ref().map(|p| p.config.as_path()));
                }
            }
            Msg::ExportTargetPicked(id, picked) => {
                self.picker_open = false;
                if let Some(dir) = picked {
                    let report = self.report.clone();
                    self.exporting_kit = true;
                    self.push_log(
                        LogLevel::Section,
                        format!(
                            "— {} ({id})…",
                            tr(
                                lang,
                                "Exportando Kit de Formatação",
                                "Exporting Formatting Kit"
                            )
                        ),
                    );
                    self.tasks.spawn_blocking(move || {
                        tasks::export_backup_kit(id, PathBuf::from(dir), report, lang)
                    });
                }
            }
            Msg::SelfUpdate {
                manual,
                result: Ok(available),
            } => {
                self.self_update_checking = false;
                if let Some(avail) = available {
                    if manual {
                        self.set_notice(
                            true,
                            format!(
                                "{}: DriverCalango {}",
                                tr(lang, "Nova versão disponível", "New version available"),
                                avail.release.version
                            ),
                        );
                    }
                    self.release = Some(avail);
                } else {
                    self.release = None;
                    if manual {
                        self.set_notice(
                            true,
                            format!(
                                "DriverCalango {} {}",
                                env!("CARGO_PKG_VERSION"),
                                tr(
                                    lang,
                                    "já está na versão mais recente.",
                                    "is already up to date."
                                )
                            ),
                        );
                    }
                }
            }
            Msg::SelfUpdate {
                manual,
                result: Err(err),
            } => {
                self.self_update_checking = false;
                tracing::info!(error = %err, "verificação de versão nova falhou");
                if manual {
                    self.set_notice(
                        false,
                        format!(
                            "{}: {err}",
                            tr(
                                lang,
                                "Não foi possível verificar atualizações",
                                "Failed to check for updates"
                            )
                        ),
                    );
                }
            }
            Msg::Updates(Err(err)) => {
                self.kit_inf_dir = None;
                self.push_log(
                    LogLevel::Error,
                    format!("{}: {err}", tr(lang, "erro", "error")),
                );
                self.set_notice(false, err);
            }
            Msg::Scanned {
                result: Err(err), ..
            }
            | Msg::Planned(Err(err))
            | Msg::Applied {
                result: Err(err), ..
            }
            | Msg::Backups(Err(err))
            | Msg::DriverStore(Err(err)) => {
                self.push_log(
                    LogLevel::Error,
                    format!("{}: {err}", tr(lang, "erro", "error")),
                );
                self.set_notice(false, err);
            }
        }
    }

    fn top_bar(&mut self, ui: &mut Ui) {
        let mode = self.theme_mode();
        let p = mode.palette();
        let vice = self.is_vice();
        let lang = self.lang();
        let bar_w = ui.available_width();
        ui.horizontal(|ui| {
            theme::brand_logo(ui, &self.brand_icon, mode);
            if let Some(report) = &self.report {
                let system = &report.system;
                let os_label = format!("{} · {}", system.os_name, system.arch);
                if bar_w >= 780.0 {
                    ui.add_space(10.0);
                    if vice {
                        theme::pill(ui, &os_label, p.text_muted, p.bg_card, p.border);
                        if bar_w >= 980.0
                            && let Some(kernel) = &system.kernel
                        {
                            theme::pill(
                                ui,
                                &format!("kernel {kernel}"),
                                p.accent_secondary,
                                p.accent_secondary.gamma_multiply(0.10),
                                p.accent_secondary.gamma_multiply(0.45),
                            );
                        }
                    } else {
                        ui.label(os_label);
                    }
                }
                if report.capabilities.reboot_required == Some(true) {
                    if vice {
                        theme::pill(
                            ui,
                            tr(lang, "⚠ REINÍCIO PENDENTE", "⚠ REBOOT REQUIRED"),
                            p.warn,
                            p.warn.gamma_multiply(if p.is_light { 0.14 } else { 0.16 }),
                            p.warn.gamma_multiply(0.70),
                        );
                    } else {
                        ui.label(
                            RichText::new(tr(lang, "⚠ REINÍCIO PENDENTE", "⚠ REBOOT REQUIRED"))
                                .strong()
                                .color(p.warn_strong),
                        );
                    }
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if let Some((label, cancel)) = &self.busy {
                    if ui.button(tr(lang, "Cancelar", "Cancel")).clicked() {
                        cancel.cancel();
                    }
                    if let Some((done, total)) = self.progress_steps
                        && total > 0
                    {
                        let frac = done as f32 / total as f32;
                        let step_label = format!("{done}/{total}");
                        ui.allocate_ui(egui::vec2(140.0, 22.0), |ui| {
                            theme::progress_bar(ui, frac, &step_label, mode);
                        });
                    }
                    ui.label(RichText::new(label.as_str()).color(if p.is_light {
                        p.accent_primary
                    } else if vice {
                        p.warn
                    } else {
                        p.text_muted
                    }));
                    ui.spinner();
                } else {
                    if theme::gradient_button(
                        ui,
                        tr(lang, "Buscar atualizações", "Check updates"),
                        true,
                        mode,
                    )
                    .clicked()
                    {
                        self.kit_inf_dir = None;
                        self.start(
                            tr(
                                lang,
                                "Buscando atualizações nas fontes oficiais…",
                                "Checking official update sources…",
                            ),
                            tasks::find_updates,
                        );
                    }
                    if theme::cyan_button(ui, tr(lang, "Escanear", "Scan"), true, mode).clicked() {
                        self.start(
                            tr(
                                lang,
                                "Lendo dispositivos e drivers…",
                                "Scanning devices and drivers…",
                            ),
                            tasks::scan,
                        );
                    }
                }
            });
        });

        if let Some(ver) = self.restart_required_after_self_update.clone() {
            ui.add_space(6.0);
            let mut restart_now = false;
            Frame::new()
                .fill(p.ok.gamma_multiply(if p.is_light { 0.10 } else { 0.16 }))
                .stroke(Stroke::new(1.2, p.ok.gamma_multiply(0.75)))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(12, 6))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "✓ DriverCalango {ver} {} — {}",
                                tr(lang, "foi instalado", "has been installed"),
                                tr(
                                    lang,
                                    "reinicie o aplicativo antes de aplicar mudanças com elevação.",
                                    "restart the app before applying elevated changes."
                                )
                            ))
                            .strong()
                            .color(p.ok),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if theme::gradient_button(
                                ui,
                                tr(
                                    lang,
                                    "Reiniciar DriverCalango agora",
                                    "Restart DriverCalango now",
                                ),
                                self.busy.is_none(),
                                mode,
                            )
                            .clicked()
                            {
                                restart_now = true;
                            }
                        });
                    });
                });
            if restart_now {
                let ctx = ui.ctx().clone();
                self.restart_self_after_update(&ctx);
            }
        }

        if let Some(AvailableRelease {
            release,
            can_install,
        }) = self.release.clone()
        {
            ui.add_space(6.0);
            Frame::new()
                .fill(p.accent_secondary.gamma_multiply(0.12))
                .stroke(Stroke::new(1.0, p.accent_secondary.gamma_multiply(0.55)))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(12, 6))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "✦ DriverCalango {} {}!",
                                release.version,
                                tr(lang, "disponível", "available")
                            ))
                            .strong()
                            .color(p.accent_secondary),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add_enabled(
                                    self.self_update_progress.is_none(),
                                    egui::Button::new(tr(lang, "Depois", "Later")).small(),
                                )
                                .clicked()
                            {
                                self.release = None;
                                self.show_release_notes = false;
                            }
                            if release.notes.is_some()
                                && ui
                                    .small_button(if self.show_release_notes {
                                        tr(lang, "Ocultar notas", "Hide notes")
                                    } else {
                                        tr(lang, "Notas da versão", "Release notes")
                                    })
                                    .clicked()
                            {
                                self.show_release_notes = !self.show_release_notes;
                            }
                            match &can_install {
                                Ok(()) => {
                                    let can_start = self.self_update_progress.is_none()
                                        && self.busy.is_none()
                                        && self.planned.is_none();
                                    if theme::gradient_button(
                                        ui,
                                        tr(lang, "Instalar atualização", "Install update"),
                                        can_start,
                                        mode,
                                    )
                                    .clicked()
                                    {
                                        self.show_release_notes = false;
                                        self.self_update_progress = Some((0, 0));
                                        self.push_log(
                                            LogLevel::Section,
                                            format!(
                                                "— {}",
                                                tr(
                                                    lang,
                                                    "Instalando a versão nova do DriverCalango…",
                                                    "Installing new DriverCalango release…"
                                                )
                                            ),
                                        );
                                        let rel = release.clone();
                                        self.tasks.spawn_blocking_with_tx(move |tx, egui| {
                                            tasks::install_self_update(rel, lang, tx, egui)
                                        });
                                    }
                                }
                                Err(reason) => {
                                    if theme::cyan_button(
                                        ui,
                                        tr(lang, "Abrir página ↗", "Open release ↗"),
                                        true,
                                        mode,
                                    )
                                    .on_hover_text(reason)
                                    .clicked()
                                    {
                                        ui.ctx().open_url(egui::OpenUrl::new_tab(&release.page));
                                    }
                                }
                            }
                        });
                    });
                    if self.show_release_notes
                        && let Some(notes) = &release.notes
                    {
                        ui.add_space(6.0);
                        ui.separator();
                        egui::ScrollArea::vertical()
                            .id_salt("release-notes-vscroll")
                            .max_height(130.0)
                            .show(ui, |ui| {
                                ui.label(RichText::new(notes).small().color(p.text_muted));
                            });
                    }
                });
        }

        if let Some((done, total)) = self.self_update_progress {
            ui.add_space(6.0);
            let (frac, label) = if total > 0 {
                let pct = ((done as f64 / total as f64) * 100.0).round() as u32;
                (
                    done as f32 / total as f32,
                    format!(
                        "{} {} / {} ({pct}%)",
                        tr(
                            lang,
                            "Baixando DriverCalango:",
                            "Downloading DriverCalango:"
                        ),
                        size_text(done),
                        size_text(total)
                    ),
                )
            } else {
                (
                    0.15,
                    tr(
                        lang,
                        "Verificando assinatura minisign e preparando atualização…",
                        "Verifying minisign signature and preparing update…",
                    )
                    .to_owned(),
                )
            };
            theme::progress_bar(ui, frac, &label, mode);
        }
    }

    fn overview(&mut self, ui: &mut Ui) {
        let mode = self.theme_mode();
        let p = mode.palette();
        let vice = self.is_vice();
        let lang = self.lang();
        let Some(report) = &self.report else {
            theme::full_card(ui, mode, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(
                        RichText::new(tr(
                            lang,
                            "Lendo hardware, drivers e aplicativos…",
                            "Scanning hardware, drivers, and apps…",
                        ))
                        .strong(),
                    );
                });
            });
            return;
        };

        let platform = report.system.platform;
        let devices = &report.inventory.devices;
        let without_driver = self.metrics.without_driver;
        let optional_helpers = self.metrics.optional_helpers;
        let errors = self.metrics.errors;
        let problems = self.metrics.problems();
        let broken_dkms = &report.inventory.broken_dkms_modules;
        let pending_updates = self.search.as_ref().map_or(0usize, |s| {
            s.candidates
                .iter()
                .filter(|c| !self.settings.ignored_updates.contains(&c.id))
                .count()
        });
        let penalty = (errors.saturating_mul(18))
            .saturating_add(without_driver.saturating_mul(10))
            .saturating_add(broken_dkms.len().saturating_mul(12))
            .saturating_add(pending_updates.min(5).saturating_mul(3));
        let health_score = 100usize.saturating_sub(penalty) as u8;
        let (health_status, health_sub, health_accent) = if health_score >= 90 {
            (
                tr(lang, "EXCELENTE", "EXCELLENT"),
                tr(lang, "Saúde do sistema", "System health"),
                p.ok,
            )
        } else if health_score >= 65 {
            (
                tr(lang, "ATENÇÃO", "ATTENTION"),
                tr(lang, "Há itens pendentes", "Items need attention"),
                p.warn,
            )
        } else {
            (
                tr(lang, "CRÍTICO", "CRITICAL"),
                tr(lang, "Erros de driver detectados", "Driver errors detected"),
                p.error,
            )
        };

        let headline = format!("{} {}", report.system.os_name, report.system.os_version);
        let subtitle = match &report.system.kernel {
            Some(k) => format!(
                "{} {} · kernel {} · {}",
                tr(lang, "Arquitetura", "Arch"),
                report.system.arch,
                k,
                tr(
                    lang,
                    "canais oficiais com backup obrigatório",
                    "official channels with mandatory backup"
                )
            ),
            None => format!(
                "{} {} · {}",
                tr(lang, "Arquitetura", "Arch"),
                report.system.arch,
                tr(
                    lang,
                    "canais oficiais com backup obrigatório",
                    "official channels with mandatory backup"
                )
            ),
        };
        // Badges sobre o hero banner escuro sempre usam cores neon de alto contraste.
        let sb_badge = report.capabilities.secure_boot.map(|sb| {
            if sb {
                (
                    tr(lang, "SECURE BOOT ATIVO", "SECURE BOOT ON"),
                    theme::SUNSET_GOLD,
                )
            } else {
                ("SECURE BOOT OFF", theme::TEXT_MUTED)
            }
        });
        let priv_badge = if report.system.elevated {
            (
                tr(lang, "ADMINISTRADOR", "ADMINISTRATOR"),
                theme::SUNSET_CORAL,
            )
        } else {
            (
                tr(lang, "MODO SEGURO (SEM ROOT)", "SAFE MODE (NON-ROOT)"),
                theme::PALM_MINT,
            )
        };
        let mut badges: Vec<(&str, Color32)> = vec![priv_badge];
        if let Some(sb) = sb_badge {
            badges.push(sb);
        }
        if report.capabilities.power.is_some_and(|pw| !pw.on_ac) {
            badges.push((tr(lang, "NA BATERIA", "ON BATTERY"), theme::SUNSET_GOLD));
        }
        if report.capabilities.reboot_required == Some(true) {
            badges.push((
                tr(lang, "REINÍCIO PENDENTE", "REBOOT REQUIRED"),
                theme::SUNSET_CORAL,
            ));
        }
        if report.system.distro.as_ref().is_some_and(|d| d.immutable) {
            badges.push((tr(lang, "IMUTÁVEL", "IMMUTABLE"), theme::VICE_CYAN));
        }
        let old_drivers = &self.metrics.old_drivers;
        let cta = (self.search.is_none() && self.busy.is_none()).then_some(tr(
            lang,
            "Buscar atualizações agora",
            "Check updates now",
        ));

        let mut trigger_search = false;
        let mut trigger_dkms_repair = false;
        let mut rollback_regression_id: Option<BackupId> = None;
        let mut dismiss_regressions = false;
        let mut jump_to_problems = false;
        let mut jump_tab: Option<Tab> = None;
        let mut export_report = false;
        let mut export_html = false;
        let mut compare_prev = false;
        let mut export_profile = false;
        let mut compare_profile = false;
        let mut export_support = false;
        let can_mutate = self.can_run_elevated();

        egui::ScrollArea::vertical()
            .id_salt("overview-vscroll")
            .show(ui, |ui| {
                if theme::paint_hero_banner(ui, mode, &headline, &subtitle, &badges, cta) {
                    trigger_search = true;
                }

                // Alerta de regressão pós-atualização com 1 clique para rollback.
                if let Some((backup_id, findings, reboot_required)) = &self.regressions
                    && !findings.is_empty()
                {
                    ui.add_space(12.0);
                    Frame::new()
                        .fill(p.error.gamma_multiply(if p.is_light { 0.08 } else { 0.14 }))
                        .stroke(Stroke::new(1.5, p.error.gamma_multiply(0.75)))
                        .corner_radius(CornerRadius::same(12))
                        .inner_margin(Margin::same(14))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            theme::section_heading(
                                ui,
                                tr(
                                    lang,
                                    "⚠ Regressão detectada após a última atualização",
                                    "⚠ Regression detected after the last update",
                                ),
                                p.error,
                                vice,
                            );
                            ui.add_space(6.0);
                            for finding in findings {
                                ui.label(
                                    RichText::new(format!(
                                        "• {}: {}",
                                        finding.device_name,
                                        regression_detail(&finding.kind, lang)
                                    ))
                                    .color(p.text_main),
                                );
                            }
                            if *reboot_required {
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(tr(
                                        lang,
                                        "ℹ Reinício pendente: considere reiniciar o computador antes de desfazer — alguns drivers só concluem a troca após o reboot.",
                                        "ℹ Reboot pending: consider restarting your computer before rolling back — some drivers only finish switching after reboot.",
                                    ))
                                    .small()
                                    .color(p.warn),
                                );
                            }
                            ui.add_space(8.0);
                            ui.horizontal_wrapped(|ui| {
                                if let Some(id) = backup_id {
                                    let label = format!(
                                        "{} ({id})…",
                                        tr(
                                            lang,
                                            "Desfazer e restaurar backup",
                                            "Undo & restore backup"
                                        )
                                    );
                                    if theme::danger_button(ui, &label, can_mutate, mode).clicked()
                                    {
                                        rollback_regression_id = Some(id.clone());
                                    }
                                }
                                if ui.button(tr(lang, "Dispensar alerta", "Dismiss")).clicked() {
                                    dismiss_regressions = true;
                                }
                            });
                        });
                }

            // Alerta de auto-reparo DKMS (Linux) quando há módulos ausentes no kernel atual.
            if platform == Platform::Linux && !broken_dkms.is_empty() {
                ui.add_space(12.0);
                Frame::new()
                    .fill(p.warn.gamma_multiply(if p.is_light { 0.08 } else { 0.12 }))
                    .stroke(Stroke::new(1.2, p.warn.gamma_multiply(0.65)))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(14))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        theme::section_heading(
                            ui,
                            tr(
                                lang,
                                "Módulos DKMS ausentes para o kernel em execução",
                                "DKMS modules missing for the running kernel",
                            ),
                            p.warn,
                            vice,
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!(
                                "{}: {}",
                                tr(lang, "Módulos afetados", "Affected modules"),
                                broken_dkms.join(", ")
                            ))
                            .color(p.text_main),
                        );
                        ui.add_space(6.0);
                        if theme::cyan_button(
                            ui,
                            tr(
                                lang,
                                "Reparar módulos DKMS (com backup)…",
                                "Repair DKMS modules (with backup)…",
                            ),
                            can_mutate,
                            mode,
                        )
                        .clicked()
                        {
                            trigger_dkms_repair = true;
                        }
                    });
            }

            ui.add_space(14.0);

            // Cartões KPI clicáveis em linha.
            let total_apps =
                report.inventory.system_packages.len() + report.inventory.applications.len();
            let (updates_val, updates_sub, updates_color) = match &self.search {
                Some(search) => {
                    let visible: Vec<&UpdateCandidate> = search
                        .candidates
                        .iter()
                        .filter(|c| !self.settings.ignored_updates.contains(&c.id))
                        .collect();
                    let (apps, drivers): (Vec<&UpdateCandidate>, Vec<&UpdateCandidate>) = visible
                        .iter()
                        .copied()
                        .partition(|c| c.locator.kind().is_app_source());
                    (
                        visible.len().to_string(),
                        format!("{} driver(s) · {} app(s)", drivers.len(), apps.len()),
                        if visible.is_empty() {
                            p.ok
                        } else {
                            p.accent_primary
                        },
                    )
                }
                None => (
                    "—".into(),
                    tr(lang, "clique em Buscar atualizações", "click Check updates").into(),
                    p.violet,
                ),
            };

            let problem_color = if errors > 0 {
                p.error
            } else if without_driver > 0 {
                p.warn
            } else {
                p.ok
            };
            let problem_sub = if problems == 0 && optional_helpers == 0 {
                tr(lang, "todos os dispositivos ok", "all devices ok").into()
            } else if problems == 0 {
                format!(
                    "ok · {optional_helpers} {}",
                    tr(lang, "auxiliar(es) Linux", "Linux helper(s)")
                )
            } else if optional_helpers > 0 {
                format!(
                    "{without_driver} {} · {errors} {} (+{optional_helpers} {})",
                    tr(lang, "sem driver", "no driver"),
                    tr(lang, "com erro", "error"),
                    tr(lang, "aux", "helpers")
                )
            } else {
                format!(
                    "{without_driver} {} · {errors} {}",
                    tr(lang, "sem driver", "no driver"),
                    tr(lang, "com erro", "error")
                )
            };

            let fw_sub = match platform {
                Platform::Windows => format!("{} firmware(s) UEFI", report.inventory.firmware.len()),
                Platform::Linux => format!("{} firmware(s) LVFS", report.inventory.firmware.len()),
            };
            let apps_sub = match platform {
                Platform::Windows => format!(
                    "{} winget / Choco / Scoop",
                    report.inventory.applications.len()
                ),
                Platform::Linux => format!(
                    "{} {} · {} Snap/Flatpak/Brew",
                    report.inventory.system_packages.len(),
                    tr(lang, "pacotes", "packages"),
                    report.inventory.applications.len()
                ),
            };

            let kpi_gap = 12.0;
            let kpi_w = ((ui.available_width() - kpi_gap * 3.0) / 4.0).max(168.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(kpi_gap, kpi_gap);
                if theme::kpi_card(
                    ui,
                    p.accent_secondary,
                    tr(lang, "Dispositivos", "Devices"),
                    &devices.len().to_string(),
                    &fw_sub,
                    kpi_w,
                    mode,
                )
                .on_hover_text(tr(lang, "Abrir lista de dispositivos", "Open devices list"))
                .clicked()
                {
                    jump_tab = Some(Tab::Devices);
                }
                if theme::kpi_card(
                    ui,
                    problem_color,
                    tr(lang, "Atenção", "Attention"),
                    &problems.to_string(),
                    &problem_sub,
                    kpi_w,
                    mode,
                )
                .on_hover_text(tr(
                    lang,
                    "Filtrar dispositivos com atenção",
                    "Filter devices needing attention",
                ))
                .clicked()
                {
                    jump_to_problems = true;
                }
                if theme::kpi_card(
                    ui,
                    p.violet,
                    tr(lang, "Apps inventariados", "Inventoried apps"),
                    &total_apps.to_string(),
                    &apps_sub,
                    kpi_w,
                    mode,
                )
                .on_hover_text(tr(lang, "Ver aba de atualizações", "Open updates tab"))
                .clicked()
                {
                    jump_tab = Some(Tab::Updates);
                }
                if theme::kpi_card(
                    ui,
                    updates_color,
                    tr(lang, "Atualizações", "Updates"),
                    &updates_val,
                    &updates_sub,
                    kpi_w,
                    mode,
                )
                .on_hover_text(tr(
                    lang,
                    "Ver ou buscar atualizações",
                    "View or check for updates",
                ))
                .clicked()
                {
                    if self.search.is_some() {
                        jump_tab = Some(Tab::Updates);
                    } else if self.busy.is_none() {
                        trigger_search = true;
                    }
                }
            });

            ui.add_space(14.0);

            // Cartão de resumo técnico + Anel de Saúde Neon + último backup.
            theme::full_card(ui, mode, |ui| {
                theme::section_heading(
                    ui,
                    tr(lang, "Resumo do sistema", "System summary"),
                    p.accent_secondary,
                    vice,
                );
                ui.add_space(8.0);
                egui::Sides::new().show(
                    ui,
                    |ui| {
                        egui::Grid::new("overview-details")
                            .num_columns(2)
                            .spacing([28.0, 6.0])
                            .show(ui, |ui| {
                                let key = |ui: &mut Ui, k: &str| {
                                    ui.label(RichText::new(k).color(p.text_muted));
                                };
                                key(ui, tr(lang, "Sistema operacional", "Operating system"));
                                ui.label(format!(
                                    "{} {}",
                                    report.system.os_name, report.system.os_version
                                ));
                                ui.end_row();
                                if let Some(vendor) = &report.capabilities.hardware_vendor {
                                    key(
                                        ui,
                                        tr(lang, "Fabricante do equipamento", "Hardware vendor"),
                                    );
                                    ui.label(vendor);
                                    ui.end_row();
                                }
                                if report.system.distro.as_ref().is_some_and(|d| d.immutable) {
                                    key(ui, tr(lang, "Sistema de arquivos", "Root filesystem"));
                                    ui.label(
                                        RichText::new(tr(
                                            lang,
                                            "Sistema imutável (atualizações de sistema via imagem/ostree)",
                                            "Immutable system (OS updates managed via image/ostree)",
                                        ))
                                        .color(p.info),
                                    );
                                    ui.end_row();
                                }
                                if let Some(power) = report.capabilities.power {
                                    key(ui, tr(lang, "Energia", "Power"));
                                    let pct = power
                                        .battery_percent
                                        .map(|bp| format!(" ({bp}%)"))
                                        .unwrap_or_default();
                                    if power.on_ac {
                                        ui.label(format!(
                                            "{}{pct}",
                                            tr(lang, "Tomada (AC)", "AC power")
                                        ));
                                    } else {
                                        ui.label(
                                            RichText::new(format!(
                                                "{}{pct} — {}",
                                                tr(lang, "Bateria", "Battery"),
                                                tr(
                                                    lang,
                                                    "conecte o carregador antes de atualizar firmware",
                                                    "plug in AC power before updating firmware"
                                                )
                                            ))
                                            .color(p.warn),
                                        );
                                    }
                                    ui.end_row();
                                }
                                if let Some(sb) = report.capabilities.secure_boot {
                                    key(ui, "Secure Boot (UEFI)");
                                    let sb_text = if sb {
                                        match platform {
                                            Platform::Windows => tr(
                                                lang,
                                                "ativo (drivers exigem assinatura WHQL)",
                                                "enabled (drivers require WHQL signing)",
                                            ),
                                            Platform::Linux => tr(
                                                lang,
                                                "ativo (módulos DKMS precisam de assinatura MOK)",
                                                "enabled (DKMS modules require MOK signing)",
                                            ),
                                        }
                                    } else {
                                        tr(lang, "desativado", "disabled")
                                    };
                                    ui.label(sb_text);
                                    ui.end_row();
                                }
                                if let Some(free) = report.capabilities.free_disk_bytes {
                                    key(ui, tr(lang, "Disco livre (sistema)", "Free disk (system)"));
                                    let disk_color = if free < 2 * 1024 * 1024 * 1024 {
                                        p.warn
                                    } else {
                                        p.text_main
                                    };
                                    ui.label(RichText::new(size_text(free)).color(disk_color));
                                    ui.end_row();
                                }
                                if platform == Platform::Linux
                                    && let Some(boot) = report.capabilities.boot_free_bytes
                                {
                                    key(ui, tr(lang, "Espaço em /boot", "/boot free space"));
                                    let boot_color = if boot < 300 * 1024 * 1024 {
                                        p.warn_strong
                                    } else {
                                        p.text_main
                                    };
                                    ui.label(RichText::new(size_text(boot)).color(boot_color));
                                    ui.end_row();
                                }
                                if platform == Platform::Linux {
                                    key(
                                        ui,
                                        tr(lang, "Pacotes de driver/kernel", "Driver/kernel packages"),
                                    );
                                    ui.label(report.inventory.driver_packages.len().to_string());
                                    ui.end_row();
                                }
                                key(ui, tr(lang, "Último backup", "Latest backup"));
                                ui.label(self.backups.first().map_or_else(
                                    || {
                                        tr(
                                            lang,
                                            "nenhum (criado automaticamente antes de atualizar)",
                                            "none (created automatically before updating)",
                                        )
                                        .into()
                                    },
                                    |b| {
                                        format!(
                                            "{} · {}",
                                            b.created_at.strftime("%Y-%m-%d %H:%M UTC"),
                                            b.id
                                        )
                                    },
                                ));
                                ui.end_row();
                                if report.capabilities.reboot_required == Some(true) {
                                    key(ui, tr(lang, "Reinício", "Reboot"));
                                    ui.label(
                                        RichText::new(tr(
                                            lang,
                                            "Pendente — reinicie o computador para concluir atualizações anteriores",
                                            "Pending — restart your computer to finish previous updates",
                                        ))
                                        .color(p.warn_strong),
                                    );
                                    ui.end_row();
                                }
                                if !old_drivers.is_empty() {
                                    key(ui, tr(lang, "Drivers antigos (>2a)", "Old drivers (>2y)"));
                                    let yr = tr(lang, "a", "y");
                                    let preview = old_drivers
                                        .iter()
                                        .take(2)
                                        .map(|d| format!("{} ({}{yr})", d.driver_name, d.age_years))
                                        .collect::<Vec<_>>()
                                        .join(", ");
                                    ui.label(
                                        RichText::new(format!(
                                            "{} ({preview})",
                                            old_drivers.len()
                                        ))
                                        .color(p.warn),
                                    );
                                    ui.end_row();
                                }
                            });
                    },
                    |ui| {
                        ui.add_space(16.0);
                        theme::paint_health_ring(
                            ui,
                            health_score,
                            health_status,
                            health_sub,
                            health_accent,
                            mode,
                        );
                    },
                );
                ui.add_space(12.0);
                ui.horizontal_wrapped(|ui| {
                    if problems > 0
                        && theme::cyan_button(
                            ui,
                            &format!(
                                "{} {problems} {}",
                                tr(lang, "Ver", "View"),
                                tr(
                                    lang,
                                    "dispositivo(s) sem driver / encontrar download →",
                                    "device(s) needing drivers / find download →"
                                )
                            ),
                            true,
                            mode,
                        )
                        .clicked()
                    {
                        jump_to_problems = true;
                    }
                    if ui
                        .button(tr(lang, "Exportar relatório (.md)", "Export report (.md)"))
                        .clicked()
                    {
                        export_report = true;
                    }
                    if ui
                        .button(tr(lang, "Exportar HTML (.html)", "Export HTML (.html)"))
                        .clicked()
                    {
                        export_html = true;
                    }
                    if ui
                        .button(tr(
                            lang,
                            "Comparar scans…",
                            "Compare scans…",
                        ))
                        .clicked()
                    {
                        compare_prev = true;
                    }
                    if ui
                        .button(tr(
                            lang,
                            "Exportar Perfil (.json)",
                            "Export Profile (.json)",
                        ))
                        .on_hover_text(tr(
                            lang,
                            "Salva um retrato de referência deste PC para comparar ou restaurar após formatar",
                            "Saves a reference baseline of this PC to compare or restore after reinstalling",
                        ))
                        .clicked()
                    {
                        export_profile = true;
                    }
                    if ui
                        .add_enabled(
                            !self.picker_open,
                            egui::Button::new(tr(
                                lang,
                                "Comparar Perfil…",
                                "Compare Profile…",
                            )),
                        )
                        .clicked()
                    {
                        compare_profile = true;
                    }
                    if ui
                        .button(tr(
                            lang,
                            "Pacote de suporte (.zip)",
                            "Support bundle (.zip)",
                        ))
                        .on_hover_text(tr(
                            lang,
                            "Gera um .zip anonimizado (sem IDs de máquina ou pasta pessoal) com diagnóstico e logs",
                            "Creates an anonymized .zip (no machine IDs or home paths) with diagnostics and logs",
                        ))
                        .clicked()
                    {
                        export_support = true;
                    }
                });
            });

            // Card de Diagnóstico Proativo de Saúde (Feature 7)
            if !self.metrics.health_findings.is_empty() {
                ui.add_space(12.0);
                theme::full_card(ui, mode, |ui| {
                    theme::section_heading(
                        ui,
                        &format!(
                            "{} ({})",
                            tr(lang, "Diagnóstico proativo de saúde", "Proactive health diagnostics"),
                            self.metrics.health_findings.len()
                        ),
                        p.accent_secondary,
                        vice,
                    );
                    ui.add_space(6.0);
                    for finding in &self.metrics.health_findings {
                        let (badge, color) = match finding.severity {
                            HealthSeverity::Critical => (tr(lang, "CRÍTICO", "CRITICAL"), p.error),
                            HealthSeverity::Warn => (tr(lang, "AVISO", "WARN"), p.warn),
                            HealthSeverity::Info => ("INFO", p.info),
                        };
                        let title = if lang == ResolvedLang::PtBr {
                            &finding.title_pt
                        } else {
                            &finding.title_en
                        };
                        let detail = if lang == ResolvedLang::PtBr {
                            &finding.detail_pt
                        } else {
                            &finding.detail_en
                        };
                        let rec = if lang == ResolvedLang::PtBr {
                            &finding.recommendation_pt
                        } else {
                            &finding.recommendation_en
                        };
                        ui.horizontal_wrapped(|ui| {
                            theme::pill(
                                ui,
                                badge,
                                color,
                                color.gamma_multiply(if p.is_light { 0.12 } else { 0.18 }),
                                color.gamma_multiply(0.70),
                            );
                            ui.label(RichText::new(title).strong().color(p.text_main));
                        });
                        ui.label(
                            RichText::new(format!("   {detail}  →  {rec}"))
                                .small()
                                .color(p.text_muted),
                        );
                        ui.add_space(4.0);
                    }
                });
            }

            if !report.warnings.is_empty() {
                ui.add_space(12.0);
                Frame::new()
                    .fill(p.warn.gamma_multiply(0.08))
                    .stroke(Stroke::new(1.0, p.warn.gamma_multiply(0.50)))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(14))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        theme::section_heading(
                            ui,
                            tr(lang, "Avisos do scan", "Scan warnings"),
                            p.warn,
                            vice,
                        );
                        ui.add_space(6.0);
                        for warning in &report.warnings {
                            ui.label(
                                RichText::new(format!(
                                    "• [{}] {}",
                                    warning.origin, warning.message
                                ))
                                .color(p.warn),
                            );
                        }
                    });
            }
        });

        if dismiss_regressions {
            self.regressions = None;
        }
        if let Some(id) = rollback_regression_id {
            self.start(
                tr(
                    lang,
                    "Conferindo o backup e montando o rollback…",
                    "Verifying backup and building rollback plan…",
                ),
                move |services, ctx| tasks::plan_rollback(services, id, ctx),
            );
        }
        if trigger_dkms_repair && let Some(report) = self.report.clone() {
            self.start(
                tr(
                    lang,
                    "Montando plano de reparo DKMS (com backup)…",
                    "Building DKMS repair plan (with backup)…",
                ),
                move |services, ctx| tasks::plan_dkms_repair(services, report, ctx),
            );
        }
        if trigger_search {
            self.kit_inf_dir = None;
            self.start(
                tr(
                    lang,
                    "Buscando atualizações nas fontes oficiais…",
                    "Checking official update sources…",
                ),
                tasks::find_updates,
            );
        }
        if jump_to_problems {
            self.devices_only_problems = true;
            self.devices_include_optional = false;
            self.devices_class_filter = None;
            self.switch_tab(Tab::Devices);
        } else if let Some(target_tab) = jump_tab {
            if target_tab == Tab::Devices {
                self.devices_only_problems = false;
            }
            self.switch_tab(target_tab);
        }
        if export_report && let Some(report) = self.report.clone() {
            let paths = self.user_paths.clone();
            let search = self.search.clone();
            self.tasks
                .spawn_blocking(move || tasks::export_markdown_report(paths, report, search, lang));
        }
        if export_html && let Some(report) = self.report.clone() {
            let paths = self.user_paths.clone();
            let search = self.search.clone();
            self.tasks
                .spawn_blocking(move || tasks::export_html_report(paths, report, search, lang));
        }
        if compare_prev && let Some(report) = self.report.clone() {
            let paths = self.user_paths.clone();
            self.tasks
                .spawn_blocking(move || tasks::compute_diff(paths, report, lang));
        }
        if export_profile && let Some(report) = self.report.clone() {
            let paths = self.user_paths.clone();
            self.tasks
                .spawn_blocking(move || tasks::export_machine_profile(paths, report, lang));
        }
        if compare_profile {
            self.picker_open = true;
            self.tasks
                .spawn_blocking(move || tasks::pick_profile_file(lang));
        }
        if export_support && let Some(report) = self.report.clone() {
            let paths = self.user_paths.clone();
            let search = self.search.clone();
            self.tasks.spawn_blocking(move || {
                tasks::export_support_bundle_task(paths, report, search, lang)
            });
        }
    }

    fn devices(&mut self, ui: &mut Ui) {
        let mode = self.theme_mode();
        let p = mode.palette();
        let vice = self.is_vice();
        let lang = self.lang();
        if self.report.is_none() {
            theme::empty_state_card(
                ui,
                p.accent_secondary,
                tr(lang, "Nenhum scan carregado", "No scan loaded"),
                tr(
                    lang,
                    "Clique em Escanear no topo para listar seus dispositivos e drivers.",
                    "Click Scan at the top to inspect your devices and drivers.",
                ),
                mode,
            );
            return;
        }
        let mut filter = std::mem::take(&mut self.devices_filter);
        let mut class_filter = self.devices_class_filter;
        let mut only_problems = self.devices_only_problems;
        let mut include_optional = self.devices_include_optional;
        let report_platform = self.report.as_ref().map(|r| r.system.platform);
        let total_devices = self
            .report
            .as_ref()
            .map_or(0, |r| r.inventory.devices.len());

        theme::card_frame_mode(mode)
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(tr(lang, "Filtrar dispositivos:", "Filter devices:"))
                            .color(p.text_muted),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut filter)
                            .hint_text(tr(
                                lang,
                                "GPU, rede, USB, driver…",
                                "GPU, network, USB, driver…",
                            ))
                            .desired_width(240.0),
                    );
                    if !filter.is_empty() && ui.small_button(tr(lang, "Limpar", "Clear")).clicked()
                    {
                        filter.clear();
                    }
                    ui.separator();
                    ui.checkbox(
                        &mut only_problems,
                        tr(
                            lang,
                            "Só com problema / sem driver",
                            "Only issues / missing driver",
                        ),
                    );
                    if only_problems && report_platform == Some(Platform::Linux) {
                        ui.checkbox(
                            &mut include_optional,
                            tr(lang, "Incluir auxiliares Linux", "Include Linux helpers"),
                        );
                    }
                });
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if theme::filter_chip(
                        ui,
                        class_filter.is_none(),
                        &format!("{} ({total_devices})", tr(lang, "Todos", "All")),
                        p.accent_secondary,
                        mode,
                    )
                    .clicked()
                    {
                        class_filter = None;
                    }
                    for cf in DeviceClassFilter::ALL {
                        let active = class_filter == Some(cf);
                        if theme::filter_chip(ui, active, cf.label(lang), p.accent_primary, mode)
                            .clicked()
                        {
                            class_filter = if active { None } else { Some(cf) };
                        }
                    }
                });
            });
        ui.add_space(10.0);

        let needle = filter.trim().to_ascii_lowercase();
        let mut open_lookup: Option<DriverLookup> = None;
        if let Some(report) = &self.report {
            let platform = report.system.platform;
            let filtered: Vec<(_, bool)> = report
                .inventory
                .devices
                .iter()
                .filter_map(|d| {
                    let optional = d.status == DeviceStatus::NoDriver
                        && driver_lookup::is_likely_optional(platform, d);
                    if let Some(cf) = class_filter
                        && !cf.matches(&d.class)
                    {
                        return None;
                    }
                    if only_problems {
                        if matches!(
                            d.status,
                            DeviceStatus::Ok | DeviceStatus::Disabled | DeviceStatus::Unknown
                        ) {
                            return None;
                        }
                        if optional && !include_optional {
                            return None;
                        }
                    }
                    if !needle.is_empty() {
                        let matches = d.name.to_ascii_lowercase().contains(&needle)
                            || class_name(&d.class, lang)
                                .to_ascii_lowercase()
                                .contains(&needle)
                            || d.driver
                                .as_ref()
                                .is_some_and(|drv| drv.name.to_ascii_lowercase().contains(&needle));
                        if !matches {
                            return None;
                        }
                    }
                    Some((d, optional))
                })
                .collect();

            if filtered.is_empty() {
                theme::empty_state_card(
                    ui,
                    p.ok,
                    tr(lang, "Nenhum dispositivo encontrado", "No matching devices"),
                    tr(
                        lang,
                        "Nenhum dispositivo corresponde aos filtros ativos.",
                        "No devices match the active filters.",
                    ),
                    mode,
                );
            } else {
                theme::card_frame_mode(mode)
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        egui::ScrollArea::horizontal()
                            .id_salt("devices-hscroll")
                            .show(ui, |ui| {
                                TableBuilder::new(ui)
                                    .striped(true)
                                    .resizable(true)
                                    .min_scrolled_height(0.0)
                                    .column(Column::initial(120.0))
                                    .column(Column::initial(240.0).clip(true))
                                    .column(Column::initial(125.0).clip(true))
                                    .column(Column::auto())
                                    .column(Column::auto())
                                    .column(Column::auto())
                                    .column(Column::auto())
                                    .column(Column::initial(140.0).at_least(120.0))
                                    .header(24.0, |mut header| {
                                        for title in [
                                            tr(lang, "Classe", "Class"),
                                            tr(lang, "Dispositivo", "Device"),
                                            "Driver",
                                            tr(lang, "Origem", "Origin"),
                                            tr(lang, "Versão", "Version"),
                                            tr(lang, "Data", "Date"),
                                            "Status",
                                            tr(lang, "Download / Ajuda", "Download / Help"),
                                        ] {
                                            header.col(|ui| {
                                                ui.label(RichText::new(title).strong().color(
                                                    if vice {
                                                        p.accent_secondary
                                                    } else {
                                                        p.text_main
                                                    },
                                                ));
                                            });
                                        }
                                    })
                                    .body(|body| {
                                        body.rows(28.0, filtered.len(), |mut row| {
                                            let (device, optional) = filtered[row.index()];
                                            let driver = device.driver.as_ref();
                                            let needs_attention = !optional
                                                && matches!(
                                                    device.status,
                                                    DeviceStatus::NoDriver
                                                        | DeviceStatus::Error { .. }
                                                );
                                            row.col(|ui| {
                                                ui.horizontal(|ui| {
                                                    ui.spacing_mut().item_spacing.x = 5.0;
                                                    theme::paint_device_icon(
                                                        ui,
                                                        device_icon(&device.class),
                                                        device_icon_color(&device.class, mode),
                                                    );
                                                    ui.label(
                                                        RichText::new(class_name(
                                                            &device.class,
                                                            lang,
                                                        ))
                                                        .color(p.text_muted),
                                                    );
                                                });
                                            });
                                            row.col(|ui| {
                                                ui.label(&device.name)
                                                    .on_hover_text(&device.id.0);
                                            });
                                            row.col(|ui| {
                                                ui.monospace(
                                                    driver
                                                        .map(|d| d.name.as_str())
                                                        .unwrap_or(""),
                                                );
                                            });
                                            row.col(|ui| {
                                                ui.label(driver.map_or("", |d| match d.origin {
                                                    DriverOrigin::WindowsInbox => "Windows",
                                                    DriverOrigin::WindowsOem => tr(
                                                        lang,
                                                        "terceiro",
                                                        "third-party",
                                                    ),
                                                    DriverOrigin::KernelInTree => "kernel",
                                                    DriverOrigin::KernelBuiltin => {
                                                        tr(lang, "embutido", "built-in")
                                                    }
                                                    DriverOrigin::KernelOutOfTree {
                                                        dkms: true,
                                                    } => "DKMS",
                                                    DriverOrigin::KernelOutOfTree {
                                                        dkms: false,
                                                    } => tr(
                                                        lang,
                                                        "fora da árvore",
                                                        "out-of-tree",
                                                    ),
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
                                                status_badge(
                                                    ui,
                                                    &device.status,
                                                    optional,
                                                    mode,
                                                    lang,
                                                );
                                            });
                                            row.col(|ui| {
                                                let btn_text = if needs_attention {
                                                    RichText::new(tr(
                                                        lang,
                                                        "Encontrar driver ↗",
                                                        "Find driver ↗",
                                                    ))
                                                    .strong()
                                                    .color(p.accent_primary)
                                                } else {
                                                    RichText::new("Links ↗")
                                                        .color(p.text_muted)
                                                };
                                                if ui
                                                    .add(egui::Button::new(btn_text).small())
                                                    .on_hover_cursor(CursorIcon::PointingHand)
                                                    .on_hover_text(tr(
                                                        lang,
                                                        "Abre diagnóstico e links oficiais de download por Hardware ID",
                                                        "Opens diagnostics and official download links by Hardware ID",
                                                    ))
                                                    .clicked()
                                                {
                                                    open_lookup = Some(driver_lookup::lookup(
                                                        platform, device,
                                                    ));
                                                }
                                            });
                                        });
                                    });
                            });
                    });
            }
        }

        if let Some(found) = open_lookup {
            self.lookup_modal = Some(found);
            self.lookup_copied = false;
        }
        self.devices_filter = filter;
        self.devices_class_filter = class_filter;
        self.devices_only_problems = only_problems;
        self.devices_include_optional = include_optional;
    }

    fn candidates_table(
        ui: &mut Ui,
        id: &str,
        candidates: &[&UpdateCandidate],
        selected: &mut BTreeSet<String>,
        settings: &Settings,
        mode: ThemeMode,
        lang: ResolvedLang,
    ) -> Option<CandidateRowAction> {
        let p = mode.palette();
        let vice = mode.is_stylized();
        let mut row_action = None;
        ui.push_id(id, |ui| {
            egui::ScrollArea::horizontal()
                .id_salt(format!("{id}-hscroll"))
                .show(ui, |ui| {
                    TableBuilder::new(ui)
                        .striped(true)
                        .resizable(true)
                        .vscroll(false)
                        .column(Column::auto())
                        .column(Column::initial(260.0).clip(true))
                        .column(Column::initial(125.0).clip(true))
                        .column(Column::initial(195.0).clip(true))
                        .column(Column::auto())
                        .column(Column::auto())
                        .column(Column::initial(185.0).at_least(175.0))
                        .header(24.0, |mut header| {
                            for title in [
                                "",
                                tr(lang, "Atualização", "Update"),
                                tr(lang, "Fonte", "Source"),
                                tr(lang, "Atual → nova", "Current → new"),
                                tr(lang, "Risco", "Risk"),
                                tr(lang, "Reinício", "Reboot"),
                                tr(lang, "Ações", "Actions"),
                            ] {
                                header.col(|ui| {
                                    ui.label(RichText::new(title).strong().color(if vice {
                                        p.accent_secondary
                                    } else {
                                        p.text_main
                                    }));
                                });
                            }
                        })
                        .body(|body| {
                            body.rows(26.0, candidates.len(), |mut row| {
                                let candidate = candidates[row.index()];
                                let is_ignored = settings.ignored_updates.contains(&candidate.id);
                                let is_pinned = settings.is_pinned(&candidate.id);
                                let newer_than_pin = is_pinned
                                    && settings.has_newer_than_pin(
                                        &candidate.id,
                                        candidate.available_version.as_deref(),
                                    );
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
                                    ui.horizontal(|ui| {
                                        let mut label = RichText::new(&candidate.title);
                                        if is_ignored {
                                            label = label.strikethrough().color(p.text_dim);
                                        }
                                        let response = ui.label(label);
                                        if let Some(description) = &candidate.description {
                                            response.on_hover_text(format!(
                                                "{}\n{description}",
                                                candidate.id
                                            ));
                                        } else {
                                            response.on_hover_text(&candidate.id);
                                        }
                                        if is_pinned {
                                            theme::pill(
                                                ui,
                                                tr(lang, "TRAVADO", "PINNED"),
                                                p.violet,
                                                p.violet.gamma_multiply(if p.is_light {
                                                    0.12
                                                } else {
                                                    0.18
                                                }),
                                                p.violet.gamma_multiply(0.70),
                                            );
                                        }
                                        if newer_than_pin {
                                            theme::pill(
                                                ui,
                                                tr(lang, "NOVA VERSÃO", "NEWER"),
                                                p.ok,
                                                p.ok.gamma_multiply(if p.is_light {
                                                    0.12
                                                } else {
                                                    0.18
                                                }),
                                                p.ok.gamma_multiply(0.70),
                                            );
                                        }
                                    });
                                });
                                row.col(|ui| {
                                    let name = source_name(candidate.locator.kind(), lang);
                                    if vice {
                                        theme::pill(
                                            ui,
                                            name,
                                            p.text_muted,
                                            p.bg_card_alt,
                                            p.border,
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
                                    risk_badge(ui, candidate.risk, mode, lang);
                                });
                                row.col(|ui| {
                                    reboot_badge(ui, candidate.reboot, mode, lang);
                                });
                                row.col(|ui| {
                                    ui.horizontal(|ui| {
                                        if ui.small_button("Info").clicked() {
                                            row_action = Some(CandidateRowAction::Details(
                                                candidate.id.clone(),
                                            ));
                                        }
                                        let pin_label = if is_pinned {
                                            tr(lang, "Destravar", "Unpin")
                                        } else {
                                            tr(lang, "Travar", "Pin")
                                        };
                                        if ui.small_button(pin_label).clicked() {
                                            row_action = Some(CandidateRowAction::Pin {
                                                id: candidate.id.clone(),
                                                version: candidate.available_version.clone(),
                                            });
                                        }
                                        let ignore_label = if is_ignored {
                                            tr(lang, "Reexibir", "Unhide")
                                        } else {
                                            tr(lang, "Ignorar", "Ignore")
                                        };
                                        if ui.small_button(ignore_label).clicked() {
                                            row_action = Some(CandidateRowAction::Ignore(
                                                candidate.id.clone(),
                                            ));
                                        }
                                    });
                                });
                            });
                        });
                });
        });
        row_action
    }

    fn updates(&mut self, ui: &mut Ui) {
        let mode = self.theme_mode();
        let p = mode.palette();
        let vice = self.is_vice();
        let lang = self.lang();
        let Some(search) = &self.search else {
            theme::full_card(ui, mode, |ui| {
                ui.vertical(|ui| {
                    theme::section_heading(
                        ui,
                        tr(
                            lang,
                            "Nenhuma busca executada ainda",
                            "No update check run yet",
                        ),
                        p.accent_primary,
                        vice,
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(tr(
                            lang,
                            "Consulte os canais oficiais de drivers, firmware e aplicativos para ver o que há disponível.",
                            "Query official channels for drivers, firmware, and applications.",
                        ))
                        .color(p.text_muted),
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if theme::gradient_button(
                            ui,
                            tr(lang, "Buscar atualizações", "Check updates"),
                            self.busy.is_none(),
                            mode,
                        )
                        .clicked()
                        {
                            self.kit_inf_dir = None;
                            self.start(
                                tr(
                                    lang,
                                    "Buscando atualizações nas fontes oficiais…",
                                    "Checking official update sources…",
                                ),
                                tasks::find_updates,
                            );
                        }
                        if Platform::current() == Some(Platform::Linux)
                            && theme::cyan_button(
                                ui,
                                tr(lang, "Atualizar índices…", "Refresh indexes…"),
                                self.can_run_elevated(),
                                mode,
                            )
                            .on_hover_text(tr(
                                lang,
                                "Executa apt/dnf/pacman/zypper update e fwupdmgr refresh com revisão prévia",
                                "Runs package manager & fwupd metadata refresh with review",
                            ))
                            .clicked()
                        {
                            self.start(
                                tr(
                                    lang,
                                    "Montando plano de atualização de índices…",
                                    "Building index refresh plan…",
                                ),
                                tasks::plan_refresh,
                            );
                        }
                    });
                });
            });
            return;
        };

        let mut trigger_refresh = false;
        let mut source_filter = self.updates_source_filter;
        // Faixa visual clicável de status das fontes consultadas (clique para filtrar).
        theme::card_frame_mode(mode)
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if source_filter.is_some()
                        && theme::filter_chip(
                            ui,
                            false,
                            tr(lang, "Todas as fontes", "All sources"),
                            p.accent_secondary,
                            mode,
                        )
                        .clicked()
                    {
                        source_filter = None;
                    }
                    for source in &search.sources {
                        let (text, color) = match (&source.error, &source.availability) {
                            (Some(_), _) => (
                                format!(
                                    "{}: {}",
                                    source_name(source.kind, lang),
                                    tr(lang, "erro", "error")
                                ),
                                p.error,
                            ),
                            (None, Availability::Unavailable { .. }) => (
                                format!(
                                    "{}: {}",
                                    source_name(source.kind, lang),
                                    tr(lang, "indisponível", "unavailable")
                                ),
                                p.text_dim,
                            ),
                            (None, Availability::Degraded { .. }) => (
                                format!(
                                    "{}: {} ({})",
                                    source_name(source.kind, lang),
                                    source.found,
                                    tr(lang, "limitado", "limited")
                                ),
                                p.warn,
                            ),
                            (None, Availability::Ready) => (
                                format!("{}: {}", source_name(source.kind, lang), source.found),
                                if source.found > 0 {
                                    p.accent_primary
                                } else {
                                    p.ok
                                },
                            ),
                        };
                        let active = source_filter == Some(source.kind);
                        if theme::filter_chip(ui, active, &text, color, mode)
                            .on_hover_text(tr(
                                lang,
                                "Clique para filtrar atualizações desta fonte",
                                "Click to filter updates from this source",
                            ))
                            .clicked()
                        {
                            source_filter = if active { None } else { Some(source.kind) };
                        }
                    }
                    if Platform::current() == Some(Platform::Linux)
                        && self.can_run_elevated()
                        && ui
                            .small_button(tr(lang, "↻ Atualizar índices…", "↻ Refresh indexes…"))
                            .on_hover_text(tr(
                                lang,
                                "Atualiza metadados dos repositórios da distro e do LVFS/fwupd",
                                "Refreshes distro package lists and LVFS/fwupd metadata",
                            ))
                            .clicked()
                    {
                        trigger_refresh = true;
                    }
                });
            });
        self.updates_source_filter = source_filter;
        if trigger_refresh {
            self.start(
                tr(
                    lang,
                    "Montando plano de atualização de índices…",
                    "Building index refresh plan…",
                ),
                tasks::plan_refresh,
            );
            return;
        }

        if let Some(kit_dir) = self.kit_inf_dir.clone() {
            ui.add_space(8.0);
            let mut exit_kit = false;
            Frame::new()
                .fill(p.accent_secondary.gamma_multiply(0.10))
                .stroke(Stroke::new(1.0, p.accent_secondary.gamma_multiply(0.55)))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "ℹ {} {}",
                                tr(
                                    lang,
                                    "Modo offline do Kit de Formatação:",
                                    "Formatting Kit offline mode:"
                                ),
                                kit_dir.display()
                            ))
                            .strong()
                            .color(p.accent_secondary),
                        );
                        if ui
                            .small_button(tr(lang, "Sair do modo Kit", "Exit Kit mode"))
                            .clicked()
                        {
                            exit_kit = true;
                        }
                    });
                });
            if exit_kit {
                self.kit_inf_dir = None;
                self.search = None;
                self.selected.clear();
                return;
            }
        }

        let source_warnings: Vec<String> = search
            .sources
            .iter()
            .flat_map(|s| {
                s.warnings
                    .iter()
                    .map(move |w| format!("[{}] {}", source_name(s.kind, lang), w.message))
            })
            .collect();

        if search.candidates.is_empty() {
            egui::ScrollArea::vertical()
                .id_salt("updates-empty-vscroll")
                .show(ui, |ui| {
                    if !source_warnings.is_empty() {
                        ui.add_space(8.0);
                        Frame::new()
                            .fill(p.warn.gamma_multiply(0.10))
                            .stroke(Stroke::new(1.0, p.warn.gamma_multiply(0.55)))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                for line in &source_warnings {
                                    ui.label(RichText::new(format!("⚠ {line}")).color(p.warn));
                                }
                            });
                    }
                    ui.add_space(12.0);
                    theme::empty_state_card(
                        ui,
                        p.ok,
                        tr(lang, "Tudo em dia!", "Everything is up to date!"),
                        tr(
                            lang,
                            "Nenhuma atualização pendente nos canais oficiais consultados.",
                            "No pending updates across the official channels checked.",
                        ),
                        mode,
                    );
                });
            return;
        }

        ui.add_space(10.0);
        let mut filter = std::mem::take(&mut self.updates_filter);
        let mut show_ignored = self.show_ignored;
        let ignored_in_search = search
            .candidates
            .iter()
            .filter(|c| self.settings.ignored_updates.contains(&c.id))
            .count();
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(tr(lang, "Filtrar:", "Filter:")).color(p.text_muted));
            ui.add(
                egui::TextEdit::singleline(&mut filter)
                    .hint_text(tr(
                        lang,
                        "nome, ID ou fonte (snap, winget, choco, scoop, apt…)",
                        "name, ID, or source (snap, winget, choco, scoop, apt…)",
                    ))
                    .desired_width(300.0),
            );
            if !filter.is_empty() && ui.small_button(tr(lang, "Limpar", "Clear")).clicked() {
                filter.clear();
            }
            if ignored_in_search > 0 || !self.settings.ignored_updates.is_empty() {
                ui.separator();
                ui.checkbox(
                    &mut show_ignored,
                    format!(
                        "{} ({ignored_in_search})",
                        tr(lang, "Mostrar ignorados", "Show ignored")
                    ),
                );
            }
        });
        ui.add_space(8.0);

        let needle = filter.trim().to_ascii_lowercase();
        let ignored_set = &self.settings.ignored_updates;
        let matches_filter = |c: &&UpdateCandidate| {
            if !show_ignored && ignored_set.contains(&c.id) {
                return false;
            }
            if let Some(src) = source_filter
                && c.locator.kind() != src
            {
                return false;
            }
            needle.is_empty()
                || c.title.to_ascii_lowercase().contains(&needle)
                || c.id.to_ascii_lowercase().contains(&needle)
                || source_name(c.locator.kind(), lang)
                    .to_ascii_lowercase()
                    .contains(&needle)
        };
        let (apps, drivers): (Vec<&UpdateCandidate>, Vec<&UpdateCandidate>) = search
            .candidates
            .iter()
            .filter(matches_filter)
            .partition(|c| c.locator.kind().is_app_source());
        let visible_ids: BTreeSet<&str> = drivers
            .iter()
            .chain(apps.iter())
            .map(|c| c.id.as_str())
            .collect();
        let all_safe: Vec<String> = drivers
            .iter()
            .chain(apps.iter())
            .filter(|c| {
                c.risk != RiskLevel::High
                    && !ignored_set.contains(&c.id)
                    && !self.settings.is_pinned(&c.id)
            })
            .map(|c| c.id.clone())
            .collect();
        let drivers_safe: Vec<String> = drivers
            .iter()
            .filter(|c| {
                c.risk != RiskLevel::High
                    && !ignored_set.contains(&c.id)
                    && !self.settings.is_pinned(&c.id)
            })
            .map(|c| c.id.clone())
            .collect();
        let apps_safe: Vec<String> = apps
            .iter()
            .filter(|c| {
                c.risk != RiskLevel::High
                    && !ignored_set.contains(&c.id)
                    && !self.settings.is_pinned(&c.id)
            })
            .map(|c| c.id.clone())
            .collect();

        let mut selected = std::mem::take(&mut self.selected);
        let chosen_preview: Vec<UpdateCandidate> = search
            .candidates
            .iter()
            .filter(|c| visible_ids.contains(c.id.as_str()) && selected.contains(&c.id))
            .cloned()
            .collect();
        let hidden_selected = selected
            .iter()
            .filter(|id| !visible_ids.contains(id.as_str()))
            .count();

        // Dock inferior fixo reservado ANTES da área rolável: nunca some em 130% ou janelas baixas.
        enum DockAction {
            SelectAllSafe,
            SelectDriversSafe,
            SelectAppsSafe,
            Clear,
            Review,
        }
        let mut dock_action: Option<DockAction> = None;
        let chosen_needs_elevated = chosen_preview.iter().any(|c| {
            !matches!(
                c.locator,
                calango_core::model::SourceLocator::Winget { .. }
                    | calango_core::model::SourceLocator::Scoop { .. }
                    | calango_core::model::SourceLocator::Brew { .. }
                    | calango_core::model::SourceLocator::VendorTool { .. }
                    | calango_core::model::SourceLocator::Flatpak {
                        installation: calango_core::model::FlatpakInstallation::User,
                        ..
                    }
            )
        });
        let review_blocked_by_restart = chosen_needs_elevated
            && (self.restart_required_after_self_update.is_some()
                || self.self_update_progress.is_some());
        let review_enabled =
            !chosen_preview.is_empty() && self.busy.is_none() && !review_blocked_by_restart;
        let review_label = format!(
            "{} ({})…",
            tr(lang, "Revisar e atualizar", "Review & update"),
            chosen_preview.len()
        );
        egui::Panel::bottom("updates-dock")
            .show_separator_line(false)
            .frame(Frame::NONE.inner_margin(Margin {
                top: 8,
                ..Margin::ZERO
            }))
            .show(ui, |ui| {
                theme::card_frame_mode(mode)
                    .inner_margin(Margin::symmetric(14, 10))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        let draw_select_controls = |ui: &mut Ui| -> Option<DockAction> {
                            let mut act = None;
                            if ui
                                .button(tr(lang, "Marcar todos (seguros)", "Select all (safe)"))
                                .clicked()
                            {
                                act = Some(DockAction::SelectAllSafe);
                            }
                            if ui.button(tr(lang, "Só drivers", "Drivers only")).clicked() {
                                act = Some(DockAction::SelectDriversSafe);
                            }
                            if ui.button(tr(lang, "Só apps", "Apps only")).clicked() {
                                act = Some(DockAction::SelectAppsSafe);
                            }
                            if ui.button(tr(lang, "Desmarcar", "Clear")).clicked() {
                                act = Some(DockAction::Clear);
                            }
                            if hidden_selected > 0 {
                                ui.label(
                                    RichText::new(format!(
                                        "({hidden_selected} {})",
                                        tr(lang, "oculto(s) pelo filtro", "hidden by filter")
                                    ))
                                    .small()
                                    .color(p.text_muted),
                                );
                            }
                            act
                        };
                        let draw_review_btn = |ui: &mut Ui| -> Option<DockAction> {
                            let mut resp =
                                theme::gradient_button(ui, &review_label, review_enabled, mode);
                            if review_blocked_by_restart {
                                resp = resp.on_disabled_hover_text(tr(
                                    lang,
                                    "Reinicie o DriverCalango no banner do topo antes de aplicar atualizações com elevação.",
                                    "Restart DriverCalango from the top banner before applying elevated updates.",
                                ));
                            }
                            resp.clicked().then_some(DockAction::Review)
                        };
                        if ui.available_width() >= 760.0 {
                            let (left_act, right_act) = egui::Sides::new().show(
                                ui,
                                |ui| ui.horizontal_wrapped(draw_select_controls).inner,
                                draw_review_btn,
                            );
                            dock_action = right_act.or(left_act);
                        } else {
                            ui.horizontal_wrapped(|ui| {
                                let rev = draw_review_btn(ui);
                                let sel = draw_select_controls(ui);
                                dock_action = rev.or(sel);
                            });
                        }
                    });
            });

        let mut row_action: Option<CandidateRowAction> = None;
        let mut close_details = false;
        let detail_item = self
            .detail_candidate
            .as_deref()
            .and_then(|id| search.candidates.iter().find(|c| c.id == id));

        egui::ScrollArea::vertical()
            .id_salt("updates-vscroll")
            .show(ui, |ui| {
                ui.collapsing(
                    RichText::new(format!(
                        "{} ({})",
                        tr(lang, "Detalhes das fontes", "Source details"),
                        search.sources.len()
                    ))
                    .small()
                    .color(p.text_muted),
                    |ui| {
                        for source in &search.sources {
                            let state = match (&source.error, &source.availability) {
                                (Some(error), _) => {
                                    format!("{}: {error}", tr(lang, "falhou", "failed"))
                                }
                                (None, Availability::Unavailable { reason }) => {
                                    format!("{}: {reason}", tr(lang, "indisponível", "unavailable"))
                                }
                                (None, Availability::Degraded { reason }) => format!(
                                    "{} — {}: {reason}",
                                    source.found,
                                    tr(lang, "limitado", "limited")
                                ),
                                (None, Availability::Ready) => format!(
                                    "{} {}",
                                    source.found,
                                    tr(lang, "encontrada(s)", "found")
                                ),
                            };
                            ui.label(format!("{}: {state}", source_name(source.kind, lang)));
                        }
                    },
                );
                if !source_warnings.is_empty() {
                    ui.add_space(6.0);
                    Frame::new()
                        .fill(p.warn.gamma_multiply(0.10))
                        .stroke(Stroke::new(1.0, p.warn.gamma_multiply(0.55)))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            for line in &source_warnings {
                                ui.label(RichText::new(format!("⚠ {line}")).color(p.warn));
                            }
                        });
                }
                ui.add_space(6.0);
                if let Some(c) = detail_item {
                    Frame::new()
                        .fill(p.accent_secondary.gamma_multiply(0.08))
                        .stroke(Stroke::new(1.0, p.accent_secondary.gamma_multiply(0.50)))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::same(12))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!("ℹ {}", c.title))
                                        .strong()
                                        .color(p.accent_secondary),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button(tr(lang, "Fechar", "Close")).clicked() {
                                            close_details = true;
                                        }
                                    },
                                );
                            });
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.monospace(&c.id);
                                ui.label("·");
                                ui.label(source_name(c.locator.kind(), lang));
                                ui.label("·");
                                ui.monospace(format!(
                                    "{} → {}",
                                    c.current_version.as_deref().unwrap_or("?"),
                                    c.available_version.as_deref().unwrap_or("?")
                                ));
                                if let Some(bytes) = c.download_size {
                                    ui.label("·");
                                    ui.label(size_text(bytes));
                                }
                                if let Some(date) = c.release_date {
                                    ui.label("·");
                                    ui.label(date.to_string());
                                }
                                if let Some(urgency) = c.urgency {
                                    ui.label("·");
                                    ui.label(format!("{urgency:?}"));
                                }
                            });
                            if let Some(desc) = &c.description {
                                ui.add_space(4.0);
                                ui.label(desc);
                            }
                        });
                    ui.add_space(10.0);
                }
                if !drivers.is_empty() {
                    theme::full_card(ui, mode, |ui| {
                        theme::section_heading(
                            ui,
                            &format!(
                                "{} ({})",
                                tr(lang, "Drivers e firmware", "Drivers & firmware"),
                                drivers.len()
                            ),
                            p.warn_strong,
                            vice,
                        );
                        ui.add_space(6.0);
                        if let Some(act) = Self::candidates_table(
                            ui,
                            "drivers",
                            &drivers,
                            &mut selected,
                            &self.settings,
                            mode,
                            lang,
                        ) {
                            row_action = Some(act);
                        }
                        if drivers.iter().any(|c| c.risk == RiskLevel::High) {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(tr(
                                    lang,
                                    "⚠ Itens de risco ALTO (firmware de sistema) ficam desmarcados por padrão.",
                                    "⚠ HIGH risk items (system firmware) stay unchecked by default.",
                                ))
                                .small()
                                .color(p.warn),
                            );
                        }
                    });
                    ui.add_space(10.0);
                }
                if !apps.is_empty() {
                    theme::full_card(ui, mode, |ui| {
                        theme::section_heading(
                            ui,
                            &format!(
                                "{} ({})",
                                tr(lang, "Aplicativos", "Applications"),
                                apps.len()
                            ),
                            p.accent_secondary,
                            vice,
                        );
                        ui.add_space(6.0);
                        if let Some(act) = Self::candidates_table(
                            ui,
                            "apps",
                            &apps,
                            &mut selected,
                            &self.settings,
                            mode,
                            lang,
                        ) {
                            row_action = Some(act);
                        }
                    });
                }
                if drivers.is_empty() && apps.is_empty() {
                    theme::empty_state_card(
                        ui,
                        p.accent_secondary,
                        tr(lang, "Nenhum resultado", "No matches"),
                        tr(
                            lang,
                            "Nenhuma atualização corresponde ao filtro ativo.",
                            "No updates match the current filter.",
                        ),
                        mode,
                    );
                }
            });

        self.updates_filter = filter;
        self.show_ignored = show_ignored;
        self.selected = selected;

        if close_details {
            self.detail_candidate = None;
        }
        match row_action {
            Some(CandidateRowAction::Details(id)) => {
                if self.detail_candidate.as_deref() == Some(id.as_str()) {
                    self.detail_candidate = None;
                } else {
                    self.detail_candidate = Some(id);
                }
            }
            Some(CandidateRowAction::Ignore(id)) => {
                let now_ignored = self
                    .settings
                    .toggle_ignored(self.user_paths.as_ref().map(|p| p.config.as_path()), &id);
                if now_ignored {
                    self.selected.remove(&id);
                }
            }
            Some(CandidateRowAction::Pin { id, version }) => {
                let now_pinned = self.settings.toggle_pin(
                    self.user_paths.as_ref().map(|p| p.config.as_path()),
                    &id,
                    version,
                    None,
                );
                if now_pinned {
                    self.selected.remove(&id);
                    self.set_notice(
                        true,
                        format!("{} `{id}`.", tr(lang, "Versão travada:", "Pinned version:")),
                    );
                } else {
                    self.set_notice(
                        true,
                        format!("{} `{id}`.", tr(lang, "Trava removida:", "Unpinned:")),
                    );
                }
            }
            None => {}
        }

        match dock_action {
            Some(DockAction::SelectAllSafe) => {
                self.selected = all_safe.into_iter().collect();
            }
            Some(DockAction::SelectDriversSafe) => {
                self.selected = drivers_safe.into_iter().collect();
            }
            Some(DockAction::SelectAppsSafe) => {
                self.selected = apps_safe.into_iter().collect();
            }
            Some(DockAction::Clear) => {
                self.selected.clear();
            }
            Some(DockAction::Review) => {
                if let Some(report) = self.report.clone()
                    && !chosen_preview.is_empty()
                {
                    let kit_inf_dir = self.kit_inf_dir.clone();
                    self.start(
                        tr(
                            lang,
                            "Montando o plano (backup + atualização)…",
                            "Building plan (backup + update)…",
                        ),
                        move |services, ctx| {
                            tasks::plan_update(services, report, chosen_preview, kit_inf_dir, ctx)
                        },
                    );
                }
            }
            None => {}
        }
    }

    fn backups_tab(&mut self, ui: &mut Ui) {
        let mode = self.theme_mode();
        let p = mode.palette();
        let vice = self.is_vice();
        let lang = self.lang();
        let old_backups: Vec<BackupId> =
            self.backups.iter().skip(1).map(|b| b.id.clone()).collect();
        let mut delete_old_clicked = false;
        let can_mutate = self.can_run_elevated();
        theme::card_frame_mode(mode)
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    if theme::gradient_button(
                        ui,
                        tr(lang, "Fazer backup agora…", "Back up now…"),
                        can_mutate,
                        mode,
                    )
                    .clicked()
                    {
                        self.start(
                            tr(lang, "Montando o plano de backup…", "Building backup plan…"),
                            tasks::plan_backup,
                        );
                    }
                    if theme::cyan_button(ui, tr(lang, "Recarregar", "Reload"), true, mode)
                        .clicked()
                    {
                        self.tasks.spawn_blocking(tasks::list_backups);
                    }
                    if theme::cyan_button(
                        ui,
                        tr(lang, "Verificar todos (SHA-256)", "Verify all (SHA-256)"),
                        !self.backups.is_empty() && !self.verifying_all_backups,
                        mode,
                    )
                    .on_hover_text(tr(
                        lang,
                        "Recalcula o SHA-256 de todos os backups armazenados para conferir integridade",
                        "Recomputes SHA-256 across all stored backups to verify integrity",
                    ))
                    .clicked()
                    {
                        self.verifying_all_backups = true;
                        self.tasks.spawn_blocking(tasks::verify_all_backups_task);
                    }
                    if theme::cyan_button(
                        ui,
                        tr(lang, "Restaurar Kit…", "Restore Kit…"),
                        !self.picker_open
                            && self.busy.is_none()
                            && !self.staging_in_flight
                            && self.planned.is_none(),
                        mode,
                    )
                    .on_hover_text(tr(
                        lang,
                        "Valida o SHA-256 de um Kit de Formatação exportado e restaura drivers/pacotes",
                        "Verifies SHA-256 of an exported Formatting Kit and restores drivers/packages",
                    ))
                    .clicked()
                    {
                        self.picker_open = true;
                        self.tasks
                            .spawn_blocking(move || tasks::pick_kit_folder(lang));
                    }
                    let can_delete = can_mutate && !self.exporting_kit;
                    let can_prune = !old_backups.is_empty() && can_delete;
                    let prune_label = if old_backups.is_empty() {
                        tr(lang, "Apagar antigos", "Delete old").to_owned()
                    } else {
                        format!(
                            "{} ({})…",
                            tr(lang, "Apagar antigos", "Delete old"),
                            old_backups.len()
                        )
                    };
                    if theme::danger_button(ui, &prune_label, can_prune, mode)
                        .on_hover_text(tr(
                            lang,
                            "Apaga todos os backups antigos mantendo o mais recente (abre a revisão antes)",
                            "Deletes all old backups while keeping the latest one (opens review first)",
                        ))
                        .clicked()
                    {
                        delete_old_clicked = true;
                    }
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(format!(
                            "{}: {}",
                            tr(lang, "Pasta protegida", "Protected folder"),
                            SystemPaths::native().backups
                        ))
                        .small()
                        .color(p.text_muted),
                    );
                });
            });
        if delete_old_clicked {
            self.start(
                tr(
                    lang,
                    "Montando o plano de remoção de backups antigos…",
                    "Building old backups deletion plan…",
                ),
                move |services, ctx| tasks::plan_delete_backups(services, old_backups, ctx),
            );
        }
        ui.add_space(10.0);

        enum RowAction {
            Verify(BackupId),
            Export(BackupId),
            Restore(BackupId),
            Delete(BackupId),
        }
        let mut action: Option<RowAction> = None;
        let mut scan_store = false;
        let mut cleanup_targets: Option<Vec<OemInf>> = None;
        let mut analyze_linux = false;
        let mut cleanup_kernels: Option<Vec<PackageName>> = None;
        let mut cleanup_orphans: Option<(bool, Vec<SnapRemoval>)> = None;

        // Painel de Espaço e Integridade dos Backups (Feature 8)
        if !self.backups.is_empty() {
            let total_bytes: u64 = self.backups.iter().map(|b| b.total_bytes).sum();
            let max_bytes = self
                .settings
                .backup_max_gib
                .saturating_mul(1024 * 1024 * 1024);
            theme::card_frame_mode(mode)
                .inner_margin(Margin::symmetric(14, 10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "{} {} · {} {}",
                                self.backups.len(),
                                tr(lang, "backup(s)", "backup(s)"),
                                tr(lang, "Espaço usado:", "Space used:"),
                                size_text(total_bytes)
                            ))
                            .strong(),
                        );
                        if max_bytes > 0 {
                            let pct = ((total_bytes as f32 / max_bytes as f32) * 100.0).min(100.0);
                            ui.label(
                                RichText::new(format!(
                                    "/ {} GiB ({pct:.0}%)",
                                    self.settings.backup_max_gib
                                ))
                                .small()
                                .color(p.text_muted),
                            );
                        }
                        if self.verifying_all_backups {
                            ui.spinner();
                            ui.label(
                                RichText::new(tr(
                                    lang,
                                    "Conferindo SHA-256…",
                                    "Verifying SHA-256…",
                                ))
                                .small()
                                .color(p.accent_secondary),
                            );
                        } else if let Some(audit) = &self.backup_audit {
                            theme::pill(
                                ui,
                                &format!(
                                    "{} {}",
                                    audit.intact_count,
                                    tr(lang, "ÍNTEGRO(S)", "INTACT")
                                ),
                                p.ok,
                                p.ok.gamma_multiply(if p.is_light { 0.12 } else { 0.16 }),
                                p.ok.gamma_multiply(0.65),
                            );
                            if audit.corrupt_count > 0 {
                                theme::pill(
                                    ui,
                                    &format!(
                                        "{} {}",
                                        audit.corrupt_count,
                                        tr(lang, "CORROMPIDO(S)", "CORRUPT")
                                    ),
                                    p.error,
                                    p.error.gamma_multiply(if p.is_light { 0.12 } else { 0.18 }),
                                    p.error.gamma_multiply(0.75),
                                );
                            }
                        }
                    });
                    if max_bytes > 0 {
                        let frac = (total_bytes as f32 / max_bytes as f32).clamp(0.0, 1.0);
                        ui.add_space(4.0);
                        theme::progress_bar(
                            ui,
                            frac,
                            &format!(
                                "{} / {} GiB",
                                size_text(total_bytes),
                                self.settings.backup_max_gib
                            ),
                            mode,
                        );
                    }
                });
            ui.add_space(8.0);
        }

        egui::ScrollArea::vertical()
            .id_salt("backups-vscroll")
            .show(ui, |ui| {
                if self.backups.is_empty() {
                    theme::empty_state_card(
                        ui,
                        p.accent_secondary,
                        tr(lang, "Nenhum backup criado ainda", "No backups created yet"),
                        tr(
                            lang,
                            "Toda atualização cria um backup assinado com SHA-256 automaticamente antes de aplicar.",
                            "Every update creates a SHA-256 verified backup automatically before applying.",
                        ),
                        mode,
                    );
                } else {
                    theme::card_frame_mode(mode)
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.push_id("backups-table", |ui| {
                                egui::ScrollArea::horizontal()
                                    .id_salt("backups-hscroll")
                                    .show(ui, |ui| {
                                        TableBuilder::new(ui)
                                            .striped(true)
                                            .resizable(true)
                                            .vscroll(false)
                                            .column(Column::initial(240.0))
                                            .column(Column::initial(120.0))
                                            .column(Column::initial(200.0).clip(true))
                                            .column(Column::initial(72.0))
                                            .column(Column::initial(125.0).clip(true))
                                            .column(Column::initial(310.0).at_least(280.0))
                                            .header(24.0, |mut header| {
                                                for title in [
                                                    "ID",
                                                    tr(lang, "Criado em (UTC)", "Created (UTC)"),
                                                    tr(lang, "Itens", "Items"),
                                                    tr(lang, "Tamanho", "Size"),
                                                    tr(
                                                        lang,
                                                        "Ponto de restauração",
                                                        "Restore point",
                                                    ),
                                                    tr(lang, "Ações", "Actions"),
                                                ] {
                                                    header.col(|ui| {
                                                        ui.label(
                                                            RichText::new(title).strong().color(
                                                                if vice {
                                                                    p.accent_secondary
                                                                } else {
                                                                    p.text_main
                                                                },
                                                            ),
                                                        );
                                                    });
                                                }
                                            })
                                            .body(|body| {
                                                let can_export =
                                                    !self.picker_open && !self.exporting_kit;
                                                body.rows(28.0, self.backups.len(), |mut row| {
                                                    let index = row.index();
                                                    let backup = &self.backups[index];
                                                    row.col(|ui| {
                                                        ui.horizontal(|ui| {
                                                            ui.monospace(backup.id.to_string());
                                                            if index == 0 {
                                                                theme::pill(
                                                                    ui,
                                                                    tr(lang, "NOVO", "LATEST"),
                                                                    p.ok,
                                                                    p.ok.gamma_multiply(
                                                                        if p.is_light {
                                                                            0.12
                                                                        } else {
                                                                            0.16
                                                                        },
                                                                    ),
                                                                    p.ok.gamma_multiply(0.65),
                                                                );
                                                            }
                                                            if let Some(health) = self
                                                                .backup_audit
                                                                .as_ref()
                                                                .and_then(|a| {
                                                                    a.entries
                                                                        .iter()
                                                                        .find(|e| e.id == backup.id)
                                                                })
                                                            {
                                                                let (lbl, col) = if health.intact {
                                                                    ("SHA-256 OK", p.ok)
                                                                } else {
                                                                    (
                                                                        tr(
                                                                            lang,
                                                                            "CORROMPIDO",
                                                                            "CORRUPT",
                                                                        ),
                                                                        p.error,
                                                                    )
                                                                };
                                                                theme::pill(
                                                                    ui,
                                                                    lbl,
                                                                    col,
                                                                    col.gamma_multiply(
                                                                        if p.is_light {
                                                                            0.12
                                                                        } else {
                                                                            0.16
                                                                        },
                                                                    ),
                                                                    col.gamma_multiply(0.70),
                                                                );
                                                            }
                                                        });
                                                    });
                                                    row.col(|ui| {
                                                        ui.label(
                                                            backup
                                                                .created_at
                                                                .strftime("%Y-%m-%d %H:%M")
                                                                .to_string(),
                                                        );
                                                    });
                                                    row.col(|ui| {
                                                        ui.label(backup.items.join(", "));
                                                    });
                                                    row.col(|ui| {
                                                        ui.label(size_text(backup.total_bytes));
                                                    });
                                                    row.col(|ui| {
                                                        ui.label(restore_point_text(
                                                            &backup.restore_point,
                                                            lang,
                                                        ));
                                                    });
                                                    row.col(|ui| {
                                                        ui.horizontal(|ui| {
                                                            if ui
                                                                .small_button(tr(
                                                                    lang,
                                                                    "Verificar",
                                                                    "Verify",
                                                                ))
                                                                .clicked()
                                                            {
                                                                action = Some(RowAction::Verify(
                                                                    backup.id.clone(),
                                                                ));
                                                            }
                                                            if ui
                                                                .add_enabled(
                                                                    can_export,
                                                                    egui::Button::new(tr(
                                                                        lang,
                                                                        "Exportar kit…",
                                                                        "Export kit…",
                                                                    ))
                                                                    .small(),
                                                                )
                                                                .on_hover_text(tr(
                                                                    lang,
                                                                    "Exporta Kit de Formatação para pendrive/pasta (drivers + relatório + guia)",
                                                                    "Exports Formatting Kit to USB/folder (drivers + report + restore guide)",
                                                                ))
                                                                .clicked()
                                                            {
                                                                action = Some(RowAction::Export(
                                                                    backup.id.clone(),
                                                                ));
                                                            }
                                                            if ui
                                                                .add_enabled(
                                                                    can_mutate,
                                                                    egui::Button::new(tr(
                                                                        lang,
                                                                        "Restaurar…",
                                                                        "Restore…",
                                                                    ))
                                                                    .small(),
                                                                )
                                                                .clicked()
                                                            {
                                                                action = Some(RowAction::Restore(
                                                                    backup.id.clone(),
                                                                ));
                                                            }
                                                            if ui
                                                                .add_enabled(
                                                                    can_mutate && !self.exporting_kit,
                                                                    egui::Button::new(
                                                                        RichText::new(tr(
                                                                            lang,
                                                                            "Apagar…",
                                                                            "Delete…",
                                                                        ))
                                                                        .color(p.error),
                                                                    )
                                                                    .small(),
                                                                )
                                                                .on_hover_text(tr(
                                                                    lang,
                                                                    "Apagar permanentemente este backup",
                                                                    "Permanently delete this backup",
                                                                ))
                                                                .clicked()
                                                            {
                                                                action = Some(RowAction::Delete(
                                                                    backup.id.clone(),
                                                                ));
                                                            }
                                                        });
                                                    });
                                                });
                                            });
                                    });
                            });
                        });
                }

            if Platform::current() == Some(Platform::Windows) {
                ui.add_space(12.0);
                theme::full_card(ui, mode, |ui| {
                    theme::section_heading(
                        ui,
                        tr(
                            lang,
                            "Limpeza segura do Driver Store (Windows)",
                            "Safe Driver Store cleanup (Windows)",
                        ),
                        p.warn,
                        vice,
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(tr(
                            lang,
                            "Localiza pacotes oemNN.inf antigos que não estão em uso. Faz backup automático antes de remover e nunca usa /force.",
                            "Finds old oemNN.inf packages not in use. Backs up automatically before deletion and never uses /force.",
                        ))
                        .small()
                        .color(p.text_muted),
                    );
                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        if theme::cyan_button(
                            ui,
                            tr(lang, "Analisar Driver Store", "Analyze Driver Store"),
                            can_mutate,
                            mode,
                        )
                        .clicked()
                        {
                            scan_store = true;
                        }
                        if let Some(pkgs) = &self.driver_store {
                            let superseded: Vec<&DriverStorePackage> = pkgs
                                .iter()
                                .filter(|pkg| !pkg.in_use && pkg.superseded)
                                .collect();
                            let unused: Vec<&DriverStorePackage> =
                                pkgs.iter().filter(|pkg| !pkg.in_use).collect();
                            let safe_unused: Vec<&DriverStorePackage> = unused
                                .iter()
                                .copied()
                                .filter(|pkg| !pkg.disconnected)
                                .collect();
                            let sup_bytes: u64 = superseded.iter().map(|pkg| pkg.size_bytes).sum();
                            let unused_bytes: u64 =
                                safe_unused.iter().map(|pkg| pkg.size_bytes).sum();
                            if !superseded.is_empty() {
                                let label = format!(
                                    "{} ({} · {})…",
                                    tr(lang, "Limpar obsoletos", "Clean superseded"),
                                    superseded.len(),
                                    size_text(sup_bytes)
                                );
                                if theme::gradient_button(ui, &label, can_mutate, mode).clicked() {
                                    let names: Vec<OemInf> = superseded
                                        .iter()
                                        .filter_map(|pkg| {
                                            OemInf::from_str(&pkg.published_name).ok()
                                        })
                                        .collect();
                                    if !names.is_empty() {
                                        cleanup_targets = Some(names);
                                    }
                                }
                            } else if !safe_unused.is_empty() {
                                let label = format!(
                                    "{} ({} · {})…",
                                    tr(lang, "Limpar sem uso", "Clean unused"),
                                    safe_unused.len(),
                                    size_text(unused_bytes)
                                );
                                if ui
                                    .add_enabled(can_mutate, egui::Button::new(label))
                                    .clicked()
                                {
                                    let names: Vec<OemInf> = safe_unused
                                        .iter()
                                        .filter_map(|pkg| {
                                            OemInf::from_str(&pkg.published_name).ok()
                                        })
                                        .collect();
                                    if !names.is_empty() {
                                        cleanup_targets = Some(names);
                                    }
                                }
                            }
                            ui.label(
                                RichText::new(format!(
                                    "{} {} · {} {} ({}) · {} {}",
                                    pkgs.len(),
                                    tr(lang, "total", "total"),
                                    unused.len(),
                                    tr(lang, "sem uso", "unused"),
                                    size_text(unused.iter().map(|pkg| pkg.size_bytes).sum()),
                                    superseded.len(),
                                    tr(lang, "obsoleto(s)", "superseded"),
                                ))
                                .small()
                                .color(p.text_muted),
                            );
                        }
                    });

                    if let Some(pkgs) = &self.driver_store {
                        let unused: Vec<&DriverStorePackage> =
                            pkgs.iter().filter(|pkg| !pkg.in_use).collect();
                        ui.add_space(8.0);
                        if unused.is_empty() {
                            ui.label(
                                RichText::new(tr(
                                    lang,
                                    "✓ Nenhum pacote órfão ou obsoleto encontrado no Driver Store.",
                                    "✓ No orphaned or superseded packages found in the Driver Store.",
                                ))
                                .color(p.ok),
                            );
                        } else {
                            ui.push_id("driver-store-table", |ui| {
                                egui::ScrollArea::horizontal()
                                    .id_salt("driver-store-hscroll")
                                    .show(ui, |ui| {
                                        TableBuilder::new(ui)
                                            .striped(true)
                                            .resizable(true)
                                            .vscroll(false)
                                            .column(Column::initial(95.0))
                                            .column(Column::initial(150.0).clip(true))
                                            .column(Column::initial(160.0).clip(true))
                                            .column(Column::initial(120.0).clip(true))
                                            .column(Column::initial(80.0))
                                            .column(Column::initial(125.0))
                                            .column(Column::initial(95.0).at_least(90.0))
                                            .header(22.0, |mut header| {
                                                for title in [
                                                    "INF",
                                                    tr(lang, "Original", "Original"),
                                                    tr(lang, "Fabricante", "Provider"),
                                                    tr(lang, "Versão", "Version"),
                                                    tr(lang, "Tamanho", "Size"),
                                                    "Status",
                                                    tr(lang, "Ação", "Action"),
                                                ] {
                                                    header.col(|ui| {
                                                        ui.label(
                                                            RichText::new(title).strong().color(
                                                                if vice {
                                                                    p.accent_secondary
                                                                } else {
                                                                    p.text_main
                                                                },
                                                            ),
                                                        );
                                                    });
                                                }
                                            })
                                            .body(|body| {
                                                body.rows(26.0, unused.len(), |mut row| {
                                                    let pkg = unused[row.index()];
                                                    row.col(|ui| {
                                                        ui.monospace(&pkg.published_name);
                                                    });
                                                    row.col(|ui| {
                                                        ui.label(
                                                            pkg.original_name
                                                                .as_deref()
                                                                .unwrap_or("-"),
                                                        );
                                                    });
                                                    row.col(|ui| {
                                                        ui.label(
                                                            pkg.provider
                                                                .as_deref()
                                                                .unwrap_or("-"),
                                                        );
                                                    });
                                                    row.col(|ui| {
                                                        ui.monospace(
                                                            pkg.version
                                                                .as_deref()
                                                                .unwrap_or("-"),
                                                        );
                                                    });
                                                    row.col(|ui| {
                                                        ui.label(size_text(pkg.size_bytes));
                                                    });
                                                    row.col(|ui| {
                                                        if pkg.superseded {
                                                            theme::pill(
                                                                ui,
                                                                tr(
                                                                    lang,
                                                                    "OBSOLETO",
                                                                    "SUPERSEDED",
                                                                ),
                                                                p.warn,
                                                                p.warn.gamma_multiply(
                                                                    if p.is_light {
                                                                        0.12
                                                                    } else {
                                                                        0.16
                                                                    },
                                                                ),
                                                                p.warn.gamma_multiply(0.60),
                                                            );
                                                        } else if pkg.disconnected {
                                                            theme::pill(
                                                                ui,
                                                                tr(
                                                                    lang,
                                                                    "DESCONECTADO",
                                                                    "DISCONNECTED",
                                                                ),
                                                                p.info,
                                                                p.info.gamma_multiply(
                                                                    if p.is_light {
                                                                        0.12
                                                                    } else {
                                                                        0.16
                                                                    },
                                                                ),
                                                                p.info.gamma_multiply(0.60),
                                                            );
                                                        } else if pkg.dch_extension {
                                                            theme::pill(
                                                                ui,
                                                                tr(
                                                                    lang,
                                                                    "EXTENSÃO DCH",
                                                                    "DCH EXT",
                                                                ),
                                                                p.violet,
                                                                p.violet.gamma_multiply(
                                                                    if p.is_light {
                                                                        0.12
                                                                    } else {
                                                                        0.16
                                                                    },
                                                                ),
                                                                p.violet.gamma_multiply(0.60),
                                                            );
                                                        } else {
                                                            ui.label(
                                                                RichText::new(tr(
                                                                    lang, "sem uso", "unused",
                                                                ))
                                                                .color(p.text_muted),
                                                            );
                                                        }
                                                    });
                                                    row.col(|ui| {
                                                        if ui
                                                            .add_enabled(
                                                                can_mutate,
                                                                egui::Button::new(tr(
                                                                    lang, "Remover…", "Remove…",
                                                                ))
                                                                .small(),
                                                            )
                                                            .clicked()
                                                            && let Ok(oem) = OemInf::from_str(
                                                                &pkg.published_name,
                                                            )
                                                        {
                                                            cleanup_targets = Some(vec![oem]);
                                                        }
                                                    });
                                                });
                                            });
                                    });
                            });
                        }
                    }
                });
            }

            if Platform::current() == Some(Platform::Linux) {
                ui.add_space(12.0);
                theme::full_card(ui, mode, |ui| {
                    theme::section_heading(
                        ui,
                        tr(
                            lang,
                            "Limpeza segura de kernels antigos e órfãos (Linux)",
                            "Safe old kernel & orphan cleanup (Linux)",
                        ),
                        p.warn,
                        vice,
                    );
                    ui.add_space(4.0);
                    let boot_note = self
                        .report
                        .as_ref()
                        .and_then(|r| r.capabilities.boot_free_bytes)
                        .map(|b| {
                            format!(
                                " · /boot {}: {}",
                                tr(lang, "livre", "free"),
                                size_text(b)
                            )
                        })
                        .unwrap_or_default();
                    ui.label(
                        RichText::new(format!(
                            "{}{boot_note}",
                            tr(
                                lang,
                                "Preserva sempre o kernel em execução e o fallback mais recente; cria backup antes de qualquer remoção.",
                                "Always preserves the running kernel and newest fallback; creates a backup before any removal.",
                            )
                        ))
                        .small()
                        .color(p.text_muted),
                    );
                    ui.add_space(8.0);
                    ui.horizontal_wrapped(|ui| {
                        if theme::cyan_button(
                            ui,
                            tr(lang, "Analisar kernels e órfãos", "Analyze kernels & orphans"),
                            can_mutate && self.report.is_some(),
                            mode,
                        )
                        .clicked()
                        {
                            analyze_linux = true;
                        }
                        if let Some(kernels) = &self.linux_kernels {
                            let removable: Vec<&InstalledKernel> =
                                kernels.iter().filter(|k| k.removable).collect();
                            let bytes: u64 = removable.iter().map(|k| k.size_bytes).sum();
                            if !removable.is_empty() {
                                let label = format!(
                                    "{} ({} · {})…",
                                    tr(lang, "Limpar kernels antigos", "Clean old kernels"),
                                    removable.len(),
                                    size_text(bytes)
                                );
                                if theme::gradient_button(ui, &label, can_mutate, mode).clicked() {
                                    let names: Vec<PackageName> = removable
                                        .iter()
                                        .filter_map(|k| PackageName::from_str(&k.package).ok())
                                        .collect();
                                    if !names.is_empty() {
                                        cleanup_kernels = Some(names);
                                    }
                                }
                            }
                        }
                        if let Some(orphans) = &self.linux_orphans
                            && !orphans.is_empty()
                        {
                            let label = format!(
                                "{} ({})…",
                                tr(lang, "Limpar órfãos / Snaps antigos", "Clean orphans / old Snaps"),
                                orphans.total_items()
                            );
                            if ui
                                .add_enabled(can_mutate, egui::Button::new(label))
                                .clicked()
                            {
                                let snaps: Vec<SnapRemoval> = orphans
                                    .disabled_snaps
                                    .iter()
                                    .filter_map(|s| {
                                        Some(SnapRemoval {
                                            snap: SnapName::from_str(&s.name).ok()?,
                                            revision: SnapRevision::from_str(&s.revision).ok()?,
                                        })
                                    })
                                    .collect();
                                cleanup_orphans =
                                    Some((!orphans.apt_autoremove.is_empty(), snaps));
                            }
                        }
                    });
                    if let Some(kernels) = &self.linux_kernels {
                        ui.add_space(6.0);
                        if kernels.is_empty() {
                            ui.label(
                                RichText::new(tr(
                                    lang,
                                    "Nenhum pacote versionado de kernel encontrado.",
                                    "No versioned kernel packages found.",
                                ))
                                .color(p.text_muted),
                            );
                        } else {
                            for k in kernels {
                                let (badge, col) = if k.running {
                                    (tr(lang, "EM EXECUÇÃO", "RUNNING"), p.ok)
                                } else if k.fallback {
                                    (tr(lang, "FALLBACK", "FALLBACK"), p.info)
                                } else if k.removable {
                                    (tr(lang, "REMOVÍVEL", "REMOVABLE"), p.warn)
                                } else {
                                    (tr(lang, "PROTEGIDO", "PROTECTED"), p.text_dim)
                                };
                                ui.horizontal_wrapped(|ui| {
                                    theme::pill(
                                        ui,
                                        badge,
                                        col,
                                        col.gamma_multiply(if p.is_light { 0.12 } else { 0.16 }),
                                        col.gamma_multiply(0.65),
                                    );
                                    ui.monospace(&k.package);
                                    ui.label(
                                        RichText::new(size_text(k.size_bytes))
                                            .small()
                                            .color(p.text_muted),
                                    );
                                });
                            }
                        }
                    }
                    if let Some(orphans) = &self.linux_orphans {
                        ui.add_space(4.0);
                        if orphans.is_empty() {
                            ui.label(
                                RichText::new(tr(
                                    lang,
                                    "✓ Nenhum pacote órfão (autoremove) ou revisão antiga de Snap encontrado.",
                                    "✓ No orphan packages (autoremove) or old Snap revisions found.",
                                ))
                                .small()
                                .color(p.ok),
                            );
                        } else {
                            ui.label(
                                RichText::new(format!(
                                    "• autoremove: {} {} · Snaps {}: {}",
                                    orphans.apt_autoremove.len(),
                                    tr(lang, "pacote(s)", "package(s)"),
                                    tr(lang, "desabilitados", "disabled"),
                                    orphans.disabled_snaps.len(),
                                ))
                                .small()
                                .color(p.warn),
                            );
                        }
                    }
                });
            }
        });

        match action {
            Some(RowAction::Verify(id)) => {
                self.tasks
                    .spawn_blocking(move || tasks::verify_backup(id, lang));
            }
            Some(RowAction::Export(id)) => {
                self.picker_open = true;
                self.tasks
                    .spawn_blocking(move || tasks::pick_export_folder(id, lang));
            }
            Some(RowAction::Restore(id)) => {
                self.tasks
                    .spawn_blocking(move || tasks::load_backup_manifest(id, lang));
            }
            Some(RowAction::Delete(id)) => self.start(
                tr(
                    lang,
                    "Montando o plano de remoção do backup…",
                    "Building backup deletion plan…",
                ),
                move |services, ctx| tasks::plan_delete_backups(services, vec![id], ctx),
            ),
            None => {}
        }
        if scan_store {
            self.start(
                tr(
                    lang,
                    "Analisando pacotes no Windows Driver Store…",
                    "Analyzing Windows Driver Store packages…",
                ),
                tasks::list_driver_store,
            );
        }
        if let Some(packages) = cleanup_targets {
            self.start(
                tr(
                    lang,
                    "Montando plano de limpeza do Driver Store (com backup)…",
                    "Building Driver Store cleanup plan (with backup)…",
                ),
                move |services, ctx| tasks::plan_cleanup(services, packages, ctx),
            );
        }
        if analyze_linux && let Some(report) = self.report.clone() {
            self.start(
                tr(
                    lang,
                    "Analisando kernels instalados e pacotes órfãos…",
                    "Analyzing installed kernels and orphan packages…",
                ),
                move |services, ctx| tasks::analyze_linux_maintenance(services, report, ctx),
            );
        }
        if let Some(pkgs) = cleanup_kernels
            && let Some(report) = self.report.clone()
            && let Some(installed) = self.linux_kernels.clone()
        {
            self.start(
                tr(
                    lang,
                    "Montando plano de limpeza segura de kernels antigos…",
                    "Building safe old kernel cleanup plan…",
                ),
                move |services, ctx| {
                    tasks::plan_kernel_cleanup(services, report, installed, pkgs, ctx)
                },
            );
        }
        if let Some((autoremove, snaps)) = cleanup_orphans
            && let Some(report) = self.report.clone()
        {
            self.start(
                tr(
                    lang,
                    "Montando plano de limpeza de órfãos e Snaps antigos…",
                    "Building orphan & old Snap cleanup plan…",
                ),
                move |services, ctx| {
                    tasks::plan_orphan_cleanup(services, report, autoremove, snaps, ctx)
                },
            );
        }
    }

    fn history_tab(&mut self, ui: &mut Ui) {
        let mode = self.theme_mode();
        let p = mode.palette();
        let vice = self.is_vice();
        let lang = self.lang();
        let can_mutate = self.can_run_elevated();
        let mut reload = false;
        let mut export_csv = false;
        let mut export_json = false;
        let mut restore_id: Option<BackupId> = None;

        theme::card_frame_mode(mode)
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    theme::section_heading(
                        ui,
                        tr(lang, "Histórico de operações", "Operation history"),
                        p.violet,
                        vice,
                    );
                    ui.add_space(8.0);
                    if theme::cyan_button(ui, tr(lang, "Recarregar", "Reload"), true, mode)
                        .clicked()
                    {
                        reload = true;
                    }
                    if ui
                        .add_enabled(
                            !self.history.is_empty(),
                            egui::Button::new(tr(lang, "Exportar CSV", "Export CSV")),
                        )
                        .clicked()
                    {
                        export_csv = true;
                    }
                    if ui
                        .add_enabled(
                            !self.history.is_empty(),
                            egui::Button::new(tr(lang, "Exportar JSON", "Export JSON")),
                        )
                        .clicked()
                    {
                        export_json = true;
                    }
                });
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.history_search)
                            .desired_width(220.0)
                            .hint_text(tr(
                                lang,
                                "Buscar comando, backup ou plano…",
                                "Search command, backup, or plan…",
                            )),
                    );
                    for choice in HistoryOutcomeFilter::ALL {
                        let active = self.history_outcome_filter == choice;
                        if theme::filter_chip(ui, active, choice.label(lang), p.violet, mode)
                            .clicked()
                        {
                            self.history_outcome_filter = choice;
                        }
                    }
                });
            });
        ui.add_space(10.0);

        let filtered: Vec<HistoryEntry> = filter_history(
            &self.history,
            Some(self.history_search.as_str()),
            self.history_outcome_filter.key(),
        )
        .into_iter()
        .cloned()
        .collect();

        if filtered.is_empty() {
            theme::empty_state_card(
                ui,
                p.violet,
                tr(
                    lang,
                    if self.history.is_empty() {
                        "Nenhuma operação no histórico"
                    } else {
                        "Nenhum resultado para este filtro"
                    },
                    if self.history.is_empty() {
                        "No operations in history"
                    } else {
                        "No matches for this filter"
                    },
                ),
                tr(
                    lang,
                    "Assim que você aplicar atualizações, backups ou restaurações, a trilha de auditoria aparecerá aqui.",
                    "Once you apply updates, backups, or rollbacks, the audit trail will appear here.",
                ),
                mode,
            );
        } else {
            theme::card_frame_mode(mode)
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    egui::ScrollArea::horizontal()
                        .id_salt("history-hscroll")
                        .show(ui, |ui| {
                            TableBuilder::new(ui)
                                .striped(true)
                                .resizable(true)
                                .min_scrolled_height(0.0)
                                .column(Column::initial(125.0))
                                .column(Column::initial(85.0))
                                .column(Column::initial(145.0).clip(true))
                                .column(Column::initial(95.0))
                                .column(Column::initial(220.0).clip(true))
                                .column(Column::initial(260.0).at_least(200.0).clip(true))
                                .header(24.0, |mut header| {
                                    for title in [
                                        tr(lang, "Data (UTC)", "Date (UTC)"),
                                        tr(lang, "Modo", "Mode"),
                                        tr(lang, "Resultado", "Outcome"),
                                        tr(lang, "Comandos", "Commands"),
                                        "Backup",
                                        tr(lang, "Resumo / Ação", "Summary / Action"),
                                    ] {
                                        header.col(|ui| {
                                            ui.label(RichText::new(title).strong().color(
                                                if vice {
                                                    p.accent_secondary
                                                } else {
                                                    p.text_main
                                                },
                                            ));
                                        });
                                    }
                                })
                                .body(|body| {
                                    body.rows(28.0, filtered.len(), |mut row| {
                                        let entry = &filtered[row.index()];
                                        row.col(|ui| {
                                            ui.label(
                                                entry
                                                    .finished_at
                                                    .strftime("%Y-%m-%d %H:%M")
                                                    .to_string(),
                                            );
                                        });
                                        row.col(|ui| {
                                            let (label, color) = if entry.elevated {
                                                (tr(lang, "elevado", "elevated"), p.warn_strong)
                                            } else {
                                                (tr(lang, "usuário", "user"), p.accent_secondary)
                                            };
                                            if vice {
                                                theme::pill(
                                                    ui,
                                                    label,
                                                    color,
                                                    color.gamma_multiply(if p.is_light {
                                                        0.12
                                                    } else {
                                                        0.15
                                                    }),
                                                    color.gamma_multiply(0.55),
                                                );
                                            } else {
                                                ui.label(label);
                                            }
                                        });
                                        row.col(|ui| {
                                            let (text, color) = match &entry.outcome {
                                                Some(PlanOutcome::Completed) => (
                                                    tr(lang, "concluído", "completed").into(),
                                                    p.ok,
                                                ),
                                                Some(PlanOutcome::PartiallyCompleted) => {
                                                    (tr(lang, "parcial", "partial").into(), p.warn)
                                                }
                                                Some(PlanOutcome::Cancelled) => (
                                                    tr(lang, "cancelado", "cancelled").into(),
                                                    p.warn,
                                                ),
                                                Some(other) => (outcome_text(other, lang), p.error),
                                                None => (
                                                    tr(lang, "registrado", "recorded").into(),
                                                    p.text_muted,
                                                ),
                                            };
                                            ui.label(RichText::new(text).color(color));
                                        });
                                        row.col(|ui| {
                                            if entry.commands_failed > 0 {
                                                ui.label(
                                                    RichText::new(format!(
                                                        "{} ({} {})",
                                                        entry.commands_run,
                                                        entry.commands_failed,
                                                        tr(lang, "falha", "fail")
                                                    ))
                                                    .color(p.error),
                                                );
                                            } else {
                                                ui.label(entry.commands_run.to_string());
                                            }
                                        });
                                        row.col(|ui| {
                                            if let Some(id) = &entry.backup {
                                                ui.monospace(id.to_string());
                                            } else {
                                                ui.label("-");
                                            }
                                        });
                                        row.col(|ui| {
                                            ui.horizontal(|ui| {
                                                if let Some(id) = &entry.backup
                                                    && self.backups.iter().any(|b| b.id == *id)
                                                    && ui
                                                        .add_enabled(
                                                            can_mutate,
                                                            egui::Button::new(tr(
                                                                lang,
                                                                "Restaurar…",
                                                                "Restore…",
                                                            ))
                                                            .small(),
                                                        )
                                                        .clicked()
                                                {
                                                    restore_id = Some(id.clone());
                                                }
                                                if !entry.summary_commands.is_empty() {
                                                    let cmds = entry.summary_commands.join("; ");
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(&cmds)
                                                                .small()
                                                                .monospace()
                                                                .color(p.text_muted),
                                                        )
                                                        .truncate(),
                                                    )
                                                    .on_hover_text(&cmds);
                                                }
                                            });
                                        });
                                    });
                                });
                        });
                });
        }

        if reload {
            let paths = self.user_paths.clone();
            self.tasks
                .spawn_blocking(move || tasks::load_audit_history(paths));
        }
        if export_csv {
            let paths = self.user_paths.clone();
            self.tasks
                .spawn_blocking(move || tasks::export_history_file(paths, filtered, true, lang));
        } else if export_json {
            let paths = self.user_paths.clone();
            self.tasks
                .spawn_blocking(move || tasks::export_history_file(paths, filtered, false, lang));
        }
        if let Some(id) = restore_id {
            self.tasks
                .spawn_blocking(move || tasks::load_backup_manifest(id, lang));
        }
    }

    fn log_tab(&mut self, ui: &mut Ui) {
        let mode = self.theme_mode();
        let p = mode.palette();
        let vice = self.is_vice();
        let lang = self.lang();
        ui.horizontal(|ui| {
            theme::section_heading(
                ui,
                tr(lang, "Registro de execução", "Execution log"),
                p.accent_secondary,
                vice,
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(
                        !self.log.is_empty(),
                        egui::Button::new(tr(lang, "Limpar", "Clear")).small(),
                    )
                    .clicked()
                {
                    self.log.clear();
                    self.log_copied = false;
                }
                if ui
                    .add_enabled(
                        !self.log.is_empty(),
                        egui::Button::new(tr(lang, "Copiar log", "Copy log")).small(),
                    )
                    .clicked()
                {
                    let joined = self
                        .log
                        .iter()
                        .map(|e| e.text.as_str())
                        .collect::<Vec<_>>()
                        .join("\n");
                    ui.ctx().copy_text(joined);
                    self.log_copied = true;
                }
                if self.log_copied {
                    ui.label(
                        RichText::new(tr(lang, "Copiado ✓", "Copied ✓"))
                            .small()
                            .color(p.ok),
                    );
                }
            });
        });
        if let Some((done, total)) = self.progress_steps
            && total > 0
        {
            ui.add_space(6.0);
            let frac = done as f32 / total as f32;
            let pct = (frac * 100.0).round() as u32;
            let label = format!(
                "{} {done}/{total} ({pct}%)",
                tr(lang, "Progresso:", "Progress:")
            );
            theme::progress_bar(ui, frac, &label, mode);
        }
        ui.add_space(8.0);
        theme::terminal_frame(mode).show(ui, |ui| {
            let row_height = ui.text_style_height(&egui::TextStyle::Monospace);
            let total_rows = self.log.len();
            egui::ScrollArea::vertical()
                .id_salt("log-vscroll")
                .stick_to_bottom(true)
                .auto_shrink([false, false])
                .show_rows(ui, row_height, total_rows.max(1), |ui, row_range| {
                    if self.log.is_empty() {
                        ui.monospace(
                            RichText::new(tr(lang, "Aguardando eventos…", "Waiting for events…"))
                                .color(if vice { theme::TEXT_DIM } else { p.text_dim }),
                        );
                        return;
                    }
                    // Fundo do terminal é sempre escuro (BG_WELL), então cores vivas mantêm ótimo contraste.
                    for idx in row_range {
                        let Some(entry) = self.log.get(idx) else {
                            continue;
                        };
                        let color = if vice {
                            match entry.level {
                                LogLevel::Section => theme::VICE_PINK,
                                LogLevel::Step => theme::VICE_CYAN,
                                LogLevel::Error => theme::HEAT_RED,
                                LogLevel::Warn => theme::SUNSET_GOLD,
                                LogLevel::Ok => theme::PALM_MINT,
                                LogLevel::Output => theme::TEXT_MUTED,
                                LogLevel::Info => theme::TEXT_DIM,
                            }
                        } else {
                            match entry.level {
                                LogLevel::Section => p.accent_primary,
                                LogLevel::Step => p.accent_secondary,
                                LogLevel::Error => p.error,
                                LogLevel::Warn => p.warn,
                                LogLevel::Ok => p.ok,
                                LogLevel::Output => Color32::LIGHT_GRAY,
                                LogLevel::Info => p.text_muted,
                            }
                        };
                        ui.add(
                            egui::Label::new(RichText::new(&entry.text).monospace().color(color))
                                .truncate(),
                        );
                    }
                });
        });
    }

    fn settings_tab(&mut self, ui: &mut Ui) {
        let mode = self.theme_mode();
        let p = mode.palette();
        let vice = self.is_vice();
        let lang = self.lang();
        let before = self.settings.clone();
        let mut sched_action: Option<Option<ScheduleInterval>> = None;
        let mut check_update_now = false;
        let mut clear_caches = false;
        let mut export_support = false;
        let mut unpin_id: Option<String> = None;
        let mut os_hold_pkg: Option<(PackageName, bool)> = None;
        let mut quit_app = false;
        let mut open_path: Option<PathBuf> = None;

        let mut inf_dir_committed = false;

        egui::ScrollArea::vertical()
            .id_salt("settings-vscroll")
            .show(ui, |ui| {
            // Cartão de Aparência / Tema / Escala / Idioma.
            theme::full_card(ui, mode, |ui| {
                theme::section_heading(
                    ui,
                    tr(lang, "Aparência e idioma", "Appearance & language"),
                    p.accent_primary,
                    vice,
                );
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(tr(lang, "Tema da interface:", "Interface theme:"));
                    for choice in ThemeMode::ALL {
                        ui.selectable_value(&mut self.settings.theme, choice, choice.label(lang));
                    }
                });
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(tr(lang, "Escala da interface:", "Interface scale:"));
                    for scale in UiScale::ALL {
                        ui.selectable_value(&mut self.settings.ui_scale, scale, scale.label());
                    }
                });
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(tr(lang, "Idioma:", "Language:"));
                    for choice in [Language::Auto, Language::PtBr, Language::EnUs] {
                        ui.selectable_value(&mut self.settings.language, choice, choice.label());
                    }
                });
            });
            ui.add_space(10.0);

            // Cartão Geral.
            theme::full_card(ui, mode, |ui| {
                theme::section_heading(
                    ui,
                    tr(lang, "Geral", "General"),
                    p.accent_secondary,
                    vice,
                );
                ui.add_space(6.0);
                ui.checkbox(
                    &mut self.settings.include_apps,
                    tr(
                        lang,
                        "Mostrar e atualizar aplicativos (winget, Chocolatey, Scoop, Snap, Flatpak, Homebrew, pacotes do sistema)",
                        "Show and update applications (winget, Chocolatey, Scoop, Snap, Flatpak, Homebrew, system packages)",
                    ),
                );
                ui.checkbox(
                    &mut self.settings.check_self_update,
                    tr(
                        lang,
                        "Procurar versão nova do DriverCalango ao abrir",
                        "Check for new DriverCalango releases on startup",
                    ),
                );
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    if theme::cyan_button(
                        ui,
                        if self.self_update_checking {
                            tr(lang, "Verificando…", "Checking…")
                        } else {
                            tr(lang, "Verificar atualização agora", "Check for update now")
                        },
                        !self.self_update_checking && self.self_update_progress.is_none(),
                        mode,
                    )
                    .clicked()
                    {
                        check_update_now = true;
                    }
                    ui.label(
                        RichText::new(format!(
                            "{} v{}",
                            tr(lang, "Versão instalada:", "Installed version:"),
                            env!("CARGO_PKG_VERSION")
                        ))
                        .small()
                        .color(p.text_muted),
                    );
                });
                if !self.settings.ignored_updates.is_empty() {
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(format!(
                            "{}: {}",
                            tr(lang, "Atualizações ignoradas", "Ignored updates"),
                            self.settings.ignored_updates.len()
                        ));
                        if ui
                            .small_button(tr(lang, "Restaurar todas", "Restore all"))
                            .clicked()
                        {
                            self.settings.ignored_updates.clear();
                        }
                    });
                }
            });
            ui.add_space(10.0);

            // Cartão de Retenção de backups.
            theme::full_card(ui, mode, |ui| {
                theme::section_heading(
                    ui,
                    tr(lang, "Retenção de backups", "Backup retention"),
                    p.warn,
                    vice,
                );
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(tr(lang, "Manter últimos:", "Keep latest:"));
                    ui.add(
                        egui::DragValue::new(&mut self.settings.backup_keep_last)
                            .range(1..=100)
                            .suffix(" backup(s)"),
                    );
                    ui.separator();
                    ui.label(tr(lang, "Limite de espaço:", "Size limit:"));
                    ui.add(
                        egui::DragValue::new(&mut self.settings.backup_max_gib)
                            .range(0..=500)
                            .suffix(" GiB"),
                    );
                    ui.label(
                        RichText::new(tr(lang, "(0 = sem limite)", "(0 = unlimited)"))
                            .small()
                            .color(p.text_muted),
                    );
                });
            });

            ui.add_space(10.0);
            // Cartão de Agendamento nativo (sem daemon residente).
            theme::full_card(ui, mode, |ui| {
                theme::section_heading(
                    ui,
                    tr(
                        lang,
                        "Verificação automática (agendador nativo do SO)",
                        "Automatic check (native OS scheduler)",
                    ),
                    p.ok,
                    vice,
                );
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| match &self.schedule_status {
                    Some(st) if st.enabled => {
                        theme::pill(
                            ui,
                            tr(lang, "ATIVO", "ENABLED"),
                            p.ok,
                            p.ok.gamma_multiply(if p.is_light { 0.12 } else { 0.16 }),
                            p.ok.gamma_multiply(0.65),
                        );
                        if let Some(interval) = st.interval {
                            let label = match lang {
                                ResolvedLang::PtBr => interval.label_pt(),
                                ResolvedLang::EnUs => interval.label_en(),
                            };
                            ui.label(format!("{label} · {}", st.backend));
                        } else {
                            ui.label(&st.backend);
                        }
                    }
                    Some(st) => {
                        ui.label(
                            RichText::new(format!(
                                "{} · {}",
                                tr(lang, "Desativado", "Disabled"),
                                st.backend
                            ))
                            .color(p.text_muted),
                        );
                    }
                    None => {
                        ui.label(
                            RichText::new(tr(lang, "Consultando…", "Checking…")).color(p.text_dim),
                        );
                    }
                });
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    let can_sched = !self.schedule_busy;
                    if theme::cyan_button(
                        ui,
                        tr(lang, "Ativar diária", "Enable daily"),
                        can_sched,
                        mode,
                    )
                    .clicked()
                    {
                        sched_action = Some(Some(ScheduleInterval::Daily));
                    }
                    if theme::cyan_button(
                        ui,
                        tr(lang, "Ativar semanal", "Enable weekly"),
                        can_sched,
                        mode,
                    )
                    .clicked()
                    {
                        sched_action = Some(Some(ScheduleInterval::Weekly));
                    }
                    let is_enabled = self.schedule_status.as_ref().is_some_and(|s| s.enabled);
                    if ui
                        .add_enabled(
                            is_enabled && can_sched,
                            egui::Button::new(tr(lang, "Desativar", "Disable")),
                        )
                        .clicked()
                    {
                        sched_action = Some(None);
                    }
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new(tr(
                        lang,
                        "Usa o Agendador de Tarefas (Windows) ou timer systemd --user (Linux) para rodar `calango check --notify`. Não consome memória entre execuções e não pede administrador.",
                        "Uses Task Scheduler (Windows) or systemd --user timer (Linux) to run `calango check --notify`. Zero background RAM and no admin privileges required.",
                    ))
                    .small()
                    .color(p.text_muted),
                );
            });

            if Platform::current() == Some(Platform::Linux) {
                ui.add_space(10.0);
                theme::full_card(ui, mode, |ui| {
                    theme::section_heading(ui, "Linux", p.ok, vice);
                    ui.add_space(6.0);
                    ui.checkbox(
                        &mut self.settings.allow_firmware_on_battery,
                        tr(
                            lang,
                            "Permitir atualização de firmware (fwupd/UEFI) fora da tomada (não recomendado)",
                            "Allow firmware (fwupd/UEFI) updates on battery (not recommended)",
                        ),
                    );
                    ui.add_space(6.0);
                    if theme::cyan_button(
                        ui,
                        tr(
                            lang,
                            "Instalar atalho no menu de aplicativos",
                            "Install desktop application shortcut",
                        ),
                        true,
                        mode,
                    )
                    .clicked()
                    {
                        self.tasks
                            .spawn_blocking(move || tasks::install_linux_desktop_shortcut(lang));
                    }
                    ui.label(
                        RichText::new(tr(
                            lang,
                            "Cria ~/.local/share/applications/drivercalango.desktop e o ícone SVG para abrir pelo menu do sistema.",
                            "Creates ~/.local/share/applications/drivercalango.desktop and SVG icon.",
                        ))
                        .small()
                        .color(p.text_muted),
                    );
                });
            }

            if Platform::current() == Some(Platform::Windows) {
                ui.add_space(10.0);
                theme::full_card(ui, mode, |ui| {
                    theme::section_heading(ui, "Windows", p.warn_strong, vice);
                    ui.add_space(6.0);
                    ui.label(tr(
                        lang,
                        "Pasta de drivers baixados (.inf, .zip ou .cab):",
                        "Local driver folder (.inf, .zip, or .cab):",
                    ));
                    ui.horizontal(|ui| {
                        let edit_w = (ui.available_width() - 135.0).max(120.0);
                        let edit_resp = ui.add(
                            egui::TextEdit::singleline(&mut self.settings.inf_dir)
                                .desired_width(edit_w),
                        );
                        if edit_resp.lost_focus() {
                            inf_dir_committed = true;
                        }
                        if ui
                            .add_enabled(
                                !self.picker_open,
                                egui::Button::new(tr(lang, "Escolher pasta…", "Browse…")),
                            )
                            .clicked()
                        {
                            self.picker_open = true;
                            self.tasks
                                .spawn_blocking(move || tasks::pick_driver_folder(lang));
                        }
                    });
                    ui.label(
                        RichText::new(tr(
                            lang,
                            "Só pacotes com assinatura WHQL/atestação da Microsoft são instalados; você também pode arrastar e soltar uma pasta ou arquivo .inf/.zip/.cab direto na janela.",
                            "Only WHQL / Microsoft-attested packages are installed; you can also drag and drop a folder or .inf/.zip/.cab file onto this window.",
                        ))
                        .small()
                        .color(p.text_muted),
                    );
                    ui.checkbox(
                        &mut self.settings.vendor_tools,
                        tr(
                            lang,
                            "Oferecer ferramentas oficiais de GPU e fabricante (NVIDIA, Intel, AMD, Dell, Lenovo, HP — via winget)",
                            "Offer official GPU & OEM vendor tools (NVIDIA, Intel, AMD, Dell, Lenovo, HP — via winget)",
                        ),
                    );
                    ui.checkbox(
                        &mut self.settings.windows_update_direct,
                        tr(
                            lang,
                            "Consultar o Windows Update da Microsoft mesmo com WSUS/política da empresa",
                            "Query Microsoft Windows Update directly even with WSUS/group policy",
                        ),
                    );
                    ui.checkbox(
                        &mut self.settings.allow_without_restore_point,
                        tr(
                            lang,
                            "Seguir sem ponto de restauração novo (o Windows cria no máximo 1 a cada 24 h)",
                            "Continue without a new restore point (Windows limits to 1 per 24 h)",
                        ),
                    );
                    ui.checkbox(
                        &mut self.settings.allow_firmware_on_battery,
                        tr(
                            lang,
                            "Permitir atualização de firmware (UEFI/BIOS) fora da tomada (não recomendado)",
                            "Allow firmware (UEFI/BIOS) updates on battery (not recommended)",
                        ),
                    );
                    ui.checkbox(
                        &mut self.settings.winget_include_unknown,
                        tr(
                            lang,
                            "Incluir aplicativos cuja versão instalada o winget não identifica (--include-unknown)",
                            "Include apps with unknown installed version in winget (--include-unknown)",
                        ),
                    );
                });
            }

            // Cartão de Versões travadas (Pin) (Feature 2)
            ui.add_space(10.0);
            theme::full_card(ui, mode, |ui| {
                theme::section_heading(
                    ui,
                    &format!(
                        "{} ({})",
                        tr(lang, "Versões travadas (Pin / Hold)", "Pinned versions (Pin / Hold)"),
                        self.settings.pinned_targets.len()
                    ),
                    p.violet,
                    vice,
                );
                ui.add_space(4.0);
                if self.settings.pinned_targets.is_empty() {
                    ui.label(
                        RichText::new(tr(
                            lang,
                            "Nenhuma versão travada. Você pode travar atualizações na aba Atualizações ou ao restaurar um backup.",
                            "No pinned versions. You can pin updates from the Updates tab or when rolling back a backup.",
                        ))
                        .small()
                        .color(p.text_muted),
                    );
                } else {
                    let is_linux = Platform::current() == Some(Platform::Linux);
                    let can_mutate = self.can_run_elevated();
                    for pin in &self.settings.pinned_targets {
                        ui.horizontal_wrapped(|ui| {
                            ui.monospace(&pin.id);
                            if let Some(ver) = &pin.blocked_version {
                                ui.label(
                                    RichText::new(format!("({ver})"))
                                        .small()
                                        .color(p.text_muted),
                                );
                            }
                            if let Some(reason) = &pin.reason {
                                ui.label(RichText::new(reason).small().color(p.text_dim));
                            }
                            if ui
                                .small_button(tr(lang, "Destravar", "Unpin"))
                                .clicked()
                            {
                                unpin_id = Some(pin.id.clone());
                            }
                            if is_linux
                                && let Some(pkg_raw) = pin.id.strip_prefix("pkg:")
                                && let Ok(pkg) = PackageName::from_str(pkg_raw)
                            {
                                if ui
                                    .add_enabled(
                                        can_mutate,
                                        egui::Button::new(tr(lang, "Hold no SO…", "OS Hold…"))
                                            .small(),
                                    )
                                    .clicked()
                                {
                                    os_hold_pkg = Some((pkg.clone(), true));
                                }
                                if ui
                                    .add_enabled(
                                        can_mutate,
                                        egui::Button::new(tr(lang, "Unhold no SO…", "OS Unhold…"))
                                            .small(),
                                    )
                                    .clicked()
                                {
                                    os_hold_pkg = Some((pkg, false));
                                }
                            }
                        });
                    }
                }
            });

            // Cartão de Monitoramento silencioso em segundo plano (Feature 10)
            ui.add_space(10.0);
            theme::full_card(ui, mode, |ui| {
                theme::section_heading(
                    ui,
                    tr(
                        lang,
                        "Monitoramento em segundo plano e alertas",
                        "Background watch & desktop alerts",
                    ),
                    p.accent_secondary,
                    vice,
                );
                ui.add_space(6.0);
                ui.checkbox(
                    &mut self.settings.background_watch,
                    tr(
                        lang,
                        "Ativar monitoramento silencioso periódico enquanto o app estiver aberto/minimizado",
                        "Enable silent periodic monitoring while the app is open/minimized",
                    ),
                );
                ui.checkbox(
                    &mut self.settings.notify_critical_only,
                    tr(
                        lang,
                        "Notificar apenas alertas críticos de saúde (GPU/DKMS/erro) ou firmware de risco alto",
                        "Notify only on critical health alerts (GPU/DKMS/error) or high-risk firmware",
                    ),
                );
                ui.checkbox(
                    &mut self.settings.minimize_on_close,
                    tr(
                        lang,
                        "Minimizar ao fechar a janela quando o monitoramento estiver ativo (Ctrl+Q para sair)",
                        "Minimize on close when background watch is active (Ctrl+Q to quit)",
                    ),
                );
                ui.horizontal_wrapped(|ui| {
                    ui.label(tr(lang, "Intervalo de verificação:", "Check interval:"));
                    for (mins, lbl_pt, lbl_en) in [
                        (30u32, "30 min", "30 min"),
                        (60u32, "1 hora", "1 hour"),
                        (360u32, "6 horas", "6 hours"),
                    ] {
                        ui.selectable_value(
                            &mut self.settings.watch_interval_mins,
                            mins,
                            tr(lang, lbl_pt, lbl_en),
                        );
                    }
                    if self.settings.background_watch
                        && self.settings.minimize_on_close
                        && ui
                            .small_button(tr(lang, "Sair de verdade", "Quit app"))
                            .clicked()
                    {
                        quit_app = true;
                    }
                });
            });

            ui.add_space(10.0);
            theme::full_card(ui, mode, |ui| {
                theme::section_heading(
                    ui,
                    tr(lang, "Pastas e versão", "Paths & version"),
                    p.violet,
                    vice,
                );
                ui.add_space(6.0);
                let mut rows: Vec<(&str, PathBuf)> = Vec::new();
                if let Some(paths) = &self.user_paths {
                    rows.push(("Logs", paths.logs.clone()));
                    rows.push((tr(lang, "Auditoria", "Audit"), paths.audit.clone()));
                    rows.push((tr(lang, "Dados", "Data"), paths.data.clone()));
                }
                let system = SystemPaths::native();
                rows.push((
                    tr(lang, "Backups (protegido)", "Backups (protected)"),
                    PathBuf::from(&system.backups),
                ));
                rows.push((
                    tr(lang, "Auditoria elevada", "Elevated audit"),
                    PathBuf::from(&system.audit),
                ));
                egui::Grid::new("settings-paths-grid")
                    .num_columns(3)
                    .spacing([16.0, 6.0])
                    .show(ui, |ui| {
                        for (label, path) in rows {
                            let display = path.display().to_string();
                            ui.label(RichText::new(label).color(p.text_muted));
                            ui.monospace(&display);
                            ui.horizontal(|ui| {
                                let copied = self.copied_path.as_deref() == Some(display.as_str());
                                let copy_lbl = if copied {
                                    tr(lang, "Copiado ✓", "Copied ✓")
                                } else {
                                    tr(lang, "Copiar", "Copy")
                                };
                                if ui.small_button(copy_lbl).clicked() {
                                    ui.ctx().copy_text(display.clone());
                                    self.copied_path = Some(display);
                                }
                                if ui.small_button(tr(lang, "Abrir ↗", "Open ↗")).clicked() {
                                    open_path = Some(path);
                                }
                            });
                            ui.end_row();
                        }
                    });
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(
                            self.busy.is_none()
                                && self.planned.is_none()
                                && !self.staging_in_flight,
                            egui::Button::new(tr(
                                lang,
                                "Limpar caches temporários",
                                "Clear temporary caches",
                            )),
                        )
                        .on_hover_text(tr(
                            lang,
                            "Remove pacotes temporários arrastados (.zip/.cab) e arquivos extraídos",
                            "Removes temporary dropped packages (.zip/.cab) and extracted files",
                        ))
                        .clicked()
                    {
                        clear_caches = true;
                    }
                    if ui
                        .add_enabled(
                            self.report.is_some(),
                            egui::Button::new(tr(
                                lang,
                                "Exportar pacote de suporte (.zip)",
                                "Export support bundle (.zip)",
                            )),
                        )
                        .on_hover_text(tr(
                            lang,
                            "Empacota diagnóstico anonimizado (sem ID da máquina nem pasta pessoal), histórico e logs recentes",
                            "Packages anonymized diagnostics (no machine ID or home paths), history, and recent logs",
                        ))
                        .clicked()
                    {
                        export_support = true;
                    }
                });
                ui.add_space(6.0);
                ui.label(
                    RichText::new(format!(
                        "DriverCalango {} · MIT OR Apache-2.0 · {}",
                        env!("CARGO_PKG_VERSION"),
                        tr(
                            lang,
                            "Atalhos: F5 escanear · Ctrl+1..7 abas · Esc fechar modais",
                            "Shortcuts: F5 scan · Ctrl+1..7 tabs · Esc close modals"
                        )
                    ))
                    .small()
                    .color(if p.is_light {
                        p.accent_primary
                    } else if vice {
                        p.warn
                    } else {
                        p.text_muted
                    }),
                );
            });
        });

        let ignored_changed = self.settings.ignored_updates != before.ignored_updates;
        if self.settings != before || inf_dir_committed {
            if self.settings.theme != before.theme || self.settings.ui_scale != before.ui_scale {
                theme::apply(ui.ctx(), self.settings.theme, self.settings.ui_scale);
            }
            self.mark_settings_dirty(ignored_changed);
            if ignored_changed || inf_dir_committed {
                self.flush_settings();
            }
        }
        if check_update_now {
            self.self_update_checking = true;
            self.tasks
                .spawn_blocking(move || tasks::check_self_update(true, lang));
        }
        if clear_caches {
            let paths = self.user_paths.clone();
            let inf_dir = (!self.settings.inf_dir.trim().is_empty())
                .then(|| PathBuf::from(self.settings.inf_dir.trim()));
            let dropped_markers = [
                paths.as_ref().map(|p| p.cache.join("dropped-drivers")),
                Some(std::env::temp_dir().join("drivercalango-dropped")),
            ];
            if let Some(current_inf) = &inf_dir
                && dropped_markers
                    .iter()
                    .flatten()
                    .any(|marker| current_inf.starts_with(marker))
            {
                self.settings.inf_dir.clear();
                self.settings
                    .save_gui_only(self.user_paths.as_ref().map(|p| p.config.as_path()));
            }
            self.tasks
                .spawn_blocking(move || tasks::clear_temp_caches(paths, inf_dir, lang));
        }
        if let Some(path) = open_path {
            self.tasks
                .spawn_blocking(move || tasks::open_folder(path, lang));
        }
        if export_support && let Some(report) = self.report.clone() {
            let paths = self.user_paths.clone();
            let search = self.search.clone();
            self.tasks.spawn_blocking(move || {
                tasks::export_support_bundle_task(paths, report, search, lang)
            });
        }
        if let Some(id) = unpin_id {
            self.settings
                .remove_pin(self.user_paths.as_ref().map(|p| p.config.as_path()), &id);
            self.set_notice(
                true,
                format!("{} `{id}`.", tr(lang, "Trava removida:", "Unpinned:")),
            );
        }
        if let Some((pkg, pin)) = os_hold_pkg {
            self.start(
                if pin {
                    tr(
                        lang,
                        "Montando plano para travar pacote no SO…",
                        "Building OS package hold plan…",
                    )
                } else {
                    tr(
                        lang,
                        "Montando plano para destravar pacote no SO…",
                        "Building OS package unhold plan…",
                    )
                },
                move |services, ctx| tasks::plan_pin_os(services, vec![pkg], pin, ctx),
            );
        }
        if quit_app {
            self.force_quit = true;
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
        match sched_action {
            Some(Some(interval)) => {
                self.schedule_busy = true;
                let services = self.services();
                self.tasks.spawn(tasks::schedule_enable(
                    services,
                    interval,
                    OpContext::detached(),
                ));
            }
            Some(None) => {
                self.schedule_busy = true;
                let services = self.services();
                self.tasks
                    .spawn(tasks::schedule_disable(services, OpContext::detached()));
            }
            None => {}
        }
    }

    /// Janela de revisão: exatamente o que será executado, antes de pedir a elevação.
    fn review(&mut self, ctx: &egui::Context) {
        let mode = self.theme_mode();
        let p = mode.palette();
        let vice = self.is_vice();
        let lang = self.lang();
        let Some(planned) = &self.planned else {
            return;
        };
        let mut decision: Option<bool> = None;
        let is_delete = matches!(planned.kind, PlanKind::DeleteBackups(_));
        let title = match &planned.kind {
            PlanKind::Update => tr(lang, "Revisar a atualização", "Review update").to_owned(),
            PlanKind::Backup => tr(lang, "Revisar o backup", "Review backup").to_owned(),
            PlanKind::Refresh => tr(
                lang,
                "Atualizar índices e metadados",
                "Refresh package & firmware indexes",
            )
            .to_owned(),
            PlanKind::Rollback(id) => format!(
                "{} {id}",
                tr(
                    lang,
                    "Revisar a restauração do backup",
                    "Review backup restore"
                )
            ),
            PlanKind::RollbackSelective { id, targets, .. } => format!(
                "{} {id} ({} {})",
                tr(
                    lang,
                    "Revisar rollback seletivo",
                    "Review selective rollback"
                ),
                targets.len(),
                tr(lang, "item(ns)", "item(s)")
            ),
            PlanKind::PinPackages { packages, pin } => format!(
                "{} ({} {})",
                if *pin {
                    tr(lang, "Travar pacotes no SO", "Hold OS packages")
                } else {
                    tr(lang, "Destravar pacotes no SO", "Unhold OS packages")
                },
                packages.len(),
                tr(lang, "pacote(s)", "package(s)")
            ),
            PlanKind::DeleteBackups(ids) => {
                if ids.len() == 1 {
                    format!("{} {}", tr(lang, "Apagar backup", "Delete backup"), ids[0])
                } else {
                    format!(
                        "{} {} {}",
                        tr(lang, "Apagar", "Delete"),
                        ids.len(),
                        tr(lang, "backups antigos", "old backups")
                    )
                }
            }
            PlanKind::Cleanup(names) => format!(
                "{} ({} {})",
                tr(
                    lang,
                    "Revisar limpeza do Driver Store",
                    "Review Driver Store cleanup"
                ),
                names.len(),
                tr(lang, "pacote(s)", "package(s)")
            ),
            PlanKind::CleanupKernels(names) => format!(
                "{} ({} {})",
                tr(
                    lang,
                    "Revisar limpeza segura de kernels antigos",
                    "Review safe old kernel cleanup"
                ),
                names.len(),
                tr(lang, "kernel(s)", "kernel(s)")
            ),
            PlanKind::CleanupOrphans => tr(
                lang,
                "Revisar limpeza de órfãos e Snaps antigos",
                "Review orphan & old Snap cleanup",
            )
            .to_owned(),
            PlanKind::ProfileSync(name) => format!(
                "{} \"{name}\"",
                tr(lang, "Sincronizar perfil", "Sync profile")
            ),
            PlanKind::RepairDkms => tr(
                lang,
                "Revisar reparo de módulos DKMS",
                "Review DKMS module repair",
            )
            .to_owned(),
            PlanKind::RestoreKitLinux(id) => format!(
                "{} ({id})",
                tr(
                    lang,
                    "Revisar restauração do Kit Linux",
                    "Review Linux Kit restore"
                )
            ),
        };
        let now = jiff::Timestamp::now();
        let remaining_secs: Option<i64> = planned
            .preview
            .elevated
            .as_ref()
            .map(|e| now.duration_until(e.plan.expires_at).as_secs());
        let plan_expired = remaining_secs.is_some_and(|s| s <= 0);
        let blocked_by_restart = planned.preview.elevated.is_some()
            && (self.restart_required_after_self_update.is_some()
                || self.self_update_progress.is_some());
        if planned.preview.elevated.is_some() && !plan_expired {
            ctx.request_repaint_after(Duration::from_secs(1));
        }
        let response = egui::Modal::new(egui::Id::unique("drivercalango-review")).show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width().min(920.0) - 80.0).max(280.0));
            if vice {
                let (stripe, _) = ui.allocate_exact_size(
                    egui::vec2(ui.available_width(), 3.0),
                    egui::Sense::hover(),
                );
                theme::paint_sunset_stripe(ui.painter(), stripe);
                ui.add_space(6.0);
            }
            ui.heading(RichText::new(title).strong().color(if p.is_light {
                p.text_main
            } else if vice {
                p.warn
            } else {
                p.text_main
            }));
            ui.label(
                RichText::new(tr(
                    lang,
                    "Nada foi alterado ainda. Isto é exatamente o que será executado:",
                    "Nothing has been changed yet. This is exactly what will be executed:",
                ))
                .color(p.text_muted),
            );
            ui.add_space(6.0);
            let preflight_checks = evaluate_preflight(&planned.report, &planned.plan);
            egui::ScrollArea::vertical()
                .id_salt("review-vscroll")
                .max_height(ctx.content_rect().height() * 0.58)
                .show(ui, |ui| {
                    if !preflight_checks.is_empty() {
                        let has_crit = preflight_checks
                            .iter()
                            .any(|c| c.severity == PreflightSeverity::Critical);
                        let has_warn = preflight_checks
                            .iter()
                            .any(|c| c.severity == PreflightSeverity::Warn);
                        let border_col = if has_crit {
                            p.error
                        } else if has_warn {
                            p.warn
                        } else {
                            p.ok
                        };
                        Frame::new()
                            .fill(border_col.gamma_multiply(if p.is_light { 0.06 } else { 0.10 }))
                            .stroke(Stroke::new(1.0, border_col.gamma_multiply(0.55)))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::same(10))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                theme::section_heading(
                                    ui,
                                    tr(lang, "Checklist de pré-voo", "Pre-flight safety checklist"),
                                    border_col,
                                    vice,
                                );
                                ui.add_space(4.0);
                                for chk in &preflight_checks {
                                    let (badge, col) = match chk.severity {
                                        PreflightSeverity::Ok => ("OK", p.ok),
                                        PreflightSeverity::Warn => (tr(lang, "AVISO", "WARN"), p.warn),
                                        PreflightSeverity::Critical => {
                                            (tr(lang, "CRÍTICO", "CRITICAL"), p.error)
                                        }
                                    };
                                    let title = if lang == ResolvedLang::PtBr {
                                        &chk.title_pt
                                    } else {
                                        &chk.title_en
                                    };
                                    let detail = if lang == ResolvedLang::PtBr {
                                        &chk.detail_pt
                                    } else {
                                        &chk.detail_en
                                    };
                                    ui.horizontal_wrapped(|ui| {
                                        theme::pill(
                                            ui,
                                            badge,
                                            col,
                                            col.gamma_multiply(if p.is_light {
                                                0.12
                                            } else {
                                                0.18
                                            }),
                                            col.gamma_multiply(0.70),
                                        );
                                        ui.label(RichText::new(title).strong());
                                        ui.label(RichText::new(detail).small().color(p.text_muted));
                                    });
                                }
                            });
                        ui.add_space(8.0);
                    }
                    if let Some(elevated) = &planned.preview.elevated {
                        plan_section(ui, elevated, remaining_secs, mode, lang);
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
                                p.warn,
                                tr(
                                    lang,
                                    "⚠ Aviso (firmware): não há cópia do firmware; voltar à versão anterior depende de o LVFS ainda publicá-la e de o dispositivo aceitar downgrade.",
                                    "⚠ Warning (firmware): firmware cannot be copied before flashing; downgrading depends on LVFS still hosting the older version and device support.",
                                ),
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
                                p.warn,
                                tr(
                                    lang,
                                    "⚠ Aviso (rollback): após restaurar, o Windows Update pode voltar a oferecer o driver novo.",
                                    "⚠ Warning (rollback): after restoring, Windows Update may offer the newer driver again.",
                                ),
                            );
                        }
                        if planned.report.capabilities.secure_boot == Some(true)
                            && plan_touches_dkms(&elevated.plan)
                        {
                            ui.add_space(6.0);
                            ui.colored_label(
                                p.warn,
                                tr(
                                    lang,
                                    "⚠ Aviso (Secure Boot + DKMS/MOK): após reiniciar, a tela azul do MOK Manager pode pedir a senha temporária criada para autorizar a chave do módulo (Enroll MOK → Continue → Yes).",
                                    "⚠ Warning (Secure Boot + DKMS/MOK): after rebooting, the blue MOK Manager screen may ask for the temporary password to enroll the module signing key (Enroll MOK → Continue → Yes).",
                                ),
                            );
                        }
                    }
                    if planned.report.capabilities.power.is_some_and(|pw| !pw.on_ac)
                        && matches!(planned.kind, PlanKind::Update)
                    {
                        ui.add_space(6.0);
                        ui.colored_label(
                            p.warn,
                            tr(
                                lang,
                                "⚠ Aviso (bateria): este computador está fora da tomada. Conecte o carregador antes de aplicar atualizações de driver ou firmware.",
                                "⚠ Warning (battery): this computer is running on battery. Plug in AC power before applying driver or firmware updates.",
                            ),
                        );
                    }
                    if let Some(user) = &planned.preview.user {
                        ui.add_space(8.0);
                        theme::section_heading(
                            ui,
                            tr(
                                lang,
                                "Aplicativos, sem elevação (versões atuais registradas antes)",
                                "Applications, without elevation (current versions recorded first)",
                            ),
                            p.accent_secondary,
                            vice,
                        );
                        let platform = Platform::current().unwrap_or(Platform::Linux);
                        for action in &user.actions {
                            action_section(ui, platform, action, mode, lang);
                        }
                    }
                    if is_delete {
                        ui.add_space(6.0);
                        ui.colored_label(
                            p.error,
                            tr(
                                lang,
                                "⚠ Atenção: esta ação apaga o(s) backup(s) permanentemente; não será mais possível restaurar esse estado.",
                                "⚠ Caution: this action permanently deletes the backup(s); you will no longer be able to restore that state.",
                            ),
                        );
                    }
                });
            ui.add_space(8.0);
            ui.separator();
            if plan_expired {
                ui.colored_label(
                    p.error,
                    tr(
                        lang,
                        "⚠ Este plano expirou. Feche esta janela e gere um plano novo antes de aplicar.",
                        "⚠ This plan has expired. Close this dialog and generate a fresh plan before applying.",
                    ),
                );
            } else if blocked_by_restart {
                ui.colored_label(
                    p.warn,
                    tr(
                        lang,
                        "⚠ Reinicie o DriverCalango no banner do topo antes de executar ações com elevação.",
                        "⚠ Restart DriverCalango from the top banner before running elevated actions.",
                    ),
                );
            } else if planned
                .preview
                .elevated
                .as_ref()
                .is_some_and(|prev| prev.elevation_required)
            {
                ui.label(
                    RichText::new(match (planned.report.system.elevated, Platform::current()) {
                        (true, _) => tr(
                            lang,
                            "Rodando como administrador: nenhuma senha será pedida.",
                            "Running as administrator: no password prompt will appear.",
                        ),
                        (false, Some(Platform::Windows)) => tr(
                            lang,
                            "O Windows vai pedir permissão de administrador (UAC) uma única vez.",
                            "Windows will prompt for administrator permission (UAC) once.",
                        ),
                        (false, _) => tr(
                            lang,
                            "O sistema vai pedir sua senha (polkit) uma única vez.",
                            "The system will ask for your password (polkit) once.",
                        ),
                    })
                    .color(p.accent_secondary),
                );
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let can_confirm = !plan_expired
                    && !blocked_by_restart
                    && self.busy.is_none()
                    && self.self_update_progress.is_none();
                let confirm_clicked = if is_delete {
                    theme::danger_button(
                        ui,
                        tr(lang, "Apagar permanentemente", "Delete permanently"),
                        can_confirm,
                        mode,
                    )
                    .clicked()
                } else {
                    theme::gradient_button(
                        ui,
                        tr(lang, "Aplicar agora", "Apply now"),
                        can_confirm,
                        mode,
                    )
                    .clicked()
                };
                if confirm_clicked {
                    decision = Some(true);
                }
                if ui.button(tr(lang, "Cancelar", "Cancel")).clicked() {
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
                    let busy_label = match planned.kind {
                        PlanKind::DeleteBackups(_) => {
                            tr(lang, "Apagando backup(s)…", "Deleting backup(s)…")
                        }
                        PlanKind::Refresh => {
                            tr(lang, "Atualizando índices…", "Refreshing indexes…")
                        }
                        PlanKind::Cleanup(_) => tr(
                            lang,
                            "Limpando Driver Store (backup primeiro)…",
                            "Cleaning Driver Store (backup first)…",
                        ),
                        PlanKind::RepairDkms => tr(
                            lang,
                            "Reparando módulos DKMS (backup primeiro)…",
                            "Repairing DKMS modules (backup first)…",
                        ),
                        PlanKind::RestoreKitLinux(_) => tr(
                            lang,
                            "Restaurando pacotes do Kit Linux (backup primeiro)…",
                            "Restoring Linux Kit packages (backup first)…",
                        ),
                        _ => tr(
                            lang,
                            "Aplicando (backup primeiro)…",
                            "Applying (backup first)…",
                        ),
                    };
                    let total_actions = planned
                        .plan
                        .elevated
                        .as_ref()
                        .map_or(0, |p| p.actions.len())
                        + planned.plan.user.as_ref().map_or(0, |p| p.actions.len());
                    self.progress_steps = (total_actions > 0).then_some((0, total_actions));
                    self.switch_tab(Tab::Log);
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
        let mode = self.theme_mode();
        let p = mode.palette();
        let vice = self.is_vice();
        let lang = self.lang();
        let Some(item) = self.lookup_modal.clone() else {
            return;
        };
        let mut close = false;
        let mut run_official_search = false;
        let response =
            egui::Modal::new(egui::Id::unique("drivercalango-driver-lookup")).show(ctx, |ui| {
                ui.set_width((ctx.content_rect().width().min(760.0) - 60.0).max(280.0));
                if vice {
                    let (stripe, _) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width(), 3.0),
                        egui::Sense::hover(),
                    );
                    theme::paint_sunset_stripe(ui.painter(), stripe);
                    ui.add_space(6.0);
                }
                ui.heading(
                    RichText::new(format!(
                        "{} — {}",
                        tr(lang, "Encontrar driver", "Find driver"),
                        item.device_name
                    ))
                    .strong()
                    .color(if p.is_light {
                        p.text_main
                    } else if vice {
                        p.warn
                    } else {
                        p.text_main
                    }),
                );
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    if item.likely_optional {
                        theme::pill(
                            ui,
                            tr(lang, "OPCIONAL NESTE SISTEMA", "OPTIONAL ON THIS SYSTEM"),
                            p.accent_secondary,
                            p.accent_secondary
                                .gamma_multiply(if p.is_light { 0.12 } else { 0.16 }),
                            p.accent_secondary.gamma_multiply(0.65),
                        );
                    } else {
                        theme::pill(
                            ui,
                            tr(
                                lang,
                                "BUSCA OFICIAL POR HARDWARE ID",
                                "OFFICIAL HARDWARE ID LOOKUP",
                            ),
                            p.accent_primary,
                            p.accent_primary
                                .gamma_multiply(if p.is_light { 0.12 } else { 0.16 }),
                            p.accent_primary.gamma_multiply(0.65),
                        );
                    }
                    if let Some(vendor) = &item.vendor_name {
                        theme::pill(ui, vendor, p.text_main, p.bg_card_alt, p.border);
                    }
                    if let Some(oem) = &item.oem_name {
                        theme::pill(
                            ui,
                            &format!("OEM: {oem}"),
                            p.warn,
                            p.warn.gamma_multiply(if p.is_light { 0.12 } else { 0.14 }),
                            p.warn.gamma_multiply(0.55),
                        );
                    }
                });

                ui.add_space(8.0);
                if let Some(hw_id) = &item.primary_hardware_id {
                    theme::card_frame_mode(mode)
                        .inner_margin(Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new("Hardware ID:").color(p.text_muted));
                                ui.monospace(RichText::new(hw_id).strong().color(if vice {
                                    p.accent_secondary
                                } else {
                                    p.text_main
                                }));
                                if let Some(vp) = &item.vid_pid {
                                    ui.label(
                                        RichText::new(format!("({vp})")).small().color(p.text_dim),
                                    );
                                }
                                if ui.small_button(tr(lang, "Copiar ID", "Copy ID")).clicked() {
                                    ui.ctx().copy_text(hw_id.clone());
                                    self.lookup_copied = true;
                                }
                                if self.lookup_copied {
                                    ui.label(
                                        RichText::new(tr(lang, "Copiado ✓", "Copied ✓"))
                                            .small()
                                            .color(p.ok),
                                    );
                                }
                            });
                        });
                    ui.add_space(8.0);
                }

                // Diagnóstico e instruções.
                let advice_accent = if item.likely_optional {
                    p.accent_secondary
                } else {
                    p.warn
                };
                Frame::new()
                    .fill(advice_accent.gamma_multiply(0.09))
                    .stroke(Stroke::new(1.0, advice_accent.gamma_multiply(0.45)))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(&item.advice).color(p.text_main));
                    });

                ui.add_space(10.0);
                theme::section_heading(
                    ui,
                    tr(
                        lang,
                        "Links oficiais de download e diagnóstico",
                        "Official download & diagnostic links",
                    ),
                    p.accent_primary,
                    vice,
                );
                ui.add_space(6.0);

                egui::ScrollArea::vertical()
                    .id_salt("lookup-vscroll")
                    .max_height(ctx.content_rect().height() * 0.42)
                    .show(ui, |ui| {
                        if item.links.is_empty() {
                            ui.label(tr(
                                lang,
                                "Nenhum link oficial disponível para este identificador.",
                                "No official link available for this identifier.",
                            ));
                        }
                        for link in &item.links {
                            theme::card_frame_mode(mode)
                                .inner_margin(Margin::symmetric(12, 10))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    egui::Sides::new().show(
                                        ui,
                                        |ui| {
                                            ui.vertical(|ui| {
                                                ui.label(
                                                    RichText::new(&link.label)
                                                        .strong()
                                                        .color(p.text_main),
                                                );
                                                ui.label(
                                                    RichText::new(&link.note)
                                                        .small()
                                                        .color(p.text_muted),
                                                );
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(&link.url)
                                                            .small()
                                                            .monospace()
                                                            .color(p.text_dim),
                                                    )
                                                    .truncate(),
                                                )
                                                .on_hover_text(&link.url);
                                            });
                                        },
                                        |ui| {
                                            if theme::cyan_button(
                                                ui,
                                                tr(lang, "Abrir ↗", "Open ↗"),
                                                true,
                                                mode,
                                            )
                                            .clicked()
                                            {
                                                ui.ctx()
                                                    .open_url(egui::OpenUrl::new_tab(&link.url));
                                            }
                                        },
                                    );
                                });
                            ui.add_space(6.0);
                        }
                    });

                ui.add_space(8.0);
                ui.separator();
                ui.horizontal(|ui| {
                    if theme::gradient_button(
                        ui,
                        tr(
                            lang,
                            "Buscar nos canais oficiais",
                            "Check official channels",
                        ),
                        self.busy.is_none(),
                        mode,
                    )
                    .clicked()
                    {
                        run_official_search = true;
                        close = true;
                    }
                    if ui.button(tr(lang, "Fechar", "Close")).clicked() {
                        close = true;
                    }
                });
            });
        if response.should_close() || close {
            self.lookup_modal = None;
            self.lookup_copied = false;
        }
        if run_official_search {
            self.kit_inf_dir = None;
            self.start(
                tr(
                    lang,
                    "Buscando atualizações nas fontes oficiais…",
                    "Checking official update sources…",
                ),
                tasks::find_updates,
            );
        }
    }

    /// Modal de comparação antes/depois entre o scan anterior e o atual.
    fn diff_modal(&mut self, ctx: &egui::Context) {
        let mode = self.theme_mode();
        let p = mode.palette();
        let vice = self.is_vice();
        let lang = self.lang();
        let Some(diff) = self.diff_modal.clone() else {
            return;
        };
        let mut close = false;
        let mut recompute_pair: Option<(PathBuf, Option<PathBuf>)> = None;
        let saved_scans = self.saved_scans.clone();
        let response =
            egui::Modal::new(egui::Id::unique("drivercalango-scan-diff")).show(ctx, |ui| {
                ui.set_width((ctx.content_rect().width().min(820.0) - 60.0).max(280.0));
                if vice {
                    let (stripe, _) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width(), 3.0),
                        egui::Sense::hover(),
                    );
                    theme::paint_sunset_stripe(ui.painter(), stripe);
                    ui.add_space(6.0);
                }
                ui.heading(
                    RichText::new(tr(
                        lang,
                        "Comparação de scans (antes → depois)",
                        "Scan comparison (before → after)",
                    ))
                    .strong()
                    .color(if p.is_light {
                        p.text_main
                    } else if vice {
                        p.warn
                    } else {
                        p.text_main
                    }),
                );
                if saved_scans.len() >= 2 {
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        let scan_label = |idx: usize| -> String {
                            saved_scans
                                .get(idx)
                                .map(|s| {
                                    format!(
                                        "{} ({})",
                                        s.timestamp.strftime("%Y-%m-%d %H:%M"),
                                        s.devices
                                    )
                                })
                                .unwrap_or_else(|| "-".into())
                        };
                        ui.label(tr(lang, "Antes:", "Before:"));
                        egui::ComboBox::from_id_salt("diff-before-combo")
                            .selected_text(scan_label(self.diff_before_idx))
                            .show_ui(ui, |ui| {
                                for (i, s) in saved_scans.iter().enumerate() {
                                    ui.selectable_value(
                                        &mut self.diff_before_idx,
                                        i,
                                        format!(
                                            "{} · {} disp.",
                                            s.timestamp.strftime("%Y-%m-%d %H:%M"),
                                            s.devices
                                        ),
                                    );
                                }
                            });
                        ui.label(tr(lang, "Depois:", "After:"));
                        let after_label = match self.diff_after_idx {
                            None => tr(lang, "Scan atual", "Current scan").to_owned(),
                            Some(i) => scan_label(i),
                        };
                        egui::ComboBox::from_id_salt("diff-after-combo")
                            .selected_text(after_label)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut self.diff_after_idx,
                                    None,
                                    tr(lang, "Scan atual", "Current scan"),
                                );
                                for (i, s) in saved_scans.iter().enumerate() {
                                    ui.selectable_value(
                                        &mut self.diff_after_idx,
                                        Some(i),
                                        format!(
                                            "{} · {} disp.",
                                            s.timestamp.strftime("%Y-%m-%d %H:%M"),
                                            s.devices
                                        ),
                                    );
                                }
                            });
                        if theme::cyan_button(ui, tr(lang, "Comparar", "Compare"), true, mode)
                            .clicked()
                            && let Some(before) = saved_scans.get(self.diff_before_idx)
                        {
                            let after_path = self
                                .diff_after_idx
                                .and_then(|i| saved_scans.get(i))
                                .map(|s| s.path.clone());
                            recompute_pair = Some((before.path.clone(), after_path));
                        }
                    });
                }
                ui.label(
                    RichText::new(format!(
                        "{} → {}",
                        diff.before_at.strftime("%Y-%m-%d %H:%M UTC"),
                        diff.after_at.strftime("%Y-%m-%d %H:%M UTC")
                    ))
                    .small()
                    .color(p.text_muted),
                );
                ui.add_space(8.0);

                egui::ScrollArea::vertical()
                    .id_salt("diff-vscroll")
                    .max_height(ctx.content_rect().height() * 0.56)
                    .show(ui, |ui| {
                        if diff.is_empty() {
                            ui.label(
                                RichText::new(tr(
                                    lang,
                                    "✓ Nenhuma mudança detectada entre os dois scans.",
                                    "✓ No changes detected between the two scans.",
                                ))
                                .strong()
                                .color(p.ok),
                            );
                            return;
                        }
                        if let Some((before, after)) = &diff.os_changed {
                            ui.label(format!("{}: {before} → {after}", tr(lang, "SO", "OS")));
                        }
                        if let Some((before, after)) = &diff.kernel_changed {
                            ui.label(format!(
                                "Kernel: {} → {}",
                                before.as_deref().unwrap_or("-"),
                                after.as_deref().unwrap_or("-")
                            ));
                        }
                        if !diff.driver_changes.is_empty() {
                            ui.add_space(6.0);
                            theme::section_heading(
                                ui,
                                &format!(
                                    "{} ({})",
                                    tr(lang, "Drivers alterados", "Changed drivers"),
                                    diff.driver_changes.len()
                                ),
                                p.accent_secondary,
                                vice,
                            );
                            for c in &diff.driver_changes {
                                let inf_note = if c.before_inf != c.after_inf
                                    && (c.before_inf.is_some() || c.after_inf.is_some())
                                {
                                    format!(
                                        " [INF: {} → {}]",
                                        c.before_inf.as_deref().unwrap_or("-"),
                                        c.after_inf.as_deref().unwrap_or("-")
                                    )
                                } else {
                                    String::new()
                                };
                                ui.label(format!(
                                    "• {}: {} ({}) → {} ({}){inf_note}",
                                    c.device_name,
                                    c.before_driver.as_deref().unwrap_or("-"),
                                    c.before_version.as_deref().unwrap_or("-"),
                                    c.after_driver.as_deref().unwrap_or("-"),
                                    c.after_version.as_deref().unwrap_or("-")
                                ));
                            }
                        }
                        if !diff.status_changes.is_empty() {
                            ui.add_space(6.0);
                            theme::section_heading(
                                ui,
                                &format!(
                                    "{} ({})",
                                    tr(lang, "Mudanças de status", "Status changes"),
                                    diff.status_changes.len()
                                ),
                                p.warn,
                                vice,
                            );
                            for c in &diff.status_changes {
                                ui.label(format!(
                                    "• {}: {} → {}",
                                    c.device_name,
                                    device_status_text(&c.before, lang),
                                    device_status_text(&c.after, lang)
                                ));
                            }
                        }
                        if !diff.devices_added.is_empty() {
                            ui.add_space(6.0);
                            theme::section_heading(
                                ui,
                                &format!(
                                    "{} ({})",
                                    tr(lang, "Dispositivos adicionados", "Devices added"),
                                    diff.devices_added.len()
                                ),
                                p.ok,
                                vice,
                            );
                            for d in &diff.devices_added {
                                ui.label(format!(
                                    "+ {} ({})",
                                    d.name,
                                    d.driver.as_deref().unwrap_or(tr(
                                        lang,
                                        "sem driver",
                                        "no driver"
                                    ))
                                ));
                            }
                        }
                        if !diff.devices_removed.is_empty() {
                            ui.add_space(6.0);
                            theme::section_heading(
                                ui,
                                &format!(
                                    "{} ({})",
                                    tr(lang, "Dispositivos removidos", "Devices removed"),
                                    diff.devices_removed.len()
                                ),
                                p.error,
                                vice,
                            );
                            for d in &diff.devices_removed {
                                ui.label(format!("- {}", d.name));
                            }
                        }
                        if !diff.firmware_changes.is_empty() {
                            ui.add_space(6.0);
                            theme::section_heading(
                                ui,
                                &format!("Firmware ({})", diff.firmware_changes.len()),
                                p.violet,
                                vice,
                            );
                            for f in &diff.firmware_changes {
                                ui.label(format!(
                                    "• {}: {} → {}",
                                    f.name,
                                    f.before_version.as_deref().unwrap_or("-"),
                                    f.after_version.as_deref().unwrap_or("-")
                                ));
                            }
                        }
                        if !diff.package_changes.is_empty() {
                            ui.add_space(6.0);
                            theme::section_heading(
                                ui,
                                &format!(
                                    "{} ({})",
                                    tr(lang, "Pacotes de driver", "Driver packages"),
                                    diff.package_changes.len()
                                ),
                                p.accent_primary,
                                vice,
                            );
                            for pkg in &diff.package_changes {
                                ui.label(format!(
                                    "• {}: {} → {}",
                                    pkg.name,
                                    pkg.before_version
                                        .as_deref()
                                        .unwrap_or(tr(lang, "(novo)", "(new)")),
                                    pkg.after_version.as_deref().unwrap_or(tr(
                                        lang,
                                        "(removido)",
                                        "(removed)"
                                    ))
                                ));
                            }
                        }
                        if !diff.broken_dkms_added.is_empty() {
                            ui.add_space(6.0);
                            theme::section_heading(
                                ui,
                                &format!(
                                    "{} ({})",
                                    tr(
                                        lang,
                                        "Novos módulos DKMS quebrados",
                                        "New broken DKMS modules"
                                    ),
                                    diff.broken_dkms_added.len()
                                ),
                                p.error,
                                vice,
                            );
                            for m in &diff.broken_dkms_added {
                                ui.label(RichText::new(format!("! {m}")).color(p.error));
                            }
                        }
                        if !diff.broken_dkms_resolved.is_empty() {
                            ui.add_space(6.0);
                            theme::section_heading(
                                ui,
                                &format!(
                                    "{} ({})",
                                    tr(lang, "Módulos DKMS reparados", "Repaired DKMS modules"),
                                    diff.broken_dkms_resolved.len()
                                ),
                                p.ok,
                                vice,
                            );
                            for m in &diff.broken_dkms_resolved {
                                ui.label(RichText::new(format!("✓ {m}")).color(p.ok));
                            }
                        }
                    });
                ui.add_space(8.0);
                ui.separator();
                if ui.button(tr(lang, "Fechar", "Close")).clicked() {
                    close = true;
                }
            });
        if response.should_close() || close {
            self.diff_modal = None;
        }
        if let Some((before_path, after_path)) = recompute_pair
            && let Some(current) = self.report.clone()
        {
            self.tasks.spawn_blocking(move || {
                tasks::compute_diff_between(before_path, after_path, current, lang)
            });
        }
    }

    /// Modal de Rollback Seletivo: escolhe exatamente quais itens do backup restaurar e se deve travá-los.
    fn rollback_picker_modal(&mut self, ctx: &egui::Context) {
        let mode = self.theme_mode();
        let p = mode.palette();
        let vice = self.is_vice();
        let lang = self.lang();
        let Some(mut state) = self.rollback_picker.take() else {
            return;
        };
        let mut close = false;
        let mut proceed: Option<(BackupId, Vec<UpdateTarget>, bool)> = None;
        let response =
            egui::Modal::new(egui::Id::unique("drivercalango-rollback-picker")).show(ctx, |ui| {
                ui.set_width((ctx.content_rect().width().min(720.0) - 60.0).max(280.0));
                if vice {
                    let (stripe, _) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width(), 3.0),
                        egui::Sense::hover(),
                    );
                    theme::paint_sunset_stripe(ui.painter(), stripe);
                    ui.add_space(6.0);
                }
                ui.heading(
                    RichText::new(format!(
                        "{} {}",
                        tr(
                            lang,
                            "Rollback seletivo — backup",
                            "Selective rollback — backup"
                        ),
                        state.manifest.id
                    ))
                    .strong()
                    .color(if p.is_light {
                        p.text_main
                    } else if vice {
                        p.warn
                    } else {
                        p.text_main
                    }),
                );
                ui.label(
                    RichText::new(tr(
                        lang,
                        "Backup verificado (SHA-256 OK). Selecione quais itens deseja restaurar:",
                        "Backup verified (SHA-256 OK). Choose which items to restore:",
                    ))
                    .small()
                    .color(p.text_muted),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui
                        .small_button(tr(lang, "Marcar todos", "Select all"))
                        .clicked()
                    {
                        state.selected_indices = state
                            .manifest
                            .entries
                            .iter()
                            .enumerate()
                            .filter(|(_, e)| e.is_restorable())
                            .map(|(i, _)| i)
                            .collect();
                    }
                    if ui.small_button(tr(lang, "Limpar", "Clear")).clicked() {
                        state.selected_indices.clear();
                    }
                });
                ui.add_space(4.0);
                egui::ScrollArea::vertical()
                    .id_salt("rollback-picker-vscroll")
                    .max_height(ctx.content_rect().height() * 0.45)
                    .show(ui, |ui| {
                        for (idx, entry) in state.manifest.entries.iter().enumerate() {
                            if !entry.is_restorable() {
                                continue;
                            }
                            let mut checked = state.selected_indices.contains(&idx);
                            if ui.checkbox(&mut checked, entry.summary()).changed() {
                                if checked {
                                    state.selected_indices.insert(idx);
                                } else {
                                    state.selected_indices.remove(&idx);
                                }
                            }
                        }
                    });
                ui.add_space(6.0);
                ui.checkbox(
                    &mut state.pin_after,
                    tr(
                        lang,
                        "Travar itens restaurados após concluir (DriverCalango + hold no Linux)",
                        "Pin restored items after completion (DriverCalango + OS hold on Linux)",
                    ),
                );
                ui.add_space(8.0);
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button(tr(lang, "Cancelar", "Cancel")).clicked() {
                        close = true;
                    }
                    let count = state.selected_indices.len();
                    let label = format!(
                        "{} ({count})…",
                        tr(lang, "Continuar para revisão", "Continue to review")
                    );
                    if theme::gradient_button(
                        ui,
                        &label,
                        count > 0 && self.can_run_elevated(),
                        mode,
                    )
                    .clicked()
                    {
                        let targets: Vec<UpdateTarget> = state
                            .selected_indices
                            .iter()
                            .filter_map(|&i| state.manifest.entries.get(i))
                            .map(|e| e.target.clone())
                            .collect();
                        proceed = Some((state.manifest.id.clone(), targets, state.pin_after));
                        close = true;
                    }
                });
            });
        if !response.should_close() && !close {
            self.rollback_picker = Some(state);
        }
        if let Some((id, targets, pin_after)) = proceed {
            self.start(
                tr(
                    lang,
                    "Montando o plano de rollback seletivo…",
                    "Building selective rollback plan…",
                ),
                move |services, ctx| {
                    tasks::plan_rollback_selected(services, id, Some(targets), pin_after, ctx)
                },
            );
        }
    }

    /// Modal de comparação contra um Perfil de Máquina ("Meu PC") com botão de sincronização.
    fn profile_modal(&mut self, ctx: &egui::Context) {
        let mode = self.theme_mode();
        let p = mode.palette();
        let vice = self.is_vice();
        let lang = self.lang();
        let Some((profile, diff)) = self.profile_modal.clone() else {
            return;
        };
        let mut close = false;
        let mut sync_profile = false;
        let response =
            egui::Modal::new(egui::Id::unique("drivercalango-profile-diff")).show(ctx, |ui| {
                ui.set_width((ctx.content_rect().width().min(780.0) - 60.0).max(280.0));
                if vice {
                    let (stripe, _) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width(), 3.0),
                        egui::Sense::hover(),
                    );
                    theme::paint_sunset_stripe(ui.painter(), stripe);
                    ui.add_space(6.0);
                }
                ui.heading(
                    RichText::new(format!(
                        "{}: {}",
                        tr(lang, "Comparação de Perfil", "Profile Comparison"),
                        profile.name
                    ))
                    .strong()
                    .color(if p.is_light {
                        p.text_main
                    } else if vice {
                        p.warn
                    } else {
                        p.text_main
                    }),
                );
                ui.label(
                    RichText::new(format!(
                        "{} {} · {} · {}",
                        profile.os_name,
                        profile.os_version,
                        profile.arch,
                        profile.created_at.strftime("%Y-%m-%d %H:%M UTC")
                    ))
                    .small()
                    .color(p.text_muted),
                );
                ui.add_space(8.0);
                egui::ScrollArea::vertical()
                    .id_salt("profile-diff-vscroll")
                    .max_height(ctx.content_rect().height() * 0.52)
                    .show(ui, |ui| {
                        if diff.platform_mismatch {
                            ui.colored_label(
                                p.error,
                                tr(
                                    lang,
                                    "✖ Este perfil pertence a outro sistema operacional.",
                                    "✖ This profile belongs to a different operating system.",
                                ),
                            );
                        }
                        if diff.is_empty() {
                            ui.label(
                                RichText::new(tr(
                                    lang,
                                    "✓ Sistema alinhado com o perfil salvo.",
                                    "✓ System matches the saved profile.",
                                ))
                                .strong()
                                .color(p.ok),
                            );
                        } else {
                            if !diff.missing_packages.is_empty() {
                                theme::section_heading(
                                    ui,
                                    &format!(
                                        "{} ({})",
                                        tr(
                                            lang,
                                            "Pacotes de driver ausentes",
                                            "Missing driver packages"
                                        ),
                                        diff.missing_packages.len()
                                    ),
                                    p.warn,
                                    vice,
                                );
                                for pkg in &diff.missing_packages {
                                    ui.label(format!("- {} ({})", pkg.name, pkg.version));
                                }
                                ui.add_space(6.0);
                            }
                            if !diff.missing_apps.is_empty() {
                                theme::section_heading(
                                    ui,
                                    &format!(
                                        "{} ({})",
                                        tr(lang, "Aplicativos ausentes", "Missing applications"),
                                        diff.missing_apps.len()
                                    ),
                                    p.accent_secondary,
                                    vice,
                                );
                                for app in &diff.missing_apps {
                                    ui.label(format!(
                                        "- {} [{}] ({})",
                                        app.name,
                                        app.id,
                                        app.version.as_deref().unwrap_or("?")
                                    ));
                                }
                                ui.add_space(6.0);
                            }
                            if !diff.changed_drivers.is_empty() {
                                theme::section_heading(
                                    ui,
                                    &format!(
                                        "{} ({})",
                                        tr(lang, "Drivers diferentes", "Different drivers"),
                                        diff.changed_drivers.len()
                                    ),
                                    p.violet,
                                    vice,
                                );
                                for ch in &diff.changed_drivers {
                                    ui.label(format!(
                                        "• {}: {} → {}",
                                        ch.name,
                                        ch.baseline_version.as_deref().unwrap_or("-"),
                                        ch.current_version.as_deref().unwrap_or("-")
                                    ));
                                }
                                ui.add_space(6.0);
                            }
                            if !diff.missing_devices.is_empty() {
                                theme::section_heading(
                                    ui,
                                    &format!(
                                        "{} ({})",
                                        tr(lang, "Dispositivos ausentes", "Missing devices"),
                                        diff.missing_devices.len()
                                    ),
                                    p.error,
                                    vice,
                                );
                                for d in &diff.missing_devices {
                                    ui.label(format!("- {}", d.name));
                                }
                            }
                        }
                    });
                ui.add_space(8.0);
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button(tr(lang, "Fechar", "Close")).clicked() {
                        close = true;
                    }
                    let has_missing = !diff.platform_mismatch
                        && (!diff.missing_packages.is_empty() || !diff.missing_apps.is_empty());
                    if has_missing
                        && theme::gradient_button(
                            ui,
                            tr(
                                lang,
                                "Planejar instalação dos ausentes…",
                                "Plan install of missing items…",
                            ),
                            self.can_run_elevated(),
                            mode,
                        )
                        .clicked()
                    {
                        sync_profile = true;
                        close = true;
                    }
                });
            });
        if response.should_close() || close {
            self.profile_modal = None;
        }
        if sync_profile && let Some(report) = self.report.clone() {
            self.start(
                tr(
                    lang,
                    "Montando plano de sincronização do perfil (com backup)…",
                    "Building profile sync plan (with backup)…",
                ),
                move |services, ctx| tasks::plan_profile_sync(services, report, profile, ctx),
            );
        }
    }

    fn tab_badge(&self, tab: Tab) -> Option<(String, Color32)> {
        let p = self.theme_mode().palette();
        match tab {
            Tab::Devices => {
                let report = self.report.as_ref()?;
                let problems = self.metrics.problems();
                if problems > 0 {
                    Some((problems.to_string(), p.warn))
                } else {
                    Some((
                        report.inventory.devices.len().to_string(),
                        p.accent_secondary,
                    ))
                }
            }
            Tab::Updates => {
                let count = self
                    .search
                    .as_ref()?
                    .candidates
                    .iter()
                    .filter(|c| !self.settings.ignored_updates.contains(&c.id))
                    .count();
                Some((
                    count.to_string(),
                    if count > 0 { p.accent_primary } else { p.ok },
                ))
            }
            Tab::Backups if !self.backups.is_empty() => {
                Some((self.backups.len().to_string(), p.accent_secondary))
            }
            Tab::History if !self.history.is_empty() => {
                Some((self.history.len().to_string(), p.violet))
            }
            _ => None,
        }
    }
}

fn plan_touches_dkms(plan: &calango_core::plan::ExecutionPlan) -> bool {
    use calango_core::plan::{LinuxAction, PrivilegedAction};
    let is_dkms_name = |raw: &str| {
        let name = raw.to_ascii_lowercase();
        name.contains("dkms")
            || name.contains("nvidia")
            || name.contains("broadcom")
            || name.contains("rtl88")
            || name.contains("virtualbox")
    };
    plan.actions.iter().any(|a| match &a.action {
        PrivilegedAction::Linux(
            LinuxAction::UbuntuDriversInstall { .. } | LinuxAction::DkmsAutoinstall { .. },
        ) => true,
        PrivilegedAction::Linux(
            LinuxAction::UpgradePackages { packages, .. }
            | LinuxAction::InstallPackages { packages, .. },
        ) => packages.iter().any(|p| is_dkms_name(p.name.as_str())),
        PrivilegedAction::Linux(LinuxAction::RestorePackages { packages, .. }) => {
            packages.iter().any(|p| is_dkms_name(p.name.as_str()))
        }
        _ => false,
    })
}

fn status_label(status: ActionStatus, lang: ResolvedLang) -> &'static str {
    match status {
        ActionStatus::Succeeded => "ok",
        ActionStatus::SucceededRebootRequired => {
            tr(lang, "ok (reinício pendente)", "ok (reboot required)")
        }
        ActionStatus::SucceededWithWarning => tr(lang, "ok, com aviso", "ok, with warning"),
        ActionStatus::Failed => tr(lang, "FALHOU", "FAILED"),
        ActionStatus::NotRun => tr(lang, "não executada", "not run"),
    }
}

fn summary(outcome: &UpdateOutcome, lang: ResolvedLang) -> String {
    let part = |title: &str, report: &ExecutionReport| {
        let failed = report
            .actions
            .iter()
            .filter(|a| a.status == ActionStatus::Failed)
            .count();
        let mut text = format!("{title}: {}", outcome_text(&report.outcome, lang));
        if failed > 0 {
            text.push_str(&format!(
                " ({failed} {})",
                tr(lang, "falha(s); veja o Registro", "failure(s); see Log")
            ));
        }
        if let Some(backup) = &report.backup {
            text.push_str(&format!(" · backup {backup}"));
        }
        text
    };
    let mut parts: Vec<String> = Vec::new();
    if let Some(report) = &outcome.elevated {
        parts.push(part(tr(lang, "Sistema", "System"), report));
    }
    if let Some(report) = &outcome.user {
        parts.push(part(tr(lang, "Aplicativos", "Apps"), report));
    }
    if outcome.reboot_required() {
        parts.push(
            tr(
                lang,
                "reinicie o computador para concluir",
                "restart your computer to finish",
            )
            .into(),
        );
    }
    parts.join(" — ")
}

fn phase_color(phase: Phase, mode: ThemeMode) -> Color32 {
    let p = mode.palette();
    match phase {
        Phase::Prepare => p.violet,
        Phase::Backup => p.accent_secondary,
        Phase::Verify => p.warn,
        Phase::Apply => p.accent_primary,
    }
}

fn action_section(
    ui: &mut Ui,
    platform: Platform,
    action: &ActionPreview,
    mode: ThemeMode,
    lang: ResolvedLang,
) {
    let p = mode.palette();
    let vice = mode.is_stylized();
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        ui.label(
            RichText::new(format!("{:>2}.", action.id + 1))
                .strong()
                .color(p.text_muted),
        );
        let color = phase_color(action.phase, mode);
        let label = phase_label(action.phase, lang);
        if vice {
            theme::pill(
                ui,
                label,
                color,
                color.gamma_multiply(if p.is_light { 0.12 } else { 0.16 }),
                color.gamma_multiply(0.60),
            );
        } else {
            ui.label(format!("[{label}]"));
        }
        ui.label(RichText::new(&action.summary).strong());
    });
    if let Some(trust) = action.trust {
        ui.label(
            RichText::new(format!("      ↳ {trust}"))
                .small()
                .color(p.ok),
        );
    }
    for step in &action.steps {
        ui.label(
            RichText::new(format!("     {}", step_text(platform, step, lang)))
                .monospace()
                .color(p.text_muted),
        );
    }
    if let Some(simulation) = &action.simulation {
        ui.label(
            RichText::new(format!("     {}:", simulation.title))
                .small()
                .color(p.accent_secondary),
        );
        for line in &simulation.lines {
            ui.monospace(format!("       {line}"));
        }
    }
    if let Some(err) = &action.simulation_error {
        ui.label(
            RichText::new(format!(
                "     ⚠ {}: {err}",
                tr(lang, "simulação indisponível", "simulation unavailable")
            ))
            .small()
            .color(p.warn),
        );
    }
}

fn plan_section(
    ui: &mut Ui,
    preview: &PlanPreview,
    remaining_secs: Option<i64>,
    mode: ThemeMode,
    lang: ResolvedLang,
) {
    let p = mode.palette();
    let platform = preview.plan.platform;
    ui.collapsing(
        tr(
            lang,
            "Preparação da pasta protegida (sempre, antes do plano)",
            "Protected directory bootstrap (always runs before the plan)",
        ),
        |ui| {
            for step in &preview.bootstrap {
                ui.monospace(step_text(platform, step, lang));
            }
        },
    );
    for action in &preview.actions {
        action_section(ui, platform, action, mode, lang);
    }
    ui.add_space(4.0);
    let expiry_text = match remaining_secs {
        Some(secs) if secs <= 0 => format!(
            "{} {} · {}",
            tr(lang, "Plano", "Plan"),
            preview.plan.id,
            tr(lang, "EXPIRADO", "EXPIRED"),
        ),
        Some(secs) => {
            let mins = secs / 60;
            let rem = secs % 60;
            format!(
                "{} {} · {} {} ({mins}:{rem:02})",
                tr(lang, "Plano", "Plan"),
                preview.plan.id,
                tr(lang, "válido até", "valid until"),
                preview.plan.expires_at.strftime("%H:%M:%S UTC"),
            )
        }
        None => format!(
            "{} {} · {} {}",
            tr(lang, "Plano", "Plan"),
            preview.plan.id,
            tr(lang, "válido até", "valid until"),
            preview.plan.expires_at.strftime("%H:%M:%S UTC"),
        ),
    };
    let expiry_color = if remaining_secs.is_some_and(|s| s <= 0) {
        p.error
    } else if remaining_secs.is_some_and(|s| s <= 60) {
        p.warn
    } else {
        p.text_dim
    };
    ui.label(RichText::new(expiry_text).small().color(expiry_color));
}

impl eframe::App for App {
    fn on_exit(&mut self) {
        self.flush_settings();
        if let Some((_, cancel)) = &self.busy {
            cancel.cancel();
        }
    }

    fn logic(&mut self, _ctx: &egui::Context, _frame: &mut eframe::Frame) {
        while let Ok(msg) = self.rx.try_recv() {
            self.handle(msg);
        }
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let mode = self.theme_mode();
        let p = mode.palette();
        let vice = self.is_vice();
        let lang = self.lang();

        // Salvamento diferido (debounce) das configurações.
        if let Some((since, _)) = self.settings_dirty {
            let elapsed = since.elapsed();
            if elapsed >= SETTINGS_DEBOUNCE {
                self.flush_settings();
            } else {
                ctx.request_repaint_after(SETTINGS_DEBOUNCE.saturating_sub(elapsed));
            }
        }

        // Atalhos de teclado globais (apenas quando nenhum modal nem campo de texto está ativo).
        let modal_open = self.planned.is_some()
            || self.lookup_modal.is_some()
            || self.diff_modal.is_some()
            || self.rollback_picker.is_some()
            || self.profile_modal.is_some();

        // Ctrl+Q encerra explicitamente mesmo com `minimize_on_close` ativo.
        if ctx.input(|i| i.modifiers.command && i.key_pressed(egui::Key::Q)) {
            self.force_quit = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }

        // Minimizar ao fechar quando o monitoramento silencioso estiver ativo.
        if ctx.input(|i| i.viewport().close_requested())
            && self.settings.background_watch
            && self.settings.minimize_on_close
            && !self.force_quit
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        }

        // Timer de monitoramento silencioso em segundo plano.
        if self.settings.background_watch && !self.watch_in_flight && self.busy.is_none() {
            let interval =
                Duration::from_secs(u64::from(self.settings.watch_interval_mins.max(5)) * 60);
            if self.last_watch_tick.elapsed() >= interval {
                self.watch_in_flight = true;
                let services = self.services();
                self.tasks.spawn(tasks::background_watch_tick(
                    services,
                    lang,
                    OpContext::detached(),
                ));
            } else {
                ctx.request_repaint_after(Duration::from_secs(30));
            }
        }
        if !modal_open && !ctx.text_edit_focused() {
            let (scan_pressed, tab_shortcut) = ctx.input(|i| {
                let scan = i.key_pressed(egui::Key::F5)
                    || (i.modifiers.command && i.key_pressed(egui::Key::R));
                let mut tab_idx: Option<usize> = None;
                if i.modifiers.command {
                    for (idx, key) in [
                        egui::Key::Num1,
                        egui::Key::Num2,
                        egui::Key::Num3,
                        egui::Key::Num4,
                        egui::Key::Num5,
                        egui::Key::Num6,
                        egui::Key::Num7,
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        if i.key_pressed(key) {
                            tab_idx = Some(idx);
                            break;
                        }
                    }
                }
                (scan, tab_idx)
            });
            if let Some(idx) = tab_shortcut
                && let Some(&target) = Tab::ALL.get(idx)
            {
                self.switch_tab(target);
            }
            if scan_pressed && self.busy.is_none() {
                self.start(
                    tr(
                        lang,
                        "Lendo dispositivos e drivers…",
                        "Scanning devices and drivers…",
                    ),
                    tasks::scan,
                );
            }
        }

        let top_frame = if vice {
            Frame::new()
                .fill(p.bg_panel)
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
            if self.busy.is_some() {
                theme::paint_shimmer_bar(&painter, stripe, ctx.input(|i| i.time), mode);
            } else {
                theme::paint_sunset_stripe(&painter, stripe);
            }
        }

        let side_frame = if vice {
            Frame::new()
                .fill(p.bg_panel)
                .stroke(Stroke::new(1.0, p.border))
                .inner_margin(Margin::symmetric(10, 12))
        } else {
            Frame::side_top_panel(ui.style())
        };
        egui::Panel::left("tabs")
            .resizable(false)
            .exact_size(220.0)
            .frame(side_frame)
            .show(ui, |ui| {
                let footer_h = if vice { 72.0 } else { 24.0 };
                let tabs_max_h = (ui.available_height() - footer_h).max(120.0);
                egui::ScrollArea::vertical()
                    .id_salt("sidebar-tabs-vscroll")
                    .max_height(tabs_max_h)
                    .show(ui, |ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 6.0;
                            for tab in Tab::ALL {
                                let label = tab.label(lang);
                                let badge = self.tab_badge(tab);
                                let badge_ref = badge.as_ref().map(|(s, c)| (s.as_str(), *c));
                                if theme::sidebar_tab(
                                    ui,
                                    self.tab == tab,
                                    tab.icon(),
                                    label,
                                    badge_ref,
                                    mode,
                                )
                                .clicked()
                                {
                                    self.switch_tab(tab);
                                }
                            }
                        });
                    });
                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    theme::paint_sidebar_footer(
                        ui,
                        &self.brand_icon,
                        env!("CARGO_PKG_VERSION"),
                        mode,
                        lang,
                    );
                });
            });

        let central_frame = if vice {
            Frame::new().fill(p.bg_deep).inner_margin(Margin::same(16))
        } else {
            Frame::central_panel(ui.style())
        };
        egui::CentralPanel::default()
            .frame(central_frame)
            .show(ui, |ui| {
                ui.push_id(self.tab, |ui| match self.tab {
                    Tab::Overview => self.overview(ui),
                    Tab::Devices => self.devices(ui),
                    Tab::Updates => self.updates(ui),
                    Tab::Backups => self.backups_tab(ui),
                    Tab::History => self.history_tab(ui),
                    Tab::Log => self.log_tab(ui),
                    Tab::Settings => self.settings_tab(ui),
                });
            });

        self.review(&ctx);
        self.driver_lookup_modal(&ctx);
        self.diff_modal(&ctx);
        self.rollback_picker_modal(&ctx);
        self.profile_modal(&ctx);

        // Pilha de toasts flutuantes (até 3) com pausa ao passar o mouse e texto selecionável.
        if !self.toasts.is_empty() {
            let now = Instant::now();
            let dt = now
                .duration_since(self.last_toast_tick)
                .as_secs_f32()
                .min(0.25);
            self.last_toast_tick = now;
            let items: Vec<theme::ToastItem<'_>> = self
                .toasts
                .iter()
                .map(|t| theme::ToastItem {
                    id: t.id,
                    ok: t.ok,
                    text: t.text.as_str(),
                    remaining_frac: (t.remaining_secs / t.total_secs).clamp(0.0, 1.0),
                })
                .collect();
            let (closed_ids, any_hovered) = theme::paint_toast_stack(&ctx, &items, mode);
            if !any_hovered {
                for toast in &mut self.toasts {
                    toast.remaining_secs -= dt;
                }
            }
            self.toasts
                .retain(|t| t.remaining_secs > 0.0 && !closed_ids.contains(&t.id));
            if !self.toasts.is_empty() {
                ctx.request_repaint_after(Duration::from_millis(33));
            }
        }

        let (hover_count, dropped_paths): (usize, Vec<PathBuf>) = ctx.input(|i| {
            let hovered = i.raw.hovered_files.len();
            let dropped = i
                .raw
                .dropped_files
                .iter()
                .map(|f| f.path().to_path_buf())
                .collect();
            (hovered, dropped)
        });
        if hover_count > 0 {
            let is_win = Platform::current() == Some(Platform::Windows);
            egui::Area::new(egui::Id::unique("drivercalango-drop-overlay"))
                .order(egui::Order::Foreground)
                .interactable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(&ctx, |ui| {
                    Frame::new()
                        .fill(p.bg_panel.gamma_multiply(0.95))
                        .stroke(Stroke::new(2.0, p.accent_secondary))
                        .corner_radius(CornerRadius::same(16))
                        .inner_margin(Margin::symmetric(32, 24))
                        .show(ui, |ui| {
                            ui.vertical_centered(|ui| {
                                ui.heading(
                                    RichText::new(if is_win {
                                        tr(
                                            lang,
                                            "Solte aqui para analisar drivers ou Kit de Formatação",
                                            "Drop here to scan drivers or a Formatting Kit",
                                        )
                                    } else {
                                        tr(
                                            lang,
                                            "Solte aqui a pasta de um Kit de Formatação",
                                            "Drop a Formatting Kit folder here",
                                        )
                                    })
                                    .strong()
                                    .color(p.accent_secondary),
                                );
                                ui.add_space(6.0);
                                ui.label(
                                    RichText::new(if is_win {
                                        tr(
                                            lang,
                                            "Aceita pasta de Kit (manifest.json) ou drivers .inf, .zip e .cab (WHQL verificado)",
                                            "Accepts a Kit folder (manifest.json) or .inf, .zip, and .cab drivers (WHQL verified)",
                                        )
                                    } else {
                                        tr(
                                            lang,
                                            "Aceita pasta exportada de Kit de Formatação contendo manifest.json (SHA-256 verificado)",
                                            "Accepts an exported Formatting Kit folder containing manifest.json (SHA-256 verified)",
                                        )
                                    })
                                    .color(p.text_muted),
                                );
                            });
                        });
                });
        }
        if !dropped_paths.is_empty() {
            if self.busy.is_some() || self.planned.is_some() || self.staging_in_flight {
                self.set_notice(
                    false,
                    tr(
                        lang,
                        "Aguarde a operação ou revisão atual terminar antes de soltar arquivos.",
                        "Wait for the current operation or review dialog to finish before dropping files.",
                    )
                    .to_owned(),
                );
            } else if dropped_paths.len() == 1
                && dropped_paths[0].is_dir()
                && dropped_paths[0].join("manifest.json").is_file()
            {
                let kit_dir = dropped_paths[0].clone();
                self.start(
                    tr(
                        lang,
                        "Verificando integridade SHA-256 do Kit de Formatação…",
                        "Verifying Formatting Kit SHA-256 integrity…",
                    ),
                    move |_services, ctx| tasks::verify_kit_dir_async(kit_dir, ctx),
                );
            } else if Platform::current() == Some(Platform::Windows) {
                let paths = self.user_paths.clone();
                self.staging_in_flight = true;
                self.set_notice(
                    true,
                    tr(
                        lang,
                        "Preparando pacotes de driver arrastados…",
                        "Staging dropped driver packages…",
                    )
                    .to_owned(),
                );
                self.tasks.spawn_blocking(move || {
                    Msg::DriversStaged(tasks::stage_dropped_drivers(
                        paths.as_ref(),
                        &dropped_paths,
                        lang,
                    ))
                });
            } else {
                self.set_notice(
                    false,
                    tr(
                        lang,
                        "No Linux, arraste uma pasta de Kit de Formatação (com manifest.json). Pacotes .inf/.zip/.cab são exclusivos do Windows.",
                        "On Linux, drop a Formatting Kit folder (with manifest.json). .inf/.zip/.cab packages are Windows-only.",
                    )
                    .to_owned(),
                );
            }
        }
        if self.busy.is_some() {
            // Mantém o spinner e a faixa shimmer animados enquanto algo roda em background.
            ctx.request_repaint_after(Duration::from_millis(33));
        }
    }
}
