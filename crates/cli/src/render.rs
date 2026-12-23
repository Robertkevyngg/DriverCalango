//! Saída para humanos: tabelas e o preview do `--dry-run`.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use comfy_table::presets::UTF8_FULL_CONDENSED;
use comfy_table::{ContentArrangement, Table};

use calango_core::backup::{BackupAuditSummary, BackupSummary, ExportSummary, RestorePointStatus};
use calango_core::config::UserConfig;
use calango_core::diagnostics::{HealthSeverity, RegressionFinding, RegressionKind};
use calango_core::diff::ScanDiff;
use calango_core::engine::{
    ActionPreview, PlanPreview, SelectionOutcome, UpdatePreview, UpdateSearch,
};
use calango_core::exec::command_line;
use calango_core::history::{HistoryEntry, SavedScanSummary};
use calango_core::model::{
    Capabilities, DeviceClass, DeviceStatus, DriverOrigin, DriverStorePackage, InstalledKernel,
    OrphanReport, Platform, RebootRequirement, RiskLevel, ScanReport, ScanWarning, SourceKind,
    SystemInfo, ToolStatus, UpdateCandidate,
};
use calango_core::plan::{
    ActionStatus, ExecutionReport, LinuxAction, PlanOutcome, PrivilegedAction, RecordOp, Step,
    StepKind, Verification,
};
use calango_core::platform::Availability;
use calango_core::preflight::{PreflightCheck, PreflightSeverity};
use calango_core::profile::ProfileDiff;
use calango_core::schedule::ScheduleStatus;
use calango_core::validate::{OemInf, PackageName};

fn table(header: &[&str]) -> Table {
    let mut table = Table::new();
    table
        .load_style(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(header.to_vec());
    table
}

pub fn class(class: &DeviceClass) -> String {
    match class {
        DeviceClass::Display => "Vídeo",
        DeviceClass::Network => "Rede",
        DeviceClass::Wireless => "Wi-Fi",
        DeviceClass::Bluetooth => "Bluetooth",
        DeviceClass::Audio => "Áudio",
        DeviceClass::Storage => "Armazenamento",
        DeviceClass::UsbController => "USB",
        DeviceClass::Input => "Entrada",
        DeviceClass::Camera => "Câmera",
        DeviceClass::Printer => "Impressora",
        DeviceClass::Firmware => "Firmware",
        DeviceClass::System => "Sistema",
        DeviceClass::Other(other) => other,
        _ => "Outro",
    }
    .to_owned()
}

fn status_for(platform: Platform, device: &calango_core::model::Device) -> String {
    match &device.status {
        DeviceStatus::Ok => "ok".into(),
        DeviceStatus::NoDriver
            if calango_core::driver_lookup::lookup(platform, device).likely_optional =>
        {
            "auxiliar".into()
        }
        DeviceStatus::NoDriver => "SEM DRIVER".into(),
        DeviceStatus::Disabled => "desativado".into(),
        DeviceStatus::Error { code } => format!("ERRO {code}"),
        DeviceStatus::Unknown => "?".into(),
    }
}

fn origin(origin: &DriverOrigin) -> &'static str {
    match origin {
        DriverOrigin::WindowsInbox => "Windows",
        DriverOrigin::WindowsOem => "terceiro",
        DriverOrigin::KernelInTree => "kernel",
        DriverOrigin::KernelBuiltin => "embutido",
        DriverOrigin::KernelOutOfTree { dkms: true } => "DKMS",
        DriverOrigin::KernelOutOfTree { dkms: false } => "fora da árvore",
        DriverOrigin::Unknown => "",
    }
}

fn system_line(system: &SystemInfo) -> String {
    let mut line = format!("{} · {}", system.os_name, system.arch);
    if let Some(kernel) = &system.kernel {
        let _ = write!(line, " · kernel {kernel}");
    }
    if system.elevated {
        line.push_str(" · executando como administrador/root");
    }
    line
}

pub fn scan(report: &ScanReport) {
    println!("{}", system_line(&report.system));
    println!();

    let mut devices = table(&[
        "Classe",
        "Dispositivo",
        "Driver",
        "Origem",
        "Versão",
        "Data",
        "Status",
    ]);
    for device in &report.inventory.devices {
        let driver = device.driver.as_ref();
        let name = driver.map_or_else(String::new, |d| match (&d.module, &d.inf_name) {
            (Some(module), _) if module != &d.name => format!("{} ({module})", d.name),
            (_, Some(inf)) if !inf.eq_ignore_ascii_case(&d.name) => format!("{} ({inf})", d.name),
            _ => d.name.clone(),
        });
        devices.add_row(vec![
            class(&device.class),
            device.name.clone(),
            name,
            driver.map_or("", |d| origin(&d.origin)).to_owned(),
            driver.and_then(|d| d.version.clone()).unwrap_or_default(),
            driver
                .and_then(|d| d.date)
                .map(|d| d.to_string())
                .unwrap_or_default(),
            status_for(report.system.platform, device),
        ]);
    }
    println!("{devices}");

    let mut problems = 0usize;
    let mut optional = 0usize;
    for d in &report.inventory.devices {
        if matches!(d.status, DeviceStatus::Ok) {
            continue;
        }
        if matches!(d.status, DeviceStatus::NoDriver)
            && calango_core::driver_lookup::lookup(report.system.platform, d).likely_optional
        {
            optional += 1;
        } else {
            problems += 1;
        }
    }
    if optional > 0 {
        println!(
            "{} dispositivo(s), {problems} com problema ({optional} auxiliar(es) opcionais).",
            report.inventory.devices.len()
        );
    } else {
        println!(
            "{} dispositivo(s), {problems} com problema.",
            report.inventory.devices.len()
        );
    }
    if !report.inventory.system_packages.is_empty() || !report.inventory.applications.is_empty() {
        println!(
            "Aplicativos inventariados: {} pacote(s) do sistema, {} Snap/Flatpak.",
            report.inventory.system_packages.len(),
            report.inventory.applications.len()
        );
    }

    if !report.inventory.firmware.is_empty() {
        println!();
        let mut firmware = table(&["Firmware (fwupd)", "Fabricante", "Versão", "Atualizável"]);
        for fw in &report.inventory.firmware {
            firmware.add_row(vec![
                fw.name.clone(),
                fw.vendor.clone().unwrap_or_default(),
                fw.version.clone().unwrap_or_default(),
                if fw.flags.iter().any(|f| f == "updatable") {
                    "sim"
                } else {
                    "não"
                }
                .to_owned(),
            ]);
        }
        println!("{firmware}");
    }

    if !report.inventory.driver_packages.is_empty() {
        println!();
        let mut packages = table(&["Pacote de driver/firmware/kernel", "Versão instalada"]);
        for pkg in &report.inventory.driver_packages {
            packages.add_row(vec![pkg.name.clone(), pkg.version.clone()]);
        }
        println!("{packages}");
    }
    if report.capabilities.reboot_required == Some(true) {
        println!();
        println!(
            "⚠ Reinício pendente detectado: reinicie o computador para concluir atualizações anteriores."
        );
    }
    if !report.inventory.broken_dkms_modules.is_empty() {
        println!();
        println!(
            "⚠ Módulo(s) DKMS não instalado(s) para o kernel em uso: {}",
            report.inventory.broken_dkms_modules.join(", ")
        );
        println!("  Reparar com backup: calango repair-dkms --dry-run");
    }
    if report.system.distro.as_ref().is_some_and(|d| d.immutable) {
        println!();
        println!(
            "ℹ Sistema Linux imutável detectado (rpm-ostree / transactional-update): firmware LVFS, Flatpak e Brew continuam ativos."
        );
    }
    if let Some(power) = report.capabilities.power
        && !power.on_ac
    {
        let pct = power
            .battery_percent
            .map_or_else(String::new, |p| format!(" ({p}%)"));
        println!();
        println!(
            "⚠ Rodando na bateria{pct}: conecte o carregador antes de gravar firmware UEFI/BIOS."
        );
    }
    let error_hints: Vec<(String, u32, &str)> = report
        .inventory
        .devices
        .iter()
        .filter_map(|d| match d.status {
            DeviceStatus::Error { code } => {
                calango_core::diagnostics::windows_error_explanation(code, true)
                    .map(|hint| (d.name.clone(), code, hint))
            }
            _ => None,
        })
        .collect();
    if !error_hints.is_empty() {
        println!();
        println!("Diagnóstico de erros:");
        for (name, code, hint) in error_hints {
            println!("  • {name} (ERRO {code}): {hint}");
        }
    }
    let old_drivers = calango_core::diagnostics::find_old_drivers(
        report,
        calango_core::diagnostics::current_utc_date(),
        2,
    );
    if !old_drivers.is_empty() {
        println!();
        println!("Drivers antigos (> 2 anos):");
        for old in old_drivers {
            println!(
                "  • {} ({}) — {} ({} anos)",
                old.device_name, old.driver_name, old.date, old.age_years
            );
        }
    }
    let health = calango_core::diagnostics::run_health_diagnostics(report);
    let notable: Vec<_> = health
        .iter()
        .filter(|f| {
            !f.id.starts_with("old-driver:")
                && f.id != "pending-reboot"
                && f.id != "broken-dkms"
                && !f.id.starts_with("device-error:")
        })
        .collect();
    if !notable.is_empty() {
        println!();
        println!("Diagnóstico proativo de saúde:");
        for f in notable {
            let icon = match f.severity {
                HealthSeverity::Critical => "✖",
                HealthSeverity::Warn => "⚠",
                HealthSeverity::Info => "ℹ",
            };
            println!("  {icon} {}: {}", f.title_pt, f.detail_pt);
            println!("    → {}", f.recommendation_pt);
        }
    }
    warnings(&report.warnings);
}

pub fn warnings(warnings: &[ScanWarning]) {
    if warnings.is_empty() {
        return;
    }
    println!();
    println!("Avisos:");
    for w in warnings {
        println!("  • [{}] {}", w.origin, w.message);
    }
}

pub fn source_name(kind: SourceKind) -> &'static str {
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

fn risk(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Low => "baixo",
        RiskLevel::Medium => "médio",
        RiskLevel::High => "ALTO",
    }
}

fn reboot(reboot: RebootRequirement) -> &'static str {
    match reboot {
        RebootRequirement::No => "não",
        RebootRequirement::Possible => "talvez",
        RebootRequirement::Required => "sim",
    }
}

pub fn updates(search: &UpdateSearch, cfg: &UserConfig) {
    for source in &search.sources {
        let state = match (&source.error, &source.availability) {
            (Some(error), _) => format!("falhou: {error}"),
            (None, Availability::Unavailable { reason }) => format!("indisponível: {reason}"),
            (None, Availability::Degraded { reason }) => {
                format!("{} encontrada(s) — limitado: {reason}", source.found)
            }
            (None, Availability::Ready) => format!("{} encontrada(s)", source.found),
        };
        println!("{:<18} {state}", source_name(source.kind));
        for w in &source.warnings {
            println!("{:<18} aviso: {}", "", w.message);
        }
    }
    println!();
    if search.candidates.is_empty() {
        println!("Nenhuma atualização disponível.");
        return;
    }
    let (apps, drivers): (Vec<&UpdateCandidate>, Vec<&UpdateCandidate>) = search
        .candidates
        .iter()
        .partition(|c| c.locator.kind().is_app_source());
    for (title, group) in [("Drivers e firmware", drivers), ("Aplicativos", apps)] {
        if group.is_empty() {
            continue;
        }
        println!("{title} ({}):", group.len());
        let mut candidates = table(&[
            "ID",
            "Fonte",
            "Atualização",
            "Atual → nova",
            "Risco",
            "Reinício",
        ]);
        for c in group {
            candidates.add_row(candidate_row(c, cfg));
        }
        println!("{candidates}");
    }
    println!(
        "Simule com: calango update --all --dry-run  (ou --candidate <ID>); aplique tirando o --dry-run."
    );
}

fn candidate_row(c: &UpdateCandidate, cfg: &UserConfig) -> Vec<String> {
    let mut title = c.title.clone();
    if cfg.is_pinned(&c.id) {
        if cfg.has_newer_than_pin(&c.id, c.available_version.as_deref()) {
            title.push_str(" [TRAVADO · NOVA VERSÃO]");
        } else {
            title.push_str(" [TRAVADO]");
        }
    }
    vec![
        c.id.clone(),
        source_name(c.locator.kind()).to_owned(),
        title,
        format!(
            "{} → {}",
            c.current_version.as_deref().unwrap_or("?"),
            c.available_version.as_deref().unwrap_or("?")
        ),
        risk(c.risk).to_owned(),
        reboot(c.reboot).to_owned(),
    ]
}

fn step_lines(platform: Platform, steps: &[Step], indent: usize) {
    for step in steps {
        match &step.kind {
            StepKind::Run(spec) => {
                println!("{:>indent$}$ {}", "", command_line(platform, spec));
                for (key, value) in &spec.env {
                    if key != "LC_ALL" && key != "LANGUAGE" {
                        println!("{:>w$}{key}={value}", "", w = indent + 2);
                    }
                }
            }
            StepKind::Verify(check) => println!("{:>indent$}✓ {}", "", verification(check)),
            StepKind::Record(op) => println!("{:>indent$}• {}", "", record(op)),
        }
    }
}

fn action_lines(platform: Platform, action: &ActionPreview) {
    println!(
        "{:>3}  {:<9} {}",
        action.id + 1,
        action.phase.to_string(),
        action.summary
    );
    if let Some(trust) = action.trust {
        println!("{:>15}↳ {trust}", "");
    }
    step_lines(platform, &action.steps, 15);
    if let Some(simulation) = &action.simulation {
        println!("{:>15}{}:", "", simulation.title);
        for line in &simulation.lines {
            println!("{:>17}{line}", "");
        }
    }
    if let Some(error) = &action.simulation_error {
        println!("{:>15}(simulação indisponível: {error})", "");
    }
}

/// Plano elevado: preparação fixa do worker + ações.
/// `already_elevated`: o processo já é administrador/root (nenhum pedido de senha).
pub fn plan_preview(
    preview: &PlanPreview,
    dry_run: bool,
    already_elevated: bool,
    secure_boot: bool,
) {
    let platform = preview.plan.platform;
    let mode = if dry_run {
        "SIMULAÇÃO — nada será alterado"
    } else {
        "o que será feito"
    };
    println!("Plano {}   {mode}", preview.plan.id);
    if preview.elevation_required {
        if already_elevated {
            println!("Executando como administrador/root: o worker roda sem pedir senha.");
        } else {
            println!(
                "Um único pedido de elevação ({}) cobre o plano inteiro.",
                match platform {
                    Platform::Windows => "UAC",
                    Platform::Linux => "sudo, ou pkexec na interface gráfica",
                }
            );
        }
    }
    println!();
    println!("  0  preparar  Pasta protegida do DriverCalango (sempre, antes de qualquer plano)");
    step_lines(platform, &preview.bootstrap, 15);
    for action in &preview.actions {
        action_lines(platform, action);
    }
    println!();
    println!(
        "Válido até {} para esta máquina e este boot.",
        preview.plan.expires_at.strftime("%Y-%m-%d %H:%M:%S UTC")
    );
    let has_fwupd = preview.plan.actions.iter().any(|a| {
        matches!(
            a.action,
            PrivilegedAction::Linux(LinuxAction::FwupdUpdate { .. })
        )
    });
    if has_fwupd {
        println!(
            "Aviso (firmware): não existe cópia do firmware; voltar à versão anterior depende de o LVFS ainda publicá-la e de o dispositivo aceitar downgrade."
        );
    }
    if secure_boot && plan_touches_dkms_or_proprietary(&preview.plan) {
        println!(
            "Aviso (Secure Boot): UEFI Secure Boot está ativo; módulos DKMS/proprietários precisam de chave MOK registrada para carregar após reiniciar."
        );
    }
    let has_win_restore = preview.plan.actions.iter().any(|a| {
        matches!(
            a.action,
            PrivilegedAction::Windows(calango_core::plan::WindowsAction::RestoreDriver { .. })
        )
    });
    if has_win_restore {
        println!(
            "Aviso (rollback): após restaurar, o Windows Update pode voltar a oferecer o driver novo."
        );
    }
}

fn plan_touches_dkms_or_proprietary(plan: &calango_core::plan::ExecutionPlan) -> bool {
    plan.actions.iter().any(|a| match &a.action {
        PrivilegedAction::Linux(
            LinuxAction::UbuntuDriversInstall { .. } | LinuxAction::DkmsAutoinstall { .. },
        ) => true,
        PrivilegedAction::Linux(
            LinuxAction::UpgradePackages { packages, .. }
            | LinuxAction::InstallPackages { packages, .. }
            | LinuxAction::RestorePackages { packages, .. },
        ) => packages.iter().any(|p| {
            let n = p.name.as_str().to_ascii_lowercase();
            n.contains("dkms") || n.contains("nvidia") || n.contains("akmod")
        }),
        _ => false,
    })
}

pub fn preview(
    preview: &UpdatePreview,
    selection: Option<&SelectionOutcome>,
    preflight: &[PreflightCheck],
    dry_run: bool,
    already_elevated: bool,
    secure_boot: bool,
) {
    if !preflight.is_empty() {
        println!("Checklist de pré-voo:");
        for check in preflight {
            let icon = match check.severity {
                PreflightSeverity::Ok => "✔",
                PreflightSeverity::Warn => "⚠",
                PreflightSeverity::Critical => "✖",
            };
            println!("  {icon} {}: {}", check.title_pt, check.detail_pt);
        }
        println!();
    }
    if let Some(elevated) = &preview.elevated {
        plan_preview(elevated, dry_run, already_elevated, secure_boot);
    }
    if let Some(user) = &preview.user {
        println!();
        println!(
            "Aplicativos, sem elevação ({} ação(ões); as versões atuais são registradas antes):",
            user.actions.len()
        );
        let platform = Platform::current().unwrap_or(Platform::Linux);
        for action in &user.actions {
            action_lines(platform, action);
        }
    }
    if let Some(selection) = selection
        && !selection.excluded_high_risk.is_empty()
    {
        println!();
        println!("Fora de --all por risco alto (selecione com --candidate):");
        for c in &selection.excluded_high_risk {
            println!("  • {} — {}", c.id, c.title);
        }
    }
}

fn action_status(status: ActionStatus) -> &'static str {
    match status {
        ActionStatus::Succeeded => "ok",
        ActionStatus::SucceededRebootRequired => "ok (reinício pendente)",
        ActionStatus::SucceededWithWarning => "ok, com aviso",
        ActionStatus::Failed => "FALHOU",
        ActionStatus::NotRun => "não executada",
    }
}

pub fn outcome(outcome: &PlanOutcome) -> String {
    match outcome {
        PlanOutcome::Completed => "concluído".into(),
        PlanOutcome::PartiallyCompleted => "concluído em parte (algumas ações falharam)".into(),
        PlanOutcome::Aborted { reason } => format!("interrompido: {reason}"),
        PlanOutcome::Cancelled => "cancelado".into(),
        PlanOutcome::Rejected { reason } => format!("recusado pelo worker: {reason}"),
    }
}

/// Resultado de uma execução (worker ou ações sem elevação).
pub fn report(title: &str, report: &ExecutionReport, summaries: &[(u32, String)]) {
    println!();
    println!("{title}: {}", outcome(&report.outcome));
    for result in &report.actions {
        let summary = summaries
            .iter()
            .find(|(id, _)| *id == result.action_id)
            .map_or("", |(_, s)| s.as_str());
        println!(
            "  {:>3}  {:<22} {summary}",
            result.action_id + 1,
            action_status(result.status)
        );
        if let Some(message) = &result.message
            && result.status != ActionStatus::Succeeded
        {
            println!("{:>30}{message}", "");
        }
    }
    if let Some(backup) = &report.backup {
        println!("Backup: {backup}  (desfazer: calango rollback {backup})");
    }
    if report.reboot_required {
        println!("Reinicie o computador para concluir.");
    }
}

pub fn restore_point(status: &RestorePointStatus) -> String {
    match status {
        RestorePointStatus::NotApplicable => "-".into(),
        RestorePointStatus::Created { sequence_number } => format!("criado (nº {sequence_number})"),
        RestorePointStatus::SkippedFrequencyLimit => "não criado (limite de 24 h)".into(),
        RestorePointStatus::Disabled => "Proteção do Sistema desativada".into(),
        RestorePointStatus::Failed { message } => format!("falhou: {message}"),
    }
}

fn size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

pub fn backups(list: &[BackupSummary], root: &str) {
    if list.is_empty() {
        println!("Nenhum backup em {root}.");
        return;
    }
    let mut rows = table(&[
        "ID",
        "Criado em (UTC)",
        "Itens",
        "Tamanho",
        "Ponto de restauração",
    ]);
    for backup in list {
        rows.add_row(vec![
            backup.id.to_string(),
            backup.created_at.strftime("%Y-%m-%d %H:%M").to_string(),
            backup.items.join(", "),
            size(backup.total_bytes),
            restore_point(&backup.restore_point),
        ]);
    }
    println!("{rows}");
    println!("Pasta: {root}");
    println!("Restaurar: calango rollback <ID> --dry-run   (tire o --dry-run para aplicar)");
}

fn verification(check: &Verification) -> String {
    match check {
        Verification::Sha256 { path, expected } => format!("SHA-256 de {path} = {expected}"),
        Verification::Authenticode { path, policy } => {
            format!("assinatura ({policy}) de {path} (Get-AuthenticodeSignature)")
        }
        Verification::DriverPackageSignature { inf, policy } => {
            format!("assinatura ({policy}) do catálogo .cat declarado em {inf}")
        }
        Verification::BackupIntact { backup } => {
            format!("SHA-256 de todos os arquivos do backup {backup}")
        }
    }
}

fn record(op: &RecordOp) -> String {
    match op {
        RecordOp::CreateDir {
            path,
            private: true,
        } => {
            format!("criar {path} (só root/administradores)")
        }
        RecordOp::CreateDir { path, .. } => format!("criar {path} (usuários só leem)"),
        RecordOp::EnsureNoLinks { path } => {
            format!("recusar links simbólicos/junções dentro de {path}")
        }
        RecordOp::StateSnapshot { slot } => {
            format!("registrar as versões atuais no manifesto do backup {slot}")
        }
        RecordOp::StagePackage { inf, dest } => {
            format!("copiar a pasta do pacote de {inf} para {dest} (sem seguir links)")
        }
        RecordOp::CommitBackup { slot } => {
            format!("gravar manifest.json (SHA-256 de cada arquivo) e publicar o backup {slot}")
        }
        RecordOp::DeleteBackup { backup } => {
            format!("apagar permanentemente o backup {backup} da pasta protegida")
        }
        RecordOp::SetRetention {
            keep_last,
            max_total_bytes,
        } => match max_total_bytes {
            Some(bytes) => format!(
                "configurar retenção: manter últimos {keep_last} backup(s), limite {}",
                size(*bytes)
            ),
            None => format!("configurar retenção: manter últimos {keep_last} backup(s)"),
        },
    }
}

pub fn doctor(system: &SystemInfo, capabilities: &Capabilities, warnings_list: &[ScanWarning]) {
    println!("{}", system_line(system));
    if let Some(distro) = &system.distro {
        let imm = if distro.immutable {
            " · sistema imutável"
        } else {
            ""
        };
        println!(
            "Distro: {} {}{imm} · gerenciador de pacotes: {}",
            distro.id,
            distro.version_id.as_deref().unwrap_or(""),
            if distro.immutable {
                "imutável (rpm-ostree / transactional-update)".into()
            } else {
                distro
                    .package_manager
                    .map_or_else(|| "não identificado".into(), |m| m.to_string())
            }
        );
    }
    if capabilities.reboot_required == Some(true) {
        println!(
            "Reinício pendente: SIM (reinicie antes de instalar drivers críticos ou firmware)"
        );
    }
    if let Some(enabled) = capabilities.system_restore_enabled {
        println!(
            "Proteção do Sistema: {}",
            if enabled {
                "ativa"
            } else {
                "DESATIVADA (sem pontos de restauração)"
            }
        );
    }
    if capabilities.windows_update_managed == Some(true) {
        println!(
            "Windows Update gerenciado por WSUS/política (use --windows-update-direct para ignorar)"
        );
    }
    if let Some(sb) = capabilities.secure_boot {
        let mok = match capabilities.mok_enrolled {
            Some(true) => " · chave MOK registrada",
            Some(false) => " · NENHUMA chave MOK registrada",
            None => "",
        };
        println!(
            "Secure Boot (UEFI): {}",
            if sb {
                format!("ativo (módulos DKMS/proprietários precisam de assinatura MOK){mok}")
            } else {
                "desativado".into()
            }
        );
    }
    if let Some(bl) = capabilities.bitlocker_protected {
        println!(
            "BitLocker: {}",
            if bl {
                "ativo (guarde sua chave de recuperação antes de atualizar firmware UEFI/TPM)"
            } else {
                "desativado"
            }
        );
    }
    if let Some(free) = capabilities.free_disk_bytes {
        println!("Espaço livre (sistema): {}", size(free));
    }
    if let Some(boot) = capabilities.boot_free_bytes {
        println!("Espaço livre (/boot):   {}", size(boot));
    }
    if let Some(vendor) = &capabilities.hardware_vendor {
        println!("Fabricante OEM: {vendor}");
    }
    if let Some(power) = capabilities.power {
        let pct = power
            .battery_percent
            .map_or_else(String::new, |p| format!(" ({p}%)"));
        println!(
            "Energia: {}",
            if power.on_ac {
                format!("na tomada{pct}")
            } else {
                format!("na bateria{pct} — firmware UEFI/BIOS exige carregador")
            }
        );
    }
    println!();
    let mut tools = table(&["Ferramenta", "Situação"]);
    for (tool, status) in &capabilities.tools {
        tools.add_row(vec![
            tool.executable().to_owned(),
            match status {
                ToolStatus::Available {
                    path,
                    version: Some(ver),
                } => format!("{} (v{ver})", path.display()),
                ToolStatus::Available {
                    path,
                    version: None,
                } => path.display().to_string(),
                ToolStatus::Missing => "não encontrada".into(),
                ToolStatus::Unusable { reason } => format!("inutilizável: {reason}"),
            },
        ]);
    }
    println!("{tools}");
    warnings(warnings_list);
}

pub fn driver_lookups(lookups: &[calango_core::driver_lookup::DriverLookup]) {
    if lookups.is_empty() {
        println!("Nenhum dispositivo sem driver ou com erro encontrado.");
        return;
    }
    for (idx, item) in lookups.iter().enumerate() {
        if idx > 0 {
            println!();
        }
        let tag = if item.likely_optional {
            "opcional neste sistema"
        } else {
            "sem driver / atenção"
        };
        println!("{}  [{}]", item.device_name, tag);
        println!("  Dispositivo: {}", item.device_id.0);
        if let Some(hw) = &item.primary_hardware_id {
            match &item.vid_pid {
                Some(vp) => println!("  Hardware ID: {hw}  ({vp})"),
                None => println!("  Hardware ID: {hw}"),
            }
        }
        if item.vendor_name.is_some() || item.oem_name.is_some() {
            let parts: Vec<&str> = [item.vendor_name.as_deref(), item.oem_name.as_deref()]
                .into_iter()
                .flatten()
                .collect();
            println!("  Fabricante:  {}", parts.join(" · OEM: "));
        }
        println!("  Diagnóstico: {}", item.advice);
        if !item.links.is_empty() {
            println!("  Links oficiais:");
            for link in &item.links {
                println!("    • {} — {}", link.label, link.url);
                println!("      {}", link.note);
            }
        }
    }
}

pub fn history(entries: &[HistoryEntry]) {
    if entries.is_empty() {
        println!("Nenhuma execução registrada no histórico de auditoria.");
        return;
    }
    let mut rows = table(&[
        "Data (UTC)",
        "Modo",
        "Resultado",
        "Comandos",
        "Backup",
        "Resumo",
    ]);
    for entry in entries {
        let mode = if entry.dry_run {
            "dry-run"
        } else if entry.elevated {
            "elevado"
        } else {
            "usuário"
        };
        let result = match &entry.outcome {
            Some(o) => outcome(o),
            None if entry.dry_run => "simulação".into(),
            None => "em aberto".into(),
        };
        let cmds = if entry.commands_failed > 0 {
            format!(
                "{} ({} falha(s))",
                entry.commands_run, entry.commands_failed
            )
        } else {
            entry.commands_run.to_string()
        };
        let backup = entry
            .backup
            .as_ref()
            .map_or_else(|| "-".into(), ToString::to_string);
        let summary = if !entry.deleted_backups.is_empty() {
            format!("apagou {} backup(s)", entry.deleted_backups.len())
        } else if !entry.summary_commands.is_empty() {
            entry.summary_commands.join(", ")
        } else {
            format!("plano {}", &entry.plan_id.to_string()[..8])
        };
        rows.add_row(vec![
            entry.finished_at.strftime("%Y-%m-%d %H:%M").to_string(),
            mode.to_owned(),
            result,
            cmds,
            backup,
            summary,
        ]);
    }
    println!("{rows}");
    println!("Para restaurar um backup do histórico: calango rollback <BACKUP_ID> --dry-run");
}

fn format_device_status(status: &DeviceStatus) -> String {
    match status {
        DeviceStatus::Ok => "ok".into(),
        DeviceStatus::NoDriver => "SEM DRIVER".into(),
        DeviceStatus::Disabled => "desativado".into(),
        DeviceStatus::Error { code } => format!("ERRO {code}"),
        DeviceStatus::Unknown => "?".into(),
    }
}

pub fn diff(diff: &ScanDiff, regressions: &[RegressionFinding]) {
    println!(
        "Comparação: {} → {}",
        diff.before_at.strftime("%Y-%m-%d %H:%M UTC"),
        diff.after_at.strftime("%Y-%m-%d %H:%M UTC")
    );
    if !regressions.is_empty() {
        println!();
        println!(
            "⚠ REGRESSÃO DETECTADA ({} dispositivo(s) afetado(s) desde o scan anterior):",
            regressions.len()
        );
        for reg in regressions {
            let detail = match reg.kind {
                RegressionKind::DeviceError { code } => {
                    let hint = calango_core::diagnostics::windows_error_explanation(code, true)
                        .map(|h| format!(" — {h}"))
                        .unwrap_or_default();
                    format!("passou de OK para ERRO {code}{hint}")
                }
                RegressionKind::LostDriver => "passou de OK para SEM DRIVER".into(),
                RegressionKind::DeviceRemoved => "hardware crítico desapareceu do sistema".into(),
            };
            println!("  ✖ [{}] {}: {detail}", class(&reg.class), reg.device_name);
        }
        println!(
            "  Para desfazer a última atualização: veja `calango backups` e rode `calango rollback <ID> --dry-run`."
        );
    }
    if diff.is_empty() {
        println!("Nenhuma diferença encontrada em dispositivos, drivers, firmware ou pacotes.");
        return;
    }
    if let Some((before, after)) = &diff.os_changed {
        println!("Sistema: {before} → {after}");
    }
    if let Some((before, after)) = &diff.kernel_changed {
        println!(
            "Kernel:  {} → {}",
            before.as_deref().unwrap_or("-"),
            after.as_deref().unwrap_or("-")
        );
    }
    if !diff.driver_changes.is_empty() {
        println!();
        println!("Drivers alterados ({}):", diff.driver_changes.len());
        let mut t = table(&["Dispositivo", "Antes", "Depois"]);
        for ch in &diff.driver_changes {
            let fmt_side = |drv: Option<&str>, ver: Option<&str>, inf: Option<&str>| {
                let mut s = format!("{} {}", drv.unwrap_or("-"), ver.unwrap_or(""))
                    .trim()
                    .to_owned();
                if let Some(inf) = inf
                    && ch.before_inf != ch.after_inf
                {
                    let _ = write!(s, " ({inf})");
                }
                s
            };
            t.add_row(vec![
                ch.device_name.clone(),
                fmt_side(
                    ch.before_driver.as_deref(),
                    ch.before_version.as_deref(),
                    ch.before_inf.as_deref(),
                ),
                fmt_side(
                    ch.after_driver.as_deref(),
                    ch.after_version.as_deref(),
                    ch.after_inf.as_deref(),
                ),
            ]);
        }
        println!("{t}");
    }
    if !diff.status_changes.is_empty() {
        println!();
        println!("Mudanças de status ({}):", diff.status_changes.len());
        let mut t = table(&["Dispositivo", "Antes", "Depois"]);
        for ch in &diff.status_changes {
            t.add_row(vec![
                ch.device_name.clone(),
                format_device_status(&ch.before),
                format_device_status(&ch.after),
            ]);
        }
        println!("{t}");
    }
    if !diff.devices_added.is_empty() {
        println!();
        println!("Dispositivos adicionados ({}):", diff.devices_added.len());
        for d in &diff.devices_added {
            println!("  + [{}] {} ({})", class(&d.class), d.name, d.id.0);
        }
    }
    if !diff.devices_removed.is_empty() {
        println!();
        println!("Dispositivos removidos ({}):", diff.devices_removed.len());
        for d in &diff.devices_removed {
            println!("  - [{}] {} ({})", class(&d.class), d.name, d.id.0);
        }
    }
    if !diff.firmware_changes.is_empty() {
        println!();
        println!("Firmware alterado ({}):", diff.firmware_changes.len());
        for fw in &diff.firmware_changes {
            println!(
                "  • {}: {} → {}",
                fw.name,
                fw.before_version.as_deref().unwrap_or("-"),
                fw.after_version.as_deref().unwrap_or("-")
            );
        }
    }
    if !diff.package_changes.is_empty() {
        println!();
        println!(
            "Pacotes de driver alterados ({}):",
            diff.package_changes.len()
        );
        for pkg in &diff.package_changes {
            println!(
                "  • {}: {} → {}",
                pkg.name,
                pkg.before_version.as_deref().unwrap_or("(novo)"),
                pkg.after_version.as_deref().unwrap_or("(removido)")
            );
        }
    }
    if !diff.broken_dkms_added.is_empty() {
        println!();
        println!(
            "⚠ Novo(s) módulo(s) DKMS quebrado(s) ({}): {}",
            diff.broken_dkms_added.len(),
            diff.broken_dkms_added.join(", ")
        );
    }
    if !diff.broken_dkms_resolved.is_empty() {
        println!();
        println!(
            "✔ Módulo(s) DKMS reparado(s) ({}): {}",
            diff.broken_dkms_resolved.len(),
            diff.broken_dkms_resolved.join(", ")
        );
    }
}

pub fn ignored(ids: &BTreeSet<String>) {
    if ids.is_empty() {
        println!("Nenhuma atualização ignorada.");
        return;
    }
    println!("Atualizações ignoradas ({}):", ids.len());
    for id in ids {
        println!("  • {id}");
    }
    println!("Para reexibir: calango ignore --remove <ID>  (ou --clear para limpar todas)");
}

pub fn schedule(status: &ScheduleStatus) {
    let state = if status.enabled {
        match status.interval {
            Some(interval) => format!("ativo ({interval})"),
            None => "ativo".into(),
        }
    } else {
        "desativado".into()
    };
    println!("Agendamento automático: {state}");
    println!("Mecanismo:              {}", status.backend);
    if let Some(detail) = &status.detail {
        println!("Detalhes:               {detail}");
    }
}

pub fn driver_store(packages: &[DriverStorePackage], selected: &[OemInf]) {
    if packages.is_empty() {
        println!("Nenhum pacote de terceiro encontrado no Driver Store.");
        return;
    }
    let mut t = table(&[
        "OEM INF",
        "INF original",
        "Fornecedor",
        "Versão",
        "Tamanho",
        "Situação",
    ]);
    let mut reclaimable_bytes = 0u64;
    for pkg in packages {
        let is_selected = selected
            .iter()
            .any(|s| s.as_str().eq_ignore_ascii_case(&pkg.published_name));
        if is_selected {
            reclaimable_bytes = reclaimable_bytes.saturating_add(pkg.size_bytes);
        }
        let state = if pkg.dch_extension {
            "em uso (extensão DCH)"
        } else if pkg.in_use {
            "em uso"
        } else if pkg.disconnected {
            "periférico desconectado"
        } else if is_selected {
            "obsoleto (selecionado)"
        } else if pkg.superseded {
            "obsoleto (substituído)"
        } else {
            "sem uso"
        };
        t.add_row(vec![
            pkg.published_name.clone(),
            pkg.original_name.clone().unwrap_or_default(),
            pkg.provider.clone().unwrap_or_default(),
            pkg.version.clone().unwrap_or_default(),
            size(pkg.size_bytes),
            state.to_owned(),
        ]);
    }
    println!("{t}");
    if !selected.is_empty() {
        println!(
            "{} pacote(s) selecionado(s) para limpeza (~{} liberáveis após backup).",
            selected.len(),
            size(reclaimable_bytes)
        );
    }
}

pub fn export_summary(summary: &ExportSummary) {
    println!(
        "Kit de Formatação exportado para {} ({} arquivo(s), {}, {} driver(s)).",
        summary.destination.display(),
        summary.files_copied,
        size(summary.total_bytes),
        summary.exported_drivers
    );
    println!("Inclui manifest.json, HARDWARE-REPORT.md e LEIA-ME-RESTAURAR.txt.");
}

pub fn backup_audit(summary: &BackupAuditSummary) {
    if summary.entries.is_empty() {
        println!("Nenhum backup encontrado para verificar.");
        return;
    }
    let mut t = table(&["ID", "Criado em (UTC)", "Arquivos", "Tamanho", "SHA-256"]);
    for entry in &summary.entries {
        let status = if entry.intact {
            "OK".to_owned()
        } else {
            format!("CORROMPIDO ({})", entry.error.as_deref().unwrap_or("erro"))
        };
        t.add_row(vec![
            entry.id.to_string(),
            entry.created_at.strftime("%Y-%m-%d %H:%M").to_string(),
            entry.verified_files.to_string(),
            size(entry.total_bytes),
            status,
        ]);
    }
    println!("{t}");
    println!(
        "Resumo: {} backup(s) · {} íntegro(s) · {} corrompido(s) · espaço total: {}.",
        summary.total_backups,
        summary.intact_count,
        summary.corrupt_count,
        size(summary.total_bytes)
    );
}

pub fn pins(pins: &[calango_core::config::PinnedTarget], os_holds: &[String]) {
    if pins.is_empty() && os_holds.is_empty() {
        println!("Nenhuma versão travada (pin) ou pacote em hold no SO.");
        return;
    }
    if !pins.is_empty() {
        println!("Versões travadas no DriverCalango ({}):", pins.len());
        let mut t = table(&["ID", "Versão bloqueada", "Motivo", "Travado em"]);
        for p in pins {
            t.add_row(vec![
                p.id.clone(),
                p.blocked_version
                    .clone()
                    .unwrap_or_else(|| "(qualquer)".into()),
                p.reason.clone().unwrap_or_default(),
                p.pinned_at.clone().unwrap_or_else(|| "-".into()),
            ]);
        }
        println!("{t}");
    }
    if !os_holds.is_empty() {
        println!();
        println!(
            "Pacotes travados no gerenciador do SO ({}): {}",
            os_holds.len(),
            os_holds.join(", ")
        );
    }
}

pub fn saved_scans(scans: &[SavedScanSummary]) {
    if scans.is_empty() {
        println!("Nenhum scan arquivado ainda (rode `calango scan`).");
        return;
    }
    let mut t = table(&[
        "ID",
        "Data (UTC)",
        "Sistema",
        "Kernel",
        "Dispositivos",
        "Problemas",
    ]);
    for s in scans {
        t.add_row(vec![
            s.id.clone(),
            s.timestamp.strftime("%Y-%m-%d %H:%M").to_string(),
            s.os_name.clone(),
            s.kernel.clone().unwrap_or_else(|| "-".into()),
            s.devices.to_string(),
            s.errors.to_string(),
        ]);
    }
    println!("{t}");
    println!("Compare dois scans com: calango diff --from <ID_ANTES> --to <ID_DEPOIS>");
}

pub fn kernels(
    installed: &[InstalledKernel],
    selected: &[PackageName],
    orphans: Option<&OrphanReport>,
) {
    if !installed.is_empty() {
        let mut t = table(&["Pacote de kernel", "Versão", "Tamanho", "Situação"]);
        let mut reclaimable = 0u64;
        for k in installed {
            let is_sel = selected.iter().any(|p| p.as_str() == k.package);
            if is_sel {
                reclaimable = reclaimable.saturating_add(k.size_bytes);
            }
            let state = if k.running {
                "em execução (protegido)"
            } else if k.fallback {
                "fallback (protegido)"
            } else if is_sel {
                "antigo (selecionado)"
            } else if k.removable {
                "removível"
            } else {
                "protegido"
            };
            t.add_row(vec![
                k.package.clone(),
                k.version.clone(),
                size(k.size_bytes),
                state.to_owned(),
            ]);
        }
        println!("{t}");
        if !selected.is_empty() {
            println!(
                "{} kernel(s) antigo(s) selecionado(s) (~{} liberáveis após backup).",
                selected.len(),
                size(reclaimable)
            );
        }
    }
    if let Some(o) = orphans
        && !o.is_empty()
    {
        println!();
        println!(
            "Órfãos detectados: {} pacote(s) no autoremove · {} revisão(ões) desabilitada(s) de Snap.",
            o.apt_autoremove.len(),
            o.disabled_snaps.len()
        );
        if !o.apt_autoremove.is_empty() {
            println!("  • autoremove: {}", o.apt_autoremove.join(", "));
        }
        for s in &o.disabled_snaps {
            println!("  • snap {} revisão {} ({})", s.name, s.revision, s.version);
        }
    }
}

pub fn profile_diff(diff: &ProfileDiff) {
    println!("Comparação com o perfil \"{}\":", diff.baseline_name);
    if diff.platform_mismatch {
        println!("✖ ATENÇÃO: o perfil pertence a outra plataforma (SO diferente).");
    }
    if diff.is_empty() {
        println!("✔ Nenhuma diferença encontrada — sistema alinhado com o perfil.");
        return;
    }
    if !diff.missing_packages.is_empty() {
        println!();
        println!(
            "Pacotes de driver ausentes ({}):",
            diff.missing_packages.len()
        );
        for p in &diff.missing_packages {
            println!("  - {} (perfil: {})", p.name, p.version);
        }
    }
    if !diff.missing_apps.is_empty() {
        println!();
        println!("Aplicativos ausentes ({}):", diff.missing_apps.len());
        for a in &diff.missing_apps {
            println!(
                "  - {} [{}] (perfil: {})",
                a.name,
                a.id,
                a.version.as_deref().unwrap_or("?")
            );
        }
    }
    if !diff.changed_packages.is_empty() {
        println!();
        println!(
            "Pacotes com versão diferente ({}):",
            diff.changed_packages.len()
        );
        for c in &diff.changed_packages {
            println!(
                "  • {}: {} → {}",
                c.name,
                c.baseline_version.as_deref().unwrap_or("-"),
                c.current_version.as_deref().unwrap_or("-")
            );
        }
    }
    if !diff.changed_drivers.is_empty() {
        println!();
        println!("Drivers diferentes ({}):", diff.changed_drivers.len());
        for c in &diff.changed_drivers {
            println!(
                "  • {}: {} → {}",
                c.name,
                c.baseline_version.as_deref().unwrap_or("-"),
                c.current_version.as_deref().unwrap_or("-")
            );
        }
    }
    if !diff.missing_devices.is_empty() {
        println!();
        println!("Dispositivos ausentes ({}):", diff.missing_devices.len());
        for d in &diff.missing_devices {
            println!("  - [{}] {}", class(&d.class), d.name);
        }
    }
    if !diff.added_devices.is_empty() {
        println!();
        println!(
            "Dispositivos extras nesta máquina ({}):",
            diff.added_devices.len()
        );
        for d in &diff.added_devices {
            println!("  + [{}] {}", class(&d.class), d.name);
        }
    }
}
