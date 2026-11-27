//! Saída para humanos: tabelas e o preview do `--dry-run`.

use std::fmt::Write as _;

use comfy_table::presets::UTF8_FULL_CONDENSED;
use comfy_table::{ContentArrangement, Table};

use calango_core::engine::{PlanPreview, SelectionOutcome, UpdateSearch};
use calango_core::exec::{CommandSpec, display_args};
use calango_core::model::{
    Capabilities, DeviceClass, DeviceStatus, DriverOrigin, Platform, RebootRequirement, RiskLevel,
    ScanReport, ScanWarning, SourceKind, SystemInfo, ToolStatus, UpdateCandidate,
};
use calango_core::plan::{RecordOp, StepKind, Verification};
use calango_core::platform::Availability;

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

fn status(status: &DeviceStatus) -> String {
    match status {
        DeviceStatus::Ok => "ok".into(),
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
            (_, Some(inf)) => format!("{} ({inf})", d.name),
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
            status(&device.status),
        ]);
    }
    println!("{devices}");

    let problems = report
        .inventory
        .devices
        .iter()
        .filter(|d| !matches!(d.status, DeviceStatus::Ok))
        .count();
    println!(
        "{} dispositivo(s), {problems} com problema.",
        report.inventory.devices.len()
    );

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

pub fn updates(search: &UpdateSearch) {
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
    let mut candidates = table(&[
        "ID",
        "Fonte",
        "Atualização",
        "Atual → nova",
        "Risco",
        "Reinício",
    ]);
    for c in &search.candidates {
        candidates.add_row(candidate_row(c));
    }
    println!("{candidates}");
    println!("Simule com: calango update --all --dry-run  (ou --candidate <ID>)");
}

fn candidate_row(c: &UpdateCandidate) -> Vec<String> {
    vec![
        c.id.clone(),
        source_name(c.locator.kind()).to_owned(),
        c.title.clone(),
        format!(
            "{} → {}",
            c.current_version.as_deref().unwrap_or("?"),
            c.available_version.as_deref().unwrap_or("?")
        ),
        risk(c.risk).to_owned(),
        reboot(c.reboot).to_owned(),
    ]
}

/// Aspas só para exibição (a execução real não passa por shell).
fn quote(platform: Platform, arg: &str) -> String {
    match platform {
        Platform::Linux => {
            let plain = !arg.is_empty()
                && arg
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c));
            if plain {
                arg.to_owned()
            } else {
                format!("'{}'", arg.replace('\'', r"'\''"))
            }
        }
        Platform::Windows => {
            if arg.is_empty() || arg.contains([' ', '\t', '"']) {
                format!("\"{}\"", arg.replace('"', "\\\""))
            } else {
                arg.to_owned()
            }
        }
    }
}

pub fn command_line(platform: Platform, spec: &CommandSpec) -> String {
    let mut line = spec.tool.executable().to_owned();
    for arg in display_args(spec) {
        line.push(' ');
        line.push_str(&quote(platform, &arg));
    }
    line
}

pub fn preview(preview: &PlanPreview, selection: Option<&SelectionOutcome>) {
    let platform = preview.plan.platform;
    println!("Plano {}   SIMULAÇÃO — nada será alterado", preview.plan.id);
    if preview.elevation_required {
        println!(
            "Para aplicar: um único pedido de elevação ({}) para o plano inteiro (Etapa 3).",
            match platform {
                Platform::Windows => "UAC",
                Platform::Linux => "pkexec ou sudo",
            }
        );
    }
    println!();
    for action in &preview.actions {
        println!(
            "{:>3}  {:<9} {}",
            action.id + 1,
            action.phase.to_string(),
            action.summary
        );
        if let Some(trust) = action.trust {
            println!("{:>15}↳ {trust}", "");
        }
        for step in &action.steps {
            match &step.kind {
                StepKind::Run(spec) => {
                    println!("{:>15}$ {}", "", command_line(platform, spec));
                    for (key, value) in &spec.env {
                        if key != "LC_ALL" && key != "LANGUAGE" {
                            println!("{:>17}{key}={value}", "");
                        }
                    }
                }
                StepKind::Verify(check) => println!("{:>15}✓ {}", "", verification(check)),
                StepKind::Record(op) => println!("{:>15}• {}", "", record(op)),
            }
        }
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
    if let Some(selection) = selection
        && !selection.excluded_high_risk.is_empty()
    {
        println!();
        println!("Fora de --all por risco alto (selecione com --candidate):");
        for c in &selection.excluded_high_risk {
            println!("  • {} — {}", c.id, c.title);
        }
    }
    println!();
    println!(
        "Válido até {} para esta máquina e este boot.",
        preview.plan.expires_at.strftime("%Y-%m-%d %H:%M:%S UTC")
    );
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
        RecordOp::CreateDir { path } => format!("criar {path}"),
        RecordOp::StateSnapshot { slot } => format!("gravar state.json no backup {slot}"),
        RecordOp::CommitBackup { slot } => {
            format!("gravar manifest.json (SHA-256 de cada arquivo) e publicar o backup {slot}")
        }
    }
}

pub fn doctor(system: &SystemInfo, capabilities: &Capabilities, warnings_list: &[ScanWarning]) {
    println!("{}", system_line(system));
    if let Some(distro) = &system.distro {
        println!(
            "Distro: {} {} · gerenciador de pacotes: {}",
            distro.id,
            distro.version_id.as_deref().unwrap_or(""),
            distro
                .package_manager
                .map_or_else(|| "não identificado".into(), |m| m.to_string())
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
    println!();
    let mut tools = table(&["Ferramenta", "Situação"]);
    for (tool, status) in &capabilities.tools {
        tools.add_row(vec![
            tool.executable().to_owned(),
            match status {
                ToolStatus::Available { path, .. } => path.display().to_string(),
                ToolStatus::Missing => "não encontrada".into(),
                ToolStatus::Unusable { reason } => format!("inutilizável: {reason}"),
            },
        ]);
    }
    println!("{tools}");
    warnings(warnings_list);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posix_quoting_is_shell_safe() {
        assert_eq!(
            quote(Platform::Linux, "linux-firmware=1.0"),
            "linux-firmware=1.0"
        );
        assert_eq!(
            quote(Platform::Linux, r"-f=${Package}\t"),
            r"'-f=${Package}\t'"
        );
        assert_eq!(quote(Platform::Linux, "it's"), r"'it'\''s'");
    }

    #[test]
    fn windows_quoting_wraps_spaces() {
        assert_eq!(
            quote(Platform::Windows, r"C:\Program Files\x"),
            r#""C:\Program Files\x""#
        );
        assert_eq!(quote(Platform::Windows, "oem42.inf"), "oem42.inf");
    }
}
