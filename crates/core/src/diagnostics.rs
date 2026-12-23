//! Diagnóstico inteligente (códigos de erro do Windows, detecção de drivers antigos)
//! e geração de relatório HTML autocontido.

use std::fmt::Write as _;

use jiff::Timestamp;
use jiff::civil::Date;
use serde::{Deserialize, Serialize};

use crate::diff::ScanDiff;
use crate::engine::UpdateSearch;
use crate::model::{
    Bus, DeviceClass, DeviceId, DeviceStatus, DriverOrigin, Platform, RiskLevel, ScanReport,
    SourceKind,
};

/// Explicação amigável para códigos `ConfigManagerErrorCode` do Gerenciador de Dispositivos (Windows).
pub const fn windows_error_explanation(code: u32, pt: bool) -> Option<&'static str> {
    if pt {
        match code {
            1 => Some("Dispositivo não configurado corretamente — reinstale ou atualize o driver."),
            10 => {
                Some("O dispositivo não pôde iniciar — tente atualizar o driver ou reiniciar o PC.")
            }
            12 => Some("Conflito de recursos (IRQ/memória) com outro dispositivo."),
            14 => Some("Reinício pendente — reinicie o computador para concluir a configuração."),
            18 => Some("Reinstale os drivers deste dispositivo."),
            19 => Some("Configuração no Registro corrompida ou incompleta."),
            22 => Some("Dispositivo desativado manualmente no Gerenciador de Dispositivos."),
            28 => Some("Driver não instalado — busque nos canais oficiais ou em Encontrar driver."),
            31 => Some(
                "O Windows não conseguiu carregar os drivers necessários para este dispositivo.",
            ),
            32 => Some("Serviço do driver desativado no Registro."),
            37 => Some("O Windows não conseguiu inicializar o driver de dispositivo."),
            39 => Some("Driver corrompido ou ausente — reinstale o pacote oficial."),
            43 => Some(
                "O Windows interrompeu o dispositivo porque ele relatou problemas (comum em GPU/USB; atualize o driver ou verifique cabo/energia).",
            ),
            45 => Some("Dispositivo desconectado no momento."),
            48 => {
                Some("Driver bloqueado por incompatibilidade conhecida com esta versão do Windows.")
            }
            52 => Some(
                "Assinatura digital do driver não pôde ser verificada pelo Windows — instale um driver assinado WHQL.",
            ),
            _ => None,
        }
    } else {
        match code {
            1 => Some("Device is not configured correctly — reinstall or update the driver."),
            10 => Some("Device cannot start — try updating the driver or rebooting."),
            12 => Some("Not enough free resources (IRQ/memory conflict)."),
            14 => Some("Restart required to finish setting up this device."),
            18 => Some("Reinstall the drivers for this device."),
            19 => Some("Registry configuration information is incomplete or damaged."),
            22 => Some("Device is disabled in Device Manager."),
            28 => Some("Drivers are not installed — check official channels or Find driver."),
            31 => Some("Windows cannot load the drivers required for this device."),
            32 => Some("Start type for this driver service is disabled in the registry."),
            37 => Some("Windows cannot initialize the device driver."),
            39 => Some("Driver may be corrupted or missing — reinstall official package."),
            43 => Some(
                "Windows stopped this device because it reported problems (common on GPU/USB; update driver or check hardware).",
            ),
            45 => Some("Device is currently not connected."),
            48 => Some("Software for this device has been blocked due to known Windows issues."),
            52 => Some(
                "Windows cannot verify the digital signature for this driver — install a WHQL-signed driver.",
            ),
            _ => None,
        }
    }
}

/// Alerta de driver de hardware crítico com data muito antiga.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OldDriverFinding {
    pub device_name: String,
    pub driver_name: String,
    pub class: DeviceClass,
    pub date: Date,
    pub age_years: u32,
}

/// Data atual em UTC (usada para calcular idade de drivers).
pub fn current_utc_date() -> Date {
    jiff::tz::Offset::UTC.to_datetime(Timestamp::now()).date()
}

/// Identifica drivers de hardware principal (vídeo, rede, Wi-Fi, Bluetooth, áudio, armazenamento)
/// cuja data de lançamento é mais antiga que `threshold_years` anos.
pub fn find_old_drivers(
    report: &ScanReport,
    today: Date,
    threshold_years: u32,
) -> Vec<OldDriverFinding> {
    let mut findings = Vec::new();
    for dev in &report.inventory.devices {
        let important = matches!(
            dev.class,
            DeviceClass::Display
                | DeviceClass::Network
                | DeviceClass::Wireless
                | DeviceClass::Bluetooth
                | DeviceClass::Audio
                | DeviceClass::Storage
        );
        if !important || dev.status == DeviceStatus::Disabled {
            continue;
        }
        let Some(drv) = &dev.driver else {
            continue;
        };
        // Drivers nativos do Windows (inbox) têm data fixa `2006-06-21` por design da Microsoft
        // para que qualquer driver OEM ganhe no ranking PnP; nunca devem disparar falso positivo.
        if drv.origin == DriverOrigin::WindowsInbox {
            continue;
        }
        let Some(date) = drv.date else {
            continue;
        };
        if date >= today {
            continue;
        }
        let mut years = today.year().saturating_sub(date.year());
        if (today.month(), today.day()) < (date.month(), date.day()) {
            years = years.saturating_sub(1);
        }
        let age_years = u32::try_from(years).unwrap_or(0);
        if age_years >= threshold_years {
            findings.push(OldDriverFinding {
                device_name: dev.name.clone(),
                driver_name: drv.name.clone(),
                class: dev.class.clone(),
                date,
                age_years,
            });
        }
    }
    findings.sort_by(|a, b| {
        b.age_years
            .cmp(&a.age_years)
            .then_with(|| a.device_name.cmp(&b.device_name))
    });
    findings
}

/// Tipo de regressão detectada comparando um scan anterior com o estado atual.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum RegressionKind {
    /// Dispositivo estava OK e passou a reportar erro (`ConfigManagerErrorCode` no Windows).
    DeviceError { code: u32 },
    /// Dispositivo estava OK e ficou sem driver vinculado.
    LostDriver,
    /// Hardware crítico (vídeo, rede, Wi-Fi, Bluetooth, áudio, armazenamento) desapareceu.
    DeviceRemoved,
}

/// Alerta de regressão pós-atualização detectado entre dois scans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegressionFinding {
    pub device_id: DeviceId,
    pub device_name: String,
    pub class: DeviceClass,
    pub kind: RegressionKind,
}

/// Detecta regressões graves entre dois scans (ex.: dispositivo que passou de `Ok` para
/// `Error` / `NoDriver`, ou hardware crítico removido após uma atualização de driver).
pub fn detect_regressions(diff: &ScanDiff, current: &ScanReport) -> Vec<RegressionFinding> {
    let mut findings = Vec::new();
    for change in &diff.status_changes {
        if change.before != DeviceStatus::Ok {
            continue;
        }
        let kind = match change.after {
            // Código 14 no Windows (`CM_PROB_NEED_RESTART`) significa apenas reinício pendente
            // após uma atualização bem-sucedida — não é regressão nem exige rollback.
            DeviceStatus::Error { code: 14 } => continue,
            DeviceStatus::Error { code } => RegressionKind::DeviceError { code },
            DeviceStatus::NoDriver => RegressionKind::LostDriver,
            _ => continue,
        };
        let class = current
            .inventory
            .device(&change.device_id)
            .map_or(DeviceClass::Other("unknown".into()), |d| d.class.clone());
        findings.push(RegressionFinding {
            device_id: change.device_id.clone(),
            device_name: change.device_name.clone(),
            class,
            kind,
        });
    }
    for removed in &diff.devices_removed {
        // Periféricos USB removíveis desconectados pelo usuário não são regressão de driver.
        if removed.bus == Bus::Usb {
            continue;
        }
        let critical = matches!(
            removed.class,
            DeviceClass::Display
                | DeviceClass::Network
                | DeviceClass::Wireless
                | DeviceClass::Bluetooth
                | DeviceClass::Audio
                | DeviceClass::Storage
        );
        if critical {
            findings.push(RegressionFinding {
                device_id: removed.id.clone(),
                device_name: removed.name.clone(),
                class: removed.class.clone(),
                kind: RegressionKind::DeviceRemoved,
            });
        }
    }
    findings
}

/// Severidade de um achado do diagnóstico proativo de saúde.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HealthSeverity {
    Info,
    Warn,
    Critical,
}

/// Achado proativo do diagnóstico de saúde do sistema (CLI `doctor`/`scan` e aba Visão Geral da GUI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthFinding {
    pub id: String,
    pub severity: HealthSeverity,
    pub title_pt: String,
    pub title_en: String,
    pub detail_pt: String,
    pub detail_en: String,
    pub recommendation_pt: String,
    pub recommendation_en: String,
}

fn fmt_size_bytes(bytes: u64) -> String {
    const GIB: u64 = 1024 * 1024 * 1024;
    const MIB: u64 = 1024 * 1024;
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else {
        format!("{} MiB", bytes / MIB)
    }
}

/// Analisa o [`ScanReport`] e devolve achados acionáveis de saúde do sistema (GPU com driver
/// genérico, hardware crítico em erro/sem driver, DKMS quebrado, Secure Boot sem MOK,
/// drivers antigos, pouco espaço em disco ou em `/boot` e reinício pendente).
pub fn run_health_diagnostics(report: &ScanReport) -> Vec<HealthFinding> {
    const GIB: u64 = 1024 * 1024 * 1024;
    const MIB: u64 = 1024 * 1024;

    let mut findings = Vec::new();
    let mut reported_generic_gpu = std::collections::BTreeSet::new();

    // 1. GPU usando driver genérico de fallback ou sem aceleração de vídeo.
    for dev in &report.inventory.devices {
        if dev.class != DeviceClass::Display || dev.status == DeviceStatus::Disabled {
            continue;
        }
        let name_lower = dev.name.to_ascii_lowercase();
        let drv_name = dev
            .driver
            .as_ref()
            .map(|d| d.name.to_ascii_lowercase())
            .unwrap_or_default();
        let drv_mod = dev
            .driver
            .as_ref()
            .and_then(|d| d.module.as_deref())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();

        let is_win_generic = report.system.platform == Platform::Windows
            && (name_lower.contains("microsoft basic display")
                || name_lower.contains("standard vga")
                || drv_name.contains("basicdisplay")
                || drv_name.contains("vgapnp"));
        let is_linux_generic = report.system.platform == Platform::Linux
            && dev.bus == Bus::Pci
            && (dev.status == DeviceStatus::NoDriver
                || matches!(
                    drv_mod.as_str(),
                    "simpledrm" | "vesafb" | "efifb" | "vga16fb"
                )
                || matches!(
                    drv_name.as_str(),
                    "simpledrm" | "vesafb" | "efifb" | "vga16fb"
                ));

        if is_win_generic || is_linux_generic {
            reported_generic_gpu.insert(dev.id.0.clone());
            findings.push(HealthFinding {
                id: format!("generic-gpu:{}", dev.id.0),
                severity: HealthSeverity::Critical,
                title_pt: format!("GPU com driver genérico/ausente ({})", dev.name),
                title_en: format!("GPU using generic/missing driver ({})", dev.name),
                detail_pt: "A placa de vídeo está sem aceleração oficial (desempenho reduzido e resolução limitada).".into(),
                detail_en: "Display adapter is running without its official accelerated driver (reduced performance/resolution).".into(),
                recommendation_pt: "Verifique atualizações nos canais oficiais ou use 'Encontrar driver' para baixar o driver oficial da GPU.".into(),
                recommendation_en: "Check official update channels or use 'Find driver' to download the official GPU driver.".into(),
            });
        }
    }

    // 2. Hardware crítico com erro ou sem driver.
    for dev in &report.inventory.devices {
        let critical = matches!(
            dev.class,
            DeviceClass::Display
                | DeviceClass::Network
                | DeviceClass::Wireless
                | DeviceClass::Bluetooth
                | DeviceClass::Audio
                | DeviceClass::Storage
        );
        if !critical || reported_generic_gpu.contains(&dev.id.0) {
            continue;
        }
        match dev.status {
            DeviceStatus::Error { code: 14 } => {}
            DeviceStatus::Error { code } => {
                let pt_hint = windows_error_explanation(code, true)
                    .unwrap_or("Dispositivo reportou falha no sistema operacional.");
                let en_hint = windows_error_explanation(code, false)
                    .unwrap_or("Device reported an OS error.");
                findings.push(HealthFinding {
                    id: format!("device-error:{}", dev.id.0),
                    severity: HealthSeverity::Critical,
                    title_pt: format!("{} em erro (código {code})", dev.name),
                    title_en: format!("{} reporting error (code {code})", dev.name),
                    detail_pt: pt_hint.into(),
                    detail_en: en_hint.into(),
                    recommendation_pt: "Procure uma atualização oficial ou restaure o último backup verificado.".into(),
                    recommendation_en: "Check for an official driver update or roll back to the last verified backup.".into(),
                });
            }
            DeviceStatus::NoDriver => {
                findings.push(HealthFinding {
                    id: format!("device-nodriver:{}", dev.id.0),
                    severity: HealthSeverity::Warn,
                    title_pt: format!("{} sem driver instalado", dev.name),
                    title_en: format!("{} has no driver installed", dev.name),
                    detail_pt: format!(
                        "O dispositivo ({}) não possui driver vinculado no momento.",
                        format_device_class(&dev.class)
                    ),
                    detail_en: "This critical hardware device currently has no bound driver."
                        .into(),
                    recommendation_pt: "Busque atualizações oficiais ou abra 'Encontrar driver'."
                        .into(),
                    recommendation_en: "Check official updates or open 'Find driver'.".into(),
                });
            }
            _ => {}
        }
    }

    // 3. Módulos DKMS quebrados no Linux.
    if !report.inventory.broken_dkms_modules.is_empty() {
        let joined = report.inventory.broken_dkms_modules.join(", ");
        findings.push(HealthFinding {
            id: "broken-dkms".into(),
            severity: HealthSeverity::Critical,
            title_pt: format!(
                "{} módulo(s) DKMS ausente(s) no kernel atual",
                report.inventory.broken_dkms_modules.len()
            ),
            title_en: format!(
                "{} DKMS module(s) missing for current kernel",
                report.inventory.broken_dkms_modules.len()
            ),
            detail_pt: format!("Módulos afetados: {joined}."),
            detail_en: format!("Affected modules: {joined}."),
            recommendation_pt:
                "Execute o reparo automático (`calango dkms-repair` ou botão Reparar DKMS na GUI)."
                    .into(),
            recommendation_en:
                "Run automatic repair (`calango dkms-repair` or Repair DKMS in the GUI).".into(),
        });
    }

    // 4. Linux: Secure Boot + módulo fora da árvore sem assinatura.
    if report.system.platform == Platform::Linux && report.capabilities.secure_boot == Some(true) {
        let unsigned: Vec<&str> = report
            .inventory
            .devices
            .iter()
            .filter_map(|d| d.driver.as_ref())
            .filter(|d| {
                matches!(d.origin, DriverOrigin::KernelOutOfTree { .. }) && d.signer.is_none()
            })
            .map(|d| d.name.as_str())
            .collect();
        if !unsigned.is_empty() {
            let sev = if report.capabilities.mok_enrolled == Some(false) {
                HealthSeverity::Critical
            } else {
                HealthSeverity::Warn
            };
            findings.push(HealthFinding {
                id: "secure-boot-unsigned".into(),
                severity: sev,
                title_pt: "Secure Boot ativo com módulo(s) fora da árvore sem assinatura".into(),
                title_en: "Secure Boot enabled with unsigned out-of-tree kernel module(s)".into(),
                detail_pt: format!("Módulo(s): {}.", unsigned.join(", ")),
                detail_en: format!("Module(s): {}.", unsigned.join(", ")),
                recommendation_pt: "Verifique o registro da chave MOK (`mokutil --list-enrolled`) antes de atualizar drivers DKMS/proprietários.".into(),
                recommendation_en: "Verify MOK key enrollment (`mokutil --list-enrolled`) before updating DKMS/proprietary drivers.".into(),
            });
        }
    }

    // 5. Espaço livre em disco e em `/boot`.
    if let Some(free) = report.capabilities.free_disk_bytes
        && free < 2 * GIB
    {
        let pretty = fmt_size_bytes(free);
        let severity = if free < 512 * MIB {
            HealthSeverity::Critical
        } else {
            HealthSeverity::Warn
        };
        findings.push(HealthFinding {
            id: "low-disk-space".into(),
            severity,
            title_pt: format!("Pouco espaço livre em disco ({pretty})"),
            title_en: format!("Low free disk space ({pretty})"),
            detail_pt: "Pouco espaço disponível pode impedir a criação de backups obrigatórios ou a instalação de drivers de GPU.".into(),
            detail_en: "Low free disk space can prevent mandatory backups or GPU driver installs.".into(),
            recommendation_pt: "Limpe backups antigos (`calango backups --delete-old`) ou arquivos temporários antes de atualizar.".into(),
            recommendation_en: "Clean old backups (`calango backups --delete-old`) or temporary files before updating.".into(),
        });
    }
    if report.system.platform == Platform::Linux
        && let Some(boot) = report.capabilities.boot_free_bytes
        && boot < 300 * MIB
    {
        let pretty = fmt_size_bytes(boot);
        let severity = if boot < 150 * MIB {
            HealthSeverity::Critical
        } else {
            HealthSeverity::Warn
        };
        findings.push(HealthFinding {
            id: "low-boot-space".into(),
            severity,
            title_pt: format!("Partição /boot quase cheia ({pretty} livres)"),
            title_en: format!("/boot partition running low ({pretty} free)"),
            detail_pt: "Kernels antigos acumulados podem fazer a geração do initramfs falhar na próxima atualização.".into(),
            detail_en: "Accumulated old kernels can cause initramfs generation to fail on the next update.".into(),
            recommendation_pt: "Use a limpeza segura de kernels antigos (`calango cleanup` ou aba Backups → Kernels antigos).".into(),
            recommendation_en: "Use safe old kernel cleanup (`calango cleanup` or Backups → Old kernels).".into(),
        });
    }

    // 6. Drivers críticos muito antigos (> 2 anos).
    for old in find_old_drivers(report, current_utc_date(), 2) {
        findings.push(HealthFinding {
            id: format!("old-driver:{}", old.driver_name),
            severity: HealthSeverity::Warn,
            title_pt: format!(
                "Driver antigo ({} anos): {}",
                old.age_years, old.device_name
            ),
            title_en: format!(
                "Outdated driver ({} years old): {}",
                old.age_years, old.device_name
            ),
            detail_pt: format!("Driver `{}` datado de {}.", old.driver_name, old.date),
            detail_en: format!("Driver `{}` dated {}.", old.driver_name, old.date),
            recommendation_pt: "Verifique atualizações oficiais ou consulte 'Encontrar driver'."
                .into(),
            recommendation_en: "Check official updates or open 'Find driver'.".into(),
        });
    }

    // 7. Reinício pendente.
    if report.capabilities.reboot_required == Some(true) {
        findings.push(HealthFinding {
            id: "pending-reboot".into(),
            severity: HealthSeverity::Info,
            title_pt: "Reinício pendente no sistema operacional".into(),
            title_en: "Operating system reboot pending".into(),
            detail_pt: "Atualizações anteriores de kernel ou driver aguardam reinicialização para entrar em vigor.".into(),
            detail_en: "Previous kernel or driver updates are waiting for a restart to take effect.".into(),
            recommendation_pt: "Reinicie o computador antes de aplicar grandes mudanças de driver ou firmware.".into(),
            recommendation_en: "Restart the computer before applying major driver or firmware changes.".into(),
        });
    }

    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.id.cmp(&b.id)));
    findings
}

fn format_device_class(class: &DeviceClass) -> &str {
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
        DeviceClass::Other(other) => other.as_str(),
    }
}

fn format_source_kind(kind: SourceKind) -> &'static str {
    match kind {
        SourceKind::WindowsUpdate => "Windows Update",
        SourceKind::LocalInfRepository => "Pasta local (.inf)",
        SourceKind::Fwupd => "fwupd / LVFS",
        SourceKind::DistroPackages => "Repositório da distro",
        SourceKind::UbuntuDrivers => "Ubuntu Drivers",
        SourceKind::SystemPackages => "Pacotes do sistema",
        SourceKind::Snap => "Snap",
        SourceKind::Flatpak => "Flatpak",
        SourceKind::Winget => "winget",
        SourceKind::Chocolatey => "Chocolatey",
        SourceKind::Scoop => "Scoop",
        SourceKind::Brew => "Homebrew",
        SourceKind::VendorTools => "Fabricante (GPU)",
    }
}

fn format_risk_level(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Low => "Baixo",
        RiskLevel::Medium => "Médio",
        RiskLevel::High => "Alto",
    }
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Gera relatório HTML autocontido (sem dependências externas, pronto para navegador ou PDF).
pub fn render_html_report(report: &ScanReport, search: Option<&UpdateSearch>) -> String {
    let old_drivers = find_old_drivers(report, current_utc_date(), 2);
    let mut out = String::with_capacity(8192);
    let _ = writeln!(
        out,
        "<!DOCTYPE html>\n<html lang=\"pt-BR\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
         <title>DriverCalango — Relatório do Sistema</title>\n\
         <style>\n\
         :root{{--bg:#0d0818;--card:#1a1030;--border:#3c2662;--text:#f5f0ff;--muted:#b4a5d4;--pink:#ff3b9a;--cyan:#2ef2e6;--gold:#ffc25c;--mint:#35f0a8;--red:#ff4d6d;}}\n\
         @media print{{:root{{--bg:#fff;--card:#fff;--border:#ddd;--text:#111;--muted:#555;--pink:#b81d6c;--cyan:#007a8a;--gold:#9e6200;--mint:#107a52;--red:#b81d38;}}}}\n\
         *{{box-sizing:border-box}}body{{margin:0;padding:28px;font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--text)}}\n\
         .wrap{{max-width:1120px;margin:0 auto}}.hero{{border:1px solid var(--border);border-radius:14px;padding:22px 26px;background:linear-gradient(120deg,#1a0c36,#42124c 60%,#7a2252);color:#fff;margin-bottom:18px}}\n\
         .hero h1{{margin:0 0 6px;font-size:22px}}.hero p{{margin:0;opacity:.88;font-size:13px}}\n\
         .grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:18px}}\n\
         .kpi{{background:var(--card);border:1px solid var(--border);border-top:3px solid var(--cyan);border-radius:12px;padding:14px 16px}}\n\
         .kpi .lbl{{font-size:11px;text-transform:uppercase;color:var(--muted);letter-spacing:.04em}}.kpi .val{{font-size:26px;font-weight:700;margin:4px 0;color:var(--cyan)}}\n\
         .card{{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:16px 18px;margin-bottom:16px}}\n\
         .card h2{{margin:0 0 12px;font-size:16px;border-left:4px solid var(--pink);padding-left:10px}}\n\
         table{{width:100%;border-collapse:collapse;font-size:13px}}th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border)}}\n\
         th{{color:var(--cyan);font-weight:600}}code{{font-family:ui-monospace,Consolas,monospace;font-size:12px}}\n\
         .pill{{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;border:1px solid currentColor}}\n\
         .ok{{color:var(--mint)}}.warn{{color:var(--gold)}}.err{{color:var(--red)}}.muted{{color:var(--muted)}}\n\
         </style>\n</head>\n<body><div class=\"wrap\">"
    );

    let os_line = format!(
        "{} {} · {}",
        escape_html(&report.system.os_name),
        escape_html(&report.system.os_version),
        escape_html(&report.system.arch)
    );
    let _ = writeln!(
        out,
        "<div class=\"hero\"><h1>DriverCalango — Relatório de Diagnóstico</h1>\
         <p>{os_line}{} · gerado em {}</p></div>",
        report
            .system
            .kernel
            .as_deref()
            .map(|k| format!(" · kernel {}", escape_html(k)))
            .unwrap_or_default(),
        report.finished_at.strftime("%Y-%m-%d %H:%M:%S UTC"),
    );

    let errors = report
        .inventory
        .devices
        .iter()
        .filter(|d| matches!(d.status, DeviceStatus::Error { .. }))
        .count();
    let no_driver = report
        .inventory
        .devices
        .iter()
        .filter(|d| d.status == DeviceStatus::NoDriver)
        .count();
    let updates_label = search.map_or_else(|| "—".to_owned(), |s| s.candidates.len().to_string());

    let _ = writeln!(
        out,
        "<div class=\"grid\">\
         <div class=\"kpi\"><div class=\"lbl\">Dispositivos</div><div class=\"val\">{}</div></div>\
         <div class=\"kpi\"><div class=\"lbl\">Firmware</div><div class=\"val\">{}</div></div>\
         <div class=\"kpi\"><div class=\"lbl\">Com erro / sem driver</div><div class=\"val\" style=\"color:var(--gold)\">{} / {}</div></div>\
         <div class=\"kpi\"><div class=\"lbl\">Atualizações pendentes</div><div class=\"val\" style=\"color:var(--pink)\">{}</div></div>\
         </div>",
        report.inventory.devices.len(),
        report.inventory.firmware.len(),
        errors,
        no_driver,
        updates_label,
    );

    // Diagnóstico inteligente
    let mut diag_items: Vec<String> = Vec::new();
    if report.capabilities.reboot_required == Some(true) {
        diag_items.push(
            "<li class=\"warn\"><strong>Reinício pendente:</strong> o sistema operacional sinaliza que há atualizações aguardando reinicialização.</li>".into(),
        );
    }
    if report.capabilities.secure_boot == Some(true) {
        diag_items.push(
            "<li><strong>UEFI Secure Boot ativo:</strong> módulos DKMS/proprietários precisam de assinatura MOK no Linux.</li>".into(),
        );
    }
    if report.capabilities.power.is_some_and(|p| !p.on_ac) {
        diag_items.push(
            "<li class=\"warn\"><strong>Fora da tomada (bateria):</strong> conecte o carregador antes de atualizar firmware UEFI/BIOS.</li>".into(),
        );
    }
    for old in &old_drivers {
        diag_items.push(format!(
            "<li class=\"warn\"><strong>Driver antigo ({} anos):</strong> {} (<code>{}</code>, data {})</li>",
            old.age_years,
            escape_html(&old.device_name),
            escape_html(&old.driver_name),
            old.date,
        ));
    }
    if !diag_items.is_empty() {
        let _ = writeln!(
            out,
            "<div class=\"card\"><h2>Diagnóstico inteligente</h2><ul>"
        );
        for item in diag_items {
            let _ = writeln!(out, "{item}");
        }
        let _ = writeln!(out, "</ul></div>");
    }

    // Dispositivos
    let _ = writeln!(
        out,
        "<div class=\"card\"><h2>Dispositivos ({})</h2><table><thead><tr>\
         <th>Classe</th><th>Dispositivo</th><th>Driver</th><th>Versão</th><th>Data</th><th>Status</th>\
         </tr></thead><tbody>",
        report.inventory.devices.len()
    );
    for dev in &report.inventory.devices {
        let drv = dev.driver.as_ref();
        let status_html = match dev.status {
            DeviceStatus::Ok => "<span class=\"pill ok\">OK</span>".to_owned(),
            DeviceStatus::NoDriver => "<span class=\"pill warn\">SEM DRIVER</span>".to_owned(),
            DeviceStatus::Disabled => "<span class=\"pill muted\">desativado</span>".to_owned(),
            DeviceStatus::Error { code } => {
                let hint = windows_error_explanation(code, true)
                    .map(|e| format!(" — {}", escape_html(e)))
                    .unwrap_or_default();
                format!(
                    "<span class=\"pill err\">ERRO {code}</span><span class=\"muted\">{hint}</span>"
                )
            }
            DeviceStatus::Unknown => "<span class=\"pill muted\">?</span>".to_owned(),
        };
        let _ = writeln!(
            out,
            "<tr><td>{}</td><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td>{status_html}</td></tr>",
            escape_html(format_device_class(&dev.class)),
            escape_html(&dev.name),
            escape_html(drv.map_or("-", |d| d.name.as_str())),
            escape_html(drv.and_then(|d| d.version.as_deref()).unwrap_or("-")),
            drv.and_then(|d| d.date)
                .map(|d| d.to_string())
                .unwrap_or_else(|| "-".into()),
        );
    }
    let _ = writeln!(out, "</tbody></table></div>");

    // Atualizações
    if let Some(search) = search {
        let _ = writeln!(
            out,
            "<div class=\"card\"><h2>Atualizações encontradas ({})</h2>",
            search.candidates.len()
        );
        if search.candidates.is_empty() {
            let _ = writeln!(out, "<p class=\"ok\">✓ Tudo em dia.</p>");
        } else {
            let _ = writeln!(
                out,
                "<table><thead><tr><th>Atualização</th><th>Fonte</th><th>Versão</th><th>Risco</th></tr></thead><tbody>"
            );
            for c in &search.candidates {
                let _ = writeln!(
                    out,
                    "<tr><td>{}</td><td>{}</td><td><code>{} → {}</code></td><td>{}</td></tr>",
                    escape_html(&c.title),
                    escape_html(format_source_kind(c.locator.kind())),
                    escape_html(c.current_version.as_deref().unwrap_or("?")),
                    escape_html(c.available_version.as_deref().unwrap_or("?")),
                    escape_html(format_risk_level(c.risk)),
                );
            }
            let _ = writeln!(out, "</tbody></table>");
        }
        let _ = writeln!(out, "</div>");
    }

    let _ = writeln!(out, "</div></body></html>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        Bus, Capabilities, Device, DeviceId, DriverInfo, DriverOrigin, HostFingerprint, Inventory,
        Platform, SCHEMA_VERSION, SystemInfo,
    };

    #[test]
    fn explains_common_windows_error_codes() {
        assert!(windows_error_explanation(43, true).unwrap().contains("GPU"));
        assert!(
            windows_error_explanation(28, false)
                .unwrap()
                .contains("not installed")
        );
        assert!(
            windows_error_explanation(52, true)
                .unwrap()
                .contains("WHQL")
        );
        assert!(windows_error_explanation(9999, true).is_none());
    }

    #[test]
    fn finds_old_drivers_on_critical_classes_only() {
        let report = ScanReport {
            schema_version: SCHEMA_VERSION,
            id: uuid::Uuid::nil(),
            started_at: Timestamp::UNIX_EPOCH,
            finished_at: Timestamp::UNIX_EPOCH,
            system: SystemInfo {
                platform: Platform::Windows,
                os_name: "Windows 11".into(),
                os_version: "10.0".into(),
                kernel: None,
                arch: "x86_64".into(),
                distro: None,
                elevated: false,
                host: HostFingerprint::from_raw("m", "b"),
            },
            capabilities: Capabilities {
                reboot_required: Some(true),
                ..Capabilities::default()
            },
            inventory: Inventory {
                devices: vec![
                    Device {
                        id: DeviceId("PCI\\GPU".into()),
                        name: "RTX <Test>".into(),
                        class: DeviceClass::Display,
                        bus: Bus::Pci,
                        vendor: None,
                        product: None,
                        hardware_ids: vec![],
                        compatible_ids: vec![],
                        status: DeviceStatus::Ok,
                        driver: Some(DriverInfo {
                            name: "nvlddmkm".into(),
                            module: None,
                            provider: Some("NVIDIA".into()),
                            version: Some("30.0.15".into()),
                            date: Some(Date::constant(2022, 5, 10)),
                            inf_name: None,
                            signer: None,
                            origin: DriverOrigin::WindowsOem,
                            package: None,
                        }),
                    },
                    Device {
                        id: DeviceId("ACPI\\SYS".into()),
                        name: "System Timer".into(),
                        class: DeviceClass::System,
                        bus: Bus::Acpi,
                        vendor: None,
                        product: None,
                        hardware_ids: vec![],
                        compatible_ids: vec![],
                        status: DeviceStatus::Ok,
                        driver: Some(DriverInfo {
                            name: "sys".into(),
                            module: None,
                            provider: None,
                            version: None,
                            date: Some(Date::constant(2006, 6, 21)),
                            inf_name: None,
                            signer: None,
                            origin: DriverOrigin::WindowsInbox,
                            package: None,
                        }),
                    },
                ],
                ..Inventory::default()
            },
            warnings: vec![],
        };
        let old = find_old_drivers(&report, Date::constant(2026, 11, 28), 2);
        assert_eq!(old.len(), 1);
        assert_eq!(old[0].device_name, "RTX <Test>");
        assert_eq!(old[0].age_years, 4);

        let html = render_html_report(&report, None);
        assert!(html.contains("RTX &lt;Test&gt;"), "HTML deve escapar < >");
        assert!(html.contains("Reinício pendente"));
        assert!(html.contains(">—<"), "sem busca deve exibir travessão");
    }

    #[test]
    fn skips_windows_inbox_2006_and_escapes_custom_class_xss() {
        let mut before = ScanReport {
            schema_version: SCHEMA_VERSION,
            id: uuid::Uuid::nil(),
            started_at: Timestamp::UNIX_EPOCH,
            finished_at: Timestamp::UNIX_EPOCH,
            system: SystemInfo {
                platform: Platform::Windows,
                os_name: "Windows 11".into(),
                os_version: "10.0".into(),
                kernel: None,
                arch: "x86_64".into(),
                distro: None,
                elevated: false,
                host: HostFingerprint::from_raw("m", "b"),
            },
            capabilities: Capabilities::default(),
            inventory: Inventory {
                devices: vec![
                    Device {
                        id: DeviceId("PCI\\STORAGE".into()),
                        name: "Standard NVMe".into(),
                        class: DeviceClass::Storage,
                        bus: Bus::Pci,
                        vendor: None,
                        product: None,
                        hardware_ids: vec![],
                        compatible_ids: vec![],
                        status: DeviceStatus::Ok,
                        driver: Some(DriverInfo {
                            name: "stornvme".into(),
                            module: None,
                            provider: Some("Microsoft".into()),
                            version: Some("10.0.26100.1".into()),
                            date: Some(Date::constant(2006, 6, 21)),
                            inf_name: None,
                            signer: None,
                            origin: DriverOrigin::WindowsInbox,
                            package: None,
                        }),
                    },
                    Device {
                        id: DeviceId("PCI\\XSS".into()),
                        name: "Custom".into(),
                        class: DeviceClass::Other("<script>alert(1)</script>".into()),
                        bus: Bus::Pci,
                        vendor: None,
                        product: None,
                        hardware_ids: vec![],
                        compatible_ids: vec![],
                        status: DeviceStatus::Ok,
                        driver: None,
                    },
                ],
                ..Inventory::default()
            },
            warnings: vec![],
        };
        assert!(
            find_old_drivers(&before, Date::constant(2026, 11, 28), 2).is_empty(),
            "driver WindowsInbox 2006-06-21 não deve gerar falso positivo"
        );
        let html = render_html_report(&before, None);
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));

        let mut after = before.clone();
        // Código 14 (`CM_PROB_NEED_RESTART`) não é regressão — apenas aguarda reinício.
        after.inventory.devices[0].status = DeviceStatus::Error { code: 14 };
        let diff_reboot = crate::diff::diff_scans(&before, &after);
        assert!(detect_regressions(&diff_reboot, &after).is_empty());

        after.inventory.devices[0].status = DeviceStatus::Error { code: 43 };
        let diff = crate::diff::diff_scans(&before, &after);
        let regs = detect_regressions(&diff, &after);
        assert_eq!(regs.len(), 1);
        assert_eq!(regs[0].kind, RegressionKind::DeviceError { code: 43 });

        before.inventory.devices[0].status = DeviceStatus::Ok;
        after.inventory.devices.remove(0);
        let diff_removed = crate::diff::diff_scans(&before, &after);
        let regs_removed = detect_regressions(&diff_removed, &after);
        assert_eq!(regs_removed.len(), 1);
        assert_eq!(regs_removed[0].kind, RegressionKind::DeviceRemoved);

        // Periférico USB desconectado (ex.: headset USB) não deve gerar falso alerta.
        let mut with_usb = before.clone();
        with_usb.inventory.devices.push(Device {
            id: DeviceId("USB\\VID_046D&PID_0A8F\\1".into()),
            name: "USB Audio Headset".into(),
            class: DeviceClass::Audio,
            bus: Bus::Usb,
            vendor: None,
            product: None,
            hardware_ids: vec![],
            compatible_ids: vec![],
            status: DeviceStatus::Ok,
            driver: None,
        });
        let diff_usb = crate::diff::diff_scans(&with_usb, &before);
        assert!(detect_regressions(&diff_usb, &before).is_empty());
    }

    #[test]
    fn proactive_health_diagnostics_detects_generic_gpu_dkms_and_low_boot() {
        let report = ScanReport {
            schema_version: SCHEMA_VERSION,
            id: uuid::Uuid::nil(),
            started_at: Timestamp::UNIX_EPOCH,
            finished_at: Timestamp::UNIX_EPOCH,
            system: SystemInfo {
                platform: Platform::Linux,
                os_name: "Ubuntu".into(),
                os_version: "24.04".into(),
                kernel: Some("6.8.0-45-generic".into()),
                arch: "x86_64".into(),
                distro: None,
                elevated: false,
                host: HostFingerprint::from_raw("m", "b"),
            },
            capabilities: Capabilities {
                boot_free_bytes: Some(80 * 1024 * 1024),
                reboot_required: Some(true),
                ..Capabilities::default()
            },
            inventory: Inventory {
                devices: vec![Device {
                    id: DeviceId("pci:0000:01:00.0".into()),
                    name: "NVIDIA RTX".into(),
                    class: DeviceClass::Display,
                    bus: Bus::Pci,
                    vendor: None,
                    product: None,
                    hardware_ids: vec![],
                    compatible_ids: vec![],
                    status: DeviceStatus::NoDriver,
                    driver: None,
                }],
                broken_dkms_modules: vec!["nvidia/560.35".into()],
                ..Inventory::default()
            },
            warnings: vec![],
        };
        let findings = run_health_diagnostics(&report);
        assert!(
            findings
                .iter()
                .any(|f| f.id.starts_with("generic-gpu:") && f.severity == HealthSeverity::Critical)
        );
        assert!(
            findings
                .iter()
                .any(|f| f.id == "broken-dkms" && f.severity == HealthSeverity::Critical)
        );
        assert!(
            findings
                .iter()
                .any(|f| f.id == "low-boot-space" && f.severity == HealthSeverity::Critical)
        );
        assert!(
            findings
                .iter()
                .any(|f| f.id == "pending-reboot" && f.severity == HealthSeverity::Info)
        );
    }
}
