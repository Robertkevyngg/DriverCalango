//! Checklist de pré-voo antes de aplicar alterações elevadas.
//!
//! Função pura sobre [`ScanReport`] + [`UpdatePlan`]: não executa nenhum comando e alimenta
//! tanto o `--dry-run`/preview da CLI quanto o modal de revisão da GUI.

use serde::{Deserialize, Serialize};

use crate::engine::UpdatePlan;
use crate::model::{Platform, ScanReport};
use crate::plan::{LinuxAction, PrivilegedAction, WindowsAction};

const GIB: u64 = 1024 * 1024 * 1024;
const MIB: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PreflightSeverity {
    Ok,
    Warn,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightCheck {
    pub id: String,
    pub severity: PreflightSeverity,
    pub title_pt: String,
    pub title_en: String,
    pub detail_pt: String,
    pub detail_en: String,
}

fn fmt_bytes(bytes: u64) -> String {
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else {
        format!("{} MiB", bytes / MIB)
    }
}

fn plan_touches_firmware(plan: &UpdatePlan) -> bool {
    let Some(elevated) = &plan.elevated else {
        return false;
    };
    elevated.actions.iter().any(|a| {
        matches!(
            a.action,
            PrivilegedAction::Linux(
                LinuxAction::FwupdUpdate { .. } | LinuxAction::FwupdDowngrade { .. }
            )
        )
    })
}

fn plan_touches_kernel_or_dkms(plan: &UpdatePlan) -> bool {
    let Some(elevated) = &plan.elevated else {
        return false;
    };
    let is_kernel_or_dkms = |name: &str| {
        let lower = name.to_ascii_lowercase();
        lower.starts_with("linux-image")
            || lower.starts_with("linux-headers")
            || lower.starts_with("kernel")
            || lower.contains("dkms")
            || lower.contains("nvidia")
            || lower.contains("broadcom")
            || lower.contains("virtualbox")
    };
    elevated.actions.iter().any(|a| match &a.action {
        PrivilegedAction::Linux(
            LinuxAction::DkmsAutoinstall { .. }
            | LinuxAction::UbuntuDriversInstall { .. }
            | LinuxAction::RemoveOldKernels { .. },
        ) => true,
        PrivilegedAction::Linux(
            LinuxAction::UpgradePackages { packages, .. }
            | LinuxAction::InstallPackages { packages, .. }
            | LinuxAction::RestorePackages { packages, .. },
        ) => packages.iter().any(|p| is_kernel_or_dkms(p.name.as_str())),
        _ => false,
    })
}

fn plan_touches_dkms_only(plan: &UpdatePlan) -> bool {
    let Some(elevated) = &plan.elevated else {
        return false;
    };
    let is_dkms = |name: &str| {
        let lower = name.to_ascii_lowercase();
        lower.contains("dkms")
            || lower.contains("nvidia")
            || lower.contains("broadcom")
            || lower.contains("rtl88")
            || lower.contains("virtualbox")
    };
    elevated.actions.iter().any(|a| match &a.action {
        PrivilegedAction::Linux(
            LinuxAction::DkmsAutoinstall { .. } | LinuxAction::UbuntuDriversInstall { .. },
        ) => true,
        PrivilegedAction::Linux(
            LinuxAction::UpgradePackages { packages, .. }
            | LinuxAction::InstallPackages { packages, .. }
            | LinuxAction::RestorePackages { packages, .. },
        ) => packages.iter().any(|p| is_dkms(p.name.as_str())),
        _ => false,
    })
}

fn plan_touches_windows_firmware(report: &ScanReport, plan: &UpdatePlan) -> bool {
    let Some(elevated) = &plan.elevated else {
        return false;
    };
    elevated.actions.iter().any(|a| match &a.action {
        PrivilegedAction::Windows(
            WindowsAction::InstallWindowsUpdate { .. }
            | WindowsAction::InstallDriverPackage { .. }
            | WindowsAction::RestoreDriver { .. },
        ) => report
            .inventory
            .devices
            .iter()
            .any(|d| d.class == crate::model::DeviceClass::Firmware),
        _ => false,
    })
}

/// Avalia o checklist de pré-voo de segurança para um plano antes de aplicá-lo.
pub fn evaluate_preflight(report: &ScanReport, plan: &UpdatePlan) -> Vec<PreflightCheck> {
    let mut checks = Vec::new();
    let caps = &report.capabilities;
    let has_elevated = plan.elevated.is_some();
    let touches_fw = plan_touches_firmware(plan)
        || (report.system.platform == Platform::Windows
            && plan_touches_windows_firmware(report, plan));
    let touches_kernel = plan_touches_kernel_or_dkms(plan);
    let touches_dkms = plan_touches_dkms_only(plan);

    // 1. Espaço livre em disco (crítico para backup + instalação sem corromper por ENOSPC).
    if let Some(free) = caps.free_disk_bytes {
        let pretty = fmt_bytes(free);
        let (severity, detail_pt, detail_en) = if free < 512 * MIB {
            (
                PreflightSeverity::Critical,
                format!(
                    "Apenas {pretty} livres no volume do sistema/backups — libere espaço antes de aplicar para evitar falha no backup."
                ),
                format!(
                    "Only {pretty} free on the system/backup volume — free up disk space before applying to prevent backup failure."
                ),
            )
        } else if free < 2 * GIB {
            (
                PreflightSeverity::Warn,
                format!(
                    "{pretty} livres no volume do sistema/backups (recomendado ≥ 2.0 GiB para drivers de GPU e backups)."
                ),
                format!(
                    "{pretty} free on the system/backup volume (≥ 2.0 GiB recommended for GPU drivers and backups)."
                ),
            )
        } else {
            (
                PreflightSeverity::Ok,
                format!("{pretty} livres no volume do sistema/backups."),
                format!("{pretty} free on the system/backup volume."),
            )
        };
        checks.push(PreflightCheck {
            id: "disk-space".into(),
            severity,
            title_pt: "Espaço em disco".into(),
            title_en: "Disk space".into(),
            detail_pt,
            detail_en,
        });
    }

    // 2. Linux: espaço livre em `/boot` (initramfs + kernels).
    if report.system.platform == Platform::Linux
        && let Some(boot_free) = caps.boot_free_bytes
    {
        let pretty = fmt_bytes(boot_free);
        if boot_free < 150 * MIB {
            checks.push(PreflightCheck {
                id: "boot-space".into(),
                severity: if touches_kernel {
                    PreflightSeverity::Critical
                } else {
                    PreflightSeverity::Warn
                },
                title_pt: "Espaço em /boot".into(),
                title_en: "/boot free space".into(),
                detail_pt: format!(
                    "Apenas {pretty} livres em /boot — atualizações de kernel/initramfs podem falhar; considere limpar kernels antigos."
                ),
                detail_en: format!(
                    "Only {pretty} free in /boot — kernel/initramfs updates may fail; consider cleaning up old kernels."
                ),
            });
        } else if boot_free < 300 * MIB && touches_kernel {
            checks.push(PreflightCheck {
                id: "boot-space".into(),
                severity: PreflightSeverity::Warn,
                title_pt: "Espaço em /boot".into(),
                title_en: "/boot free space".into(),
                detail_pt: format!(
                    "{pretty} livres em /boot (apertado para novos initramfs/kernels)."
                ),
                detail_en: format!("{pretty} free in /boot (tight for new initramfs/kernels)."),
            });
        } else if touches_kernel {
            checks.push(PreflightCheck {
                id: "boot-space".into(),
                severity: PreflightSeverity::Ok,
                title_pt: "Espaço em /boot".into(),
                title_en: "/boot free space".into(),
                detail_pt: format!("{pretty} livres em /boot."),
                detail_en: format!("{pretty} free in /boot."),
            });
        }
    }

    // 3. Energia (tomada AC vs bateria).
    if let Some(power) = caps.power
        && has_elevated
    {
        let pct = power
            .battery_percent
            .map(|p| format!(" ({p}%)"))
            .unwrap_or_default();
        if !power.on_ac {
            checks.push(PreflightCheck {
                id: "power".into(),
                severity: if touches_fw {
                    PreflightSeverity::Critical
                } else {
                    PreflightSeverity::Warn
                },
                title_pt: "Energia (bateria)".into(),
                title_en: "Power (on battery)".into(),
                detail_pt: format!(
                    "Computador na bateria{pct}; conecte o carregador antes de aplicar drivers ou firmware."
                ),
                detail_en: format!(
                    "Running on battery{pct}; plug in AC power before applying drivers or firmware."
                ),
            });
        } else {
            checks.push(PreflightCheck {
                id: "power".into(),
                severity: PreflightSeverity::Ok,
                title_pt: "Energia".into(),
                title_en: "Power".into(),
                detail_pt: format!("Conectado à tomada (AC){pct}."),
                detail_en: format!("Connected to AC power{pct}."),
            });
        }
    }

    // 4. Windows: BitLocker ativo + firmware UEFI/TPM.
    if report.system.platform == Platform::Windows
        && caps.bitlocker_protected == Some(true)
        && has_elevated
    {
        checks.push(PreflightCheck {
            id: "bitlocker".into(),
            severity: if touches_fw {
                PreflightSeverity::Critical
            } else {
                PreflightSeverity::Warn
            },
            title_pt: "BitLocker ativo".into(),
            title_en: "BitLocker enabled".into(),
            detail_pt: "Confirme que sua chave de recuperação do BitLocker está salva (conta Microsoft ou local seguro) antes de atualizar firmware UEFI/BIOS ou TPM.".into(),
            detail_en: "Make sure your BitLocker recovery key is backed up (Microsoft account or safe offline copy) before flashing UEFI/BIOS or TPM firmware.".into(),
        });
    }

    // 5. Linux: Secure Boot + DKMS + MOK.
    if report.system.platform == Platform::Linux && caps.secure_boot == Some(true) && touches_dkms {
        let (severity, detail_pt, detail_en) = match caps.mok_enrolled {
            Some(true) => (
                PreflightSeverity::Warn,
                "Secure Boot ativo (chave MOK já detectada no sistema). Se o DKMS gerar uma chave nova, autorize-a na tela azul do MOK Manager após reiniciar.".into(),
                "Secure Boot is on (an MOK key is already enrolled). If DKMS generates a new key, enroll it in the blue MOK Manager screen after reboot.".into(),
            ),
            Some(false) => (
                PreflightSeverity::Critical,
                "Secure Boot ativo e nenhuma chave MOK cadastrada foi detectada: após reiniciar, conclua o registro na tela azul do MOK Manager (Enroll MOK) ou o módulo não carregará.".into(),
                "Secure Boot is on and no enrolled MOK key was detected: after reboot, complete enrollment in the blue MOK Manager screen (Enroll MOK) or the module will fail to load.".into(),
            ),
            None => (
                PreflightSeverity::Warn,
                "Secure Boot ativo: módulos DKMS exigem assinatura MOK; acompanhe a tela azul do MOK Manager ao reiniciar.".into(),
                "Secure Boot is on: DKMS modules require MOK signing; follow the blue MOK Manager screen on reboot.".into(),
            ),
        };
        checks.push(PreflightCheck {
            id: "secure-boot-mok".into(),
            severity,
            title_pt: "Secure Boot & MOK (DKMS)".into(),
            title_en: "Secure Boot & MOK (DKMS)".into(),
            detail_pt,
            detail_en,
        });
    }

    // 6. Reinício pendente prévio.
    if caps.reboot_required == Some(true) && has_elevated {
        checks.push(PreflightCheck {
            id: "pending-reboot".into(),
            severity: PreflightSeverity::Warn,
            title_pt: "Reinício pendente".into(),
            title_en: "Reboot pending".into(),
            detail_pt: "Há um reinício pendente de atualizações anteriores; reiniciar antes reduz conflitos de driver/kernel.".into(),
            detail_en: "A reboot is already pending from previous updates; restarting first reduces driver/kernel conflicts.".into(),
        });
    }

    checks
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        Capabilities, HostFingerprint, Inventory, PowerStatus, SCHEMA_VERSION, SystemInfo,
    };
    use crate::plan::{ExecutionPlan, OnFailure, PlanId, PlannedAction};
    use crate::validate::{FirmwareVersion, FwupdDeviceId, KernelRelease};
    use jiff::Timestamp;
    use std::str::FromStr;

    fn sample_report(platform: Platform) -> ScanReport {
        let now = Timestamp::now();
        ScanReport {
            schema_version: SCHEMA_VERSION,
            id: uuid::Uuid::nil(),
            started_at: now,
            finished_at: now,
            system: SystemInfo {
                platform,
                os_name: "Test".into(),
                os_version: "1".into(),
                kernel: Some("6.8.0-45-generic".into()),
                arch: "x86_64".into(),
                distro: None,
                elevated: false,
                host: HostFingerprint::from_raw("m", "b"),
            },
            capabilities: Capabilities::default(),
            inventory: Inventory::default(),
            warnings: Vec::new(),
        }
    }

    fn plan_with(platform: Platform, action: PrivilegedAction) -> UpdatePlan {
        let now = Timestamp::now();
        UpdatePlan {
            elevated: Some(ExecutionPlan {
                schema_version: SCHEMA_VERSION,
                id: PlanId(uuid::Uuid::nil()),
                created_at: now,
                expires_at: now.checked_add(ExecutionPlan::DEFAULT_TTL).unwrap(),
                platform,
                host: HostFingerprint::from_raw("m", "b"),
                actions: vec![PlannedAction {
                    id: 0,
                    target: None,
                    action,
                    on_failure: OnFailure::AbortPlan,
                }],
            }),
            user: None,
        }
    }

    #[test]
    fn flags_low_disk_low_boot_battery_and_missing_mok() {
        let mut report = sample_report(Platform::Linux);
        report.capabilities.free_disk_bytes = Some(200 * MIB);
        report.capabilities.boot_free_bytes = Some(90 * MIB);
        report.capabilities.power = Some(PowerStatus {
            on_ac: false,
            battery_percent: Some(40),
        });
        report.capabilities.secure_boot = Some(true);
        report.capabilities.mok_enrolled = Some(false);
        report.capabilities.reboot_required = Some(true);

        let plan = plan_with(
            Platform::Linux,
            PrivilegedAction::Linux(LinuxAction::DkmsAutoinstall {
                kernel: KernelRelease::from_str("6.8.0-45-generic").unwrap(),
            }),
        );
        let checks = evaluate_preflight(&report, &plan);
        assert!(
            checks
                .iter()
                .any(|c| c.id == "disk-space" && c.severity == PreflightSeverity::Critical)
        );
        assert!(
            checks
                .iter()
                .any(|c| c.id == "boot-space" && c.severity == PreflightSeverity::Critical)
        );
        assert!(
            checks
                .iter()
                .any(|c| c.id == "secure-boot-mok" && c.severity == PreflightSeverity::Critical)
        );
        assert!(checks.iter().any(|c| c.id == "pending-reboot"));
    }

    #[test]
    fn flags_bitlocker_and_firmware_on_windows_and_linux() {
        let mut report = sample_report(Platform::Linux);
        report.capabilities.power = Some(PowerStatus {
            on_ac: false,
            battery_percent: Some(50),
        });
        let fw_plan = plan_with(
            Platform::Linux,
            PrivilegedAction::Linux(LinuxAction::FwupdUpdate {
                device_id: FwupdDeviceId::from_str("0123456789abcdef0123456789abcdef01234567")
                    .unwrap(),
                version: FirmwareVersion::from_str("1.2.3").unwrap(),
                legacy_fwupd: false,
            }),
        );
        let checks = evaluate_preflight(&report, &fw_plan);
        assert!(
            checks
                .iter()
                .any(|c| c.id == "power" && c.severity == PreflightSeverity::Critical)
        );

        let mut win_report = sample_report(Platform::Windows);
        win_report.capabilities.bitlocker_protected = Some(true);
        win_report.capabilities.free_disk_bytes = Some(10 * GIB);
        let win_plan = plan_with(
            Platform::Windows,
            PrivilegedAction::Windows(WindowsAction::CreateRestorePoint {
                label: crate::validate::RestorePointLabel::from_str("DriverCalango").unwrap(),
            }),
        );
        let win_checks = evaluate_preflight(&win_report, &win_plan);
        assert!(win_checks.iter().any(|c| c.id == "bitlocker"));
        assert!(
            win_checks
                .iter()
                .any(|c| c.id == "disk-space" && c.severity == PreflightSeverity::Ok)
        );
    }
}
