//! `ubuntu-drivers devices`: drivers proprietários recomendados (NVIDIA, Broadcom…).

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use super::system::is_ubuntu_like;
use crate::error::Result;
use crate::exec::{CommandRunner, CommandSpec, ExecError, Tool};
use crate::model::{
    DeviceId, PackageManagerKind, RebootRequirement, RiskLevel, ScanReport, SourceKind,
    SourceLocator, UpdateCandidate, UpdateKind, UpdateTarget,
};
use crate::plan::{LinuxAction, PackageSpec, PrivilegedAction};
use crate::platform::{
    Availability, PlannedInstall, SourceOutcome, TrustModel, UpdateSource, warning,
};
use crate::progress::OpContext;
use crate::validate::{PackageName, UbuntuDriverName};

pub(super) const KEY: &str = "linux.ubuntu-drivers";

fn spec() -> CommandSpec {
    CommandSpec::read_only(
        KEY,
        Tool::UbuntuDrivers,
        "Listar drivers recomendados (ubuntu-drivers devices)",
    )
    .arg("devices")
    .c_locale()
    .timeout(Duration::from_secs(120))
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct UbuntuDevice {
    pub sysfs_path: String,
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub drivers: Vec<UbuntuDriver>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct UbuntuDriver {
    pub package: String,
    /// `distro`, `non-free`, `recommended`, `builtin`…
    pub flags: Vec<String>,
}

impl UbuntuDriver {
    fn has(&self, flag: &str) -> bool {
        self.flags.iter().any(|f| f == flag)
    }
}

/// Blocos `== /sys/devices/… ==` seguidos de `chave : valor`; drivers em
/// `driver   : nvidia-driver-550 - distro non-free recommended`.
pub(super) fn parse(text: &str) -> Vec<UbuntuDevice> {
    let mut devices = Vec::new();
    let mut current: Option<UbuntuDevice> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(path) = line.strip_prefix("== ").and_then(|l| l.strip_suffix(" ==")) {
            devices.extend(current.take());
            current = Some(UbuntuDevice {
                sysfs_path: path.to_owned(),
                ..UbuntuDevice::default()
            });
            continue;
        }
        let (Some(device), Some((key, value))) = (current.as_mut(), line.split_once(':')) else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "vendor" => device.vendor = Some(value.to_owned()),
            "model" => device.model = Some(value.to_owned()),
            "driver" => {
                let (package, flags) = value.split_once(" - ").unwrap_or((value, ""));
                device.drivers.push(UbuntuDriver {
                    package: package.trim().to_owned(),
                    flags: flags.split_whitespace().map(str::to_owned).collect(),
                });
            }
            _ => {}
        }
    }
    devices.extend(current);
    devices
}

/// `nvidia-driver-550-server` → `nvidia:550-server` (formato do `ubuntu-drivers install`).
fn driver_spec(package: &str) -> Option<String> {
    package
        .strip_prefix("nvidia-driver-")
        .map(|rest| format!("nvidia:{rest}"))
}

/// Extrai o número da série (`560` de `nvidia-driver-560-open`) para evitar sugerir downgrade.
fn nvidia_series(package: &str) -> Option<u32> {
    let rest = package.strip_prefix("nvidia-driver-")?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

/// `/sys/devices/pci0000:00/0000:00:01.0/0000:01:00.0` → `pci/0000:01:00.0`.
fn device_id(sysfs_path: &str) -> DeviceId {
    let last = sysfs_path.rsplit('/').next().unwrap_or(sysfs_path);
    if sysfs_path.contains("/pci") {
        DeviceId(format!("pci/{last}"))
    } else {
        DeviceId(sysfs_path.to_owned())
    }
}

#[derive(Debug)]
pub(super) struct UbuntuDriversSource {
    pub runner: Arc<dyn CommandRunner>,
}

#[async_trait]
impl UpdateSource for UbuntuDriversSource {
    fn kind(&self) -> SourceKind {
        SourceKind::UbuntuDrivers
    }

    fn trust(&self) -> TrustModel {
        TrustModel::DelegatedToTool {
            verifier: "apt (repositórios assinados do Ubuntu)",
        }
    }

    fn availability(&self, report: &ScanReport) -> Availability {
        if !is_ubuntu_like(&report.system) {
            Availability::Unavailable {
                reason: "só existe em distros baseadas no Ubuntu".into(),
            }
        } else if !report.capabilities.has(Tool::UbuntuDrivers) {
            Availability::Unavailable {
                reason: "ubuntu-drivers-common não está instalado".into(),
            }
        } else {
            Availability::Ready
        }
    }

    async fn find_updates(&self, report: &ScanReport, ctx: &OpContext) -> Result<SourceOutcome> {
        let spec = spec();
        let output = self.runner.run(&spec, ctx).await?;
        if !output.succeeded() {
            return Err(ExecError::failed(&spec, &output).into());
        }
        let installed = |package: &str| {
            report
                .inventory
                .driver_packages
                .iter()
                .chain(&report.inventory.system_packages)
                .any(|p| p.name == package)
        };
        // Evita sugerir downgrade de série NVIDIA (ex.: já tem `nvidia-driver-560` e o
        // `ubuntu-drivers` recomenda `nvidia-driver-550`).
        let max_installed_nvidia: Option<u32> = report
            .inventory
            .driver_packages
            .iter()
            .chain(&report.inventory.system_packages)
            .filter_map(|p| nvidia_series(&p.name))
            .max();
        let candidates: Vec<UpdateCandidate> = parse(&output.stdout_text())
            .into_iter()
            .filter_map(|device| {
                let recommended = device
                    .drivers
                    .iter()
                    .find(|d| d.has("recommended") && !d.has("builtin"))?;
                if installed(&recommended.package)
                    || PackageName::from_str(&recommended.package).is_err()
                {
                    return None;
                }
                if let (Some(cur), Some(rec)) =
                    (max_installed_nvidia, nvidia_series(&recommended.package))
                    && cur >= rec
                {
                    return None;
                }
                let model = device.model.clone().unwrap_or_else(|| "dispositivo".into());
                Some(UpdateCandidate {
                    id: format!("ubuntu-drivers:{}", recommended.package),
                    kind: UpdateKind::Driver,
                    target: UpdateTarget::Device(device_id(&device.sysfs_path)),
                    title: format!("Driver recomendado {} para {model}", recommended.package),
                    current_version: None,
                    available_version: Some(recommended.package.clone()),
                    release_date: None,
                    download_size: None,
                    reboot: RebootRequirement::Required,
                    risk: RiskLevel::Medium,
                    urgency: None,
                    description: Some(format!(
                        "Recomendado pelo ubuntu-drivers ({})",
                        recommended.flags.join(" ")
                    )),
                    locator: SourceLocator::UbuntuDrivers {
                        driver: recommended.package.clone(),
                    },
                })
            })
            .collect();
        let mut warnings = Vec::new();
        if report.capabilities.secure_boot == Some(true) && !candidates.is_empty() {
            warnings.push(warning(
                "Secure Boot",
                "UEFI Secure Boot ativo: instalar driver proprietário/DKMS requer chave MOK \
                 registrada (siga a tela azul do MOK ao reiniciar)",
            ));
        }
        Ok(SourceOutcome {
            candidates,
            warnings,
        })
    }

    fn plan_install(&self, candidates: &[UpdateCandidate]) -> Result<Vec<PlannedInstall>> {
        candidates
            .iter()
            .enumerate()
            .filter_map(|(i, c)| match &c.locator {
                SourceLocator::UbuntuDrivers { driver } => Some((i, driver.as_str())),
                _ => None,
            })
            .map(|(i, package)| {
                // NVIDIA via `ubuntu-drivers install`, que também escolhe os módulos assinados
                // do kernel em uso (importante com Secure Boot); o resto via apt.
                let action = match driver_spec(package) {
                    Some(spec) => LinuxAction::UbuntuDriversInstall {
                        driver: UbuntuDriverName::from_str(&spec)?,
                    },
                    None => LinuxAction::InstallPackages {
                        manager: PackageManagerKind::Apt,
                        packages: vec![PackageSpec {
                            name: PackageName::from_str(package)?,
                            version: None,
                        }],
                    },
                };
                Ok(PlannedInstall::elevated(
                    PrivilegedAction::Linux(action),
                    vec![i],
                ))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEVICES: &str = include_str!("../../../tests/fixtures/linux/ubuntu_drivers_devices.txt");

    #[test]
    fn parses_devices_and_recommendations() {
        let devices = parse(DEVICES);
        assert_eq!(devices.len(), 2);
        let gpu = &devices[0];
        assert_eq!(
            gpu.model.as_deref(),
            Some("GA106M [GeForce RTX 3060 Mobile / Max-Q]")
        );
        assert_eq!(gpu.drivers.len(), 4);
        assert!(gpu.drivers[0].has("recommended"));
        assert_eq!(
            device_id(&gpu.sysfs_path),
            DeviceId("pci/0000:01:00.0".into())
        );
    }

    #[test]
    fn maps_nvidia_packages_to_driver_specs() {
        assert_eq!(
            driver_spec("nvidia-driver-560").as_deref(),
            Some("nvidia:560")
        );
        assert_eq!(
            driver_spec("nvidia-driver-535-server-open").as_deref(),
            Some("nvidia:535-server-open")
        );
        assert_eq!(driver_spec("bcmwl-kernel-source"), None);
    }
}
