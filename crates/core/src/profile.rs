//! Perfil de referência de hardware e software ("Meu PC").
//!
//! Permite exportar um retrato portátil (`profile.json`) de dispositivos, drivers, pacotes
//! de driver e aplicativos instalados, comparar outra máquina (ou a mesma após formatar)
//! contra esse perfil e planejar a instalação do que estiver ausente usando os canais oficiais.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};
use crate::fsutil;
use crate::model::{DeviceClass, PackageManagerKind, Platform, SCHEMA_VERSION, ScanReport};

const MAX_PROFILE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileDevice {
    pub id: String,
    pub name: String,
    pub class: DeviceClass,
    pub driver_name: Option<String>,
    pub driver_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfilePackage {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileApp {
    pub id: String,
    pub name: String,
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineProfile {
    pub schema_version: u32,
    pub name: String,
    pub created_at: Timestamp,
    pub platform: Platform,
    pub os_name: String,
    pub os_version: String,
    pub arch: String,
    pub kernel: Option<String>,
    pub package_manager: Option<PackageManagerKind>,
    pub devices: Vec<ProfileDevice>,
    pub driver_packages: Vec<ProfilePackage>,
    pub applications: Vec<ProfileApp>,
}

impl MachineProfile {
    pub fn from_report(report: &ScanReport, name: Option<String>) -> Self {
        let default_name = format!("{} ({})", report.system.os_name, report.system.arch);
        let profile_name = name
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or(default_name);

        let mut devices: Vec<ProfileDevice> = report
            .inventory
            .devices
            .iter()
            .map(|d| ProfileDevice {
                id: d.id.0.clone(),
                name: d.name.clone(),
                class: d.class.clone(),
                driver_name: d.driver.as_ref().map(|drv| drv.name.clone()),
                driver_version: d.driver.as_ref().and_then(|drv| drv.version.clone()),
            })
            .collect();
        devices.sort_by(|a, b| a.id.cmp(&b.id));

        let mut driver_packages: Vec<ProfilePackage> = report
            .inventory
            .driver_packages
            .iter()
            .map(|p| ProfilePackage {
                name: p.name.clone(),
                version: p.version.clone(),
            })
            .collect();
        driver_packages.sort_by(|a, b| a.name.cmp(&b.name));
        driver_packages.dedup_by(|a, b| a.name == b.name);

        let mut applications: Vec<ProfileApp> = report
            .inventory
            .applications
            .iter()
            .map(|a| ProfileApp {
                id: a.id.clone(),
                name: a.name.clone(),
                version: a.version.clone(),
            })
            .collect();
        applications.sort_by(|a, b| a.id.cmp(&b.id));
        applications.dedup_by(|a, b| a.id == b.id);

        Self {
            schema_version: SCHEMA_VERSION,
            name: profile_name,
            created_at: Timestamp::now(),
            platform: report.system.platform,
            os_name: report.system.os_name.clone(),
            os_version: report.system.os_version.clone(),
            arch: report.system.arch.clone(),
            kernel: report.system.kernel.clone(),
            package_manager: report
                .system
                .distro
                .as_ref()
                .and_then(|d| d.package_manager),
            devices,
            driver_packages,
            applications,
        }
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fsutil::ensure_user_dir_nolink(parent)?;
        }
        let bytes = serde_json::to_vec_pretty(self).map_err(|source| CoreError::Json {
            context: "perfil da máquina".into(),
            source,
        })?;
        fsutil::write_atomic(path, &bytes)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let bytes = fsutil::read_limited(path, MAX_PROFILE_BYTES)?;
        serde_json::from_slice(&bytes).map_err(|source| CoreError::Json {
            context: format!("perfil {}", path.display()),
            source,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileVersionDiff {
    pub id: String,
    pub name: String,
    pub baseline_version: Option<String>,
    pub current_version: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileDiff {
    pub baseline_name: String,
    pub platform_mismatch: bool,
    pub missing_packages: Vec<ProfilePackage>,
    pub changed_packages: Vec<ProfileVersionDiff>,
    pub missing_apps: Vec<ProfileApp>,
    pub changed_apps: Vec<ProfileVersionDiff>,
    pub missing_devices: Vec<ProfileDevice>,
    pub added_devices: Vec<ProfileDevice>,
    pub changed_drivers: Vec<ProfileVersionDiff>,
}

impl ProfileDiff {
    pub fn is_empty(&self) -> bool {
        !self.platform_mismatch
            && self.missing_packages.is_empty()
            && self.changed_packages.is_empty()
            && self.missing_apps.is_empty()
            && self.changed_apps.is_empty()
            && self.missing_devices.is_empty()
            && self.added_devices.is_empty()
            && self.changed_drivers.is_empty()
    }
}

/// Compara o estado atual (`current`) com um perfil salvo (`baseline`).
pub fn compare_profile(baseline: &MachineProfile, current: &ScanReport) -> ProfileDiff {
    let mut diff = ProfileDiff {
        baseline_name: baseline.name.clone(),
        platform_mismatch: baseline.platform != current.system.platform,
        ..ProfileDiff::default()
    };

    // Pacotes de driver/sistema
    let current_pkgs: BTreeMap<&str, &str> = current
        .inventory
        .driver_packages
        .iter()
        .chain(&current.inventory.system_packages)
        .map(|p| (p.name.as_str(), p.version.as_str()))
        .collect();
    for pkg in &baseline.driver_packages {
        match current_pkgs.get(pkg.name.as_str()) {
            None => diff.missing_packages.push(pkg.clone()),
            Some(&cur_ver) if cur_ver != pkg.version => {
                diff.changed_packages.push(ProfileVersionDiff {
                    id: pkg.name.clone(),
                    name: pkg.name.clone(),
                    baseline_version: Some(pkg.version.clone()),
                    current_version: Some(cur_ver.to_owned()),
                });
            }
            Some(_) => {}
        }
    }

    // Aplicativos
    let current_apps: BTreeMap<&str, Option<&str>> = current
        .inventory
        .applications
        .iter()
        .map(|a| (a.id.as_str(), a.version.as_deref()))
        .collect();
    for app in &baseline.applications {
        match current_apps.get(app.id.as_str()) {
            None => diff.missing_apps.push(app.clone()),
            Some(&cur_ver)
                if cur_ver.is_some()
                    && app.version.is_some()
                    && cur_ver != app.version.as_deref() =>
            {
                diff.changed_apps.push(ProfileVersionDiff {
                    id: app.id.clone(),
                    name: app.name.clone(),
                    baseline_version: app.version.clone(),
                    current_version: cur_ver.map(str::to_owned),
                });
            }
            Some(_) => {}
        }
    }

    // Dispositivos & versões de driver
    let current_devs: BTreeMap<&str, &crate::model::Device> = current
        .inventory
        .devices
        .iter()
        .map(|d| (d.id.0.as_str(), d))
        .collect();
    let baseline_ids: BTreeSet<&str> = baseline.devices.iter().map(|d| d.id.as_str()).collect();
    for bdev in &baseline.devices {
        match current_devs.get(bdev.id.as_str()) {
            None => diff.missing_devices.push(bdev.clone()),
            Some(cdev) => {
                let cur_ver = cdev.driver.as_ref().and_then(|d| d.version.as_deref());
                let cur_drv = cdev.driver.as_ref().map(|d| d.name.as_str());
                if cur_ver != bdev.driver_version.as_deref()
                    || cur_drv != bdev.driver_name.as_deref()
                {
                    diff.changed_drivers.push(ProfileVersionDiff {
                        id: bdev.id.clone(),
                        name: cdev.name.clone(),
                        baseline_version: bdev
                            .driver_version
                            .clone()
                            .or_else(|| bdev.driver_name.clone()),
                        current_version: cur_ver.or(cur_drv).map(str::to_owned),
                    });
                }
            }
        }
    }
    for cdev in &current.inventory.devices {
        if !baseline_ids.contains(cdev.id.0.as_str()) {
            diff.added_devices.push(ProfileDevice {
                id: cdev.id.0.clone(),
                name: cdev.name.clone(),
                class: cdev.class.clone(),
                driver_name: cdev.driver.as_ref().map(|d| d.name.clone()),
                driver_version: cdev.driver.as_ref().and_then(|d| d.version.clone()),
            });
        }
    }

    diff
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        Bus, Capabilities, Device, DeviceId, DeviceStatus, DriverInfo, DriverOrigin,
        HostFingerprint, InstalledApp, Inventory, PackageCategory, PackageRef, SystemInfo,
    };

    fn sample_report() -> ScanReport {
        ScanReport {
            schema_version: SCHEMA_VERSION,
            id: uuid::Uuid::nil(),
            started_at: Timestamp::UNIX_EPOCH,
            finished_at: Timestamp::UNIX_EPOCH,
            system: SystemInfo {
                platform: Platform::Linux,
                os_name: "Ubuntu 24.04".into(),
                os_version: "24.04".into(),
                kernel: Some("6.8.0-45-generic".into()),
                arch: "x86_64".into(),
                distro: None,
                elevated: false,
                host: HostFingerprint::from_raw("m", "b"),
            },
            capabilities: Capabilities::default(),
            inventory: Inventory {
                devices: vec![Device {
                    id: DeviceId("pci:0000:01:00.0".into()),
                    name: "GPU Test".into(),
                    class: DeviceClass::Display,
                    bus: Bus::Pci,
                    vendor: None,
                    product: None,
                    hardware_ids: vec![],
                    compatible_ids: vec![],
                    status: DeviceStatus::Ok,
                    driver: Some(DriverInfo {
                        name: "nvidia".into(),
                        module: Some("nvidia".into()),
                        provider: None,
                        version: Some("560.35".into()),
                        date: None,
                        inf_name: None,
                        signer: None,
                        origin: DriverOrigin::KernelOutOfTree { dkms: true },
                        package: None,
                    }),
                }],
                driver_packages: vec![PackageRef {
                    manager: PackageManagerKind::Apt,
                    name: "linux-firmware".into(),
                    version: "20240318-1".into(),
                    arch: Some("all".into()),
                    category: Some(PackageCategory::Firmware),
                }],
                applications: vec![InstalledApp {
                    id: "snap:firefox".into(),
                    name: "firefox".into(),
                    version: Some("131.0".into()),
                    revision: Some("5091".into()),
                }],
                ..Inventory::default()
            },
            warnings: vec![],
        }
    }

    #[test]
    fn profile_roundtrip_and_diff_detects_missing_and_changed_items() {
        let base_report = sample_report();
        let profile = MachineProfile::from_report(&base_report, Some("Meu Notebook".into()));
        assert_eq!(profile.name, "Meu Notebook");

        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("profile.json");
        profile.save(&file).unwrap();
        let loaded = MachineProfile::load(&file).unwrap();
        assert_eq!(loaded, profile);

        // Estado idêntico → diff vazio.
        assert!(compare_profile(&loaded, &base_report).is_empty());

        // Simula PC recém-formatado sem linux-firmware, sem firefox e com driver mais novo.
        let mut fresh = base_report.clone();
        fresh.inventory.driver_packages.clear();
        fresh.inventory.applications.clear();
        fresh.inventory.devices[0].driver.as_mut().unwrap().version = Some("565.00".into());

        let diff = compare_profile(&loaded, &fresh);
        assert!(!diff.is_empty());
        assert_eq!(diff.missing_packages.len(), 1);
        assert_eq!(diff.missing_packages[0].name, "linux-firmware");
        assert_eq!(diff.missing_apps.len(), 1);
        assert_eq!(diff.missing_apps[0].id, "snap:firefox");
        assert_eq!(diff.changed_drivers.len(), 1);
        assert_eq!(
            diff.changed_drivers[0].baseline_version.as_deref(),
            Some("560.35")
        );
        assert_eq!(
            diff.changed_drivers[0].current_version.as_deref(),
            Some("565.00")
        );
    }
}
