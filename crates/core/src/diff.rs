//! Comparação "antes e depois" entre dois [`ScanReport`]s.
//!
//! Mostra o que mudou entre um scan anterior (ex.: `last-scan.json`) e o estado atual:
//! kernel/SO, dispositivos adicionados ou removidos, drivers alterados, mudanças de status,
//! versões de firmware e pacotes de driver.

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::{Bus, Device, DeviceClass, DeviceId, DeviceStatus, Platform, ScanReport};

/// Diferenças encontradas entre dois scans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanDiff {
    pub before_id: Uuid,
    pub after_id: Uuid,
    pub before_at: Timestamp,
    pub after_at: Timestamp,
    pub os_changed: Option<(String, String)>,
    pub kernel_changed: Option<(Option<String>, Option<String>)>,
    pub devices_added: Vec<DeviceSummary>,
    pub devices_removed: Vec<DeviceSummary>,
    pub driver_changes: Vec<DriverChange>,
    pub status_changes: Vec<StatusChange>,
    pub firmware_changes: Vec<FirmwareChange>,
    pub package_changes: Vec<PackageChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub broken_dkms_added: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub broken_dkms_resolved: Vec<String>,
}

impl ScanDiff {
    pub fn total_changes(&self) -> usize {
        usize::from(self.os_changed.is_some())
            + usize::from(self.kernel_changed.is_some())
            + self.devices_added.len()
            + self.devices_removed.len()
            + self.driver_changes.len()
            + self.status_changes.len()
            + self.firmware_changes.len()
            + self.package_changes.len()
            + self.broken_dkms_added.len()
            + self.broken_dkms_resolved.len()
    }

    pub fn is_empty(&self) -> bool {
        self.total_changes() == 0
    }
}

fn default_bus() -> Bus {
    Bus::Other("unknown".into())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSummary {
    pub id: DeviceId,
    pub name: String,
    pub class: DeviceClass,
    #[serde(default = "default_bus")]
    pub bus: Bus,
    pub driver: Option<String>,
    pub version: Option<String>,
}

impl DeviceSummary {
    fn of(device: &Device) -> Self {
        Self {
            id: device.id.clone(),
            name: device.name.clone(),
            class: device.class.clone(),
            bus: device.bus.clone(),
            driver: device.driver.as_ref().map(|d| d.name.clone()),
            version: device.driver.as_ref().and_then(|d| d.version.clone()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverChange {
    pub device_id: DeviceId,
    pub device_name: String,
    pub before_driver: Option<String>,
    pub after_driver: Option<String>,
    pub before_version: Option<String>,
    pub after_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_inf: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_inf: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusChange {
    pub device_id: DeviceId,
    pub device_name: String,
    pub before: DeviceStatus,
    pub after: DeviceStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareChange {
    pub id: String,
    pub name: String,
    pub before_version: Option<String>,
    pub after_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageChange {
    pub name: String,
    pub before_version: Option<String>,
    pub after_version: Option<String>,
}

fn device_key(platform: Platform, id: &DeviceId) -> String {
    match platform {
        Platform::Windows => id.0.to_ascii_uppercase(),
        Platform::Linux => id.0.clone(),
    }
}

/// Compara dois relatórios de scan e devolve todas as alterações relevantes.
pub fn diff_scans(before: &ScanReport, after: &ScanReport) -> ScanDiff {
    let before_os = format!("{} {}", before.system.os_name, before.system.os_version)
        .trim()
        .to_owned();
    let after_os = format!("{} {}", after.system.os_name, after.system.os_version)
        .trim()
        .to_owned();
    let os_changed = (before_os != after_os).then_some((before_os, after_os));
    let kernel_changed = (before.system.kernel != after.system.kernel)
        .then(|| (before.system.kernel.clone(), after.system.kernel.clone()));

    let before_devices: BTreeMap<String, &Device> = before
        .inventory
        .devices
        .iter()
        .map(|d| (device_key(before.system.platform, &d.id), d))
        .collect();
    let after_devices: BTreeMap<String, &Device> = after
        .inventory
        .devices
        .iter()
        .map(|d| (device_key(after.system.platform, &d.id), d))
        .collect();

    let mut devices_added = Vec::new();
    let mut devices_removed = Vec::new();
    let mut driver_changes = Vec::new();
    let mut status_changes = Vec::new();

    for (key, dev_after) in &after_devices {
        match before_devices.get(key) {
            None => devices_added.push(DeviceSummary::of(dev_after)),
            Some(dev_before) => {
                if dev_before.status != dev_after.status {
                    status_changes.push(StatusChange {
                        device_id: dev_after.id.clone(),
                        device_name: dev_after.name.clone(),
                        before: dev_before.status.clone(),
                        after: dev_after.status.clone(),
                    });
                }
                let before_drv = dev_before.driver.as_ref();
                let after_drv = dev_after.driver.as_ref();
                let before_name = before_drv.map(|d| d.name.as_str());
                let after_name = after_drv.map(|d| d.name.as_str());
                let before_ver = before_drv.and_then(|d| d.version.as_deref());
                let after_ver = after_drv.and_then(|d| d.version.as_deref());
                let before_inf = before_drv.and_then(|d| d.inf_name.as_deref());
                let after_inf = after_drv.and_then(|d| d.inf_name.as_deref());
                if before_name != after_name || before_ver != after_ver || before_inf != after_inf {
                    driver_changes.push(DriverChange {
                        device_id: dev_after.id.clone(),
                        device_name: dev_after.name.clone(),
                        before_driver: before_name.map(str::to_owned),
                        after_driver: after_name.map(str::to_owned),
                        before_version: before_ver.map(str::to_owned),
                        after_version: after_ver.map(str::to_owned),
                        before_inf: before_inf.map(str::to_owned),
                        after_inf: after_inf.map(str::to_owned),
                    });
                }
            }
        }
    }
    for (key, dev_before) in &before_devices {
        if !after_devices.contains_key(key) {
            devices_removed.push(DeviceSummary::of(dev_before));
        }
    }

    let before_fw: BTreeMap<&str, (&str, Option<&str>)> = before
        .inventory
        .firmware
        .iter()
        .map(|f| (f.id.as_str(), (f.name.as_str(), f.version.as_deref())))
        .collect();
    let after_fw: BTreeMap<&str, (&str, Option<&str>)> = after
        .inventory
        .firmware
        .iter()
        .map(|f| (f.id.as_str(), (f.name.as_str(), f.version.as_deref())))
        .collect();
    let mut firmware_changes = Vec::new();
    for (id, (name, after_ver)) in &after_fw {
        let before_ver = before_fw.get(id).and_then(|(_, v)| *v);
        if before_ver != *after_ver {
            firmware_changes.push(FirmwareChange {
                id: (*id).to_owned(),
                name: (*name).to_owned(),
                before_version: before_ver.map(str::to_owned),
                after_version: after_ver.map(str::to_owned),
            });
        }
    }
    for (id, (name, before_ver)) in &before_fw {
        if !after_fw.contains_key(id) {
            firmware_changes.push(FirmwareChange {
                id: (*id).to_owned(),
                name: (*name).to_owned(),
                before_version: before_ver.map(str::to_owned),
                after_version: None,
            });
        }
    }

    fn collect_pkgs(pkgs: &[crate::model::PackageRef]) -> BTreeMap<&str, String> {
        let mut map: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for p in pkgs {
            map.entry(p.name.as_str())
                .or_default()
                .insert(p.version.as_str());
        }
        map.into_iter()
            .map(|(name, versions)| {
                let joined = versions.into_iter().collect::<Vec<_>>().join(", ");
                (name, joined)
            })
            .collect()
    }
    let before_pkgs = collect_pkgs(&before.inventory.driver_packages);
    let after_pkgs = collect_pkgs(&after.inventory.driver_packages);
    let mut package_changes = Vec::new();
    for (name, after_ver) in &after_pkgs {
        let before_ver = before_pkgs.get(name);
        if before_ver != Some(after_ver) {
            package_changes.push(PackageChange {
                name: (*name).to_owned(),
                before_version: before_ver.cloned(),
                after_version: Some(after_ver.clone()),
            });
        }
    }
    for (name, before_ver) in &before_pkgs {
        if !after_pkgs.contains_key(name) {
            package_changes.push(PackageChange {
                name: (*name).to_owned(),
                before_version: Some(before_ver.clone()),
                after_version: None,
            });
        }
    }

    let before_dkms: BTreeSet<&str> = before
        .inventory
        .broken_dkms_modules
        .iter()
        .map(String::as_str)
        .collect();
    let after_dkms: BTreeSet<&str> = after
        .inventory
        .broken_dkms_modules
        .iter()
        .map(String::as_str)
        .collect();
    let broken_dkms_added: Vec<String> = after_dkms
        .difference(&before_dkms)
        .map(|s| (*s).to_owned())
        .collect();
    let broken_dkms_resolved: Vec<String> = before_dkms
        .difference(&after_dkms)
        .map(|s| (*s).to_owned())
        .collect();

    ScanDiff {
        before_id: before.id,
        after_id: after.id,
        before_at: before.finished_at,
        after_at: after.finished_at,
        os_changed,
        kernel_changed,
        devices_added,
        devices_removed,
        driver_changes,
        status_changes,
        firmware_changes,
        package_changes,
        broken_dkms_added,
        broken_dkms_resolved,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        Bus, DriverInfo, DriverOrigin, FirmwareDevice, PackageManagerKind, PackageRef,
    };

    #[test]
    fn detects_device_driver_status_firmware_and_package_changes() {
        let mut before = crate::platform::windows::tests::empty_report();
        before.inventory.devices.push(Device {
            id: DeviceId(r"PCI\VEN_10DE&DEV_2520\1".into()),
            name: "NVIDIA RTX 3060".into(),
            class: DeviceClass::Display,
            bus: Bus::Pci,
            vendor: None,
            product: None,
            hardware_ids: Vec::new(),
            compatible_ids: Vec::new(),
            status: DeviceStatus::Ok,
            driver: Some(DriverInfo {
                name: "nvlddmkm".into(),
                module: None,
                provider: Some("NVIDIA".into()),
                version: Some("31.0.15.5222".into()),
                date: None,
                inf_name: Some("oem42.inf".into()),
                signer: None,
                origin: DriverOrigin::WindowsOem,
                package: None,
            }),
        });
        before.inventory.firmware.push(FirmwareDevice {
            id: "fw1".into(),
            name: "System Firmware".into(),
            vendor: None,
            version: Some("1.0.0".into()),
            plugin: None,
            guids: Vec::new(),
            flags: Vec::new(),
        });
        before.inventory.driver_packages.push(PackageRef {
            manager: PackageManagerKind::Apt,
            name: "linux-firmware".into(),
            version: "1.0".into(),
            arch: None,
            category: None,
        });

        assert!(diff_scans(&before, &before).is_empty());

        let mut after = before.clone();
        after.inventory.devices[0].driver.as_mut().unwrap().version = Some("32.0.15.6094".into());
        after.inventory.devices[0].status = DeviceStatus::Error { code: 43 };
        after.inventory.devices.push(Device {
            id: DeviceId(r"USB\VID_046D&PID_C52B\2".into()),
            name: "Logitech Receiver".into(),
            class: DeviceClass::Input,
            bus: Bus::Usb,
            vendor: None,
            product: None,
            hardware_ids: Vec::new(),
            compatible_ids: Vec::new(),
            status: DeviceStatus::Ok,
            driver: None,
        });
        after.inventory.firmware[0].version = Some("1.1.0".into());
        after.inventory.driver_packages[0].version = "2.0".into();

        let diff = diff_scans(&before, &after);
        assert!(!diff.is_empty());
        assert_eq!(diff.devices_added.len(), 1);
        assert_eq!(diff.driver_changes.len(), 1);
        assert_eq!(
            diff.driver_changes[0].after_version.as_deref(),
            Some("32.0.15.6094")
        );
        assert_eq!(diff.status_changes.len(), 1);
        assert_eq!(diff.firmware_changes.len(), 1);
        assert_eq!(diff.package_changes.len(), 1);
    }
}
