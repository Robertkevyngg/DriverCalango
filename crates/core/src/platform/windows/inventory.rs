//! Envelope do inventário (`inventory.ps1`) → modelo. A junção `Win32_PnPEntity` ↔
//! `Win32_PnPSignedDriver` é feita aqui, no Rust, onde é testável.

use std::collections::HashMap;
use std::str::FromStr;

use serde::Deserialize;

use super::powershell::list;
use crate::model::{
    Bus, Capabilities, Device, DeviceClass, DeviceId, DeviceStatus, DriverInfo, DriverOrigin,
    HostFingerprint, HwId, Inventory, Platform, PowerStatus, SystemInfo,
};
use crate::platform::one_or_many;
use crate::validate::OemInf;

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct SystemData {
    pub system: Option<SystemSection>,
    pub machine_guid: Option<String>,
    pub system_restore: Option<bool>,
    pub windows_update_managed: Option<bool>,
    pub hardware_vendor: Option<String>,
    pub power: Option<PowerData>,
    pub reboot_required: Option<bool>,
    pub free_disk_bytes: Option<u64>,
    pub bitlocker_protected: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct PowerData {
    pub on_ac: bool,
    pub battery_percent: Option<u8>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct SystemSection {
    pub caption: Option<String>,
    pub version: Option<String>,
    pub build: Option<String>,
    pub arch: Option<String>,
    pub last_boot: Option<String>,
    pub elevated: Option<bool>,
    pub ps_version: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct InventoryData {
    #[serde(flatten)]
    pub system: SystemData,
    #[serde(deserialize_with = "list")]
    pub devices: Vec<PnpEntity>,
    #[serde(deserialize_with = "list")]
    pub drivers: Vec<SignedDriver>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct PnpEntity {
    pub id: Option<String>,
    pub name: Option<String>,
    pub pnp_class: Option<String>,
    pub manufacturer: Option<String>,
    pub service: Option<String>,
    #[serde(deserialize_with = "one_or_many")]
    pub hardware_ids: Vec<String>,
    #[serde(deserialize_with = "one_or_many")]
    pub compatible_ids: Vec<String>,
    pub error_code: Option<u32>,
    pub present: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct SignedDriver {
    pub device_id: Option<String>,
    pub version: Option<String>,
    pub date: Option<String>,
    pub provider: Option<String>,
    pub inf_name: Option<String>,
    pub signer: Option<String>,
}

pub(super) fn system_info(data: &SystemData) -> SystemInfo {
    let section = data.system.as_ref();
    let get = |f: fn(&SystemSection) -> Option<&String>| section.and_then(f).cloned();
    SystemInfo {
        platform: Platform::Windows,
        os_name: get(|s| s.caption.as_ref()).unwrap_or_else(|| "Windows".into()),
        os_version: get(|s| s.version.as_ref()).unwrap_or_default(),
        kernel: None,
        arch: match section.and_then(|s| s.arch.as_deref()) {
            Some("AMD64") => "x86_64".into(),
            Some("ARM64") => "aarch64".into(),
            Some(other) => other.to_ascii_lowercase(),
            None => std::env::consts::ARCH.into(),
        },
        distro: None,
        elevated: section.and_then(|s| s.elevated).unwrap_or(false),
        host: HostFingerprint::from_raw(
            data.machine_guid.as_deref().unwrap_or_default(),
            section
                .and_then(|s| s.last_boot.as_deref())
                .unwrap_or_default(),
        ),
    }
}

pub(super) fn apply_capabilities(data: &SystemData, caps: &mut Capabilities) {
    caps.system_restore_enabled = data.system_restore;
    caps.windows_update_managed = data.windows_update_managed;
    caps.hardware_vendor.clone_from(&data.hardware_vendor);
    caps.power = data.power.as_ref().map(|p| PowerStatus {
        on_ac: p.on_ac,
        battery_percent: p.battery_percent,
    });
    caps.reboot_required = data.reboot_required;
    caps.free_disk_bytes = data.free_disk_bytes;
    caps.bitlocker_protected = data.bitlocker_protected;
}

/// Dispositivos presentes, com o driver assinado de cada um. Sem `include_virtual`, ficam de
/// fora os dispositivos de software (`SWD\…`, volumes…) que não usam driver de terceiro.
pub(super) fn build_inventory(data: &InventoryData, include_virtual: bool) -> Inventory {
    let drivers: HashMap<String, &SignedDriver> = data
        .drivers
        .iter()
        .filter_map(|d| Some((d.device_id.as_ref()?.to_ascii_uppercase(), d)))
        .collect();

    let devices = data
        .devices
        .iter()
        .filter(|e| e.present != Some(false))
        .filter_map(|entity| {
            let id = entity.id.clone()?;
            // Entrada "fantasma" (sem nome, sem classe): ruído que o Windows às vezes lista.
            if entity.name.is_none() && entity.pnp_class.is_none() && !include_virtual {
                return None;
            }
            let driver = drivers
                .get(&id.to_ascii_uppercase())
                .and_then(|d| driver_info(entity, d));
            let bus = bus_of(&id);
            let is_oem = matches!(
                driver,
                Some(DriverInfo {
                    origin: DriverOrigin::WindowsOem,
                    ..
                })
            );
            if bus == Bus::Virtual && !is_oem && !include_virtual {
                return None;
            }
            let status = match entity.error_code {
                Some(0) => DeviceStatus::Ok,
                Some(22) => DeviceStatus::Disabled,
                Some(28) => DeviceStatus::NoDriver,
                Some(45) => return None, // não conectado agora
                Some(code) => DeviceStatus::Error { code },
                None => DeviceStatus::Unknown,
            };
            let (vendor_id, product_id) = entity
                .hardware_ids
                .first()
                .map_or((None, None), |hw| vendor_and_product(hw));
            let name = entity
                .name
                .clone()
                .unwrap_or_else(|| "Dispositivo desconhecido".into());
            Some(Device {
                class: class_of(entity.pnp_class.as_deref(), &name),
                bus,
                vendor: vendor_id.map(|id| HwId {
                    id,
                    name: entity.manufacturer.clone(),
                }),
                product: product_id.map(|id| HwId {
                    id,
                    name: Some(name.clone()),
                }),
                hardware_ids: entity.hardware_ids.clone(),
                compatible_ids: entity.compatible_ids.clone(),
                status,
                driver,
                name,
                id: DeviceId(id),
            })
        })
        .collect();

    Inventory {
        devices,
        ..Inventory::default()
    }
}

/// `None` quando o registro não diz nada útil (sem serviço e sem `.inf`).
fn driver_info(entity: &PnpEntity, driver: &SignedDriver) -> Option<DriverInfo> {
    let origin = match driver.inf_name.as_deref() {
        Some(inf) if OemInf::from_str(inf).is_ok() => DriverOrigin::WindowsOem,
        Some(_) => DriverOrigin::WindowsInbox,
        None => DriverOrigin::Unknown,
    };
    let name = entity.service.clone().or_else(|| driver.inf_name.clone())?;
    Some(DriverInfo {
        name,
        module: None,
        provider: driver.provider.clone(),
        version: driver.version.clone(),
        date: driver.date.as_deref().and_then(|d| d.parse().ok()),
        inf_name: driver.inf_name.clone(),
        signer: driver.signer.clone(),
        origin,
        package: None,
    })
}

/// Barramento pelo prefixo do InstanceId.
fn bus_of(instance_id: &str) -> Bus {
    let prefix = instance_id
        .split('\\')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    match prefix.as_str() {
        "PCI" => Bus::Pci,
        "USB" | "USBSTOR" => Bus::Usb,
        "ACPI" | "ACPI_HAL" => Bus::Acpi,
        "SWD" | "ROOT" | "STORAGE" | "SW" | "UMB" | "HTREE" => Bus::Virtual,
        _ if prefix.starts_with('{') => Bus::Virtual,
        other => Bus::Other(other.to_ascii_lowercase()),
    }
}

/// `PNPClass` (não localizado) → classe do modelo.
fn class_of(pnp_class: Option<&str>, name: &str) -> DeviceClass {
    match pnp_class.unwrap_or_default().to_ascii_lowercase().as_str() {
        "display" | "monitor" => DeviceClass::Display,
        "net" => {
            let lower = name.to_ascii_lowercase();
            if ["wi-fi", "wireless", "wlan", "802.11"]
                .iter()
                .any(|k| lower.contains(k))
            {
                DeviceClass::Wireless
            } else {
                DeviceClass::Network
            }
        }
        "bluetooth" => DeviceClass::Bluetooth,
        "media" | "audioendpoint" => DeviceClass::Audio,
        "diskdrive" | "scsiadapter" | "hdc" | "volume" => DeviceClass::Storage,
        "usb" => DeviceClass::UsbController,
        "hidclass" | "keyboard" | "mouse" => DeviceClass::Input,
        "camera" | "image" => DeviceClass::Camera,
        "printer" | "printqueue" => DeviceClass::Printer,
        "firmware" => DeviceClass::Firmware,
        "system" | "processor" | "computer" | "battery" | "securitydevices"
        | "softwarecomponent" | "softwaredevice" | "extension" | "sensor" | "multifunction" => {
            DeviceClass::System
        }
        "cdrom" | "floppydisk" | "sdhost" | "smrdisk" | "smrvolume" | "tapedrive" | "wpd" => {
            DeviceClass::Storage
        }
        "modem" | "nettrans" | "netservice" | "netclient" => DeviceClass::Network,
        "ucm" | "usbfunctioncontroller" => DeviceClass::UsbController,
        "biometric" | "smartcardreader" => DeviceClass::Input,
        "ports" => DeviceClass::Other("portas COM/LPT".into()),
        "" | "unknown" => DeviceClass::Other("desconhecida".into()),
        other => DeviceClass::Other(other.to_owned()),
    }
}

/// `PCI\VEN_10DE&DEV_2520…` / `USB\VID_046D&PID_C52B…` → (fabricante, produto).
pub(super) fn vendor_and_product(hardware_id: &str) -> (Option<u16>, Option<u16>) {
    let upper = hardware_id.to_ascii_uppercase();
    let find = |keys: [&str; 2]| {
        keys.iter().find_map(|key| {
            let start = upper.find(key)? + key.len();
            u16::from_str_radix(upper.get(start..start + 4)?, 16).ok()
        })
    };
    (find(["VEN_", "VID_"]), find(["DEV_", "PID_"]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::windows::powershell::Envelope;

    const INVENTORY: &str = include_str!("../../../tests/fixtures/windows/inventory_ptbr.json");

    fn parsed() -> (Envelope<InventoryData>, Inventory) {
        let envelope: Envelope<InventoryData> = serde_json::from_str(INVENTORY).unwrap();
        let inventory = build_inventory(envelope.data.as_ref().unwrap(), false);
        (envelope, inventory)
    }

    fn find<'a>(inventory: &'a Inventory, prefix: &str) -> &'a Device {
        inventory
            .devices
            .iter()
            .find(|d| d.id.0.starts_with(prefix))
            .unwrap_or_else(|| panic!("{prefix} ausente"))
    }

    #[test]
    fn joins_drivers_and_classifies_devices() {
        let (_, inventory) = parsed();
        let gpu = find(&inventory, r"PCI\VEN_10DE&DEV_2520");
        assert_eq!(gpu.class, DeviceClass::Display);
        assert_eq!(gpu.vendor.as_ref().unwrap().id, 0x10de);
        let driver = gpu.driver.as_ref().unwrap();
        assert_eq!(driver.origin, DriverOrigin::WindowsOem);
        assert_eq!(driver.inf_name.as_deref(), Some("oem42.inf"));
        assert_eq!(driver.version.as_deref(), Some("31.0.15.5222"));
        assert_eq!(driver.date.unwrap().to_string(), "2024-03-10");

        let wifi = find(&inventory, r"PCI\VEN_8086&DEV_A0F0");
        assert_eq!(wifi.class, DeviceClass::Wireless);
        let ethernet = find(&inventory, r"PCI\VEN_10EC&DEV_8168");
        assert_eq!(ethernet.class, DeviceClass::Network);
        assert_eq!(
            ethernet.driver.as_ref().unwrap().origin,
            DriverOrigin::WindowsInbox
        );
    }

    #[test]
    fn statuses_come_from_numeric_codes() {
        let (_, inventory) = parsed();
        assert_eq!(
            find(&inventory, r"PCI\VEN_8086&DEV_A0E8").status,
            DeviceStatus::NoDriver
        );
        assert_eq!(
            find(&inventory, r"USB\VID_06CB").status,
            DeviceStatus::Disabled
        );
        assert!(
            !inventory
                .devices
                .iter()
                .any(|d| d.id.0.starts_with(r"USB\VID_0781")),
            "dispositivo desconectado (código 45 / present=false) fica de fora"
        );
    }

    #[test]
    fn software_devices_are_hidden_unless_they_use_a_third_party_driver() {
        let (envelope, inventory) = parsed();
        assert!(
            !inventory
                .devices
                .iter()
                .any(|d| d.id.0.starts_with(r"SWD\"))
        );
        let tap = find(&inventory, r"ROOT\NET\0000");
        assert_eq!(tap.bus, Bus::Virtual);
        let all = build_inventory(envelope.data.as_ref().unwrap(), true);
        assert!(all.devices.iter().any(|d| d.id.0.starts_with(r"SWD\")));
    }

    #[test]
    fn tolerates_powershell_unwrapped_values_and_accents() {
        let (envelope, inventory) = parsed();
        let acpi = find(&inventory, r"ACPI\INT33A1");
        assert_eq!(
            acpi.hardware_ids,
            [r"ACPI\INT33A1"],
            "string única vira lista"
        );
        let audio = find(&inventory, r"PCI\VEN_8086&DEV_A0C8");
        assert_eq!(audio.name, "Controlador de Áudio de Alta Definição");
        assert_eq!(envelope.warnings().len(), 1);
    }

    #[test]
    fn system_info_uses_hashes_and_non_localized_fields() {
        let (envelope, _) = parsed();
        let data = envelope.data.unwrap();
        let info = system_info(&data.system);
        assert_eq!(info.os_name, "Microsoft Windows 11 Pro");
        assert_eq!(info.arch, "x86_64");
        assert!(!info.elevated);
        assert_eq!(info.host.machine.len(), 32);
        assert!(
            !info.host.machine.contains("4c4c4544"),
            "nunca o MachineGuid cru"
        );
    }

    #[test]
    fn hardware_id_parsing() {
        assert_eq!(
            vendor_and_product(r"PCI\VEN_10DE&DEV_2520&SUBSYS_3A5A17AA&REV_A1"),
            (Some(0x10de), Some(0x2520))
        );
        assert_eq!(
            vendor_and_product(r"USB\VID_046D&PID_C52B&REV_1211"),
            (Some(0x046d), Some(0xc52b))
        );
        assert_eq!(vendor_and_product(r"ACPI\INT33A1"), (None, None));
    }
}
