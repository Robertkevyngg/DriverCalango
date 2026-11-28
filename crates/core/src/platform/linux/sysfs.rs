//! Dispositivos PCI e USB lidos do sysfs — sem executar nada e sem depender de pacotes.

use std::path::{Path, PathBuf};

use super::fs::{HostFs, link_name, read_trimmed};
use crate::model::{
    Bus, Device, DeviceClass, DeviceId, DeviceStatus, DriverInfo, DriverOrigin, HwId,
};

pub(super) const PCI_DEVICES: &str = "/sys/bus/pci/devices";
const PCI_DRIVERS: &str = "/sys/bus/pci/drivers";
pub(super) const USB_DEVICES: &str = "/sys/bus/usb/devices";
const USB_DRIVERS: &str = "/sys/bus/usb/drivers";

pub(super) fn pci_devices(fs: &dyn HostFs) -> Vec<Device> {
    let root = Path::new(PCI_DEVICES);
    fs.list_dir(root)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|slot| pci_device(fs, &root.join(&slot), &slot))
        .collect()
}

fn pci_device(fs: &dyn HostFs, dir: &Path, slot: &str) -> Option<Device> {
    let vendor = read_hex_u16(fs, &dir.join("vendor"))?;
    let product = read_hex_u16(fs, &dir.join("device"))?;
    let class = read_trimmed(fs, &dir.join("class"))
        .and_then(|v| u32::from_str_radix(v.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0);
    let base = (class >> 16) & 0xff;
    let sub = (class >> 8) & 0xff;
    let driver = link_name(fs, &dir.join("driver"));
    let module = driver
        .as_ref()
        .and_then(|d| link_name(fs, &Path::new(PCI_DRIVERS).join(d).join("module")));

    let status = match &driver {
        Some(_) => DeviceStatus::Ok,
        // Pontes de host/ISA e controladores de RAM normalmente não têm driver.
        None if (base == 0x06 && sub != 0x04) || base == 0x05 => DeviceStatus::Ok,
        None => DeviceStatus::NoDriver,
    };
    Some(Device {
        id: DeviceId(format!("pci/{slot}")),
        name: format!("Dispositivo PCI {vendor:04x}:{product:04x}"),
        class: pci_class(base, sub),
        bus: Bus::Pci,
        vendor: Some(HwId {
            id: vendor,
            name: None,
        }),
        product: Some(HwId {
            id: product,
            name: None,
        }),
        hardware_ids: read_trimmed(fs, &dir.join("modalias"))
            .into_iter()
            .collect(),
        compatible_ids: Vec::new(),
        status,
        driver: driver.map(|name| kernel_driver(name, module)),
    })
}

/// Classe PCI (byte base + subclasse) → classe do modelo.
fn pci_class(base: u32, sub: u32) -> DeviceClass {
    match (base, sub) {
        (0x03, _) => DeviceClass::Display,
        (0x02, 0x80) => DeviceClass::Wireless,
        (0x02, _) => DeviceClass::Network,
        (0x0d, 0x11) => DeviceClass::Bluetooth,
        (0x0d, _) => DeviceClass::Wireless,
        (0x04, 0x01 | 0x03) => DeviceClass::Audio,
        (0x04, _) => DeviceClass::Camera,
        (0x01, _) => DeviceClass::Storage,
        (0x0c, 0x03) => DeviceClass::UsbController,
        (0x09, _) => DeviceClass::Input,
        (0x05 | 0x06 | 0x08 | 0x0b | 0x0c | 0x10 | 0x11 | 0x13, _) => DeviceClass::System,
        (0xff, _) => DeviceClass::Other("não classificada".into()),
        _ => DeviceClass::Other(format!("pci-{base:02x}{sub:02x}")),
    }
}

pub(super) fn usb_devices(fs: &dyn HostFs) -> Vec<Device> {
    let root = Path::new(USB_DEVICES);
    let entries = fs.list_dir(root).unwrap_or_default();
    entries
        .iter()
        // Interfaces têm ':' (`1-4:1.0`); `usbN` são os hubs-raiz dos controladores.
        .filter(|name| !name.contains(':') && !name.starts_with("usb"))
        .filter_map(|name| {
            let interfaces: Vec<&String> = entries
                .iter()
                .filter(|e| {
                    e.strip_prefix(name.as_str())
                        .is_some_and(|r| r.starts_with(':'))
                })
                .collect();
            usb_device(fs, root, name, &interfaces)
        })
        .collect()
}

struct UsbInterface {
    class: u8,
    driver: Option<String>,
    modalias: Option<String>,
}

fn usb_device(fs: &dyn HostFs, root: &Path, name: &str, interfaces: &[&String]) -> Option<Device> {
    let dir = root.join(name);
    let vendor = read_hex_u16(fs, &dir.join("idVendor"))?;
    let product = read_hex_u16(fs, &dir.join("idProduct"))?;
    let device_class = read_hex_u8(fs, &dir.join("bDeviceClass")).unwrap_or(0);
    if device_class == 0x09 {
        return None; // hubs externos: só ruído para quem atualiza drivers
    }
    let manufacturer = read_trimmed(fs, &dir.join("manufacturer"));
    let product_name = read_trimmed(fs, &dir.join("product"));

    let interfaces: Vec<UsbInterface> = interfaces
        .iter()
        .map(|intf| {
            let path: PathBuf = root.join(intf.as_str());
            UsbInterface {
                class: read_hex_u8(fs, &path.join("bInterfaceClass")).unwrap_or(0xff),
                driver: link_name(fs, &path.join("driver")),
                modalias: read_trimmed(fs, &path.join("modalias")),
            }
        })
        .collect();

    let class_code = if matches!(device_class, 0x00 | 0xef | 0xff) {
        interfaces.first().map_or(device_class, |i| i.class)
    } else {
        device_class
    };
    let driver = interfaces.iter().find_map(|i| i.driver.clone());
    let module = driver
        .as_ref()
        .and_then(|d| link_name(fs, &Path::new(USB_DRIVERS).join(d).join("module")));
    let status = match (&driver, interfaces.is_empty()) {
        (Some(_), _) => DeviceStatus::Ok,
        (None, true) => DeviceStatus::Unknown,
        (None, false) => DeviceStatus::NoDriver,
    };
    let mut hardware_ids: Vec<String> = interfaces
        .iter()
        .filter_map(|i| i.modalias.clone())
        .collect();
    hardware_ids.dedup();
    if hardware_ids.is_empty() {
        hardware_ids.push(format!("usb:v{vendor:04X}p{product:04X}"));
    }

    Some(Device {
        id: DeviceId(format!("usb/{name}")),
        name: product_name
            .clone()
            .unwrap_or_else(|| format!("Dispositivo USB {vendor:04x}:{product:04x}")),
        class: usb_class(class_code),
        bus: Bus::Usb,
        vendor: Some(HwId {
            id: vendor,
            name: manufacturer,
        }),
        product: Some(HwId {
            id: product,
            name: product_name,
        }),
        hardware_ids,
        compatible_ids: Vec::new(),
        status,
        driver: driver.map(|name| kernel_driver(name, module)),
    })
}

fn usb_class(code: u8) -> DeviceClass {
    match code {
        0x01 => DeviceClass::Audio,
        0x02 | 0x0a => DeviceClass::Network,
        0x03 => DeviceClass::Input,
        0x06 | 0x0e => DeviceClass::Camera,
        0x07 => DeviceClass::Printer,
        0x08 => DeviceClass::Storage,
        0x09 => DeviceClass::System,
        0x11 => DeviceClass::Other("USB-C Billboard".into()),
        0xe0 => DeviceClass::Bluetooth,
        other => DeviceClass::Other(format!("usb-{other:02x}")),
    }
}

fn kernel_driver(name: String, module: Option<String>) -> DriverInfo {
    DriverInfo {
        origin: if module.is_some() {
            DriverOrigin::Unknown // definido depois, com /proc/modules e modinfo
        } else {
            DriverOrigin::KernelBuiltin
        },
        name,
        module,
        provider: None,
        version: None,
        date: None,
        inf_name: None,
        signer: None,
        package: None,
    }
}

fn read_hex_u16(fs: &dyn HostFs, path: &Path) -> Option<u16> {
    u16::from_str_radix(read_trimmed(fs, path)?.trim_start_matches("0x"), 16).ok()
}

fn read_hex_u8(fs: &dyn HostFs, path: &Path) -> Option<u8> {
    u8::from_str_radix(read_trimmed(fs, path)?.trim_start_matches("0x"), 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pci_class_mapping() {
        assert_eq!(pci_class(0x03, 0x00), DeviceClass::Display);
        assert_eq!(pci_class(0x02, 0x80), DeviceClass::Wireless);
        assert_eq!(pci_class(0x02, 0x00), DeviceClass::Network);
        assert_eq!(pci_class(0x04, 0x03), DeviceClass::Audio);
        assert_eq!(pci_class(0x0c, 0x03), DeviceClass::UsbController);
        assert_eq!(
            pci_class(0xff, 0xff),
            DeviceClass::Other("não classificada".into())
        );
        assert_eq!(pci_class(0x0e, 0x00), DeviceClass::Other("pci-0e00".into()));
    }
}
