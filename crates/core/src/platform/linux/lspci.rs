//! `lspci -vmm -nn -k -D`: nomes legíveis dos dispositivos PCI (o sysfs só tem os IDs).

use crate::exec::{CommandSpec, Tool};
use crate::model::Device;

pub(super) const KEY: &str = "linux.lspci";

pub(super) fn spec() -> CommandSpec {
    CommandSpec::read_only(KEY, Tool::Lspci, "Ler nomes dos dispositivos PCI (lspci)")
        .args(["-vmm", "-nn", "-k", "-D"])
        .c_locale()
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct LspciRecord {
    pub slot: String,
    pub class: Option<String>,
    pub vendor: Option<String>,
    pub device: Option<String>,
    pub driver: Option<String>,
    pub modules: Vec<String>,
}

/// Registros separados por linha em branco, campos `Chave:\tvalor`.
pub(super) fn parse(text: &str) -> Vec<LspciRecord> {
    let mut records = Vec::new();
    let mut current = LspciRecord::default();
    for line in text.lines().chain(std::iter::once("")) {
        if line.trim().is_empty() {
            if !current.slot.is_empty() {
                records.push(std::mem::take(&mut current));
            }
            current = LspciRecord::default();
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "Slot" => current.slot = value.to_owned(),
            "Class" => current.class = name_of(value),
            "Vendor" => current.vendor = name_of(value),
            "Device" => current.device = name_of(value),
            "Driver" => current.driver = Some(value.to_owned()),
            "Module" => current.modules.push(value.to_owned()),
            _ => {}
        }
    }
    records
}

/// `Intel Corporation [8086]` → `Intel Corporation`. O `lspci` escreve só `Device [0d57]`
/// quando o ID não está no `pci.ids`: isso não é um nome.
fn name_of(value: &str) -> Option<String> {
    let name = match value.rsplit_once(" [") {
        Some((name, id))
            if id.strip_suffix(']').is_some_and(|hex| {
                (4..=6).contains(&hex.len()) && hex.chars().all(|c| c.is_ascii_hexdigit())
            }) =>
        {
            name
        }
        _ => value,
    };
    let name = name.trim();
    (!name.is_empty() && name != "Device").then(|| name.to_owned())
}

/// Aplica os nomes do `lspci` aos dispositivos lidos do sysfs (casando pelo slot).
pub(super) fn apply_names(devices: &mut [Device], records: &[LspciRecord]) {
    for device in devices {
        let Some(slot) = device.id.0.strip_prefix("pci/") else {
            continue;
        };
        let Some(record) = records.iter().find(|r| r.slot == slot) else {
            continue;
        };
        if let Some(name) = &record.device {
            device.name.clone_from(name);
            if let Some(product) = device.product.as_mut() {
                product.name = Some(name.clone());
            }
        }
        if let (Some(vendor), Some(name)) = (device.vendor.as_mut(), &record.vendor) {
            vendor.name = Some(name.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Saída real (VM com dispositivos virtio) — note o `Device [0d57]` sem nome.
    const REAL_VM: &str = "Slot:\t0000:00:00.0\nClass:\tHost bridge [0600]\nVendor:\tIntel Corporation [8086]\nDevice:\tDevice [0d57]\nProgIf:\t00\n\nSlot:\t0000:00:01.0\nClass:\tUnassigned class [ffff]\nVendor:\tRed Hat, Inc. [1af4]\nDevice:\tVirtio 1.0 memory balloon [1045]\nSVendor:\tRed Hat, Inc. [1af4]\nSDevice:\tVirtio 1.0 memory balloon [1045]\nRev:\t01\nProgIf:\t00\nDriver:\tvirtio-pci\n";

    #[test]
    fn parses_real_output() {
        let records = parse(REAL_VM);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].slot, "0000:00:00.0");
        assert_eq!(records[0].vendor.as_deref(), Some("Intel Corporation"));
        assert_eq!(records[0].device, None, "`Device [0d57]` não é nome");
        assert_eq!(
            records[1].device.as_deref(),
            Some("Virtio 1.0 memory balloon")
        );
        assert_eq!(records[1].driver.as_deref(), Some("virtio-pci"));
    }

    #[test]
    fn keeps_brackets_that_are_part_of_the_name() {
        assert_eq!(
            name_of("TigerLake-LP GT2 [Iris Xe Graphics] [9a49]").as_deref(),
            Some("TigerLake-LP GT2 [Iris Xe Graphics]")
        );
    }
}
