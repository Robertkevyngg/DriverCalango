//! Assistente oficial para localizar downloads de drivers por Hardware ID (PCI/USB).
//!
//! Sem scraping nem sites de terceiros: gera buscas diretas em catálogos oficiais
//! (Microsoft Update Catalog por Hardware ID, Linux Hardware DB por `VID:PID`, LVFS/fwupd)
//! e nos portais oficiais de suporte do fabricante do chip e do OEM (via *subsystem vendor*).
//! Também identifica dispositivos que normalmente não exigem driver no Linux (ex.: USB-C
//! Billboard e controladores auxiliares de chipset).

use serde::{Deserialize, Serialize};

use crate::model::{Bus, Device, DeviceClass, DeviceId, Platform};

/// Tipo de link oficial retornado para ajudar o usuário a baixar/diagnosticar o driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LookupLinkKind {
    /// Busca direta pelo Hardware ID no Microsoft Update Catalog (pacotes WHQL `.cab`/`.inf`).
    MicrosoftCatalog,
    /// Portal oficial do fabricante do chip (Intel, NVIDIA, AMD, Realtek…).
    ChipVendor,
    /// Portal oficial do fabricante do notebook/placa-mãe (detectado pelo subsystem vendor).
    OemVendor,
    /// Base de compatibilidade Linux (`linux-hardware.org`) por `VID:PID`.
    LinuxHardwareDb,
    /// Linux Vendor Firmware Service (LVFS / fwupd).
    Lvfs,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LookupLink {
    pub kind: LookupLinkKind,
    pub label: String,
    pub url: String,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverLookup {
    pub device_id: DeviceId,
    pub device_name: String,
    /// Hardware ID principal formatado para busca/cópia (`PCI\VEN_8086&DEV_464F` ou `USB\VID_…`).
    pub primary_hardware_id: Option<String>,
    /// Par hexadecimal `vid:pid` (ex.: `8086:464f`).
    pub vid_pid: Option<String>,
    /// Fabricante conhecido do chip.
    pub vendor_name: Option<String>,
    /// Fabricante OEM do equipamento (extraído do subsystem vendor PCI, ex.: Acer, Dell, Lenovo).
    pub oem_name: Option<String>,
    /// `true` quando o dispositivo normalmente não precisa de driver neste SO.
    pub likely_optional: bool,
    /// Diagnóstico e instruções práticas de instalação segura.
    pub advice: String,
    /// Links oficiais diretos (nunca agregadores terceiros).
    pub links: Vec<LookupLink>,
}

struct VendorPortal {
    name: &'static str,
    url: &'static str,
    note: &'static str,
}

fn chip_vendor_portal(vendor_id: u16) -> Option<VendorPortal> {
    Some(match vendor_id {
        0x10de => VendorPortal {
            name: "NVIDIA",
            url: "https://www.nvidia.com/Download/index.aspx",
            note: "Portal oficial de drivers GeForce / RTX / Workstation (no Windows também via --vendor-tools)",
        },
        0x1002 | 0x1022 => VendorPortal {
            name: "AMD",
            url: "https://www.amd.com/en/support/download/drivers.html",
            note: "Drivers oficiais AMD Radeon e Chipset (no Linux usa o driver embutido amdgpu + linux-firmware)",
        },
        0x8086 | 0x8087 => VendorPortal {
            name: "Intel",
            url: "https://www.intel.com/content/www/us/en/download-center/home.html",
            note: "Central oficial de downloads da Intel (GPU, Wi-Fi, Bluetooth, Chipset, RST/VMD)",
        },
        0x10ec | 0x0bda => VendorPortal {
            name: "Realtek",
            url: "https://www.realtek.com/Download/Index",
            note: "Portal oficial Realtek (Ethernet, Wi-Fi, Áudio HD e leitor de cartão)",
        },
        0x14e4 | 0x0a5c => VendorPortal {
            name: "Broadcom",
            url: "https://www.broadcom.com/support/download-search",
            note: "Suporte oficial Broadcom (rede/Wi-Fi/Bluetooth)",
        },
        0x17cb | 0x168c | 0x0cf3 => VendorPortal {
            name: "Qualcomm / Atheros",
            url: "https://www.qualcomm.com/support",
            note: "Drivers Qualcomm/Atheros normalmente são distribuídos via Windows Update / OEM / linux-firmware",
        },
        0x14c3 | 0x0e8d => VendorPortal {
            name: "MediaTek",
            url: "https://www.mediatek.com/products",
            note: "Drivers MediaTek Wi-Fi/Bluetooth vêm pelo Windows Update, OEM do notebook ou linux-firmware",
        },
        0x046d => VendorPortal {
            name: "Logitech",
            url: "https://support.logi.com/",
            note: "Suporte oficial Logitech (Logi Options+, G HUB e firmware)",
        },
        0x1532 => VendorPortal {
            name: "Razer",
            url: "https://mysupport.razer.com/",
            note: "Suporte oficial Razer (drivers e firmware)",
        },
        0x1b1c => VendorPortal {
            name: "Corsair",
            url: "https://www.corsair.com/downloads",
            note: "Downloads oficiais Corsair",
        },
        0x056a => VendorPortal {
            name: "Wacom",
            url: "https://www.wacom.com/support/product-support/drivers",
            note: "Drivers oficiais Wacom",
        },
        0x144d => VendorPortal {
            name: "Samsung",
            url: "https://semiconductor.samsung.com/consumer-storage/support/tools/",
            note: "Drivers NVMe e ferramentas oficiais Samsung",
        },
        0x15b7 | 0x1b96 => VendorPortal {
            name: "Western Digital / SanDisk",
            url: "https://support-en.wd.com/",
            note: "Suporte oficial Western Digital / SanDisk",
        },
        0x1102 => VendorPortal {
            name: "Creative",
            url: "https://support.creative.com/",
            note: "Drivers oficiais Creative Sound Blaster",
        },
        0x0403 => VendorPortal {
            name: "FTDI",
            url: "https://ftdichip.com/drivers/",
            note: "Drivers oficiais USB-Serial FTDI",
        },
        0x10c4 => VendorPortal {
            name: "Silicon Labs",
            url: "https://www.silabs.com/developers/usb-to-uart-bridge-vcp-drivers",
            note: "Drivers oficiais CP210x USB-UART",
        },
        0x04a9 => VendorPortal {
            name: "Canon",
            url: "https://www.usa.canon.com/support",
            note: "Drivers oficiais Canon",
        },
        0x04b8 => VendorPortal {
            name: "Epson",
            url: "https://epson.com/Support/sl/s",
            note: "Drivers oficiais Epson",
        },
        0x04f9 => VendorPortal {
            name: "Brother",
            url: "https://support.brother.com/",
            note: "Drivers oficiais Brother",
        },
        0x03f0 => VendorPortal {
            name: "HP",
            url: "https://support.hp.com/drivers",
            note: "Central oficial de drivers HP",
        },
        _ => return None,
    })
}

fn oem_portal(subsystem_vendor: u16) -> Option<VendorPortal> {
    Some(match subsystem_vendor {
        0x1025 => VendorPortal {
            name: "Acer",
            url: "https://www.acer.com/support/drivers-and-manuals",
            note: "Drivers oficiais do notebook/desktop Acer (busque pelo modelo ou SNID)",
        },
        0x1028 => VendorPortal {
            name: "Dell",
            url: "https://www.dell.com/support/home/drivers",
            note: "Drivers oficiais Dell (busque pela Service Tag)",
        },
        0x103c => VendorPortal {
            name: "HP",
            url: "https://support.hp.com/drivers",
            note: "Drivers oficiais HP (busque pelo número de série ou modelo)",
        },
        0x17aa => VendorPortal {
            name: "Lenovo",
            url: "https://pcsupport.lenovo.com/",
            note: "Drivers oficiais Lenovo (ThinkPad, IdeaPad, Legion)",
        },
        0x1043 | 0x0b05 => VendorPortal {
            name: "ASUS",
            url: "https://www.asus.com/support/download-center/",
            note: "Central oficial de downloads ASUS (placas-mãe e notebooks)",
        },
        0x1462 => VendorPortal {
            name: "MSI",
            url: "https://www.msi.com/support/download",
            note: "Drivers oficiais MSI",
        },
        0x1458 => VendorPortal {
            name: "Gigabyte",
            url: "https://www.gigabyte.com/Support",
            note: "Drivers oficiais Gigabyte",
        },
        0x1849 => VendorPortal {
            name: "ASRock",
            url: "https://www.asrock.com/support/",
            note: "Drivers oficiais ASRock",
        },
        0x144d => VendorPortal {
            name: "Samsung",
            url: "https://www.samsung.com/support/",
            note: "Suporte oficial Samsung (Galaxy Book / notebooks)",
        },
        0x1558 => VendorPortal {
            name: "Clevo",
            url: "https://www.clevo.com.tw/clevo_down.asp",
            note: "Drivers oficiais da plataforma Clevo (Avell e parceiros)",
        },
        0xf111 => VendorPortal {
            name: "Framework",
            url: "https://knowledgebase.frame.work/",
            note: "Pacotes oficiais de drivers e BIOS Framework",
        },
        _ => return None,
    })
}

fn parse_hex_u16(s: &str) -> Option<u16> {
    u16::from_str_radix(s, 16).ok()
}

/// Extrai `subsystem vendor` de `pci:v00008086d000009ABsv00001025...` ou `SUBSYS_170F1025`.
fn extract_subsystem_vendor(hardware_ids: &[String]) -> Option<u16> {
    for raw in hardware_ids {
        // Linux modalias: `sv0000XXXX` (8 dígitos hex, os 4 últimos são o vendor ID).
        if let Some(pos) = raw.find("sv") {
            let after = &raw[pos + 2..];
            if after
                .as_bytes()
                .get(..8)
                .is_some_and(|b| b.iter().all(u8::is_ascii_hexdigit))
                && let Some(id) = parse_hex_u16(&after[4..8])
                && id != 0
                && id != 0xffff
            {
                return Some(id);
            }
        }
        // Windows Hardware ID: `SUBSYS_<4 hex device><4 hex vendor>`.
        let upper = raw.to_ascii_uppercase();
        if let Some(pos) = upper.find("SUBSYS_") {
            let after = &upper[pos + 7..];
            if after
                .as_bytes()
                .get(..8)
                .is_some_and(|b| b.iter().all(u8::is_ascii_hexdigit))
                && let Some(id) = parse_hex_u16(&after[4..8])
                && id != 0
                && id != 0xffff
            {
                return Some(id);
            }
        }
    }
    None
}

fn is_usb_billboard(device: &Device) -> bool {
    if device.bus != Bus::Usb {
        return false;
    }
    matches!(&device.class, DeviceClass::Other(s) if s == "usb-11" || s == "USB-C Billboard")
        || device
            .hardware_ids
            .iter()
            .any(|id| id.contains("ic11") || id.contains("dc11"))
}

fn is_chipset_aux_pci(device: &Device, vid: Option<u16>, pid: Option<u16>) -> bool {
    if device.bus != Bus::Pci {
        return false;
    }
    // Intel RST VMD Managed Controller dummy (8086:09AB) ou PCI base class 0x08 sub 0x80
    // (periférico genérico de sistema, como Intel GNA 8086:464F).
    (vid == Some(0x8086) && matches!(pid, Some(0x09ab | 0x464f | 0x467e | 0xa74f)))
        || device
            .hardware_ids
            .iter()
            .any(|id| id.to_ascii_lowercase().contains("bc08sc80"))
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte));
            }
            _ => {
                use std::fmt::Write as _;
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

/// Verificação leve (sem alocações) para saber se o dispositivo é normalmente opcional neste SO
/// (ex.: USB-C Billboard ou controlador auxiliar de chipset no Linux).
pub fn is_likely_optional(platform: Platform, device: &Device) -> bool {
    if platform != Platform::Linux {
        return false;
    }
    let vid = device.vendor.as_ref().map(|v| v.id);
    let pid = device.product.as_ref().map(|p| p.id);
    is_usb_billboard(device) || is_chipset_aux_pci(device, vid, pid)
}

/// Monta o diagnóstico e os links oficiais de download para um dispositivo do inventário.
pub fn lookup(platform: Platform, device: &Device) -> DriverLookup {
    let vid = device.vendor.as_ref().map(|v| v.id);
    let pid = device.product.as_ref().map(|p| p.id);
    let subsys_vendor = extract_subsystem_vendor(&device.hardware_ids);

    let vid_pid = match (vid, pid) {
        (Some(v), Some(p)) => Some(format!("{v:04x}:{p:04x}")),
        _ => None,
    };
    let primary_hardware_id = match (&device.bus, vid, pid) {
        (Bus::Pci, Some(v), Some(p)) => Some(format!(r"PCI\VEN_{v:04X}&DEV_{p:04X}")),
        (Bus::Usb, Some(v), Some(p)) => Some(format!(r"USB\VID_{v:04X}&PID_{p:04X}")),
        _ => device.hardware_ids.first().cloned(),
    };

    let vendor_portal = vid.and_then(chip_vendor_portal);
    let vendor_name = vendor_portal
        .as_ref()
        .map(|p| p.name.to_owned())
        .or_else(|| device.vendor.as_ref().and_then(|v| v.name.clone()));

    let oem_portal = subsys_vendor
        .filter(|sv| Some(*sv) != vid)
        .and_then(oem_portal);
    let oem_name = oem_portal.as_ref().map(|p| p.name.to_owned());

    let billboard = is_usb_billboard(device);
    let aux_pci = is_chipset_aux_pci(device, vid, pid);
    let likely_optional = platform == Platform::Linux && (billboard || aux_pci);

    let advice = if billboard {
        match platform {
            Platform::Linux => "Dispositivo USB-C Billboard (classe 0x11): apenas informa recursos de vídeo USB-C Alt-Mode e não precisa de driver de kernel no Linux. Se houver atualização de firmware, ela aparece via fwupd/LVFS.".into(),
            Platform::Windows => "Dispositivo USB-C Billboard: normalmente usa o driver embutido do Windows; consulte o Windows Update ou o Microsoft Update Catalog pelo ID abaixo se estiver com erro.".into(),
        }
    } else if aux_pci {
        match platform {
            Platform::Linux => "Controlador auxiliar do chipset (classe PCI 08:80): no Linux não exige driver de kernel para o sistema funcionar normalmente (ex.: Intel GNA / RST VMD auxiliar).".into(),
            Platform::Windows => "Controlador auxiliar do chipset: baixe o pacote oficial no Microsoft Update Catalog pelo Hardware ID abaixo ou no portal do fabricante, extraia o .inf e instale em Configurações → Pasta de drivers (.inf).".into(),
        }
    } else {
        match platform {
            Platform::Windows => "Baixe o driver oficial pelo Microsoft Update Catalog (busca direta pelo Hardware ID) ou pelo site do fabricante. Depois de extrair a pasta com o arquivo .inf, informe essa pasta em Configurações → Pasta de drivers (.inf) (ou `--inf-dir` na CLI) para o DriverCalango verificar a assinatura WHQL, fazer backup e instalar com segurança.".into(),
            Platform::Linux => "No Linux, drivers vêm do kernel, do pacote linux-firmware ou de pacotes da distro (ex.: ubuntu-drivers / DKMS). Consulte o Linux Hardware DB pelo ID abaixo para ver qual módulo ou versão do kernel suporta este chip, ou use 'Buscar atualizações' para checar os repositórios oficiais e o LVFS.".into(),
        }
    };

    let mut links = Vec::new();

    if platform == Platform::Windows
        && let Some(hw_id) = &primary_hardware_id
    {
        links.push(LookupLink {
            kind: LookupLinkKind::MicrosoftCatalog,
            label: format!("Microsoft Update Catalog ({hw_id})"),
            url: format!(
                "https://www.catalog.update.microsoft.com/Search.aspx?q={}",
                percent_encode_query(hw_id)
            ),
            note: "Busca direta de pacotes .cab/.inf oficiais assinados (WHQL) pelo Hardware ID"
                .into(),
        });
    }

    if platform == Platform::Linux
        && let (Some(v), Some(p)) = (vid, pid)
    {
        links.push(LookupLink {
            kind: LookupLinkKind::LinuxHardwareDb,
            label: format!("Linux Hardware DB ({v:04x}:{p:04x})"),
            url: format!(
                "https://linux-hardware.org/?view=search&vendorid={v:04x}&deviceid={p:04x}"
            ),
            note: "Verifica qual módulo do kernel, pacote ou firmware Linux oferece suporte a este chip"
                .into(),
        });
    }

    if let Some(portal) = vendor_portal {
        links.push(LookupLink {
            kind: LookupLinkKind::ChipVendor,
            label: format!("Downloads oficiais — {}", portal.name),
            url: portal.url.to_owned(),
            note: portal.note.to_owned(),
        });
    }

    if let Some(portal) = oem_portal {
        links.push(LookupLink {
            kind: LookupLinkKind::OemVendor,
            label: format!("Suporte do fabricante do equipamento — {}", portal.name),
            url: portal.url.to_owned(),
            note: portal.note.to_owned(),
        });
    }

    if platform == Platform::Linux && (billboard || device.class == DeviceClass::Firmware) {
        links.push(LookupLink {
            kind: LookupLinkKind::Lvfs,
            label: "LVFS / fwupd (firmware oficial Linux)".into(),
            url: "https://fwupd.org/lvfs/devices/".into(),
            note: "Catálogo oficial de firmware suportado pelo fwupd no Linux".into(),
        });
    }

    if platform == Platform::Linux
        && let Some(hw_id) = &primary_hardware_id
    {
        links.push(LookupLink {
            kind: LookupLinkKind::MicrosoftCatalog,
            label: format!("Microsoft Update Catalog ({hw_id})"),
            url: format!(
                "https://www.catalog.update.microsoft.com/Search.aspx?q={}",
                percent_encode_query(hw_id)
            ),
            note: "Útil para referência do driver oficial ou se você usa dual-boot com Windows"
                .into(),
        });
    }

    DriverLookup {
        device_id: device.id.clone(),
        device_name: device.name.clone(),
        primary_hardware_id,
        vid_pid,
        vendor_name,
        oem_name,
        likely_optional,
        advice,
        links,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DeviceStatus, HwId};

    fn sample_pci(vendor: u16, product: u16, modalias: &str, name: &str) -> Device {
        Device {
            id: DeviceId("pci/0000:00:08.0".into()),
            name: name.into(),
            class: DeviceClass::System,
            bus: Bus::Pci,
            vendor: Some(HwId {
                id: vendor,
                name: Some("Intel Corporation".into()),
            }),
            product: Some(HwId {
                id: product,
                name: Some(name.into()),
            }),
            hardware_ids: vec![modalias.into()],
            compatible_ids: Vec::new(),
            status: DeviceStatus::NoDriver,
            driver: None,
        }
    }

    #[test]
    fn builds_official_catalog_vendor_and_oem_links() {
        let dev = sample_pci(
            0x8086,
            0x464f,
            "pci:v00008086d0000464Fsv00001025sd0000170Fbc08sc80i00",
            "12th Gen Core Processor Gaussian & Neural Accelerator",
        );

        let linux = lookup(Platform::Linux, &dev);
        assert!(linux.likely_optional);
        assert_eq!(
            linux.primary_hardware_id.as_deref(),
            Some(r"PCI\VEN_8086&DEV_464F")
        );
        assert_eq!(linux.vendor_name.as_deref(), Some("Intel"));
        assert_eq!(linux.oem_name.as_deref(), Some("Acer"));
        assert!(
            linux
                .links
                .iter()
                .any(|l| l.kind == LookupLinkKind::LinuxHardwareDb
                    && l.url.contains("vendorid=8086&deviceid=464f"))
        );
        assert!(
            linux
                .links
                .iter()
                .any(|l| l.kind == LookupLinkKind::OemVendor && l.url.contains("acer.com"))
        );

        let windows = lookup(Platform::Windows, &dev);
        assert!(!windows.likely_optional);
        assert_eq!(windows.links[0].kind, LookupLinkKind::MicrosoftCatalog);
        assert!(windows.links[0].url.contains("PCI%5CVEN_8086%26DEV_464F"));
    }

    #[test]
    fn recognizes_usb_billboard_and_windows_subsys_oem() {
        let usb = Device {
            id: DeviceId("usb/1-2.4".into()),
            name: "USB C Video Adaptor".into(),
            class: DeviceClass::Other("USB-C Billboard".into()),
            bus: Bus::Usb,
            vendor: Some(HwId {
                id: 0x25a4,
                name: Some("USB C".into()),
            }),
            product: Some(HwId {
                id: 0x9311,
                name: Some("USB C Video Adaptor".into()),
            }),
            hardware_ids: vec!["usb:v25A4p9311d0201dc00dsc00dp00ic11isc00ip00in00".into()],
            compatible_ids: Vec::new(),
            status: DeviceStatus::NoDriver,
            driver: None,
        };
        let linux = lookup(Platform::Linux, &usb);
        assert!(linux.likely_optional);
        assert!(linux.links.iter().any(|l| l.kind == LookupLinkKind::Lvfs));

        let win_gpu = Device {
            id: DeviceId(r"PCI\VEN_10DE&DEV_28E0".into()),
            name: "NVIDIA GeForce RTX 4060 Laptop GPU".into(),
            class: DeviceClass::Display,
            bus: Bus::Pci,
            vendor: Some(HwId {
                id: 0x10de,
                name: Some("NVIDIA".into()),
            }),
            product: Some(HwId {
                id: 0x28e0,
                name: None,
            }),
            hardware_ids: vec![r"PCI\VEN_10DE&DEV_28E0&SUBSYS_170F1025&REV_A1".into()],
            compatible_ids: Vec::new(),
            status: DeviceStatus::NoDriver,
            driver: None,
        };
        let win = lookup(Platform::Windows, &win_gpu);
        assert!(!win.likely_optional);
        assert_eq!(win.vendor_name.as_deref(), Some("NVIDIA"));
        assert_eq!(win.oem_name.as_deref(), Some("Acer"));
    }

    #[test]
    fn non_ascii_hardware_ids_never_panic_on_subsystem_extraction() {
        let ids = vec![
            "pci:v00008086d0000464Fsvéééé".to_owned(),
            "PCI\\VEN_8086&DEV_464F&SUBSYS_éééééééé".to_owned(),
            "pci:v00008086sv00001025sd0000170F".to_owned(),
        ];
        assert_eq!(extract_subsystem_vendor(&ids), Some(0x1025));
    }
}
