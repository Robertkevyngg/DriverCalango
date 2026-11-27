//! Modelo de dados: sistema, inventário (dispositivos, drivers, módulos, firmware) e
//! candidatos a atualização. Tudo é `serde`; os JSON persistidos carregam [`SCHEMA_VERSION`].
//!
//! Estes tipos descrevem o que foi **lido** do sistema, por isso usam `String`. Ao virar
//! ação privilegiada, cada valor é convertido para um newtype validado ([`crate::validate`]).

use std::collections::BTreeMap;
use std::path::PathBuf;

use jiff::Timestamp;
use jiff::civil::Date;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::exec::Tool;

/// Versão do formato de todos os JSON persistidos (relatórios, planos, manifestos, auditoria).
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Platform {
    Windows,
    Linux,
}

// ---------------------------------------------------------------------------------------
// Sistema
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemInfo {
    pub platform: Platform,
    /// "Windows 11 Pro", "Ubuntu 24.04.1 LTS".
    pub os_name: String,
    /// "10.0.26100", "24.04".
    pub os_version: String,
    /// Linux: release do kernel (`/proc/sys/kernel/osrelease`).
    pub kernel: Option<String>,
    pub arch: String,
    pub distro: Option<DistroInfo>,
    /// Este processo roda como administrador/root?
    pub elevated: bool,
}

/// Linux: lido de `/etc/os-release`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DistroInfo {
    /// `ubuntu`, `fedora`, `arch`…
    pub id: String,
    /// `ID_LIKE` (`["debian"]`), usado para escolher o gerenciador em derivadas.
    pub id_like: Vec<String>,
    pub version_id: Option<String>,
    pub package_manager: Option<PackageManagerKind>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum PackageManagerKind {
    Apt,
    Dnf,
    Pacman,
}

/// O que existe nesta máquina. O scan degrada graciosamente: ferramenta ausente vira aviso.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Capabilities {
    pub tools: BTreeMap<Tool, ToolStatus>,
    /// Windows: Proteção do Sistema ativa no volume do sistema?
    pub system_restore_enabled: Option<bool>,
    /// Linux: daemon do fwupd acessível?
    pub fwupd_daemon: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum ToolStatus {
    Available {
        path: PathBuf,
        version: Option<String>,
    },
    Missing,
    Unusable {
        reason: String,
    },
}

// ---------------------------------------------------------------------------------------
// Inventário
// ---------------------------------------------------------------------------------------

/// Identificador estável de dispositivo.
/// - Windows: InstanceId PnP (`PCI\VEN_8086&DEV_15BC&SUBSYS_…\3&11583659&0&FE`).
/// - Linux: barramento + endereço sysfs (`pci/0000:00:1f.6`, `usb/1-4`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DeviceId(pub String);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    pub id: DeviceId,
    pub name: String,
    pub class: DeviceClass,
    pub bus: Bus,
    pub vendor: Option<HwId>,
    pub product: Option<HwId>,
    /// Windows: HardwareIDs (do mais para o menos específico). Linux: `modalias`.
    pub hardware_ids: Vec<String>,
    /// Windows: CompatibleIDs.
    pub compatible_ids: Vec<String>,
    pub status: DeviceStatus,
    pub driver: Option<DriverInfo>,
}

/// ID numérico PCI/USB + nome resolvido quando disponível (pci.ids, usb.ids, WMI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HwId {
    pub id: u16,
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum DeviceClass {
    Display,
    Network,
    Wireless,
    Bluetooth,
    Audio,
    Storage,
    UsbController,
    Input,
    Camera,
    Printer,
    Firmware,
    System,
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Bus {
    Pci,
    Usb,
    Acpi,
    Platform,
    Virtual,
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum DeviceStatus {
    Ok,
    /// Sem driver (Windows: código 28; Linux: sem o symlink `driver` no sysfs).
    NoDriver,
    Disabled,
    /// Windows: `ConfigManagerErrorCode`. Sempre o código numérico — nunca texto, que é localizado.
    Error {
        code: u32,
    },
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverInfo {
    /// Windows: nome do serviço do driver. Linux: módulo do kernel (`iwlwifi`).
    pub name: String,
    pub provider: Option<String>,
    /// Texto original (`31.0.15.5222`; no Linux muitas vezes ausente em módulos da árvore).
    pub version: Option<String>,
    pub date: Option<Date>,
    /// Windows: nome publicado no Driver Store (`oem42.inf`), usado pelo backup.
    pub inf_name: Option<String>,
    pub signer: Option<String>,
    pub origin: DriverOrigin,
    /// Linux: pacote dono do arquivo `.ko` (base para backup/rollback via gerenciador).
    pub package: Option<PackageRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DriverOrigin {
    /// Windows: driver nativo (INF fora do padrão `oemNN.inf`); o próprio Windows o restaura.
    WindowsInbox,
    /// Windows: pacote de terceiro no Driver Store (`oemNN.inf`).
    WindowsOem,
    /// Linux: módulo da árvore oficial do kernel.
    KernelInTree,
    /// Linux: compilado dentro do kernel (sem `.ko`).
    KernelBuiltin,
    /// Linux: fora da árvore (DKMS, akmods, proprietário).
    KernelOutOfTree {
        dkms: bool,
    },
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageRef {
    pub manager: PackageManagerKind,
    pub name: String,
    pub version: String,
    pub arch: Option<String>,
}

/// Linux: `/proc/modules` + `/sys/module/<nome>/` + `modinfo` (só para módulos vinculados).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelModule {
    pub name: String,
    pub version: Option<String>,
    pub srcversion: Option<String>,
    /// Assinatura do módulo (`modinfo -F signer`): relevante para Secure Boot/MOK com DKMS.
    pub signer: Option<String>,
    pub in_tree: Option<bool>,
    pub filename: Option<PathBuf>,
    pub used_by: Vec<String>,
}

/// Linux: `fwupdmgr get-devices --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirmwareDevice {
    /// `DeviceId` do fwupd (SHA-1 hex).
    pub id: String,
    pub name: String,
    pub vendor: Option<String>,
    pub version: Option<String>,
    pub plugin: Option<String>,
    pub guids: Vec<String>,
    /// Flags do fwupd (`updatable`, `needs-reboot`, `require-ac`…).
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Inventory {
    pub devices: Vec<Device>,
    pub kernel_modules: Vec<KernelModule>,
    pub firmware: Vec<FirmwareDevice>,
}

/// Falha parcial do scan (ex.: "`lsusb` não instalado", "daemon do fwupd não responde").
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanWarning {
    pub origin: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema_version: u32,
    pub id: Uuid,
    pub started_at: Timestamp,
    pub finished_at: Timestamp,
    pub system: SystemInfo,
    pub capabilities: Capabilities,
    pub inventory: Inventory,
    pub warnings: Vec<ScanWarning>,
}

// ---------------------------------------------------------------------------------------
// Atualizações
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum SourceKind {
    /// Windows Update via `Microsoft.Update.Session` (drivers e firmware UEFI em cápsula).
    WindowsUpdate,
    /// Pasta local de pacotes `.inf` escolhida pelo usuário.
    LocalInfRepository,
    /// fwupd / LVFS.
    Fwupd,
    /// Repositórios oficiais da distro (`linux-firmware`, drivers, DKMS).
    DistroPackages,
    /// `ubuntu-drivers` (drivers proprietários recomendados no Ubuntu).
    UbuntuDrivers,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCandidate {
    /// Estável dentro de um scan: `"<fonte>:<chave>"`.
    pub id: String,
    pub kind: UpdateKind,
    pub target: UpdateTarget,
    pub title: String,
    pub current_version: Option<String>,
    pub available_version: Option<String>,
    pub release_date: Option<Date>,
    pub download_size: Option<u64>,
    pub reboot: RebootRequirement,
    pub risk: RiskLevel,
    /// fwupd: `Urgency` da release.
    pub urgency: Option<Urgency>,
    pub description: Option<String>,
    /// Dados da fonte necessários para planejar a instalação (revalidados pelo planner).
    pub locator: SourceLocator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpdateKind {
    Driver,
    Firmware,
    Package,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpdateTarget {
    Device(DeviceId),
    Firmware { device_id: String },
    Package { name: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RebootRequirement {
    No,
    Possible,
    Required,
}

/// `High` (ex.: firmware UEFI/BIOS) nunca entra em "atualizar tudo": exige seleção explícita.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Urgency {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "kebab-case")]
pub enum SourceLocator {
    WindowsUpdate {
        update_id: Uuid,
        revision: u32,
    },
    LocalInfRepository {
        inf_path: PathBuf,
    },
    Fwupd {
        device_id: String,
        version: String,
        remote_id: Option<String>,
    },
    DistroPackages {
        manager: PackageManagerKind,
        name: String,
        version: String,
    },
    UbuntuDrivers {
        driver: String,
    },
}

impl SourceLocator {
    pub const fn kind(&self) -> SourceKind {
        match self {
            Self::WindowsUpdate { .. } => SourceKind::WindowsUpdate,
            Self::LocalInfRepository { .. } => SourceKind::LocalInfRepository,
            Self::Fwupd { .. } => SourceKind::Fwupd,
            Self::DistroPackages { .. } => SourceKind::DistroPackages,
            Self::UbuntuDrivers { .. } => SourceKind::UbuntuDrivers,
        }
    }
}
