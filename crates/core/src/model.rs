//! Modelo de dados: sistema, inventário (dispositivos, drivers, módulos, firmware) e
//! candidatos a atualização. Tudo é `serde`; os JSON persistidos carregam [`SCHEMA_VERSION`].
//!
//! Estes tipos descrevem o que foi **lido** do sistema, por isso usam `String`. Ao virar
//! ação privilegiada, cada valor é convertido para um newtype validado ([`crate::validate`]).

use std::collections::BTreeMap;
use std::fmt;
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

impl Platform {
    /// Plataforma deste binário, se suportada.
    pub const fn current() -> Option<Self> {
        if cfg!(target_os = "windows") {
            Some(Self::Windows)
        } else if cfg!(target_os = "linux") {
            Some(Self::Linux)
        } else {
            None
        }
    }
}

impl fmt::Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Windows => "Windows",
            Self::Linux => "Linux",
        })
    }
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
    pub host: HostFingerprint,
}

/// Identifica a máquina e o boot **só por hashes** — o `machine-id`/`MachineGuid` cru nunca
/// é gravado em relatório, plano ou log. Planos só valem para a máquina e o boot de origem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostFingerprint {
    pub machine: String,
    pub boot: String,
}

impl HostFingerprint {
    /// Windows: `MachineGuid` + horário do último boot.
    /// Linux: `/etc/machine-id` + `/proc/sys/kernel/random/boot_id`.
    pub fn from_raw(machine_id: &str, boot_id: &str) -> Self {
        let hash = |domain: &str, value: &str| {
            let digest = crate::validate::Sha256Digest::of(
                format!("drivercalango:{domain}:{}", value.trim()).as_bytes(),
            );
            digest.to_string()[..32].to_owned()
        };
        Self {
            machine: hash("machine", machine_id),
            boot: hash("boot", boot_id),
        }
    }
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
    /// Sistema imutável (`rpm-ostree`, Silverblue/Bazzite, SteamOS, openSUSE MicroOS):
    /// `/usr` é somente leitura e `dnf`/`zypper` tradicionais não se aplicam.
    #[serde(default)]
    pub immutable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum PackageManagerKind {
    Apt,
    Dnf,
    Zypper,
    Pacman,
}

impl fmt::Display for PackageManagerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Apt => "apt",
            Self::Dnf => "dnf",
            Self::Zypper => "zypper",
            Self::Pacman => "pacman",
        })
    }
}

/// Estado de energia (tomada vs bateria), relevante antes de gravar firmware (UEFI/BIOS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerStatus {
    pub on_ac: bool,
    pub battery_percent: Option<u8>,
}

/// Pacote de driver de terceiro publicado no Windows Driver Store (`oemNN.inf`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverStorePackage {
    pub published_name: String,
    pub original_name: Option<String>,
    pub provider: Option<String>,
    pub version: Option<String>,
    pub date: Option<Date>,
    pub size_bytes: u64,
    /// Referenciado atualmente por algum dispositivo ativo (`Win32_PnPSignedDriver` ou extensão DCH).
    pub in_use: bool,
    /// Outro pacote com o mesmo `.inf` original está em uso (versão antiga obsoleta).
    pub superseded: bool,
    /// Pacote é uma extensão DCH (`DEVPKEY_Device_DriverExtendedInfs`) de um dispositivo ativo.
    #[serde(default)]
    pub dch_extension: bool,
    /// Associado a um periférico desconectado no momento (ex.: impressora/dock/headset USB).
    #[serde(default)]
    pub disconnected: bool,
}

/// Kernel instalado no Linux (usado pela limpeza segura de kernels antigos).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledKernel {
    pub package: String,
    pub version: String,
    pub size_bytes: u64,
    /// Kernel atualmente em execução (`uname -r`): NUNCA pode ser removido.
    pub running: bool,
    /// Último kernel anterior mantido como fallback seguro: NUNCA é selecionado automaticamente.
    pub fallback: bool,
    /// Elegível para remoção segura (mais antigo que o atual + fallback).
    pub removable: bool,
}

/// Revisão antiga desativada de um Snap (Linux).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisabledSnap {
    pub name: String,
    pub revision: String,
    pub version: String,
}

/// Relatório somente-leitura de pacotes órfãos / revisões desabilitadas (Linux).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanReport {
    pub apt_autoremove: Vec<String>,
    pub disabled_snaps: Vec<DisabledSnap>,
}

impl OrphanReport {
    pub fn is_empty(&self) -> bool {
        self.apt_autoremove.is_empty() && self.disabled_snaps.is_empty()
    }

    pub fn total_items(&self) -> usize {
        self.apt_autoremove.len() + self.disabled_snaps.len()
    }
}

/// O que existe nesta máquina. O scan degrada graciosamente: ferramenta ausente vira aviso.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Capabilities {
    pub tools: BTreeMap<Tool, ToolStatus>,
    /// Windows: Proteção do Sistema ativa no volume do sistema?
    pub system_restore_enabled: Option<bool>,
    /// Windows: atualizações gerenciadas por WSUS/política corporativa?
    pub windows_update_managed: Option<bool>,
    /// Linux: daemon do fwupd acessível?
    pub fwupd_daemon: Option<bool>,
    /// Linux: UEFI Secure Boot ativo (relevante para módulos DKMS/proprietários)?
    #[serde(default)]
    pub secure_boot: Option<bool>,
    /// Windows: estado da bateria/carregador (evita gravar firmware fora da tomada).
    #[serde(default)]
    pub power: Option<PowerStatus>,
    /// Windows: fabricante do computador (`Win32_ComputerSystem.Manufacturer`, ex.: Dell, Lenovo, HP).
    #[serde(default)]
    pub hardware_vendor: Option<String>,
    /// O sistema operacional sinaliza que há um reinício pendente?
    /// Linux: `/var/run/reboot-required` ou `/run/reboot-required`;
    /// Windows: chaves `CBS\RebootPending` / `WindowsUpdate\Auto Update\RebootRequired`.
    #[serde(default)]
    pub reboot_required: Option<bool>,
    /// Espaço livre em bytes no volume de sistema/backups (para o checklist de pré-voo).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub free_disk_bytes: Option<u64>,
    /// Linux: espaço livre em bytes em `/boot` (relevante para atualizações de kernel/initramfs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_free_bytes: Option<u64>,
    /// Windows: proteção BitLocker ativa no volume do sistema (aviso pré-voo antes de firmware UEFI/TPM).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitlocker_protected: Option<bool>,
    /// Linux: existe ao menos uma chave MOK registrada no Secure Boot (`mokutil --list-enrolled`)?
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mok_enrolled: Option<bool>,
}

impl Capabilities {
    pub fn has(&self, tool: Tool) -> bool {
        matches!(self.tools.get(&tool), Some(ToolStatus::Available { .. }))
    }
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
    /// Windows: nome do serviço do driver. Linux: driver vinculado no sysfs (`xhci_hcd`).
    pub name: String,
    /// Linux: módulo que fornece o driver (`xhci_pci`); `None` se compilado no kernel.
    #[serde(default)]
    pub module: Option<String>,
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
    #[serde(default)]
    pub category: Option<PackageCategory>,
}

/// Por que um pacote interessa ao DriverCalango (define risco e necessidade de reinício).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PackageCategory {
    Kernel,
    Firmware,
    Microcode,
    GpuDriver,
    /// Módulo fora da árvore (DKMS/akmods).
    KernelModule,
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
    /// Linux: pacotes instalados de kernel, firmware, microcódigo e drivers (regras em
    /// `platform/linux/driver_packages.json`). Base do backup e da busca por atualizações.
    pub driver_packages: Vec<PackageRef>,
    /// Linux: os demais pacotes instalados (aplicativos e bibliotecas), sem categoria.
    #[serde(default)]
    pub system_packages: Vec<PackageRef>,
    /// Aplicativos fora do gerenciador da distro (snaps, Flatpaks).
    #[serde(default)]
    pub applications: Vec<InstalledApp>,
    /// Linux: módulos DKMS (`modulo/versão`) que não estão compilados/instalados para o
    /// kernel atualmente em execução (elegíveis para `calango repair-dkms`).
    #[serde(default)]
    pub broken_dkms_modules: Vec<String>,
}

/// Aplicativo instalado por um gerenciador de apps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledApp {
    /// Mesmo formato do alvo: `snap:<nome>`, `flatpak:system:<ref>`, `flatpak:user:<ref>`.
    pub id: String,
    pub name: String,
    pub version: Option<String>,
    /// Snap: revisão; Flatpak: commit implantado.
    pub revision: Option<String>,
}

impl Inventory {
    pub fn device(&self, id: &DeviceId) -> Option<&Device> {
        self.devices.iter().find(|d| &d.id == id)
    }
}

/// Falha parcial do scan (ex.: "`lsusb` não instalado", "daemon do fwupd não responde").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Demais pacotes da distro (aplicativos e bibliotecas), pelo mesmo gerenciador.
    SystemPackages,
    /// Snaps (`snap refresh`).
    Snap,
    /// Flatpaks das instalações do sistema e do usuário.
    Flatpak,
    /// Aplicativos instalados, via winget (repositórios oficiais `winget` e `msstore`).
    Winget,
    /// Aplicativos instalados via Chocolatey (Windows).
    Chocolatey,
    /// Aplicativos instalados via Scoop (Windows, sem elevação).
    Scoop,
    /// Aplicativos instalados via Homebrew (Linux, sem elevação).
    Brew,
    /// Ferramenta oficial de drivers do fabricante da GPU (NVIDIA/Intel), instalada pelo winget.
    VendorTools,
}

impl SourceKind {
    /// Fontes de aplicativos (o resto é driver, firmware ou pacote de sistema base).
    pub const fn is_app_source(self) -> bool {
        matches!(
            self,
            Self::SystemPackages
                | Self::Snap
                | Self::Flatpak
                | Self::Brew
                | Self::Winget
                | Self::Chocolatey
                | Self::Scoop
                | Self::VendorTools
        )
    }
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
    Application,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpdateTarget {
    Device(DeviceId),
    Firmware {
        device_id: String,
    },
    Package {
        name: String,
    },
    /// Aplicativo fora do gerenciador da distro: `snap:firefox`, `flatpak:<ref>`, `winget:<id>`.
    App {
        id: String,
    },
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
        /// SHA-256 do `.inf` no momento da busca (conferido de novo no worker).
        inf_sha256: String,
    },
    Fwupd {
        device_id: String,
        version: String,
        remote_id: Option<String>,
        /// `true` quando o host usa `fwupd 1.x` (Ubuntu 24.04/Debian 12), onde `fwupdmgr install`
        /// só aceita arquivo local e a atualização oficial usa `fwupdmgr update <device_id>`.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        legacy_fwupd: bool,
    },
    DistroPackages {
        manager: PackageManagerKind,
        name: String,
        version: String,
    },
    UbuntuDrivers {
        driver: String,
    },
    /// Mesmo formato de `DistroPackages`, para os demais pacotes do sistema.
    SystemPackages {
        manager: PackageManagerKind,
        name: String,
        version: String,
    },
    Snap {
        name: String,
        revision: String,
    },
    Flatpak {
        installation: FlatpakInstallation,
        flatpak_ref: String,
        commit: Option<String>,
    },
    Winget {
        id: String,
        version: Option<String>,
        #[serde(default)]
        origin: WingetOrigin,
        #[serde(default)]
        unknown_current: bool,
    },
    Chocolatey {
        name: String,
        version: String,
    },
    Scoop {
        name: String,
        version: String,
    },
    Brew {
        name: String,
        kind: BrewKind,
        version: String,
    },
    VendorTool {
        winget_id: String,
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
            Self::SystemPackages { .. } => SourceKind::SystemPackages,
            Self::Snap { .. } => SourceKind::Snap,
            Self::Flatpak { .. } => SourceKind::Flatpak,
            Self::Brew { .. } => SourceKind::Brew,
            Self::Winget { .. } => SourceKind::Winget,
            Self::Chocolatey { .. } => SourceKind::Chocolatey,
            Self::Scoop { .. } => SourceKind::Scoop,
            Self::VendorTool { .. } => SourceKind::VendorTools,
        }
    }
}

/// Origem oficial do winget (lista fechada — nunca um repositório arbitrário).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WingetOrigin {
    #[default]
    Winget,
    MsStore,
}

impl WingetOrigin {
    pub const fn source_arg(self) -> &'static str {
        match self {
            Self::Winget => "winget",
            Self::MsStore => "msstore",
        }
    }
}

/// Tipo de pacote no Homebrew (fórmula CLI ou cask).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BrewKind {
    Formula,
    Cask,
}

/// Instalação do Flatpak: a do sistema exige root (vai para o worker); a do usuário, não.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FlatpakInstallation {
    System,
    User,
}
