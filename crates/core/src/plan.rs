//! Plano de execução: a fronteira de privilégio.
//!
//! ```text
//! candidatos ─► plan_backup + plan_install ─► ExecutionPlan (só ações tipadas)
//!                                                │
//!                 ┌──────────────────────────────┴─────────────────────────────┐
//!             --dry-run                                            aplicar (1 pedido de elevação)
//!     compile() de cada ação e exibe                 worker elevado: prepara a pasta protegida
//!     os comandos — nada é executado                 (passos fixos), desserializa (valida),
//!                                                    ExecutionPlan::validate(), recompila
//!                                                    com o MESMO compile() e executa
//! ```
//!
//! Aplicativos que **não** precisam de elevação (winget, Flatpak do usuário) usam um
//! [`UserPlan`] à parte, executado no próprio processo do usuário: nada de privilégio é
//! concedido a eles, e o plano elevado continua só com ações de sistema.

use std::borrow::Cow;
use std::fmt;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::backup::BackupId;
use crate::error::CoreError;
use crate::exec::CommandSpec;
use crate::model::{
    BrewKind, HostFingerprint, PackageManagerKind, Platform, SCHEMA_VERSION, WingetOrigin,
};
use crate::validate::{
    BackupSlotName, BrewName, DeviceInstanceId, FirmwareVersion, FlatpakCommit, FlatpakRef,
    FlatpakRemote, FwupdDeviceId, KernelRelease, OemInf, PackageName, PackageVersion,
    PacmanCacheFile, RestorePointLabel, SafePath, Sha256Digest, SnapName, SnapRevision,
    UbuntuDriverName, WingetId,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PlanId(pub Uuid);

impl fmt::Display for PlanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Único artefato que atravessa a fronteira processo normal → worker elevado. Por isso:
/// - contém só [`PrivilegedAction`]s com campos validados — **nenhum comando**;
/// - `deny_unknown_fields` em todos os níveis;
/// - expira em minutos e é vinculado à máquina e ao boot ([`HostFingerprint`]);
/// - [`ExecutionPlan::validate`] confere a estrutura (o worker chama de novo).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionPlan {
    pub schema_version: u32,
    pub id: PlanId,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub platform: Platform,
    pub host: HostFingerprint,
    pub actions: Vec<PlannedAction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedAction {
    /// Índice estável dentro do plano (progresso, auditoria, relatório).
    pub id: u32,
    /// Agrupa as ações de um mesmo alvo (para [`OnFailure::SkipTarget`]); `None` = plano todo.
    pub target: Option<u32>,
    pub action: PrivilegedAction,
    pub on_failure: OnFailure,
}

impl PlannedAction {
    /// A fase é derivada da ação (não existe campo para ficar inconsistente).
    pub const fn phase(&self) -> Phase {
        self.action.phase()
    }
}

/// Executadas nesta ordem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Phase {
    /// Pasta segura de backups, ponto de restauração.
    Prepare,
    /// Export de drivers / snapshot de versões. Obrigatória antes de `Apply`.
    Backup,
    /// Assinatura e hashes, no worker, imediatamente antes de instalar (evita TOCTOU).
    Verify,
    Apply,
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Prepare => "preparar",
            Self::Backup => "backup",
            Self::Verify => "verificar",
            Self::Apply => "aplicar",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OnFailure {
    /// Para tudo. Padrão de `Prepare`, `Backup` e `Verify`.
    AbortPlan,
    /// Pula as ações restantes do mesmo alvo e segue com os demais.
    SkipTarget,
    /// Registra aviso e segue. Só com consentimento explícito (ex.: seguir sem ponto de
    /// restauração quando o Windows recusa criar outro em menos de 24 h).
    Continue,
}

/// Vocabulário completo do que pode rodar com privilégio. Adicionar uma operação exige
/// uma variante nova aqui — e revisão de código.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "platform",
    content = "action",
    rename_all = "kebab-case",
    deny_unknown_fields
)]
pub enum PrivilegedAction {
    Windows(WindowsAction),
    Linux(LinuxAction),
    /// Operações do próprio worker, iguais nos dois sistemas.
    Common(CommonAction),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum WindowsAction {
    /// `Checkpoint-Computer -RestorePointType DEVICE_DRIVER_INSTALL`. O Windows cria no
    /// máximo 1 ponto a cada 24 h; o resultado real vai para o manifesto do backup.
    CreateRestorePoint { label: RestorePointLabel },
    /// `pnputil /export-driver oemNN.inf <backup>\drivers\oemNN.inf`.
    ExportDriver {
        published_name: OemInf,
        slot: BackupSlotName,
        /// Dispositivo que usa o pacote (só registrado no manifesto, para o rollback).
        device: DeviceInstanceId,
    },
    /// Copia a pasta do pacote para `%ProgramData%\DriverCalango\runs\packages\` (só
    /// administradores escrevem) e verifica **a cópia**: SHA-256 do `.inf` + assinatura
    /// Authenticode do catálogo `.cat` que ele referencia. A instalação usa a mesma cópia —
    /// trocar os arquivos na pasta original depois da verificação não tem efeito.
    VerifyDriverPackage {
        inf: SafePath,
        inf_sha256: Sha256Digest,
        policy: SignaturePolicy,
    },
    /// `pnputil /add-driver <cópia verificada> /install` (3010 = sucesso com reinício pendente).
    InstallDriverPackage {
        inf: SafePath,
        inf_sha256: Sha256Digest,
    },
    /// Download + instalação pelo Windows Update Agent (que verifica a assinatura).
    InstallWindowsUpdate {
        update_id: Uuid,
        revision: u32,
        /// Consultar o Windows Update da Microsoft mesmo com WSUS/política corporativa.
        #[serde(default)]
        direct: bool,
    },
    /// Rollback: adiciona o pacote exportado e, se houver, remove o novo
    /// (`pnputil /delete-driver <novo> /uninstall`): o PnP volta para o antigo.
    RestoreDriver {
        backup: BackupId,
        published_name: OemInf,
        remove: Option<OemInf>,
    },
    /// Snapshot das versões atuais de pacotes Chocolatey (para rollback).
    SnapshotChoco {
        slot: BackupSlotName,
        packages: Vec<PackageName>,
    },
    /// `choco upgrade <pkg> --version <v> -y --no-progress` (checksums verificados pelo Chocolatey).
    ChocoUpgrade { packages: Vec<PackageSpec> },
    /// Rollback de pacotes Chocolatey (`choco upgrade <pkg> --version <v> --allow-downgrade -y`).
    ChocoRestore { packages: Vec<PackageSpec> },
    /// Limpeza segura do Driver Store: remove pacote antigo não utilizado (`pnputil /delete-driver`,
    /// **sem** `/force` nem `/uninstall`). Exige backup prévio como qualquer ação `Apply`.
    DeleteDriverPackage { published_name: OemInf },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum LinuxAction {
    /// `apt-get update` / `dnf makecache` / `zypper refresh`. (No Arch, a sincronização só
    /// acontece junto do `pacman -Syu`; o scan usa `checkupdates`, que não toca no banco.)
    RefreshPackageIndex { manager: PackageManagerKind },
    /// `fwupdmgr refresh`: atualiza os metadados locais do LVFS antes de procurar firmware.
    FwupdRefresh,
    /// Snapshot (no manifesto do backup) das versões atuais dos pacotes, do firmware, dos
    /// snaps (revisão) e dos Flatpaks do sistema (commit).
    SnapshotState {
        slot: BackupSlotName,
        manager: Option<PackageManagerKind>,
        packages: Vec<PackageName>,
        firmware: bool,
        #[serde(default)]
        snaps: Vec<SnapName>,
        #[serde(default)]
        flatpaks: Vec<FlatpakRef>,
    },
    /// apt: `apt-get install --only-upgrade pkg=versão…`; dnf: `dnf upgrade pkg-versão…`
    /// (versões fixadas: instala exatamente o que o dry-run mostrou). pacman: `pacman -Syu`,
    /// porque o Arch não suporta atualização parcial (`pacman -Sy <pkg>` nunca é gerado).
    UpgradePackages {
        manager: PackageManagerKind,
        packages: Vec<PackageSpec>,
    },
    /// Instala pacotes novos (ex.: driver proprietário recomendado).
    InstallPackages {
        manager: PackageManagerKind,
        packages: Vec<PackageSpec>,
    },
    /// Rollback para versões exatas do snapshot (`apt-get install pkg=v --allow-downgrades`,
    /// `dnf downgrade pkg-v`). No Arch, veja [`LinuxAction::RestoreFromPacmanCache`].
    RestorePackages {
        manager: PackageManagerKind,
        packages: Vec<PackageSpec>,
    },
    /// Arch: `pacman -U --noconfirm <arquivos do cache>` (só `/var/cache/pacman/pkg/`, que
    /// apenas o root escreve).
    RestoreFromPacmanCache { files: Vec<PacmanCacheFile> },
    /// `snap refresh <snaps…>`: canal acompanhado por cada snap (o snapd verifica as asserções).
    SnapRefresh { snaps: Vec<SnapName> },
    /// `snap install <snaps…>`: restaura snaps a partir de um Kit de Formatação verificado.
    SnapInstall { snaps: Vec<SnapName> },
    /// `snap revert <snap> --revision=<rev>` (o snapd guarda as revisões anteriores).
    SnapRevert {
        snap: SnapName,
        revision: SnapRevision,
    },
    /// `flatpak update --system --noninteractive -y [--commit=<c>] <ref>` (o Flatpak verifica a
    /// assinatura GPG do repositório).
    FlatpakUpdate {
        flatpak_ref: FlatpakRef,
        commit: Option<FlatpakCommit>,
    },
    /// `flatpak install --system --noninteractive -y --or-update [remote] <ref>`: restaura Flatpak
    /// de sistema a partir de um Kit de Formatação verificado.
    FlatpakInstall {
        flatpak_ref: FlatpakRef,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remote: Option<FlatpakRemote>,
    },
    /// Igual, voltando ao commit registrado no backup (o repositório precisa ainda tê-lo).
    FlatpakRollback {
        flatpak_ref: FlatpakRef,
        commit: FlatpakCommit,
    },
    /// `ubuntu-drivers install <driver>`.
    UbuntuDriversInstall { driver: UbuntuDriverName },
    /// `dkms autoinstall -k <kernel>`.
    DkmsAutoinstall { kernel: KernelRelease },
    /// `fwupdmgr install <device-id> <versão> --assume-yes --no-reboot-check` (fwupd >= 2.0) ou
    /// `fwupdmgr update <device-id> --assume-yes --no-reboot-check` (fwupd 1.x).
    /// O fwupd verifica a assinatura do LVFS; `--force`/`--no-safety-check` nunca são gerados.
    FwupdUpdate {
        device_id: FwupdDeviceId,
        version: FirmwareVersion,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        legacy_fwupd: bool,
    },
    /// Igual ao anterior com `--allow-older` / `downgrade`: só se o LVFS ainda publicar a versão.
    FwupdDowngrade {
        device_id: FwupdDeviceId,
        version: FirmwareVersion,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        legacy_fwupd: bool,
    },
    /// Trava ou destrava pacotes no gerenciador do SO (`apt-mark hold/unhold`,
    /// `dnf versionlock add/delete`, `zypper addlock/removelock`).
    PinPackages {
        manager: PackageManagerKind,
        packages: Vec<PackageName>,
        pin: bool,
    },
    /// Limpeza segura de pacotes versionados de kernel antigos (sempre exige backup prévio;
    /// o worker valida que todos os nomes são pacotes versionados de kernel).
    RemoveOldKernels {
        manager: PackageManagerKind,
        packages: Vec<PackageName>,
    },
    /// Remove dependências órfãs não utilizadas (`apt-get autoremove -y` / `dnf autoremove -y`).
    AutoremovePackages { manager: PackageManagerKind },
    /// Remove revisões antigas desabilitadas de Snaps (`snap remove <snap> --revision=<rev>`).
    RemoveDisabledSnaps { snaps: Vec<SnapRemoval> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapRemoval {
    pub snap: SnapName,
    pub revision: SnapRevision,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum CommonAction {
    /// Calcula o SHA-256 de tudo o que foi coletado, grava o manifesto e publica o backup
    /// (diretório temporário + rename atômico). Fecha a fase `Backup`.
    CommitBackup { slot: BackupSlotName },
    /// Remove um backup antigo da pasta protegida. Só é aceito em planos exclusivos de
    /// remoção (nunca misturado com instalações ou rollback).
    DeleteBackup { backup: BackupId },
    /// Ajusta a política de retenção usada após `CommitBackup` (mínimo 1 backup mantido).
    SetRetention {
        keep_last: usize,
        max_total_bytes: Option<u64>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageSpec {
    pub name: PackageName,
    /// `None` = versão candidata do repositório.
    pub version: Option<PackageVersion>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignaturePolicy {
    /// Assinatura válida com cadeia confiável pelo Windows.
    ValidAuthenticode,
    /// Válida **e** emitida pelo "Microsoft Windows Hardware Compatibility Publisher" (WHQL).
    RequireWhql,
}

impl fmt::Display for SignaturePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ValidAuthenticode => "Authenticode válida",
            Self::RequireWhql => "WHQL",
        })
    }
}

/// Ação executada **sem elevação**, no processo do usuário: aplicativos que o próprio
/// gerenciador instala por usuário (o instalador pode pedir o UAC por conta própria).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum UserAction {
    /// `winget upgrade --id <id> --exact [--version <v>] --source <winget|msstore> --silent …`.
    WingetUpgrade {
        id: WingetId,
        version: Option<PackageVersion>,
        #[serde(default)]
        origin: WingetOrigin,
        #[serde(default)]
        include_unknown: bool,
    },
    /// `winget install --id <id> --exact --source winget --silent …` (ferramenta do fabricante).
    WingetInstall { id: WingetId },
    /// `flatpak update --user --noninteractive -y [--commit=<c>] <ref>`.
    FlatpakUserUpdate {
        flatpak_ref: FlatpakRef,
        commit: Option<FlatpakCommit>,
    },
    /// `brew upgrade [--cask] <nome>` (Homebrew no Linux, sempre sem root).
    BrewUpgrade { name: BrewName, kind: BrewKind },
    /// `scoop update <nome>` (Scoop no Windows, sempre sem elevação).
    ScoopUpdate { name: PackageName },
}

impl UserAction {
    pub fn describe(&self) -> String {
        match self {
            Self::WingetUpgrade {
                id,
                version,
                origin,
                ..
            } => {
                let source = match origin {
                    WingetOrigin::Winget => "winget",
                    WingetOrigin::MsStore => "Microsoft Store via winget",
                };
                match version {
                    Some(version) => format!("Atualizar {id} para {version} ({source})"),
                    None => format!("Atualizar {id} ({source})"),
                }
            }
            Self::WingetInstall { id } => format!("Instalar {id} (winget)"),
            Self::FlatpakUserUpdate { flatpak_ref, .. } => {
                format!("Atualizar o Flatpak do usuário {flatpak_ref}")
            }
            Self::BrewUpgrade { name, kind } => match kind {
                BrewKind::Formula => format!("Atualizar a fórmula {name} (Homebrew)"),
                BrewKind::Cask => format!("Atualizar o cask {name} (Homebrew)"),
            },
            Self::ScoopUpdate { name } => format!("Atualizar {name} (Scoop)"),
        }
    }

    pub const fn trust_note(&self) -> &'static str {
        match self {
            Self::WingetUpgrade {
                origin: WingetOrigin::MsStore,
                ..
            } => "pacote assinado e verificado pela Microsoft Store (winget)",
            Self::WingetUpgrade { .. } | Self::WingetInstall { .. } => {
                "hash do instalador conferido pelo winget contra o manifesto do repositório"
            }
            Self::FlatpakUserUpdate { .. } => {
                "assinatura GPG do repositório verificada pelo Flatpak"
            }
            Self::BrewUpgrade { .. } => "SHA-256 conferido pelo Homebrew contra a fórmula oficial",
            Self::ScoopUpdate { .. } => {
                "hash SHA-256 conferido pelo Scoop contra o manifesto do bucket"
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserPlannedAction {
    pub id: u32,
    pub target: Option<u32>,
    pub action: UserAction,
}

/// Plano de aplicativos sem elevação. Antes de executar, o DriverCalango grava as versões
/// atuais (`app-snapshots/<plano>.json`, na pasta de dados do usuário).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserPlan {
    pub schema_version: u32,
    pub id: PlanId,
    pub created_at: Timestamp,
    pub actions: Vec<UserPlannedAction>,
}

impl PrivilegedAction {
    pub const fn phase(&self) -> Phase {
        match self {
            Self::Windows(action) => match action {
                WindowsAction::CreateRestorePoint { .. } => Phase::Prepare,
                WindowsAction::ExportDriver { .. } | WindowsAction::SnapshotChoco { .. } => {
                    Phase::Backup
                }
                WindowsAction::VerifyDriverPackage { .. } => Phase::Verify,
                WindowsAction::InstallDriverPackage { .. }
                | WindowsAction::InstallWindowsUpdate { .. }
                | WindowsAction::RestoreDriver { .. }
                | WindowsAction::ChocoUpgrade { .. }
                | WindowsAction::ChocoRestore { .. }
                | WindowsAction::DeleteDriverPackage { .. } => Phase::Apply,
            },
            Self::Linux(action) => match action {
                LinuxAction::RefreshPackageIndex { .. } | LinuxAction::FwupdRefresh => {
                    Phase::Prepare
                }
                LinuxAction::SnapshotState { .. } => Phase::Backup,
                LinuxAction::UpgradePackages { .. }
                | LinuxAction::InstallPackages { .. }
                | LinuxAction::RestorePackages { .. }
                | LinuxAction::RestoreFromPacmanCache { .. }
                | LinuxAction::UbuntuDriversInstall { .. }
                | LinuxAction::DkmsAutoinstall { .. }
                | LinuxAction::FwupdUpdate { .. }
                | LinuxAction::FwupdDowngrade { .. }
                | LinuxAction::SnapRefresh { .. }
                | LinuxAction::SnapInstall { .. }
                | LinuxAction::SnapRevert { .. }
                | LinuxAction::FlatpakUpdate { .. }
                | LinuxAction::FlatpakInstall { .. }
                | LinuxAction::FlatpakRollback { .. }
                | LinuxAction::PinPackages { .. }
                | LinuxAction::RemoveOldKernels { .. }
                | LinuxAction::AutoremovePackages { .. }
                | LinuxAction::RemoveDisabledSnaps { .. } => Phase::Apply,
            },
            Self::Common(CommonAction::CommitBackup { .. }) => Phase::Backup,
            Self::Common(CommonAction::DeleteBackup { .. }) => Phase::Apply,
            Self::Common(CommonAction::SetRetention { .. }) => Phase::Prepare,
        }
    }

    /// Backup ao qual a ação pertence (todas as ações da fase `Backup` têm um).
    pub const fn backup_slot(&self) -> Option<&BackupSlotName> {
        match self {
            Self::Windows(
                WindowsAction::ExportDriver { slot, .. }
                | WindowsAction::SnapshotChoco { slot, .. },
            )
            | Self::Linux(LinuxAction::SnapshotState { slot, .. })
            | Self::Common(CommonAction::CommitBackup { slot }) => Some(slot),
            _ => None,
        }
    }

    /// `None` para ações comuns aos dois sistemas.
    pub const fn platform(&self) -> Option<Platform> {
        match self {
            Self::Windows(_) => Some(Platform::Windows),
            Self::Linux(_) => Some(Platform::Linux),
            Self::Common(_) => None,
        }
    }

    /// Resumo para o dry-run, a GUI e a auditoria.
    pub fn describe(&self) -> String {
        match self {
            Self::Windows(action) => match action {
                WindowsAction::CreateRestorePoint { label } => {
                    format!("Criar ponto de restauração \"{label}\"")
                }
                WindowsAction::ExportDriver { published_name, .. } => {
                    format!("Exportar o driver atual ({published_name}) para o backup")
                }
                WindowsAction::VerifyDriverPackage { inf, policy, .. } => format!(
                    "Copiar o pacote de {inf} para a pasta protegida e verificar SHA-256 e assinatura ({policy})"
                ),
                WindowsAction::InstallDriverPackage { inf, .. } => {
                    format!("Instalar o pacote de driver {inf}")
                }
                WindowsAction::InstallWindowsUpdate {
                    update_id,
                    revision,
                    ..
                } => format!(
                    "Baixar e instalar pelo Windows Update a atualização {update_id} (revisão {revision})"
                ),
                WindowsAction::RestoreDriver {
                    backup,
                    published_name,
                    remove,
                } => match remove {
                    Some(new) => format!(
                        "Restaurar {published_name} do backup {backup} e remover o driver novo ({new})"
                    ),
                    None => format!("Restaurar {published_name} do backup {backup}"),
                },
                WindowsAction::SnapshotChoco { packages, .. } => format!(
                    "Registrar as versões atuais de {} pacote(s) Chocolatey",
                    packages.len()
                ),
                WindowsAction::ChocoUpgrade { packages } => format!(
                    "Atualizar {} aplicativo(s) com Chocolatey: {}",
                    packages.len(),
                    list_packages(packages)
                ),
                WindowsAction::ChocoRestore { packages } => format!(
                    "Voltar {} aplicativo(s) Chocolatey às versões do backup: {}",
                    packages.len(),
                    list_packages(packages)
                ),
                WindowsAction::DeleteDriverPackage { published_name } => {
                    format!("Remover pacote antigo do Driver Store ({published_name})")
                }
            },
            Self::Linux(action) => match action {
                LinuxAction::RefreshPackageIndex { manager } => {
                    format!("Atualizar o índice de pacotes ({manager})")
                }
                LinuxAction::FwupdRefresh => {
                    "Atualizar os metadados locais de firmware (fwupdmgr refresh)".into()
                }
                LinuxAction::SnapshotState {
                    packages,
                    firmware,
                    snaps,
                    flatpaks,
                    ..
                } => {
                    let mut parts = vec![format!("{} pacote(s)", packages.len())];
                    if !snaps.is_empty() {
                        parts.push(format!("{} snap(s)", snaps.len()));
                    }
                    if !flatpaks.is_empty() {
                        parts.push(format!("{} Flatpak(s)", flatpaks.len()));
                    }
                    if *firmware {
                        parts.push("firmware".into());
                    }
                    format!("Registrar as versões atuais: {}", parts.join(", "))
                }
                LinuxAction::UpgradePackages { manager, packages } => format!(
                    "Atualizar {} pacote(s) com {manager}: {}",
                    packages.len(),
                    list_packages(packages)
                ),
                LinuxAction::InstallPackages { manager, packages } => format!(
                    "Instalar {} pacote(s) com {manager}: {}",
                    packages.len(),
                    list_packages(packages)
                ),
                LinuxAction::RestorePackages { manager, packages } => format!(
                    "Voltar {} pacote(s) às versões do backup com {manager}: {}",
                    packages.len(),
                    list_packages(packages)
                ),
                LinuxAction::RestoreFromPacmanCache { files } => format!(
                    "Reinstalar {} pacote(s) do cache local do pacman: {}",
                    files.len(),
                    files
                        .iter()
                        .map(|f| f
                            .as_str()
                            .trim_start_matches(crate::validate::PACMAN_CACHE_DIR))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                LinuxAction::SnapRefresh { snaps } => format!(
                    "Atualizar {} snap(s): {}",
                    snaps.len(),
                    snaps
                        .iter()
                        .map(SnapName::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                LinuxAction::SnapInstall { snaps } => format!(
                    "Instalar {} snap(s) do kit: {}",
                    snaps.len(),
                    snaps
                        .iter()
                        .map(SnapName::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                LinuxAction::SnapRevert { snap, revision } => {
                    format!("Voltar o snap {snap} para a revisão {revision}")
                }
                LinuxAction::FlatpakUpdate {
                    flatpak_ref,
                    commit,
                } => match commit {
                    Some(commit) => format!(
                        "Atualizar o Flatpak {flatpak_ref} (commit {})",
                        short_id(commit.as_str())
                    ),
                    None => format!("Atualizar o Flatpak {flatpak_ref}"),
                },
                LinuxAction::FlatpakInstall {
                    flatpak_ref,
                    remote,
                } => match remote {
                    Some(remote) => {
                        format!("Instalar o Flatpak {flatpak_ref} ({remote}) do kit")
                    }
                    None => format!("Instalar o Flatpak {flatpak_ref} do kit"),
                },
                LinuxAction::FlatpakRollback {
                    flatpak_ref,
                    commit,
                } => format!(
                    "Voltar o Flatpak {flatpak_ref} ao commit {}",
                    short_id(commit.as_str())
                ),
                LinuxAction::UbuntuDriversInstall { driver } => {
                    format!("Instalar o driver {driver} com ubuntu-drivers")
                }
                LinuxAction::DkmsAutoinstall { kernel } => {
                    format!("Recompilar os módulos DKMS para o kernel {kernel}")
                }
                LinuxAction::FwupdUpdate {
                    device_id, version, ..
                } => format!(
                    "Instalar o firmware {version} no dispositivo {}",
                    short_id(device_id.as_str())
                ),
                LinuxAction::FwupdDowngrade {
                    device_id, version, ..
                } => format!(
                    "Voltar o firmware do dispositivo {} para {version}",
                    short_id(device_id.as_str())
                ),
                LinuxAction::PinPackages {
                    manager,
                    packages,
                    pin,
                } => {
                    let verb = if *pin { "Travar" } else { "Destravar" };
                    let list = packages
                        .iter()
                        .map(PackageName::as_str)
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("{verb} {} pacote(s) no {manager}: {list}", packages.len())
                }
                LinuxAction::RemoveOldKernels { manager, packages } => {
                    let list = packages
                        .iter()
                        .map(PackageName::as_str)
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!(
                        "Remover {} kernel(s) antigo(s) com {manager}: {list}",
                        packages.len()
                    )
                }
                LinuxAction::AutoremovePackages { manager } => {
                    format!("Remover pacotes órfãos não utilizados ({manager} autoremove)")
                }
                LinuxAction::RemoveDisabledSnaps { snaps } => format!(
                    "Remover {} revisão(ões) antiga(s) desabilitada(s) de Snap",
                    snaps.len()
                ),
            },
            Self::Common(CommonAction::CommitBackup { slot }) => {
                format!("Conferir (SHA-256) e publicar o backup {slot}")
            }
            Self::Common(CommonAction::DeleteBackup { backup }) => {
                format!("Apagar o backup antigo {backup}")
            }
            Self::Common(CommonAction::SetRetention {
                keep_last,
                max_total_bytes,
            }) => match max_total_bytes {
                Some(bytes) => format!(
                    "Configurar retenção: manter últimos {keep_last} backup(s), limite {} GiB",
                    bytes / (1024 * 1024 * 1024)
                ),
                None => format!("Configurar retenção: manter últimos {keep_last} backup(s)"),
            },
        }
    }

    /// Como a autenticidade do que esta ação instala é garantida, quando instala algo.
    pub fn trust_note(&self) -> Option<&'static str> {
        match self {
            Self::Windows(WindowsAction::InstallWindowsUpdate { .. }) => {
                Some("assinatura verificada pelo Windows Update Agent")
            }
            Self::Windows(WindowsAction::InstallDriverPackage { .. }) => {
                Some("Authenticode e SHA-256 verificados pelo DriverCalango logo antes")
            }
            Self::Windows(WindowsAction::RestoreDriver { .. }) => {
                Some("arquivos conferidos contra o SHA-256 do manifesto do backup")
            }
            Self::Windows(
                WindowsAction::ChocoUpgrade { .. } | WindowsAction::ChocoRestore { .. },
            ) => Some("checksums conferidos pelo Chocolatey contra o pacote do repositório"),
            Self::Linux(
                LinuxAction::UpgradePackages { manager, .. }
                | LinuxAction::InstallPackages { manager, .. }
                | LinuxAction::RestorePackages { manager, .. },
            ) => Some(match manager {
                PackageManagerKind::Apt => "assinaturas dos repositórios verificadas pelo apt",
                PackageManagerKind::Dnf => "assinaturas GPG verificadas pelo dnf",
                PackageManagerKind::Zypper => "assinaturas GPG verificadas pelo zypper",
                PackageManagerKind::Pacman => "assinaturas verificadas pelo pacman",
            }),
            Self::Linux(LinuxAction::RestoreFromPacmanCache { .. }) => {
                Some("pacotes do cache local do pacman (gravável só pelo root)")
            }
            Self::Linux(
                LinuxAction::SnapRefresh { .. }
                | LinuxAction::SnapInstall { .. }
                | LinuxAction::SnapRevert { .. },
            ) => Some("asserções assinadas da Snap Store verificadas pelo snapd"),
            Self::Linux(
                LinuxAction::FlatpakUpdate { .. }
                | LinuxAction::FlatpakInstall { .. }
                | LinuxAction::FlatpakRollback { .. },
            ) => Some("assinatura GPG do repositório verificada pelo Flatpak"),
            Self::Linux(LinuxAction::UbuntuDriversInstall { .. }) => {
                Some("pacotes assinados do repositório do Ubuntu (apt)")
            }
            Self::Linux(LinuxAction::FwupdUpdate { .. } | LinuxAction::FwupdDowngrade { .. }) => {
                Some("assinatura do LVFS verificada pelo fwupd")
            }
            _ => None,
        }
    }
}

fn list_packages(packages: &[PackageSpec]) -> String {
    packages
        .iter()
        .map(|p| match &p.version {
            Some(v) => format!("{} {v}", p.name),
            None => p.name.to_string(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn short_id(id: &str) -> &str {
    id.get(..12).unwrap_or(id)
}

impl ExecutionPlan {
    /// Validade padrão de um plano.
    pub const DEFAULT_TTL: SignedDuration = SignedDuration::from_mins(15);
    /// Validade máxima aceita.
    pub const MAX_TTL: SignedDuration = SignedDuration::from_hours(1);
    const CLOCK_SKEW: SignedDuration = SignedDuration::from_mins(5);

    /// Regras estruturais, conferidas pelo planner e de novo pelo worker elevado:
    /// versão do formato, plataforma, máquina/boot, validade, ids em sequência, fases em
    /// ordem e — se houver qualquer instalação — exatamente um `CommitBackup`, fechando a
    /// fase de backup antes de tudo que altera drivers.
    pub fn validate(
        &self,
        platform: Platform,
        host: &HostFingerprint,
        now: Timestamp,
    ) -> Result<(), CoreError> {
        let reject = |reason: &str| Err(CoreError::Policy(format!("plano rejeitado: {reason}")));

        if self.schema_version != SCHEMA_VERSION {
            return reject("versão de formato desconhecida");
        }
        if self.platform != platform {
            return reject("criado para outra plataforma");
        }
        if &self.host != host {
            return reject("criado para outra máquina ou antes do último boot");
        }
        if self.created_at.duration_since(now) > Self::CLOCK_SKEW {
            return reject("data de criação no futuro");
        }
        if self.expires_at <= now {
            return reject("expirado; gere o plano de novo");
        }
        if self.expires_at.duration_since(self.created_at) > Self::MAX_TTL {
            return reject("validade maior que o máximo permitido");
        }
        if self.actions.is_empty() {
            return reject("nenhuma ação");
        }

        let mut previous = Phase::Prepare;
        let mut commit_at = None;
        let mut has_backup_content = false;
        let mut slot: Option<&BackupSlotName> = None;
        let mut verified_packages: Vec<(&SafePath, Sha256Digest)> = Vec::new();
        for (index, planned) in self.actions.iter().enumerate() {
            if let Some(action_slot) = planned.action.backup_slot() {
                if slot.is_some_and(|s| s != action_slot) {
                    return reject("mais de um backup no mesmo plano");
                }
                slot = Some(action_slot);
            }
            if usize::try_from(planned.id).ok() != Some(index) {
                return reject("ids de ação fora de sequência");
            }
            if planned
                .action
                .platform()
                .is_some_and(|action_platform| action_platform != platform)
            {
                return reject("ação de outra plataforma");
            }
            let phase = planned.phase();
            if phase < previous {
                return reject("fases fora de ordem");
            }
            previous = phase;

            // Política de erro (`on_failure`) também atravessa a fronteira não confiável:
            // nunca aceitar `Continue` ou `SkipTarget` em backup/verificação (senão uma
            // verificação ou backup falho seria ignorado antes da instalação).
            let allow_continue = matches!(
                planned.action,
                PrivilegedAction::Windows(WindowsAction::CreateRestorePoint { .. })
            );
            match (phase, planned.on_failure) {
                (_, OnFailure::Continue) if !allow_continue => {
                    return reject("on_failure=continue só é permitido em CreateRestorePoint");
                }
                (Phase::Prepare, OnFailure::SkipTarget)
                | (Phase::Backup | Phase::Verify, OnFailure::SkipTarget | OnFailure::Continue) => {
                    return reject(
                        "ações de preparação, backup e verificação devem abortar o plano em caso de falha",
                    );
                }
                _ => {}
            }

            match (&planned.action, commit_at) {
                (
                    PrivilegedAction::Linux(LinuxAction::SnapshotState { .. })
                    | PrivilegedAction::Windows(
                        WindowsAction::CreateRestorePoint { .. }
                        | WindowsAction::ExportDriver { .. }
                        | WindowsAction::SnapshotChoco { .. },
                    ),
                    None,
                ) => {
                    has_backup_content = true;
                }
                (PrivilegedAction::Common(CommonAction::CommitBackup { .. }), None) => {
                    if !has_backup_content {
                        return reject(
                            "CommitBackup sem nenhuma ação prévia de snapshot/backup/ponto de restauração",
                        );
                    }
                    commit_at = Some(index);
                }
                (PrivilegedAction::Common(CommonAction::CommitBackup { .. }), Some(_)) => {
                    return reject("mais de um CommitBackup");
                }
                (_, Some(_)) if phase == Phase::Backup => {
                    return reject("ação de backup depois do CommitBackup");
                }
                _ => {}
            }

            match &planned.action {
                PrivilegedAction::Windows(WindowsAction::VerifyDriverPackage {
                    inf,
                    inf_sha256,
                    policy,
                }) => {
                    if *policy != SignaturePolicy::RequireWhql {
                        return reject("pacotes locais .inf exigem assinatura WHQL");
                    }
                    verified_packages.push((inf, *inf_sha256));
                }
                PrivilegedAction::Windows(WindowsAction::InstallDriverPackage {
                    inf,
                    inf_sha256,
                }) if !verified_packages
                    .iter()
                    .any(|(v_inf, v_sha)| *v_inf == inf && *v_sha == *inf_sha256) =>
                {
                    return reject(
                        "instalação de pacote .inf sem VerifyDriverPackage WHQL correspondente no plano",
                    );
                }
                PrivilegedAction::Common(CommonAction::SetRetention { keep_last: 0, .. }) => {
                    return reject("retenção deve manter pelo menos 1 backup");
                }
                PrivilegedAction::Linux(LinuxAction::PinPackages { packages, .. })
                    if packages.is_empty() =>
                {
                    return reject("trava de pacotes sem nenhum pacote especificado");
                }
                PrivilegedAction::Linux(LinuxAction::RemoveOldKernels { packages, .. }) => {
                    if packages.is_empty() {
                        return reject("limpeza de kernels sem nenhum pacote especificado");
                    }
                    if !packages.iter().all(|p| {
                        crate::platform::linux::kernels::is_versioned_kernel_package(p.as_str())
                    }) {
                        return reject(
                            "limpeza de kernels só aceita pacotes versionados de kernel",
                        );
                    }
                }
                PrivilegedAction::Linux(LinuxAction::RemoveDisabledSnaps { snaps })
                    if snaps.is_empty() =>
                {
                    return reject("limpeza de snaps sem nenhuma revisão especificada");
                }
                _ => {}
            }
        }

        let has_delete = self.actions.iter().any(|a| {
            matches!(
                a.action,
                PrivilegedAction::Common(CommonAction::DeleteBackup { .. })
            )
        });
        let has_other = self.actions.iter().any(|a| {
            !matches!(
                a.action,
                PrivilegedAction::Common(CommonAction::DeleteBackup { .. })
            )
        });
        if has_delete && has_other {
            return reject(
                "remoção de backups não pode ser misturada com outras ações no mesmo plano",
            );
        }

        let installs = self.actions.iter().any(|a| {
            a.phase() == Phase::Apply
                && !matches!(
                    a.action,
                    PrivilegedAction::Common(CommonAction::DeleteBackup { .. })
                        | PrivilegedAction::Linux(LinuxAction::PinPackages { .. })
                )
        });
        if installs && commit_at.is_none() {
            return reject("instalação sem backup (falta o CommitBackup)");
        }
        Ok(())
    }
}

/// Passo concreto produzido por `PlatformBackend::compile`. Nunca vai para o worker (ele
/// recompila); é serializado só para auditoria e para `--dry-run --json`.
#[derive(Debug, Clone, Serialize)]
pub struct Step {
    pub description: Cow<'static, str>,
    #[serde(flatten)]
    pub kind: StepKind,
}

impl Step {
    pub fn run(spec: CommandSpec) -> Self {
        Self {
            description: spec.purpose.clone(),
            kind: StepKind::Run(spec),
        }
    }

    pub fn verify(description: impl Into<Cow<'static, str>>, check: Verification) -> Self {
        Self {
            description: description.into(),
            kind: StepKind::Verify(check),
        }
    }

    pub fn record(description: impl Into<Cow<'static, str>>, op: RecordOp) -> Self {
        Self {
            description: description.into(),
            kind: StepKind::Record(op),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", content = "spec", rename_all = "kebab-case")]
pub enum StepKind {
    Run(CommandSpec),
    /// Feita pelo próprio worker; falha impede qualquer passo `Mutating` da mesma ação.
    Verify(Verification),
    /// Escrita feita pelo próprio Rust (diretórios, snapshot, manifesto) — sem programa externo.
    Record(RecordOp),
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "check", rename_all = "kebab-case")]
pub enum Verification {
    Sha256 {
        path: SafePath,
        expected: Sha256Digest,
    },
    /// `Get-AuthenticodeSignature` (status, assinante, thumbprint) avaliado contra a política.
    Authenticode {
        path: SafePath,
        policy: SignaturePolicy,
    },
    /// Lê o `CatalogFile` do `.inf` e verifica a assinatura Authenticode desse catálogo.
    DriverPackageSignature {
        inf: SafePath,
        policy: SignaturePolicy,
    },
    /// Recalcula os hashes do manifesto (pré-requisito de rollback).
    BackupIntact { backup: BackupId },
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "record", rename_all = "kebab-case")]
pub enum RecordOp {
    /// Cria o diretório (recusa links). No Linux: 0700 se `private`, senão 0755 (o usuário
    /// lista os backups sem root). No Windows, a ACL vem dos passos do `icacls`.
    CreateDir { path: SafePath, private: bool },
    /// Recusa seguir se houver link simbólico/junção em qualquer ponto da árvore (proteção
    /// contra quem criou a pasta antes do DriverCalango para desviar o `icacls /T`).
    EnsureNoLinks { path: SafePath },
    /// Snapshot de estado montado a partir das saídas dos comandos anteriores da ação.
    StateSnapshot { slot: BackupSlotName },
    /// Copia a pasta do pacote de driver para a pasta protegida (sem seguir links, com limite
    /// de tamanho). A verificação e a instalação usam a cópia.
    StagePackage { inf: SafePath, dest: SafePath },
    /// Grava o manifesto e publica o backup (diretório temporário + rename atômico).
    CommitBackup { slot: BackupSlotName },
    /// Remove um backup antigo da pasta protegida.
    DeleteBackup { backup: BackupId },
    /// Configura a política de retenção aplicada após `CommitBackup`.
    SetRetention {
        keep_last: usize,
        max_total_bytes: Option<u64>,
    },
}

/// Resultado devolvido pelo worker elevado.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionReport {
    pub schema_version: u32,
    pub plan_id: PlanId,
    pub started_at: Timestamp,
    pub finished_at: Timestamp,
    pub outcome: PlanOutcome,
    pub actions: Vec<ActionResult>,
    pub backup: Option<BackupId>,
    pub reboot_required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "kebab-case")]
pub enum PlanOutcome {
    Completed,
    PartiallyCompleted,
    Aborted {
        reason: String,
    },
    Cancelled,
    /// O worker recusou o plano antes de executar qualquer ação (validação, expiração, máquina).
    Rejected {
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionResult {
    pub action_id: u32,
    pub status: ActionStatus,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActionStatus {
    Succeeded,
    SucceededRebootRequired,
    /// Ex.: ponto de restauração pulado pelo limite de 24 h, com `OnFailure::Continue`.
    SucceededWithWarning,
    Failed,
    NotRun,
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::*;

    #[test]
    fn tampered_action_does_not_deserialize() {
        // Válido.
        let ok = r#"{"platform":"linux","action":{"op":"upgrade-packages","manager":"apt","packages":[{"name":"linux-firmware","version":"20240318.git3b128b60-0ubuntu2.5"}]}}"#;
        assert!(serde_json::from_str::<PrivilegedAction>(ok).is_ok());

        // "Pacote" que é uma opção do apt (argument injection) → rejeitado na desserialização.
        let injected = r#"{"platform":"linux","action":{"op":"upgrade-packages","manager":"apt","packages":[{"name":"-oDPkg::Pre-Invoke::=id","version":null}]}}"#;
        assert!(serde_json::from_str::<PrivilegedAction>(injected).is_err());

        // Campo extra (tentativa de contrabandear argumentos) → rejeitado.
        let extra = r#"{"platform":"linux","action":{"op":"upgrade-packages","manager":"apt","packages":[],"args":["--allow-unauthenticated"]}}"#;
        assert!(serde_json::from_str::<PrivilegedAction>(extra).is_err());

        // Operação inexistente → rejeitada.
        let unknown = r#"{"platform":"linux","action":{"op":"run-shell","cmd":"id"}}"#;
        assert!(serde_json::from_str::<PrivilegedAction>(unknown).is_err());

        // Caminho com `..` → rejeitado.
        let traversal = r#"{"platform":"windows","action":{"op":"install-driver-package","inf":"C:\\ProgramData\\DriverCalango\\..\\..\\x.inf","inf_sha256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}}"#;
        assert!(serde_json::from_str::<PrivilegedAction>(traversal).is_err());

        // Versão de pacote com espaço (tentativa de injetar outro argumento) → rejeitada.
        let version = r#"{"platform":"linux","action":{"op":"install-packages","manager":"dnf","packages":[{"name":"kernel","version":"1 --nogpgcheck"}]}}"#;
        assert!(serde_json::from_str::<PrivilegedAction>(version).is_err());
    }

    fn host() -> HostFingerprint {
        HostFingerprint::from_raw("machine", "boot")
    }

    fn slot() -> BackupSlotName {
        BackupSlotName::from_str("20261127T120000Z-0193a3f2").unwrap()
    }

    fn plan(actions: Vec<PrivilegedAction>) -> ExecutionPlan {
        let now = Timestamp::now();
        ExecutionPlan {
            schema_version: SCHEMA_VERSION,
            id: PlanId(Uuid::nil()),
            created_at: now,
            expires_at: now.checked_add(ExecutionPlan::DEFAULT_TTL).unwrap(),
            platform: Platform::Linux,
            host: host(),
            actions: actions
                .into_iter()
                .enumerate()
                .map(|(i, action)| PlannedAction {
                    id: u32::try_from(i).unwrap(),
                    target: None,
                    action,
                    on_failure: OnFailure::AbortPlan,
                })
                .collect(),
        }
    }

    fn snapshot() -> PrivilegedAction {
        PrivilegedAction::Linux(LinuxAction::SnapshotState {
            slot: slot(),
            manager: Some(PackageManagerKind::Apt),
            packages: vec![PackageName::from_str("linux-firmware").unwrap()],
            firmware: false,
            snaps: Vec::new(),
            flatpaks: Vec::new(),
        })
    }

    fn commit() -> PrivilegedAction {
        PrivilegedAction::Common(CommonAction::CommitBackup { slot: slot() })
    }

    fn upgrade() -> PrivilegedAction {
        PrivilegedAction::Linux(LinuxAction::UpgradePackages {
            manager: PackageManagerKind::Apt,
            packages: vec![PackageSpec {
                name: PackageName::from_str("linux-firmware").unwrap(),
                version: None,
            }],
        })
    }

    #[test]
    fn well_formed_plan_is_accepted() {
        let p = plan(vec![snapshot(), commit(), upgrade()]);
        p.validate(Platform::Linux, &host(), Timestamp::now())
            .unwrap();
    }

    #[test]
    fn install_without_backup_is_rejected() {
        let p = plan(vec![upgrade()]);
        assert!(
            p.validate(Platform::Linux, &host(), Timestamp::now())
                .is_err()
        );
    }

    #[test]
    fn out_of_order_phases_are_rejected() {
        let p = plan(vec![snapshot(), commit(), upgrade(), snapshot()]);
        assert!(
            p.validate(Platform::Linux, &host(), Timestamp::now())
                .is_err()
        );
    }

    #[test]
    fn plans_from_other_hosts_or_expired_are_rejected() {
        let p = plan(vec![snapshot(), commit(), upgrade()]);
        let other = HostFingerprint::from_raw("machine", "outro-boot");
        assert!(
            p.validate(Platform::Linux, &other, Timestamp::now())
                .is_err()
        );
        assert!(
            p.validate(Platform::Windows, &host(), Timestamp::now())
                .is_err()
        );
        let later = Timestamp::now()
            .checked_add(SignedDuration::from_mins(30))
            .unwrap();
        assert!(p.validate(Platform::Linux, &host(), later).is_err());
    }

    #[test]
    fn two_backups_in_one_plan_are_rejected() {
        let other = PrivilegedAction::Common(CommonAction::CommitBackup {
            slot: BackupSlotName::from_str("20261127T120000Z-ffffffff").unwrap(),
        });
        let p = plan(vec![snapshot(), other, upgrade()]);
        assert!(
            p.validate(Platform::Linux, &host(), Timestamp::now())
                .is_err()
        );
    }

    #[test]
    fn plan_roundtrips_through_json() {
        let p = plan(vec![snapshot(), commit(), upgrade()]);
        let json = serde_json::to_string(&p).unwrap();
        let back: ExecutionPlan = serde_json::from_str(&json).unwrap();
        assert_eq!(back.actions, p.actions);
    }

    #[test]
    fn tampered_on_failure_and_unverified_local_inf_are_rejected() {
        // Backup/CommitBackup com on_failure=continue deve ser recusado.
        let mut p = plan(vec![snapshot(), commit(), upgrade()]);
        p.actions[0].on_failure = OnFailure::Continue;
        assert!(
            p.validate(Platform::Linux, &host(), Timestamp::now())
                .is_err()
        );

        let mut p = plan(vec![snapshot(), commit(), upgrade()]);
        p.actions[1].on_failure = OnFailure::SkipTarget;
        assert!(
            p.validate(Platform::Linux, &host(), Timestamp::now())
                .is_err()
        );

        // Windows: InstallDriverPackage sem VerifyDriverPackage correspondente deve ser recusado.
        let inf = SafePath::from_str(r"C:\Drivers\net.inf").unwrap();
        let sha = Sha256Digest::of(b"inf");
        let make_win = |actions: Vec<(PrivilegedAction, OnFailure)>| {
            let now = Timestamp::now();
            ExecutionPlan {
                schema_version: SCHEMA_VERSION,
                id: PlanId(Uuid::nil()),
                created_at: now,
                expires_at: now.checked_add(ExecutionPlan::DEFAULT_TTL).unwrap(),
                platform: Platform::Windows,
                host: host(),
                actions: actions
                    .into_iter()
                    .enumerate()
                    .map(|(i, (action, on_failure))| PlannedAction {
                        id: u32::try_from(i).unwrap(),
                        target: None,
                        action,
                        on_failure,
                    })
                    .collect(),
            }
        };
        let missing_verify = make_win(vec![
            (commit(), OnFailure::AbortPlan),
            (
                PrivilegedAction::Windows(WindowsAction::InstallDriverPackage {
                    inf: inf.clone(),
                    inf_sha256: sha,
                }),
                OnFailure::SkipTarget,
            ),
        ]);
        assert!(
            missing_verify
                .validate(Platform::Windows, &host(), Timestamp::now())
                .is_err()
        );

        // VerifyDriverPackage com on_failure=continue ou política abaixo de WHQL: recusado.
        let continue_verify = make_win(vec![
            (commit(), OnFailure::AbortPlan),
            (
                PrivilegedAction::Windows(WindowsAction::VerifyDriverPackage {
                    inf: inf.clone(),
                    inf_sha256: sha,
                    policy: SignaturePolicy::RequireWhql,
                }),
                OnFailure::Continue,
            ),
            (
                PrivilegedAction::Windows(WindowsAction::InstallDriverPackage {
                    inf: inf.clone(),
                    inf_sha256: sha,
                }),
                OnFailure::SkipTarget,
            ),
        ]);
        assert!(
            continue_verify
                .validate(Platform::Windows, &host(), Timestamp::now())
                .is_err()
        );

        let weak_policy = make_win(vec![
            (commit(), OnFailure::AbortPlan),
            (
                PrivilegedAction::Windows(WindowsAction::VerifyDriverPackage {
                    inf: inf.clone(),
                    inf_sha256: sha,
                    policy: SignaturePolicy::ValidAuthenticode,
                }),
                OnFailure::AbortPlan,
            ),
            (
                PrivilegedAction::Windows(WindowsAction::InstallDriverPackage {
                    inf: inf.clone(),
                    inf_sha256: sha,
                }),
                OnFailure::SkipTarget,
            ),
        ]);
        assert!(
            weak_policy
                .validate(Platform::Windows, &host(), Timestamp::now())
                .is_err()
        );

        // CreateRestorePoint com on_failure=continue é permitido (opt-in explícito).
        let valid_win = make_win(vec![
            (
                PrivilegedAction::Windows(WindowsAction::CreateRestorePoint {
                    label: RestorePointLabel::from_str("DriverCalango").unwrap(),
                }),
                OnFailure::Continue,
            ),
            (commit(), OnFailure::AbortPlan),
            (
                PrivilegedAction::Windows(WindowsAction::VerifyDriverPackage {
                    inf: inf.clone(),
                    inf_sha256: sha,
                    policy: SignaturePolicy::RequireWhql,
                }),
                OnFailure::AbortPlan,
            ),
            (
                PrivilegedAction::Windows(WindowsAction::InstallDriverPackage {
                    inf,
                    inf_sha256: sha,
                }),
                OnFailure::SkipTarget,
            ),
        ]);
        valid_win
            .validate(Platform::Windows, &host(), Timestamp::now())
            .unwrap();
    }

    #[test]
    fn delete_backup_plan_must_be_isolated_from_installs() {
        let now = Timestamp::now();
        let make = |actions: Vec<(PrivilegedAction, OnFailure)>| ExecutionPlan {
            schema_version: SCHEMA_VERSION,
            id: PlanId(Uuid::now_v7()),
            created_at: now,
            expires_at: now.checked_add(ExecutionPlan::DEFAULT_TTL).unwrap(),
            platform: Platform::Linux,
            host: host(),
            actions: actions
                .into_iter()
                .enumerate()
                .map(|(i, (action, on_failure))| PlannedAction {
                    id: u32::try_from(i).unwrap(),
                    target: None,
                    action,
                    on_failure,
                })
                .collect(),
        };
        let del = PrivilegedAction::Common(CommonAction::DeleteBackup {
            backup: BackupId(slot()),
        });
        // Remoção isolada de backups: válida sem precisar criar outro backup antes.
        make(vec![(del.clone(), OnFailure::SkipTarget)])
            .validate(Platform::Linux, &host(), Timestamp::now())
            .unwrap();
        // Misturada com CommitBackup ou instalação: rejeitada.
        assert!(
            make(vec![
                (commit(), OnFailure::AbortPlan),
                (del, OnFailure::SkipTarget),
            ])
            .validate(Platform::Linux, &host(), Timestamp::now())
            .is_err()
        );
    }

    #[test]
    fn empty_commit_backup_without_prior_backup_content_is_rejected() {
        let now = Timestamp::now();
        let plan = ExecutionPlan {
            schema_version: SCHEMA_VERSION,
            id: PlanId(Uuid::now_v7()),
            created_at: now,
            expires_at: now.checked_add(ExecutionPlan::DEFAULT_TTL).unwrap(),
            platform: Platform::Linux,
            host: host(),
            actions: vec![
                PlannedAction {
                    id: 0,
                    target: None,
                    action: commit(),
                    on_failure: OnFailure::AbortPlan,
                },
                PlannedAction {
                    id: 1,
                    target: None,
                    action: upgrade(),
                    on_failure: OnFailure::SkipTarget,
                },
            ],
        };
        assert!(
            plan.validate(Platform::Linux, &host(), Timestamp::now())
                .is_err(),
            "CommitBackup sem ação prévia de captura não pode satisfazer a exigência de backup"
        );
    }

    #[test]
    fn pin_packages_and_kernel_cleanup_validation_rules() {
        let pkg = |s: &str| PackageName::from_str(s).unwrap();
        // PinPackages isolado (sem CommitBackup) é aceito.
        let pin = PrivilegedAction::Linux(LinuxAction::PinPackages {
            manager: PackageManagerKind::Apt,
            packages: vec![pkg("nvidia-driver-560")],
            pin: true,
        });
        plan(vec![pin.clone()])
            .validate(Platform::Linux, &host(), Timestamp::now())
            .unwrap();

        // PinPackages após CommitBackup (rollback + pin) também é aceito.
        plan(vec![snapshot(), commit(), upgrade(), pin])
            .validate(Platform::Linux, &host(), Timestamp::now())
            .unwrap();

        // RemoveOldKernels com pacote não-versionado (metapacote) deve ser rejeitado.
        let bad_kernel = PrivilegedAction::Linux(LinuxAction::RemoveOldKernels {
            manager: PackageManagerKind::Apt,
            packages: vec![pkg("linux-image-generic")],
        });
        assert!(
            plan(vec![snapshot(), commit(), bad_kernel])
                .validate(Platform::Linux, &host(), Timestamp::now())
                .is_err()
        );

        // RemoveOldKernels válido exige backup.
        let good_kernel = PrivilegedAction::Linux(LinuxAction::RemoveOldKernels {
            manager: PackageManagerKind::Apt,
            packages: vec![pkg("linux-image-6.8.0-44-generic")],
        });
        assert!(
            plan(vec![good_kernel.clone()])
                .validate(Platform::Linux, &host(), Timestamp::now())
                .is_err()
        );
        plan(vec![snapshot(), commit(), good_kernel])
            .validate(Platform::Linux, &host(), Timestamp::now())
            .unwrap();

        // Autoremove e RemoveDisabledSnaps exigem backup e lista não-vazia.
        let empty_snaps =
            PrivilegedAction::Linux(LinuxAction::RemoveDisabledSnaps { snaps: Vec::new() });
        assert!(
            plan(vec![snapshot(), commit(), empty_snaps])
                .validate(Platform::Linux, &host(), Timestamp::now())
                .is_err()
        );
        let autoremove = PrivilegedAction::Linux(LinuxAction::AutoremovePackages {
            manager: PackageManagerKind::Apt,
        });
        assert!(
            plan(vec![autoremove.clone()])
                .validate(Platform::Linux, &host(), Timestamp::now())
                .is_err()
        );
        plan(vec![snapshot(), commit(), autoremove])
            .validate(Platform::Linux, &host(), Timestamp::now())
            .unwrap();
    }
}
