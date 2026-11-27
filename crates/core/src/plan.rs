//! Plano de execução: a fronteira de privilégio.
//!
//! ```text
//! candidatos ─► plan_backup + plan_install ─► ExecutionPlan (só ações tipadas)
//!                                                │
//!                 ┌──────────────────────────────┴─────────────────────────────┐
//!             --dry-run                                            aplicar (1 pedido de elevação)
//!     compile() de cada ação e exibe                 worker elevado: desserializa (valida),
//!     os comandos — nada é executado                 ExecutionPlan::validate(), recompila
//!                                                    com o MESMO compile() e executa
//! ```

use std::borrow::Cow;
use std::fmt;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::backup::BackupId;
use crate::error::CoreError;
use crate::exec::CommandSpec;
use crate::model::{HostFingerprint, PackageManagerKind, Platform, SCHEMA_VERSION};
use crate::validate::{
    BackupSlotName, FirmwareVersion, FwupdDeviceId, KernelRelease, OemInf, PackageName,
    PackageVersion, RestorePointLabel, SafePath, Sha256Digest, UbuntuDriverName,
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
    /// Cria `%ProgramData%\DriverCalango\` e redefine dono e ACL por SID:
    /// Administradores e SYSTEM com controle total, Usuários só leitura.
    PrepareSecureStore,
    /// `Checkpoint-Computer -RestorePointType DEVICE_DRIVER_INSTALL`. O Windows cria no
    /// máximo 1 ponto a cada 24 h; o resultado real vai para o manifesto do backup.
    CreateRestorePoint { label: RestorePointLabel },
    /// `pnputil /export-driver oemNN.inf <backup>\drivers\oemNN.inf`.
    ExportDriver {
        published_name: OemInf,
        slot: BackupSlotName,
    },
    /// SHA-256 do `.inf` + assinatura Authenticode do catálogo `.cat` que ele referencia.
    VerifyDriverPackage {
        inf: SafePath,
        inf_sha256: Sha256Digest,
        policy: SignaturePolicy,
    },
    /// `pnputil /add-driver <inf> /install` (3010 = sucesso com reinício pendente).
    InstallDriverPackage {
        inf: SafePath,
        inf_sha256: Sha256Digest,
    },
    /// Download + instalação pelo Windows Update Agent (que verifica a assinatura).
    InstallWindowsUpdate { update_id: Uuid, revision: u32 },
    /// Rollback: adiciona o pacote exportado e, se houver, remove o novo
    /// (`pnputil /delete-driver <novo> /uninstall`): o PnP volta para o antigo.
    RestoreDriver {
        backup: BackupId,
        published_name: OemInf,
        remove: Option<OemInf>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum LinuxAction {
    /// Cria `/var/lib/drivercalango/` e `/var/log/drivercalango/` (root, 0700).
    PrepareSecureStore,
    /// `apt-get update` / `dnf makecache`. (No Arch, a sincronização só acontece junto do
    /// `pacman -Syu`; o scan usa `checkupdates`, que não toca no banco do sistema.)
    RefreshPackageIndex { manager: PackageManagerKind },
    /// Snapshot JSON das versões atuais dos pacotes e, se pedido, do firmware.
    SnapshotState {
        slot: BackupSlotName,
        manager: Option<PackageManagerKind>,
        packages: Vec<PackageName>,
        firmware: bool,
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
    /// `dnf downgrade pkg-v`). No Arch o rollback usa os arquivos do cache local (Etapa 3).
    RestorePackages {
        manager: PackageManagerKind,
        packages: Vec<PackageSpec>,
    },
    /// `ubuntu-drivers install <driver>`.
    UbuntuDriversInstall { driver: UbuntuDriverName },
    /// `dkms autoinstall -k <kernel>`.
    DkmsAutoinstall { kernel: KernelRelease },
    /// `fwupdmgr install <device-id> <versão> --assume-yes --no-reboot-check`: versão fixada;
    /// o fwupd verifica a assinatura do LVFS. `--force`/`--no-safety-check` nunca são gerados.
    FwupdUpdate {
        device_id: FwupdDeviceId,
        version: FirmwareVersion,
    },
    /// Igual ao anterior com `--allow-older`: só se o LVFS ainda publicar a versão.
    FwupdDowngrade {
        device_id: FwupdDeviceId,
        version: FirmwareVersion,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum CommonAction {
    /// Calcula o SHA-256 de tudo o que foi coletado, grava o manifesto e publica o backup
    /// (diretório temporário + rename atômico). Fecha a fase `Backup`.
    CommitBackup { slot: BackupSlotName },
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

impl PrivilegedAction {
    pub const fn phase(&self) -> Phase {
        match self {
            Self::Windows(action) => match action {
                WindowsAction::PrepareSecureStore | WindowsAction::CreateRestorePoint { .. } => {
                    Phase::Prepare
                }
                WindowsAction::ExportDriver { .. } => Phase::Backup,
                WindowsAction::VerifyDriverPackage { .. } => Phase::Verify,
                WindowsAction::InstallDriverPackage { .. }
                | WindowsAction::InstallWindowsUpdate { .. }
                | WindowsAction::RestoreDriver { .. } => Phase::Apply,
            },
            Self::Linux(action) => match action {
                LinuxAction::PrepareSecureStore | LinuxAction::RefreshPackageIndex { .. } => {
                    Phase::Prepare
                }
                LinuxAction::SnapshotState { .. } => Phase::Backup,
                LinuxAction::UpgradePackages { .. }
                | LinuxAction::InstallPackages { .. }
                | LinuxAction::RestorePackages { .. }
                | LinuxAction::UbuntuDriversInstall { .. }
                | LinuxAction::DkmsAutoinstall { .. }
                | LinuxAction::FwupdUpdate { .. }
                | LinuxAction::FwupdDowngrade { .. } => Phase::Apply,
            },
            Self::Common(CommonAction::CommitBackup { .. }) => Phase::Backup,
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
                WindowsAction::PrepareSecureStore => {
                    "Preparar a pasta protegida do DriverCalango (só administradores escrevem)"
                        .into()
                }
                WindowsAction::CreateRestorePoint { label } => {
                    format!("Criar ponto de restauração \"{label}\"")
                }
                WindowsAction::ExportDriver { published_name, .. } => {
                    format!("Exportar o driver atual ({published_name}) para o backup")
                }
                WindowsAction::VerifyDriverPackage { inf, policy, .. } => {
                    format!("Verificar SHA-256 e assinatura ({policy}) de {inf}")
                }
                WindowsAction::InstallDriverPackage { inf, .. } => {
                    format!("Instalar o pacote de driver {inf}")
                }
                WindowsAction::InstallWindowsUpdate {
                    update_id,
                    revision,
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
            },
            Self::Linux(action) => match action {
                LinuxAction::PrepareSecureStore => {
                    "Preparar /var/lib/drivercalango e /var/log/drivercalango (root, 0700)".into()
                }
                LinuxAction::RefreshPackageIndex { manager } => {
                    format!("Atualizar o índice de pacotes ({manager})")
                }
                LinuxAction::SnapshotState {
                    packages, firmware, ..
                } => {
                    let firmware = if *firmware { " e do firmware" } else { "" };
                    format!(
                        "Registrar as versões atuais de {} pacote(s){firmware}",
                        packages.len()
                    )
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
                LinuxAction::UbuntuDriversInstall { driver } => {
                    format!("Instalar o driver {driver} com ubuntu-drivers")
                }
                LinuxAction::DkmsAutoinstall { kernel } => {
                    format!("Recompilar os módulos DKMS para o kernel {kernel}")
                }
                LinuxAction::FwupdUpdate { device_id, version } => format!(
                    "Instalar o firmware {version} no dispositivo {}",
                    short_id(device_id.as_str())
                ),
                LinuxAction::FwupdDowngrade { device_id, version } => format!(
                    "Voltar o firmware do dispositivo {} para {version}",
                    short_id(device_id.as_str())
                ),
            },
            Self::Common(CommonAction::CommitBackup { slot }) => {
                format!("Conferir (SHA-256) e publicar o backup {slot}")
            }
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
            Self::Linux(
                LinuxAction::UpgradePackages { manager, .. }
                | LinuxAction::InstallPackages { manager, .. }
                | LinuxAction::RestorePackages { manager, .. },
            ) => Some(match manager {
                PackageManagerKind::Apt => "assinaturas dos repositórios verificadas pelo apt",
                PackageManagerKind::Dnf => "assinaturas GPG verificadas pelo dnf",
                PackageManagerKind::Pacman => "assinaturas verificadas pelo pacman",
            }),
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
        for (index, planned) in self.actions.iter().enumerate() {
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
            match (&planned.action, commit_at) {
                (PrivilegedAction::Common(CommonAction::CommitBackup { .. }), None) => {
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
        }

        let installs = self.actions.iter().any(|a| a.phase() == Phase::Apply);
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
    /// Cria o diretório (no Linux com modo 0700). No Windows, a ACL vem do passo seguinte.
    CreateDir { path: SafePath },
    /// Snapshot de estado montado a partir das saídas dos comandos anteriores da ação.
    StateSnapshot { slot: BackupSlotName },
    /// Grava o manifesto e publica o backup (diretório temporário + rename atômico).
    CommitBackup { slot: BackupSlotName },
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
        let p = plan(vec![
            PrivilegedAction::Linux(LinuxAction::PrepareSecureStore),
            snapshot(),
            commit(),
            upgrade(),
        ]);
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
    fn plan_roundtrips_through_json() {
        let p = plan(vec![snapshot(), commit(), upgrade()]);
        let json = serde_json::to_string(&p).unwrap();
        let back: ExecutionPlan = serde_json::from_str(&json).unwrap();
        assert_eq!(back.actions, p.actions);
    }
}
