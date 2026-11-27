//! Plano de execução: a fronteira de privilégio.
//!
//! ```text
//! candidatos ─► plan_backup + plan_install ─► ExecutionPlan (só ações tipadas)
//!                                                │
//!                 ┌──────────────────────────────┴─────────────────────────────┐
//!             --dry-run                                            aplicar (1 pedido de elevação)
//!     compile() de cada ação e exibe                 worker elevado: desserializa (valida),
//!     os comandos — nada é executado                 confere máquina/boot/validade, recompila
//!                                                    com o MESMO compile() e executa
//! ```

use std::borrow::Cow;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::backup::BackupId;
use crate::exec::CommandSpec;
use crate::model::{PackageManagerKind, Platform};
use crate::validate::{
    BackupSlotName, FirmwareVersion, FwupdDeviceId, KernelRelease, OemInf, PackageName,
    PackageVersion, RestorePointLabel, SafePath, Sha256Digest, UbuntuDriverName,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PlanId(pub Uuid);

/// Vincula o plano à máquina e ao boot em que foi criado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostFingerprint {
    /// Windows: `MachineGuid`. Linux: `/etc/machine-id`.
    pub machine_id: String,
    /// Windows: horário do último boot. Linux: `/proc/sys/kernel/random/boot_id`.
    pub boot_id: String,
}

/// Único artefato que atravessa a fronteira processo normal → worker elevado. Por isso:
/// - contém só [`PrivilegedAction`]s com campos validados — **nenhum comando**;
/// - `deny_unknown_fields` em todos os níveis;
/// - expira em minutos e é vinculado à máquina e ao boot ([`HostFingerprint`]).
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
    pub phase: Phase,
    pub action: PrivilegedAction,
    pub on_failure: OnFailure,
}

/// Executadas nesta ordem; o worker rejeita plano fora de ordem ou `Apply` sem `Backup`
/// do mesmo alvo.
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum WindowsAction {
    /// Cria `%ProgramData%\DriverCalango\` com ACL: Administradores e SYSTEM (por SID).
    PrepareSecureStore,
    /// `Checkpoint-Computer -RestorePointType DEVICE_DRIVER_INSTALL`. O Windows cria no
    /// máximo 1 ponto a cada 24 h; o resultado real vai para o manifesto do backup.
    CreateRestorePoint { label: RestorePointLabel },
    /// `pnputil /export-driver oemNN.inf <backup>\drivers\oemNN.inf\` + SHA-256 dos arquivos.
    ExportDriver {
        published_name: OemInf,
        slot: BackupSlotName,
    },
    /// Assinatura Authenticode do catálogo `.cat` referenciado pelo `.inf` + SHA-256 do `.inf`.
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
    /// Rollback: `pnputil /delete-driver <novo> /uninstall` e depois
    /// `pnputil /add-driver <exportado> /install`.
    RestoreDriver {
        backup: BackupId,
        published_name: OemInf,
        remove: Option<OemInf>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", deny_unknown_fields)]
pub enum LinuxAction {
    /// Cria `/var/lib/drivercalango/` (root, 0700).
    PrepareSecureStore,
    /// `apt-get update` / `dnf makecache`. (No Arch, a sincronização só acontece junto do
    /// `pacman -Syu`; o scan usa `checkupdates`, que não toca no banco do sistema.)
    RefreshPackageIndex { manager: PackageManagerKind },
    /// Snapshot JSON das versões atuais (pacotes, módulos, DKMS, firmware).
    SnapshotState {
        slot: BackupSlotName,
        packages: Vec<PackageName>,
    },
    /// `apt-get install --only-upgrade …` / `dnf upgrade …` / `pacman -Syu`
    /// (o Arch não suporta atualização parcial: `pacman -Sy <pkg>` nunca é gerado).
    UpgradePackages {
        manager: PackageManagerKind,
        packages: Vec<PackageName>,
    },
    /// Instala pacotes novos (ex.: `linux-firmware`, driver proprietário).
    InstallPackages {
        manager: PackageManagerKind,
        packages: Vec<PackageSpec>,
    },
    /// Rollback para versões exatas do snapshot (`apt-get install pkg=v --allow-downgrades`,
    /// `dnf downgrade`, `pacman -U` do cache local — que também verifica assinatura).
    RestorePackages {
        manager: PackageManagerKind,
        packages: Vec<PackageSpec>,
    },
    /// `ubuntu-drivers install <driver>`.
    UbuntuDriversInstall { driver: UbuntuDriverName },
    /// `dkms autoinstall -k <kernel>`.
    DkmsAutoinstall { kernel: KernelRelease },
    /// `fwupdmgr update <device-id> --assume-yes --no-reboot-check`
    /// (o fwupd verifica a assinatura do LVFS; `--force`/`--no-safety-check` são proibidos).
    FwupdUpdate {
        device_id: FwupdDeviceId,
        version: FirmwareVersion,
    },
    /// `fwupdmgr downgrade`: só se o LVFS ainda publicar a versão anterior.
    FwupdDowngrade {
        device_id: FwupdDeviceId,
        version: FirmwareVersion,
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

/// Passo concreto produzido por `PlatformBackend::compile`. Nunca vai para o worker (ele
/// recompila); é serializado só para auditoria e para `--dry-run --json`.
#[derive(Debug, Clone, Serialize)]
pub struct Step {
    pub description: Cow<'static, str>,
    pub kind: StepKind,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", content = "spec", rename_all = "kebab-case")]
pub enum StepKind {
    Run(CommandSpec),
    /// Feita pelo próprio worker; falha impede qualquer passo `Mutating` da mesma ação.
    Verify(Verification),
    /// Escrita feita pelo próprio Rust (snapshot, manifesto) — sem programa externo.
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
    /// Recalcula os hashes do manifesto (pré-requisito de rollback).
    BackupIntact { backup: BackupId },
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "record", rename_all = "kebab-case")]
pub enum RecordOp {
    /// Snapshot de estado montado a partir das saídas dos comandos anteriores da ação.
    StateSnapshot { slot: BackupSlotName },
    /// Grava o manifesto e publica o backup (diretório temporário + rename atômico).
    CommitBackup { slot: BackupSlotName },
}

/// Resultado gravado pelo worker em `WorkerInvocation::report_file`.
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
    use super::*;

    #[test]
    fn tampered_action_does_not_deserialize() {
        // Válido.
        let ok = r#"{"platform":"linux","action":{"op":"upgrade-packages","manager":"apt","packages":["linux-firmware"]}}"#;
        assert!(serde_json::from_str::<PrivilegedAction>(ok).is_ok());

        // "Pacote" que é uma opção do apt (argument injection) → rejeitado na desserialização.
        let injected = r#"{"platform":"linux","action":{"op":"upgrade-packages","manager":"apt","packages":["-oDPkg::Pre-Invoke::=id"]}}"#;
        assert!(serde_json::from_str::<PrivilegedAction>(injected).is_err());

        // Campo extra (tentativa de contrabandear argumentos) → rejeitado.
        let extra = r#"{"platform":"linux","action":{"op":"upgrade-packages","manager":"apt","packages":["linux-firmware"],"args":["--allow-unauthenticated"]}}"#;
        assert!(serde_json::from_str::<PrivilegedAction>(extra).is_err());

        // Operação inexistente → rejeitada.
        let unknown = r#"{"platform":"linux","action":{"op":"run-shell","cmd":"id"}}"#;
        assert!(serde_json::from_str::<PrivilegedAction>(unknown).is_err());

        // Caminho com `..` → rejeitado.
        let traversal = r#"{"platform":"windows","action":{"op":"install-driver-package","inf":"C:\\ProgramData\\DriverCalango\\..\\..\\x.inf","inf_sha256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}}"#;
        assert!(serde_json::from_str::<PrivilegedAction>(traversal).is_err());
    }
}
