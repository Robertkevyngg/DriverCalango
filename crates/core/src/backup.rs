//! Backups versionados.
//!
//! Ficam numa pasta que **só administradores/root podem escrever**. Se ficassem na pasta do
//! usuário, um malware sem privilégio poderia trocar o driver "antigo" e o rollback — que
//! roda elevado — instalaria o arquivo dele.
//! - Windows: `%ProgramData%\DriverCalango\backups\` (ACL: Administradores e SYSTEM).
//! - Linux: `/var/lib/drivercalango/backups/` (root, 0700).
//!
//! Cada backup é um diretório `AAAAMMDDTHHMMSSZ-<plano>` com `manifest.json` e os arquivos,
//! cada um com SHA-256. Escrita atômica (diretório temporário + rename): backup incompleto
//! nunca aparece como válido.

use std::fmt;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::integrity::Verified;
use crate::model::{DriverInfo, KernelModule, PackageManagerKind, SystemInfo, UpdateTarget};
use crate::plan::{PackageSpec, PlanId};
use crate::validate::{BackupSlotName, FirmwareVersion, FwupdDeviceId, OemInf, Sha256Digest};

pub const MANIFEST_FILE: &str = "manifest.json";

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BackupId(pub BackupSlotName);

impl fmt::Display for BackupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupManifest {
    pub schema_version: u32,
    pub id: BackupId,
    pub plan_id: PlanId,
    pub created_at: Timestamp,
    pub system: SystemInfo,
    pub restore_point: RestorePointStatus,
    pub entries: Vec<BackupEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum RestorePointStatus {
    /// Linux.
    NotApplicable,
    Created {
        sequence_number: u32,
    },
    /// Já existia um ponto criado nas últimas 24 h (limite do Windows).
    SkippedFrequencyLimit,
    /// Proteção do Sistema desativada (só é reativada com consentimento explícito).
    Disabled,
    Failed {
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupEntry {
    pub target: UpdateTarget,
    pub content: BackupContent,
    pub files: Vec<BackupFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum BackupContent {
    /// Windows: pacote exportado com `pnputil /export-driver`.
    ExportedDriver {
        published_name: OemInf,
        driver: Box<DriverInfo>,
    },
    /// Linux: versões exatas, para reinstalar pelo gerenciador da distro.
    PackageVersions {
        manager: PackageManagerKind,
        packages: Vec<PackageSpec>,
    },
    /// Firmware: só a versão. Não existe cópia do firmware; o rollback depende do LVFS
    /// ainda publicar a versão anterior e do dispositivo aceitar downgrade.
    FirmwareVersion {
        device_id: FwupdDeviceId,
        version: FirmwareVersion,
    },
    /// Módulos carregados no momento do backup (diagnóstico pós-falha).
    KernelModules { modules: Vec<KernelModule> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupFile {
    /// Relativo ao diretório do backup; validado contra `..` ao carregar.
    pub path: PathBuf,
    pub sha256: Sha256Digest,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupSummary {
    pub id: BackupId,
    pub plan_id: PlanId,
    pub created_at: Timestamp,
    pub entries: usize,
    pub total_bytes: u64,
}

/// Diretório temporário reservado para um backup em construção.
#[derive(Debug)]
pub struct BackupSlot {
    pub name: BackupSlotName,
    pub staging_dir: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionPolicy {
    pub keep_last: usize,
    pub max_total_bytes: Option<u64>,
}

/// Armazenamento de backups. Síncrono (sistema de arquivos); chamadores async usam
/// `spawn_blocking`. Escrita só acontece dentro do worker elevado.
pub trait BackupStore: Send + Sync + fmt::Debug {
    fn root(&self) -> &Path;

    fn list(&self) -> Result<Vec<BackupSummary>>;

    fn load(&self, id: &BackupId) -> Result<BackupManifest>;

    /// Recalcula o SHA-256 de todos os arquivos. O rollback só aceita `Verified<BackupManifest>`.
    fn verify(&self, id: &BackupId) -> Result<Verified<BackupManifest>>;

    /// Reserva um diretório temporário para um backup novo.
    fn begin(&self, plan: &PlanId) -> Result<BackupSlot>;

    /// Grava o manifesto e publica o backup atomicamente.
    fn commit(&self, slot: BackupSlot, manifest: &BackupManifest) -> Result<BackupId>;

    /// Remove backups antigos; nunca o mais recente de cada alvo.
    fn prune(&self, policy: &RetentionPolicy) -> Result<Vec<BackupId>>;
}
