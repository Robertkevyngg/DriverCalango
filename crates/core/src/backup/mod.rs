//! Backups versionados.
//!
//! Ficam numa pasta que **só administradores/root podem escrever**. Se ficassem na pasta do
//! usuário, um malware sem privilégio poderia trocar o driver "antigo" e o rollback — que
//! roda elevado — instalaria o arquivo dele.
//! - Windows: `%ProgramData%\DriverCalango\backups\` (ACL: Administradores e SYSTEM escrevem,
//!   Usuários só leem).
//! - Linux: `/var/lib/drivercalango/backups/` (root escreve; 0755 para o usuário listar).
//!
//! Cada backup é um diretório `AAAAMMDDTHHMMSSZ-<plano>` com `manifest.json` e os arquivos,
//! cada um com SHA-256. Escrita atômica (diretório temporário + rename): backup incompleto
//! nunca aparece como válido.

mod export;
mod fs_store;

pub use export::{ExportSummary, VerifiedKit, export_kit, verify_kit};
pub use fs_store::FsBackupStore;

use std::fmt;
use std::path::{Component, Path, PathBuf};

use jiff::Timestamp;
use jiff::civil::Date;
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::integrity::Verified;
use crate::model::{KernelModule, PackageManagerKind, SystemInfo, UpdateTarget};
use crate::plan::{PackageSpec, PlanId};
use crate::validate::{
    BackupSlotName, FirmwareVersion, FlatpakCommit, FlatpakRef, FwupdDeviceId, OemInf,
    Sha256Digest, SnapName, SnapRevision,
};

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

impl BackupManifest {
    pub fn total_bytes(&self) -> u64 {
        self.entries
            .iter()
            .flat_map(|e| &e.files)
            .map(|f| f.size)
            .sum()
    }

    pub fn file_count(&self) -> usize {
        self.entries.iter().map(|e| e.files.len()).sum()
    }

    /// Entradas deste backup que podem ser restauradas no rollback (exclui snapshots só de diagnóstico).
    pub fn restorable_entries(&self) -> Vec<&BackupEntry> {
        self.entries.iter().filter(|e| e.is_restorable()).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum RestorePointStatus {
    /// Linux, ou plano sem ponto de restauração.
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

impl BackupEntry {
    /// Resumo curto (lista de backups na CLI e na GUI).
    pub fn summary(&self) -> String {
        match &self.content {
            BackupContent::ExportedDriver {
                published_name,
                provider,
                version,
                ..
            } => {
                let detail = [provider.as_deref(), version.as_deref()]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(" ");
                if detail.is_empty() {
                    format!("driver {published_name}")
                } else {
                    format!("driver {published_name} ({detail})")
                }
            }
            BackupContent::PackageVersions { packages, .. } => match packages.as_slice() {
                [one] => match &one.version {
                    Some(v) => format!("{} {v}", one.name),
                    None => one.name.to_string(),
                },
                many => format!("{} pacote(s)", many.len()),
            },
            BackupContent::FirmwareVersion { version, .. } => format!("firmware {version}"),
            BackupContent::KernelModules { modules } => {
                format!("{} módulo(s) carregado(s)", modules.len())
            }
            BackupContent::SnapRevision { snap, revision, .. } => {
                format!("snap {snap} (revisão {revision})")
            }
            BackupContent::FlatpakCommit { flatpak_ref, .. } => format!("Flatpak {flatpak_ref}"),
            BackupContent::ChocoPackage { name, version } => format!("choco {name} {version}"),
        }
    }

    /// `true` quando esta entrada pode ser restaurada individualmente no rollback.
    pub const fn is_restorable(&self) -> bool {
        !matches!(self.content, BackupContent::KernelModules { .. })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum BackupContent {
    /// Windows: pacote exportado com `pnputil /export-driver`. Fornecedor, versão e data
    /// vêm do `.inf` exportado (seções `[Version]` e `[Strings]`).
    ExportedDriver {
        published_name: OemInf,
        /// Nome original do `.inf` dentro do pacote (`nv_dispig.inf`).
        inf_file: Option<String>,
        provider: Option<String>,
        version: Option<String>,
        date: Option<Date>,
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
    /// Revisão de snap (o snapd guarda as anteriores; o rollback usa `snap revert`).
    SnapRevision {
        snap: SnapName,
        revision: SnapRevision,
        version: Option<String>,
    },
    /// Commit implantado de um Flatpak do sistema.
    FlatpakCommit {
        flatpak_ref: FlatpakRef,
        commit: FlatpakCommit,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remote: Option<crate::validate::FlatpakRemote>,
    },
    /// Versão instalada de um pacote Chocolatey (Windows).
    ChocoPackage {
        name: crate::validate::PackageName,
        version: crate::validate::PackageVersion,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupFile {
    /// Relativo ao diretório do backup; validado contra `..` ao carregar.
    pub path: PathBuf,
    pub sha256: Sha256Digest,
    pub size: u64,
}

/// Caminho relativo "normal": sem raiz, sem prefixo de unidade, sem `.`/`..`, sem `:`.
/// Aceita separadores `/` e `\` (necessário para manifestos criados no Windows e `CatalogFile=sub\a.cat`).
pub(crate) fn is_safe_relative(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    if path.as_os_str().is_empty()
        || raw.contains('\0')
        || raw.contains(':')
        || raw.starts_with('/')
        || raw.starts_with('\\')
        || raw.ends_with('/')
        || raw.ends_with('\\')
    {
        return false;
    }
    let mut has_segment = false;
    for seg in raw.split(['/', '\\']) {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
        has_segment = true;
    }
    has_segment
        && path
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupSummary {
    pub id: BackupId,
    pub plan_id: PlanId,
    pub created_at: Timestamp,
    pub entries: usize,
    pub total_bytes: u64,
    pub restore_point: RestorePointStatus,
    /// Resumo das primeiras entradas.
    pub items: Vec<String>,
}

impl BackupSummary {
    pub fn of(manifest: &BackupManifest) -> Self {
        const MAX_ITEMS: usize = 6;
        let mut items: Vec<String> = manifest
            .entries
            .iter()
            .filter(|e| !matches!(e.content, BackupContent::KernelModules { .. }))
            .map(BackupEntry::summary)
            .collect();
        let hidden = items.len().saturating_sub(MAX_ITEMS);
        items.truncate(MAX_ITEMS);
        if hidden > 0 {
            items.push(format!("+{hidden}"));
        }
        Self {
            id: manifest.id.clone(),
            plan_id: manifest.plan_id,
            created_at: manifest.created_at,
            entries: manifest.entries.len(),
            total_bytes: manifest.total_bytes(),
            restore_point: manifest.restore_point.clone(),
            items,
        }
    }
}

/// Diretório temporário reservado para um backup em construção.
#[derive(Debug, Clone)]
pub struct BackupSlot {
    pub name: BackupSlotName,
    pub staging_dir: PathBuf,
}

/// Manifesto em construção dentro do worker: cada ação da fase de backup acrescenta
/// entradas; o `CommitBackup` grava e publica.
#[derive(Debug)]
pub struct BackupDraft {
    pub slot: Option<BackupSlot>,
    pub restore_point: RestorePointStatus,
    pub entries: Vec<BackupEntry>,
}

impl Default for BackupDraft {
    fn default() -> Self {
        Self {
            slot: None,
            restore_point: RestorePointStatus::NotApplicable,
            entries: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    pub keep_last: usize,
    pub max_total_bytes: Option<u64>,
}

impl Default for RetentionPolicy {
    /// 10 backups e até 20 GiB (um pacote de driver de GPU exportado passa de 1 GiB). O mais
    /// recente de cada alvo nunca é removido.
    fn default() -> Self {
        Self {
            keep_last: 10,
            max_total_bytes: Some(20 * 1024 * 1024 * 1024),
        }
    }
}

/// Armazenamento de backups. Síncrono (sistema de arquivos); chamadores async usam
/// `spawn_blocking`. Escrita só acontece dentro do worker elevado; leitura (lista,
/// verificação) também funciona sem privilégio.
pub trait BackupStore: Send + Sync + fmt::Debug {
    fn root(&self) -> &Path;

    /// Backups publicados, do mais recente para o mais antigo. Diretórios ilegíveis ou com
    /// manifesto inválido ficam de fora (e vão para o log).
    fn list(&self) -> Result<Vec<BackupSummary>>;

    fn load(&self, id: &BackupId) -> Result<BackupManifest>;

    /// Recalcula o SHA-256 de todos os arquivos. O rollback só aceita `Verified<BackupManifest>`.
    fn verify(&self, id: &BackupId) -> Result<Verified<BackupManifest>>;

    /// Reserva (recriando do zero) o diretório temporário do backup `slot`.
    fn begin(&self, slot: &BackupSlotName) -> Result<BackupSlot>;

    /// Grava o manifesto e publica o backup atomicamente.
    fn commit(&self, slot: BackupSlot, manifest: &BackupManifest) -> Result<BackupId>;

    /// Remove um backup específico pelo ID (só no worker elevado).
    fn delete(&self, id: &BackupId) -> Result<()>;

    /// Remove backups antigos; nunca o mais recente de cada alvo.
    fn prune(&self, policy: &RetentionPolicy) -> Result<Vec<BackupId>>;
}

/// Estado de integridade de um backup individual após verificação SHA-256 em lote.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupHealthEntry {
    pub id: BackupId,
    pub created_at: Timestamp,
    pub total_bytes: u64,
    pub entries: usize,
    pub intact: bool,
    pub verified_files: usize,
    pub error: Option<String>,
}

/// Resultado da verificação SHA-256 em lote de todos os backups do repositório.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BackupAuditSummary {
    pub total_backups: usize,
    pub intact_count: usize,
    pub corrupt_count: usize,
    pub total_bytes: u64,
    pub entries: Vec<BackupHealthEntry>,
}

/// Verifica a integridade SHA-256 de todos os backups publicados no `store`.
pub fn verify_all_backups(store: &dyn BackupStore) -> Result<BackupAuditSummary> {
    let summaries = store.list()?;
    let mut audit = BackupAuditSummary {
        total_backups: summaries.len(),
        ..BackupAuditSummary::default()
    };
    for s in summaries {
        audit.total_bytes = audit.total_bytes.saturating_add(s.total_bytes);
        match store.verify(&s.id) {
            Ok(verified) => {
                audit.intact_count += 1;
                audit.entries.push(BackupHealthEntry {
                    id: s.id,
                    created_at: s.created_at,
                    total_bytes: s.total_bytes,
                    entries: s.entries,
                    intact: true,
                    verified_files: verified.get().file_count(),
                    error: None,
                });
            }
            Err(err) => {
                audit.corrupt_count += 1;
                audit.entries.push(BackupHealthEntry {
                    id: s.id,
                    created_at: s.created_at,
                    total_bytes: s.total_bytes,
                    entries: s.entries,
                    intact: false,
                    verified_files: 0,
                    error: Some(err.to_string()),
                });
            }
        }
    }
    Ok(audit)
}

#[cfg(test)]
mod tests {
    use super::is_safe_relative;
    use std::path::Path;

    #[test]
    fn safe_relative_accepts_posix_and_windows_segments_and_rejects_traversal() {
        assert!(is_safe_relative(Path::new("drivers/oem42.inf/net.inf")));
        assert!(is_safe_relative(Path::new(r"drivers\oem42.inf\net.inf")));
        assert!(is_safe_relative(Path::new("sub/a.cat")));
        assert!(is_safe_relative(Path::new(r"sub\a.cat")));

        for bad in [
            "",
            "/",
            r"\",
            "/etc/passwd",
            r"\Windows\System32",
            r"C:\drivers\net.inf",
            "drivers/../secret",
            r"drivers\..\secret",
            ".",
            "./net.inf",
            "drivers//net.inf",
            r"drivers\\net.inf",
            "drivers/net.inf/",
            r"drivers\net.inf\",
            "bad:stream.inf",
        ] {
            assert!(
                !is_safe_relative(Path::new(bad)),
                "esperava rejeitar caminho inseguro: {bad:?}"
            );
        }
    }

    #[test]
    fn verify_all_backups_detects_intact_and_corrupted_slots() {
        use std::str::FromStr;

        use jiff::Timestamp;
        use uuid::Uuid;

        use super::*;
        use crate::model::{HostFingerprint, Platform, SCHEMA_VERSION, SystemInfo, UpdateTarget};
        use crate::plan::PlanId;
        use crate::validate::{BackupSlotName, PackageName};

        let tmp = tempfile::tempdir().unwrap();
        let store = FsBackupStore::new(tmp.path());

        let make_slot = |name: &str| {
            let slot_name = BackupSlotName::from_str(name).unwrap();
            let slot = store.begin(&slot_name).unwrap();
            std::fs::write(slot.staging_dir.join("sample.inf"), b"driver-data").unwrap();
            let (sha, size) =
                crate::fsutil::sha256_file(&slot.staging_dir.join("sample.inf")).unwrap();
            let manifest = BackupManifest {
                schema_version: SCHEMA_VERSION,
                id: BackupId(slot_name),
                plan_id: PlanId(Uuid::now_v7()),
                created_at: Timestamp::now(),
                system: SystemInfo {
                    platform: Platform::Linux,
                    os_name: "Ubuntu".into(),
                    os_version: "24.04".into(),
                    kernel: None,
                    arch: "x86_64".into(),
                    distro: None,
                    elevated: false,
                    host: HostFingerprint::from_raw("m", "b"),
                },
                restore_point: RestorePointStatus::NotApplicable,
                entries: vec![BackupEntry {
                    target: UpdateTarget::Package {
                        name: "linux-firmware".into(),
                    },
                    content: BackupContent::PackageVersions {
                        manager: PackageManagerKind::Apt,
                        packages: vec![PackageSpec {
                            name: PackageName::from_str("linux-firmware").unwrap(),
                            version: None,
                        }],
                    },
                    files: vec![BackupFile {
                        path: PathBuf::from("sample.inf"),
                        sha256: sha,
                        size,
                    }],
                }],
            };
            store.commit(slot, &manifest).unwrap()
        };

        let ok_id = make_slot("20261127T120000Z-00000001");
        let bad_id = make_slot("20261127T120100Z-00000002");
        // Adultera o arquivo do segundo backup para simular corrupção em disco.
        std::fs::write(
            tmp.path().join(bad_id.0.as_str()).join("sample.inf"),
            b"corrupted!!",
        )
        .unwrap();

        let summary = verify_all_backups(&store).unwrap();
        assert_eq!(summary.total_backups, 2);
        assert_eq!(summary.intact_count, 1);
        assert_eq!(summary.corrupt_count, 1);
        assert_eq!(summary.total_bytes, 22);
        assert!(summary.entries.iter().any(|e| e.id == ok_id && e.intact));
        assert!(
            summary
                .entries
                .iter()
                .any(|e| e.id == bad_id && !e.intact && e.error.is_some())
        );
    }
}
