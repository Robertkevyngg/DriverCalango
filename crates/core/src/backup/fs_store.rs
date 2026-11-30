//! [`BackupStore`] em disco.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use super::{
    BackupId, BackupManifest, BackupSlot, BackupStore, BackupSummary, MANIFEST_FILE,
    RetentionPolicy, is_safe_relative,
};
use crate::error::{CoreError, Result};
use crate::fsutil::{self, io_error};
use crate::integrity::{Evidence, IntegrityError, Verified};
use crate::model::SCHEMA_VERSION;
use crate::validate::BackupSlotName;

/// Manifestos maiores que isto são recusados (um manifesto real tem poucos KiB).
const MAX_MANIFEST: u64 = 16 * 1024 * 1024;
const STAGING: &str = ".staging";

/// Backups em `<raiz>/<slot>/` com `manifest.json`; em construção, `<raiz>/.staging/<slot>/`.
#[derive(Debug, Clone)]
pub struct FsBackupStore {
    root: PathBuf,
}

impl FsBackupStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn dir(&self, id: &BackupId) -> PathBuf {
        self.root.join(id.0.as_str())
    }

    fn staging(&self, slot: &BackupSlotName) -> PathBuf {
        self.root.join(STAGING).join(slot.as_str())
    }

    fn invalid(id: &BackupId, reason: impl Into<String>) -> CoreError {
        CoreError::Integrity(IntegrityError::BadManifest {
            backup: id.to_string(),
            reason: reason.into(),
        })
    }
}

impl BackupStore for FsBackupStore {
    fn root(&self) -> &Path {
        &self.root
    }

    fn list(&self) -> Result<Vec<BackupSummary>> {
        let entries = match fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(io_error(&self.root)(err)),
        };
        let mut summaries = Vec::new();
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            let Ok(slot) = BackupSlotName::from_str(&name) else {
                continue;
            };
            match self.load(&BackupId(slot)) {
                Ok(manifest) => summaries.push(BackupSummary::of(&manifest)),
                Err(err) => tracing::warn!(backup = %name, error = %err, "backup ignorado"),
            }
        }
        summaries.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(b.id.cmp(&a.id)));
        Ok(summaries)
    }

    fn load(&self, id: &BackupId) -> Result<BackupManifest> {
        let path = self.dir(id).join(MANIFEST_FILE);
        let data = fsutil::read_limited(&path, MAX_MANIFEST)?;
        // O erro do serde pode citar trechos do arquivo: fica só a posição.
        let manifest: BackupManifest = serde_json::from_slice(&data).map_err(|err| {
            Self::invalid(
                id,
                format!(
                    "JSON inválido (linha {}, coluna {})",
                    err.line(),
                    err.column()
                ),
            )
        })?;
        if manifest.schema_version != SCHEMA_VERSION {
            return Err(Self::invalid(id, "versão de formato desconhecida"));
        }
        if &manifest.id != id {
            return Err(Self::invalid(id, "o id do manifesto não bate com a pasta"));
        }
        if let Some(file) = manifest
            .entries
            .iter()
            .flat_map(|e| &e.files)
            .find(|f| !is_safe_relative(&f.path) || f.path.as_os_str() == MANIFEST_FILE)
        {
            return Err(Self::invalid(
                id,
                format!("caminho inválido: {}", file.path.display()),
            ));
        }
        Ok(manifest)
    }

    fn verify(&self, id: &BackupId) -> Result<Verified<BackupManifest>> {
        let manifest = self.load(id)?;
        let dir = self.dir(id);
        fsutil::ensure_no_links(&dir)?;
        let mut files = 0;
        for file in manifest.entries.iter().flat_map(|e| &e.files) {
            let path = dir.join(&file.path);
            if fs::symlink_metadata(&path).is_err() {
                return Err(IntegrityError::MissingFile(path).into());
            }
            let (actual, size) = fsutil::sha256_file(&path)?;
            if actual != file.sha256 || size != file.size {
                return Err(IntegrityError::DigestMismatch {
                    path,
                    expected: file.sha256,
                    actual,
                }
                .into());
            }
            files += 1;
        }
        Ok(Verified::new(manifest, Evidence::BackupHashes { files }))
    }

    fn begin(&self, slot: &BackupSlotName) -> Result<BackupSlot> {
        let id = BackupId(slot.clone());
        if fs::symlink_metadata(self.dir(&id)).is_ok() {
            return Err(CoreError::Policy(format!("o backup {slot} já existe")));
        }
        fsutil::create_dir_checked(&self.root, false)?;
        fsutil::create_dir_checked(&self.root.join(STAGING), true)?;
        let staging = self.staging(slot);
        // Sobra de uma execução interrompida: recomeça do zero.
        fsutil::remove_tree(&staging)?;
        fsutil::create_dir_checked(&staging, false)?;
        Ok(BackupSlot {
            name: slot.clone(),
            staging_dir: staging,
        })
    }

    fn commit(&self, slot: BackupSlot, manifest: &BackupManifest) -> Result<BackupId> {
        let id = BackupId(slot.name.clone());
        if manifest.id != id {
            return Err(Self::invalid(&id, "o manifesto é de outro backup"));
        }
        for file in manifest.entries.iter().flat_map(|e| &e.files) {
            let path = slot.staging_dir.join(&file.path);
            if !is_safe_relative(&file.path) {
                return Err(Self::invalid(&id, "caminho inválido no manifesto"));
            }
            let meta = fs::symlink_metadata(&path).map_err(io_error(&path))?;
            if fsutil::is_link(&meta) || meta.len() != file.size {
                return Err(IntegrityError::MissingFile(path).into());
            }
        }
        let json = serde_json::to_vec_pretty(manifest).map_err(|source| CoreError::Json {
            context: "manifesto do backup".into(),
            source,
        })?;
        fsutil::write_new(&slot.staging_dir.join(MANIFEST_FILE), &json)?;
        fsutil::sync_dir(&slot.staging_dir);

        let final_dir = self.dir(&id);
        fs::rename(&slot.staging_dir, &final_dir).map_err(io_error(&final_dir))?;
        fsutil::sync_dir(&self.root);
        Ok(id)
    }

    fn delete(&self, id: &BackupId) -> Result<()> {
        let dir = self.dir(id);
        let meta = match fs::symlink_metadata(&dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(CoreError::Policy(format!("backup {id} não encontrado")));
            }
            Err(err) => return Err(io_error(&dir)(err)),
        };
        if fsutil::is_link(&meta) {
            return Err(CoreError::Policy(format!(
                "link simbólico recusado em {}",
                dir.display()
            )));
        }
        fsutil::remove_tree(&dir)?;
        fsutil::sync_dir(&self.root);
        Ok(())
    }

    fn prune(&self, policy: &RetentionPolicy) -> Result<Vec<BackupId>> {
        let summaries = self.list()?; // do mais novo para o mais antigo
        // Protegidos: o mais novo de todos e o mais novo que contém cada alvo.
        let mut protected = BTreeSet::new();
        let mut seen_targets = BTreeSet::new();
        for summary in &summaries {
            let Ok(manifest) = self.load(&summary.id) else {
                continue;
            };
            for entry in &manifest.entries {
                let key = serde_json::to_string(&entry.target).unwrap_or_default();
                if seen_targets.insert(key) {
                    protected.insert(summary.id.clone());
                }
            }
        }
        if let Some(first) = summaries.first() {
            protected.insert(first.id.clone());
        }
        // Reserva primeiro o orçamento ocupado pelos backups protegidos (mais novo geral +
        // mais novo de cada alvo), evitando que um protegido antigo ultrapasse `max_total_bytes`
        // depois que desprotegidos já foram mantidos.
        let mut kept_bytes: u64 = summaries
            .iter()
            .filter(|s| protected.contains(&s.id))
            .fold(0_u64, |acc, s| acc.saturating_add(s.total_bytes));
        let mut kept_count: usize = summaries
            .iter()
            .filter(|s| protected.contains(&s.id))
            .count();
        let mut removed = Vec::new();
        for summary in &summaries {
            if protected.contains(&summary.id) {
                continue;
            }
            let projected_bytes = kept_bytes.saturating_add(summary.total_bytes);
            let over_count = kept_count >= policy.keep_last.max(1);
            let over_size = policy
                .max_total_bytes
                .is_some_and(|max| projected_bytes > max);
            if over_count || over_size {
                fsutil::remove_tree(&self.dir(&summary.id))?;
                removed.push(summary.id.clone());
            } else {
                kept_bytes = projected_bytes;
                kept_count += 1;
            }
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::{BackupContent, BackupEntry, RestorePointStatus};
    use crate::model::{HostFingerprint, Platform, SystemInfo, UpdateTarget};
    use crate::plan::PlanId;

    fn system() -> SystemInfo {
        SystemInfo {
            platform: Platform::Linux,
            os_name: "Ubuntu".into(),
            os_version: "24.04".into(),
            kernel: Some("6.8.0".into()),
            arch: "x86_64".into(),
            distro: None,
            elevated: true,
            host: HostFingerprint::from_raw("m", "b"),
        }
    }

    fn slot(n: u32) -> BackupSlotName {
        BackupSlotName::from_str(&format!("20261127T1200{n:02}Z-0000000{n}")).unwrap()
    }

    fn make(store: &FsBackupStore, n: u32, target: &str, content: &[u8]) -> BackupId {
        let reserved = store.begin(&slot(n)).unwrap();
        fs::create_dir_all(reserved.staging_dir.join("drivers")).unwrap();
        fs::write(reserved.staging_dir.join("drivers").join("x.inf"), content).unwrap();
        let files =
            fsutil::hashed_files(&reserved.staging_dir.join("drivers"), &reserved.staging_dir)
                .unwrap();
        let manifest = BackupManifest {
            schema_version: SCHEMA_VERSION,
            id: BackupId(slot(n)),
            plan_id: PlanId(uuid::Uuid::nil()),
            created_at: jiff::Timestamp::from_second(1_800_000_000 + i64::from(n)).unwrap(),
            system: system(),
            restore_point: RestorePointStatus::NotApplicable,
            entries: vec![BackupEntry {
                target: UpdateTarget::Package {
                    name: target.into(),
                },
                content: BackupContent::KernelModules {
                    modules: Vec::new(),
                },
                files,
            }],
        };
        store.commit(reserved, &manifest).unwrap()
    }

    #[test]
    fn commit_is_atomic_and_verify_detects_tampering() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FsBackupStore::new(tmp.path().join("backups"));
        let id = make(&store, 1, "a", b"conteudo");
        assert!(
            !tmp.path()
                .join("backups/.staging")
                .join(slot(1).as_str())
                .exists()
        );

        let listed = store.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].total_bytes, 8);
        let verified = store.verify(&id).unwrap();
        assert_eq!(verified.evidence(), &Evidence::BackupHashes { files: 1 });

        fs::write(
            tmp.path()
                .join("backups")
                .join(id.0.as_str())
                .join("drivers/x.inf"),
            b"trocado!",
        )
        .unwrap();
        assert!(matches!(
            store.verify(&id),
            Err(CoreError::Integrity(IntegrityError::DigestMismatch { .. }))
        ));
        // Mesmo slot de novo: recusado.
        assert!(store.begin(&slot(1)).is_err());
    }

    #[test]
    fn manifest_with_path_traversal_is_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FsBackupStore::new(tmp.path());
        let id = make(&store, 2, "a", b"x");
        let path = tmp.path().join(id.0.as_str()).join(MANIFEST_FILE);
        // Adultera pelo JSON (no Windows o caminho gravado usa `\`).
        let mut manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        for evil in ["../../etc/passwd", "/etc/passwd"] {
            manifest["entries"][0]["files"][0]["path"] = serde_json::json!(evil);
            fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
            assert!(store.load(&id).is_err(), "{evil}");
        }
        assert!(
            store.list().unwrap().is_empty(),
            "inválido fica fora da lista"
        );
    }

    #[test]
    fn prune_keeps_the_newest_of_each_target() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FsBackupStore::new(tmp.path());
        let only_a = make(&store, 1, "a", b"1");
        let old_b = make(&store, 2, "b", b"2");
        let new_b = make(&store, 3, "b", b"3");
        let removed = store
            .prune(&RetentionPolicy {
                keep_last: 1,
                max_total_bytes: None,
            })
            .unwrap();
        assert_eq!(removed, [old_b]);
        let left: Vec<BackupId> = store.list().unwrap().into_iter().map(|s| s.id).collect();
        assert_eq!(left, [new_b, only_a]);
    }

    #[test]
    fn prune_size_limit_does_not_count_removed_backups() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FsBackupStore::new(tmp.path());
        // Mais antigos primeiro (n=1, 2, 3); `list()` devolve do mais novo para o mais antigo:
        // n=3 (6 bytes, protegido), n=2 (10 bytes, removível), n=1 (3 bytes, cabe no limite de 10!).
        let small_old = make(&store, 1, "a", b"123");
        let huge_mid = make(&store, 2, "a", b"0123456789");
        let newest = make(&store, 3, "a", b"123456");

        let removed = store
            .prune(&RetentionPolicy {
                keep_last: 10,
                max_total_bytes: Some(10),
            })
            .unwrap();
        assert_eq!(removed, [huge_mid]);
        let left: Vec<BackupId> = store.list().unwrap().into_iter().map(|s| s.id).collect();
        assert_eq!(left, [newest, small_old]);
    }

    #[test]
    fn delete_removes_only_target_backup_and_rejects_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FsBackupStore::new(tmp.path());
        let old = make(&store, 1, "a", b"1");
        let newer = make(&store, 2, "a", b"2");

        store.delete(&old).unwrap();
        let left: Vec<BackupId> = store.list().unwrap().into_iter().map(|s| s.id).collect();
        assert_eq!(left, [newer]);
        assert!(
            store.delete(&old).is_err(),
            "backup já removido deve falhar"
        );
    }
}
