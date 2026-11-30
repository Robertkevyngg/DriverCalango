//! Exportação do "Kit de Formatação": copia um backup **verificado por SHA-256** para uma
//! pasta externa (ex.: pendrive), acompanhado do manifesto, relatório legível do hardware e
//! instruções de restauração pós-formatação.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{BackupContent, BackupId, BackupManifest, BackupStore, MANIFEST_FILE};
use crate::error::{CoreError, Result};
use crate::fsutil::{self, io_error};
use crate::model::{Platform, SCHEMA_VERSION, ScanReport};

const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

/// Resumo da exportação concluída.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportSummary {
    pub backup_id: BackupId,
    pub destination: PathBuf,
    pub files_copied: usize,
    pub total_bytes: u64,
    pub exported_drivers: usize,
}

/// Kit de Formatação conferido em disco: todos os arquivos listados no manifesto existem,
/// não são links/junções e batem com o SHA-256 gravado.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedKit {
    pub root: PathBuf,
    pub manifest: BackupManifest,
    /// Subpasta `drivers/` pronta para restaurar no Windows (quando presente no kit).
    pub drivers_dir: Option<PathBuf>,
    pub verified_files: usize,
    pub total_bytes: u64,
    pub exported_drivers: usize,
}

/// Normaliza `\` para `/` e valida que o caminho do manifesto é relativo, sem links ou traversal
/// e nunca aponta para o próprio `manifest.json`.
fn normalize_safe_relative(rel: &Path) -> Result<PathBuf> {
    let raw = rel.to_string_lossy();
    if raw.is_empty() || raw.contains('\0') {
        return Err(CoreError::Policy(format!(
            "caminho inválido no manifesto do kit: {}",
            rel.display()
        )));
    }
    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/')
        || normalized.contains(':')
        || normalized.eq_ignore_ascii_case(MANIFEST_FILE)
    {
        return Err(CoreError::Policy(format!(
            "caminho inválido no manifesto do kit: {}",
            rel.display()
        )));
    }
    let mut out = PathBuf::new();
    for segment in normalized.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(CoreError::Policy(format!(
                "caminho fora da pasta do kit recusado: {}",
                rel.display()
            )));
        }
        out.push(segment);
    }
    for comp in out.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(CoreError::Policy(format!(
                "caminho fora da pasta do kit recusado: {}",
                rel.display()
            )));
        }
    }
    Ok(out)
}

fn collect_disk_files(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let entries = fs::read_dir(dir).map_err(io_error(dir))?;
    for entry in entries {
        let entry = entry.map_err(io_error(dir))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(io_error(&path))?;
        if fsutil::is_link(&meta) {
            return Err(CoreError::Policy(format!(
                "link simbólico recusado dentro do kit: {}",
                path.display()
            )));
        }
        if meta.is_dir() {
            collect_disk_files(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path.strip_prefix(root).map_err(|_| {
                CoreError::Policy(format!("arquivo fora da raiz do kit: {}", path.display()))
            })?;
            out.push(rel.to_path_buf());
        } else {
            return Err(CoreError::Policy(format!(
                "tipo de entrada não suportado dentro do kit: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Verifica a integridade de `id` e copia todos os arquivos do backup + relatório de hardware
/// e guia de restauração para `dest`.
pub fn export_kit(
    store: &dyn BackupStore,
    id: &BackupId,
    dest: &Path,
    report: Option<&ScanReport>,
) -> Result<ExportSummary> {
    let verified = store.verify(id)?;
    let manifest = verified.get();
    fsutil::ensure_user_dir_nolink(dest)?;
    fsutil::ensure_no_links(dest)?;

    let src_dir = store.root().join(id.0.as_str());
    // Ao re-exportar para a mesma pasta de pendrive, limpa `drivers/` antigo para evitar
    // arquivos extras residuais que quebrariam `verify_kit()`.
    let dest_drivers = dest.join("drivers");
    if let Ok(meta) = fs::symlink_metadata(&dest_drivers) {
        if fsutil::is_link(&meta) {
            return Err(CoreError::Policy(format!(
                "link simbólico recusado em {}",
                dest_drivers.display()
            )));
        }
        fsutil::remove_tree(&dest_drivers)?;
    }
    let mut files_copied = 0usize;
    let mut total_bytes = 0u64;
    let mut exported_drivers = 0usize;

    for entry in &manifest.entries {
        if matches!(entry.content, BackupContent::ExportedDriver { .. }) {
            exported_drivers += 1;
        }
        for file in &entry.files {
            let rel = normalize_safe_relative(&file.path)?;
            let src = src_dir.join(&rel);
            let dst = dest.join(&rel);
            if let Some(parent) = dst.parent() {
                fsutil::ensure_user_dir_nolink(parent)?;
            }
            let mut input = fsutil::open_nofollow(&src)?;
            let mut output = fsutil::create_file_nofollow(&dst)?;
            let copied = io::copy(&mut input, &mut output).map_err(io_error(&dst))?;
            output.sync_all().map_err(io_error(&dst))?;
            files_copied += 1;
            total_bytes = total_bytes.saturating_add(copied);
        }
    }

    let manifest_json = serde_json::to_vec_pretty(manifest).map_err(|source| CoreError::Json {
        context: "manifesto do backup".into(),
        source,
    })?;
    let manifest_dst = dest.join(MANIFEST_FILE);
    fsutil::write_nofollow(&manifest_dst, &manifest_json)?;

    let report_path = dest.join("HARDWARE-REPORT.md");
    fsutil::write_nofollow(
        &report_path,
        render_hardware_report(manifest, report).as_bytes(),
    )?;

    let readme_path = dest.join("LEIA-ME-RESTAURAR.txt");
    fsutil::write_nofollow(
        &readme_path,
        render_restore_guide(manifest, dest).as_bytes(),
    )?;

    Ok(ExportSummary {
        backup_id: id.clone(),
        destination: dest.to_path_buf(),
        files_copied,
        total_bytes,
        exported_drivers,
    })
}

/// Valida um Kit de Formatação exportado (`manifest.json` + SHA-256 de cada arquivo,
/// recusando symlinks, path traversal e arquivos extras não listados em `drivers/`) antes de restaurar drivers.
pub fn verify_kit(kit_dir: &Path) -> Result<VerifiedKit> {
    if !kit_dir.is_dir() {
        return Err(CoreError::Policy(format!(
            "pasta do kit não encontrada: {}",
            kit_dir.display()
        )));
    }
    fsutil::ensure_no_links(kit_dir)?;

    let manifest_path = kit_dir.join(MANIFEST_FILE);
    let raw = fsutil::read_limited(&manifest_path, MAX_MANIFEST_BYTES)?;
    let manifest: BackupManifest =
        serde_json::from_slice(&raw).map_err(|source| CoreError::Json {
            context: format!("manifesto do kit em {}", manifest_path.display()),
            source,
        })?;
    if manifest.schema_version != SCHEMA_VERSION {
        return Err(CoreError::Policy(format!(
            "versão de esquema do kit não suportada: {} (esperado {SCHEMA_VERSION})",
            manifest.schema_version
        )));
    }

    let mut verified_files = 0usize;
    let mut total_bytes = 0u64;
    let mut exported_drivers = 0usize;
    // Chaves em minúsculas com `/` para evitar falso positivo em pendrives FAT32/exFAT.
    let mut expected_files: BTreeSet<String> = BTreeSet::new();

    for entry in &manifest.entries {
        if matches!(entry.content, BackupContent::ExportedDriver { .. }) {
            exported_drivers += 1;
        }
        for file in &entry.files {
            let rel = normalize_safe_relative(&file.path)?;
            let path = kit_dir.join(&rel);
            let (digest, size) = fsutil::sha256_file(&path)?;
            if digest != file.sha256 || size != file.size {
                return Err(CoreError::Policy(format!(
                    "arquivo do kit alterado ou corrompido: {} (SHA-256 não confere com manifest.json)",
                    rel.display()
                )));
            }
            expected_files.insert(
                rel.to_string_lossy()
                    .replace('\\', "/")
                    .to_ascii_lowercase(),
            );
            verified_files += 1;
            total_bytes = total_bytes.saturating_add(size);
        }
    }

    let candidate_drivers = kit_dir.join("drivers");
    let drivers_dir = if candidate_drivers.is_dir() {
        // Recusa qualquer arquivo extra plantado em `drivers/` fora do manifesto selado.
        let mut on_disk = Vec::new();
        collect_disk_files(kit_dir, &candidate_drivers, &mut on_disk)?;
        for rel in on_disk {
            let norm = normalize_safe_relative(&rel)?;
            let norm_key = norm
                .to_string_lossy()
                .replace('\\', "/")
                .to_ascii_lowercase();
            if !expected_files.contains(&norm_key) {
                return Err(CoreError::Policy(format!(
                    "arquivo extra não listado no manifest.json do kit: {}",
                    norm.display()
                )));
            }
        }
        Some(candidate_drivers)
    } else {
        None
    };

    Ok(VerifiedKit {
        root: kit_dir.to_path_buf(),
        manifest,
        drivers_dir,
        verified_files,
        total_bytes,
        exported_drivers,
    })
}

fn render_hardware_report(manifest: &BackupManifest, report: Option<&ScanReport>) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Kit de Formatação — DriverCalango");
    let _ = writeln!(out);
    let _ = writeln!(out, "- **Backup:** `{}`", manifest.id);
    let _ = writeln!(
        out,
        "- **Criado em:** {}",
        manifest.created_at.strftime("%Y-%m-%d %H:%M:%S UTC")
    );
    let _ = writeln!(
        out,
        "- **Sistema:** {} {} ({})",
        manifest.system.os_name, manifest.system.os_version, manifest.system.arch
    );
    if let Some(kernel) = &manifest.system.kernel {
        let _ = writeln!(out, "- **Kernel:** {kernel}");
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "## Itens incluídos no backup ({})",
        manifest.entries.len()
    );
    for entry in &manifest.entries {
        let _ = writeln!(
            out,
            "- {} ({} arquivo(s))",
            entry.summary(),
            entry.files.len()
        );
    }

    if let Some(scan) = report {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "## Inventário de hardware ({} dispositivo(s))",
            scan.inventory.devices.len()
        );
        let _ = writeln!(out, "| Classe | Dispositivo | Driver | Versão | INF |");
        let _ = writeln!(out, "|---|---|---|---|---|");
        for dev in &scan.inventory.devices {
            let drv = dev.driver.as_ref();
            let _ = writeln!(
                out,
                "| {:?} | {} | {} | {} | {} |",
                dev.class,
                dev.name.replace('|', "/"),
                drv.map_or("-", |d| d.name.as_str()),
                drv.and_then(|d| d.version.as_deref()).unwrap_or("-"),
                drv.and_then(|d| d.inf_name.as_deref()).unwrap_or("-")
            );
        }
    }
    out
}

fn render_restore_guide(manifest: &BackupManifest, dest: &Path) -> String {
    match manifest.system.platform {
        Platform::Windows => format!(
            "DriverCalango — Kit de Formatação (backup {id})\r\n\
             ========================================================\r\n\
             \r\n\
             Esta pasta contém a cópia verificada (SHA-256) dos drivers exportados.\r\n\
             Depois de reinstalar o Windows:\r\n\
             \r\n\
             1. Abra o DriverCalango (GUI) → Backups → clique em \"Restaurar Kit…\" e escolha esta pasta,\r\n\
                OU arraste a pasta `drivers` para dentro da janela.\r\n\
             2. Pela linha de comando (verifica SHA-256 do kit + assinatura WHQL antes de instalar):\r\n\
                calango restore-kit \"{kit}\" --dry-run\r\n\
                (remova `--dry-run` após revisar o plano).\r\n\
             \r\n\
             Todos os pacotes são conferidos por integridade SHA-256 e assinatura WHQL da Microsoft.\r\n",
            id = manifest.id,
            kit = dest.display(),
        ),
        Platform::Linux => format!(
            "DriverCalango — Kit de Formatação (backup {id})\n\
             ========================================================\n\
             \n\
             Consulte HARDWARE-REPORT.md e manifest.json para ver as versões exatas\n\
             dos pacotes de driver/firmware, snaps e Flatpaks registrados neste snapshot.\n",
            id = manifest.id,
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::str::FromStr;

    use super::*;
    use crate::backup::{BackupEntry, FsBackupStore, RestorePointStatus};
    use crate::model::{HostFingerprint, SCHEMA_VERSION, SystemInfo, UpdateTarget};
    use crate::plan::PlanId;
    use crate::validate::{BackupSlotName, OemInf};

    #[test]
    fn exports_verified_backup_with_files_and_reports() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FsBackupStore::new(tmp.path().join("backups"));
        let slot = BackupSlotName::from_str("20261127T120000Z-00000001").unwrap();
        let reserved = store.begin(&slot).unwrap();
        let drv_dir = reserved.staging_dir.join("drivers").join("oem42.inf");
        fs::create_dir_all(&drv_dir).unwrap();
        fs::write(
            drv_dir.join("net.inf"),
            b"[Version]\nSignature=\"$Windows NT$\"\n",
        )
        .unwrap();
        let files = fsutil::hashed_files(&drv_dir, &reserved.staging_dir).unwrap();
        let manifest = BackupManifest {
            schema_version: SCHEMA_VERSION,
            id: BackupId(slot),
            plan_id: PlanId(uuid::Uuid::nil()),
            created_at: jiff::Timestamp::UNIX_EPOCH,
            system: SystemInfo {
                platform: Platform::Windows,
                os_name: "Windows 11 Pro".into(),
                os_version: "10.0.26200".into(),
                kernel: None,
                arch: "x86_64".into(),
                distro: None,
                elevated: true,
                host: HostFingerprint::from_raw("m", "b"),
            },
            restore_point: RestorePointStatus::NotApplicable,
            entries: vec![BackupEntry {
                target: UpdateTarget::Device(crate::model::DeviceId(r"PCI\VEN_8086".into())),
                content: BackupContent::ExportedDriver {
                    published_name: OemInf::from_str("oem42.inf").unwrap(),
                    inf_file: Some("net.inf".into()),
                    provider: Some("Intel".into()),
                    version: Some("23.60.0.10".into()),
                    date: None,
                },
                files,
            }],
        };
        let id = store.commit(reserved, &manifest).unwrap();
        let out_dir = tmp.path().join("kit-pendrive");
        let summary = export_kit(&store, &id, &out_dir, None).unwrap();
        assert_eq!(summary.files_copied, 1);
        assert_eq!(summary.exported_drivers, 1);
        assert!(out_dir.join("drivers/oem42.inf/net.inf").is_file());
        assert!(out_dir.join("manifest.json").is_file());
        assert!(out_dir.join("HARDWARE-REPORT.md").is_file());
        assert!(out_dir.join("LEIA-ME-RESTAURAR.txt").is_file());

        let kit = verify_kit(&out_dir).unwrap();
        assert_eq!(kit.verified_files, 1);
        assert_eq!(kit.exported_drivers, 1);
        assert_eq!(
            kit.drivers_dir.as_deref(),
            Some(out_dir.join("drivers").as_path())
        );

        // Arquivo extra plantado em `drivers/` fora do manifesto deve ser recusado.
        let extra = out_dir.join("drivers/oem42.inf/extra.inf");
        std::fs::write(&extra, b"unlisted").unwrap();
        assert!(verify_kit(&out_dir).is_err());
        std::fs::remove_file(&extra).unwrap();

        // Adulterar qualquer byte deve falhar na conferência SHA-256.
        std::fs::write(out_dir.join("drivers/oem42.inf/net.inf"), b"tampered").unwrap();
        assert!(verify_kit(&out_dir).is_err());
    }
}
