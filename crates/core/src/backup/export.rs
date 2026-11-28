//! Exportação do "Kit de Formatação": copia um backup **verificado por SHA-256** para uma
//! pasta externa (ex.: pendrive), acompanhado do manifesto, relatório legível do hardware e
//! instruções de restauração pós-formatação.

use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{BackupContent, BackupId, BackupManifest, BackupStore, MANIFEST_FILE};
use crate::error::Result;
use crate::fsutil::{self, io_error};
use crate::model::{Platform, ScanReport};

/// Resumo da exportação concluída.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportSummary {
    pub backup_id: BackupId,
    pub destination: PathBuf,
    pub files_copied: usize,
    pub total_bytes: u64,
    pub exported_drivers: usize,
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
    fsutil::create_dir_checked(dest, false)?;
    fsutil::ensure_no_links(dest)?;

    let src_dir = store.root().join(id.0.as_str());
    let mut files_copied = 0usize;
    let mut total_bytes = 0u64;
    let mut exported_drivers = 0usize;

    for entry in &manifest.entries {
        if matches!(entry.content, BackupContent::ExportedDriver { .. }) {
            exported_drivers += 1;
        }
        for file in &entry.files {
            let src = src_dir.join(&file.path);
            let dst = dest.join(&file.path);
            if let Some(parent) = dst.parent() {
                fsutil::create_dir_checked(parent, false)?;
            }
            let mut input = fsutil::open_nofollow(&src)?;
            let mut output = fs::File::create(&dst).map_err(io_error(&dst))?;
            let copied = io::copy(&mut input, &mut output).map_err(io_error(&dst))?;
            files_copied += 1;
            total_bytes = total_bytes.saturating_add(copied);
        }
    }

    let manifest_json =
        serde_json::to_vec_pretty(manifest).map_err(|source| crate::error::CoreError::Json {
            context: "manifesto do backup".into(),
            source,
        })?;
    let manifest_dst = dest.join(MANIFEST_FILE);
    fs::write(&manifest_dst, manifest_json).map_err(io_error(&manifest_dst))?;

    let report_path = dest.join("HARDWARE-REPORT.md");
    fs::write(&report_path, render_hardware_report(manifest, report))
        .map_err(io_error(&report_path))?;

    let readme_path = dest.join("LEIA-ME-RESTAURAR.txt");
    fs::write(&readme_path, render_restore_guide(manifest, dest))
        .map_err(io_error(&readme_path))?;

    Ok(ExportSummary {
        backup_id: id.clone(),
        destination: dest.to_path_buf(),
        files_copied,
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
             1. Abra o DriverCalango (GUI) e arraste a pasta `drivers` para dentro da janela,\r\n\
                OU selecione-a em Configurações → Pasta de drivers baixados.\r\n\
             2. Pela linha de comando:\r\n\
                calango update --all --inf-dir \"{drivers}\" --dry-run\r\n\
                (remova `--dry-run` após revisar o plano).\r\n\
             \r\n\
             Todos os pacotes são conferidos por assinatura WHQL da Microsoft antes de instalar.\r\n",
            id = manifest.id,
            drivers = dest.join("drivers").display(),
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
    }
}
