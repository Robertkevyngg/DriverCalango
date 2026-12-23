//! Pacote de diagnóstico de suporte anonimizado (`.zip`).
//!
//! Empacota resumo legível, scan anonimizado (sem fingerprint da máquina, sem caminhos de
//! usuário/home), atualizações encontradas (quando fornecidas), histórico recente de auditoria
//! e trecho final do log mais recente — tudo 100% local e revisável antes de compartilhar.

use std::fmt::Write as _;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zip::CompressionMethod;
use zip::write::SimpleFileOptions;

use crate::diagnostics::{HealthSeverity, run_health_diagnostics};
use crate::engine::UpdateSearch;
use crate::error::{CoreError, Result};
use crate::fsutil;
use crate::history;
use crate::model::{HostFingerprint, ScanReport};
use crate::paths::{SystemPaths, UserPaths};

/// Limite do trecho de log incluído no pacote de suporte (256 KiB).
const MAX_LOG_TAIL_BYTES: usize = 256 * 1024;
const MAX_LOG_READ_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupportBundleSummary {
    pub destination: PathBuf,
    pub files_included: Vec<String>,
    pub total_bytes: u64,
}

/// Remove/mascara caminhos da pasta pessoal e nome do usuário atual em texto ou JSON.
pub fn redact_sensitive_text(input: &str) -> String {
    let mut out = input.to_owned();

    // 1. Variáveis de ambiente com caminho completo do perfil do usuário.
    for key in ["HOME", "USERPROFILE"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim().trim_end_matches(['/', '\\']);
            if trimmed.len() >= 4 {
                out = out.replace(trimmed, "<HOME>");
                // Versão escapada para JSON no Windows (`C:\\Users\\Nome`).
                if trimmed.contains('\\') {
                    let escaped = trimmed.replace('\\', r"\\");
                    out = out.replace(&escaped, "<HOME>");
                }
            }
        }
    }

    // 2. Padrões genéricos `/home/<usuario>` e `C:\Users\<usuario>` (e com barra dupla JSON).
    out = redact_path_prefix(&out, "/home/", "<HOME>");
    out = redact_path_prefix(&out, "/Users/", "<HOME>");
    out = redact_windows_users(&out, r":\Users\", "<HOME>");
    out = redact_windows_users(&out, r":\\Users\\", "<HOME>");

    // 3. Nome de usuário isolado (apenas quando suficientemente específico).
    for key in ["USER", "USERNAME"] {
        if let Ok(user) = std::env::var(key) {
            let trimmed = user.trim();
            if trimmed.len() >= 4 {
                out = out.replace(trimmed, "<USER>");
            }
        }
    }

    out
}

fn redact_path_prefix(input: &str, prefix: &str, replacement: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find(prefix) {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + prefix.len()..];
        let end = after
            .find(|c: char| {
                matches!(
                    c,
                    '/' | '\\' | '"' | '\'' | ' ' | '\t' | '\n' | '\r' | ',' | ')' | ']'
                )
            })
            .unwrap_or(after.len());
        if end == 0 {
            out.push_str(prefix);
            rest = after;
        } else {
            out.push_str(replacement);
            rest = &after[end..];
        }
    }
    out.push_str(rest);
    out
}

fn redact_windows_users(input: &str, marker: &str, replacement: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find(marker) {
        // Inclui a letra de unidade imediatamente anterior (ex.: `C`).
        let drive_start = if pos >= 1
            && rest
                .as_bytes()
                .get(pos - 1)
                .is_some_and(u8::is_ascii_alphabetic)
        {
            pos - 1
        } else {
            pos
        };
        out.push_str(&rest[..drive_start]);
        let after = &rest[pos + marker.len()..];
        let end = after
            .find(|c: char| {
                matches!(
                    c,
                    '\\' | '/' | '"' | '\'' | ' ' | '\t' | '\n' | '\r' | ',' | ')' | ']'
                )
            })
            .unwrap_or(after.len());
        if end == 0 {
            out.push_str(&rest[drive_start..pos + marker.len()]);
            rest = after;
        } else {
            out.push_str(replacement);
            rest = &after[end..];
        }
    }
    out.push_str(rest);
    out
}

/// Devolve uma cópia do [`ScanReport`] sem fingerprint da máquina e com avisos anonimizados.
pub fn redact_report(report: &ScanReport) -> ScanReport {
    let mut clean = report.clone();
    clean.system.host = HostFingerprint::from_raw("redacted", "redacted");
    for w in &mut clean.warnings {
        w.message = redact_sensitive_text(&w.message);
    }
    clean
}

fn format_bytes(bytes: u64) -> String {
    const GIB: u64 = 1024 * 1024 * 1024;
    const MIB: u64 = 1024 * 1024;
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else {
        format!("{} MiB", bytes / MIB)
    }
}

fn build_summary_markdown(report: &ScanReport, search: Option<&UpdateSearch>) -> String {
    let findings = run_health_diagnostics(report);
    let mut md = String::with_capacity(2048);
    let _ = writeln!(md, "# DriverCalango — Pacote de Diagnóstico de Suporte\n");
    let _ = writeln!(
        md,
        "- **Plataforma:** {} ({} {} · {})",
        report.system.platform, report.system.os_name, report.system.os_version, report.system.arch
    );
    if let Some(kernel) = &report.system.kernel {
        let _ = writeln!(md, "- **Kernel:** `{kernel}`");
    }
    let _ = writeln!(
        md,
        "- **Scan realizado em:** {}",
        report.finished_at.strftime("%Y-%m-%d %H:%M:%S UTC")
    );
    if let Some(free) = report.capabilities.free_disk_bytes {
        let _ = writeln!(md, "- **Espaço livre (sistema):** {}", format_bytes(free));
    }
    if let Some(boot) = report.capabilities.boot_free_bytes {
        let _ = writeln!(md, "- **Espaço livre (/boot):** {}", format_bytes(boot));
    }
    if let Some(sb) = report.capabilities.secure_boot {
        let _ = writeln!(
            md,
            "- **UEFI Secure Boot:** {}",
            if sb { "ativo" } else { "inativo" }
        );
    }
    if let Some(mok) = report.capabilities.mok_enrolled {
        let _ = writeln!(
            md,
            "- **Chave MOK cadastrada:** {}",
            if mok { "sim" } else { "não" }
        );
    }
    if let Some(bl) = report.capabilities.bitlocker_protected {
        let _ = writeln!(
            md,
            "- **BitLocker ativo:** {}",
            if bl { "sim" } else { "não" }
        );
    }
    if let Some(reboot) = report.capabilities.reboot_required {
        let _ = writeln!(
            md,
            "- **Reinício pendente:** {}",
            if reboot { "sim" } else { "não" }
        );
    }
    let _ = writeln!(
        md,
        "- **Inventário:** {} dispositivo(s), {} firmware(s), {} pacote(s) de driver, {} aplicativo(s), {} aviso(s)",
        report.inventory.devices.len(),
        report.inventory.firmware.len(),
        report.inventory.driver_packages.len(),
        report.inventory.applications.len(),
        report.warnings.len(),
    );

    if let Some(search) = search {
        let _ = writeln!(
            md,
            "- **Atualizações encontradas:** {} candidato(s) em {} fonte(s)",
            search.candidates.len(),
            search.sources.len()
        );
    }

    let _ = writeln!(
        md,
        "\n## Diagnóstico Proativo de Saúde ({})\n",
        findings.len()
    );
    if findings.is_empty() {
        let _ = writeln!(md, "Nenhum problema detectado.");
    } else {
        for f in &findings {
            let tag = match f.severity {
                HealthSeverity::Critical => "CRÍTICO",
                HealthSeverity::Warn => "AVISO",
                HealthSeverity::Info => "INFO",
            };
            let _ = writeln!(
                md,
                "- **[{tag}] {}:** {} — *Ação sugerida:* {}",
                f.title_pt, f.detail_pt, f.recommendation_pt
            );
        }
    }

    if !report.warnings.is_empty() {
        let _ = writeln!(md, "\n## Avisos do Scan ({})\n", report.warnings.len());
        for w in &report.warnings {
            let _ = writeln!(
                md,
                "- `{}`: {}",
                w.origin,
                redact_sensitive_text(&w.message)
            );
        }
    }

    md
}

fn read_recent_log_tail(logs_dir: &Path) -> Option<String> {
    let entries = std::fs::read_dir(logs_dir).ok()?;
    let mut files: Vec<(std::time::SystemTime, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let path = e.path();
            let meta = std::fs::symlink_metadata(&path).ok()?;
            if !meta.is_file() || fsutil::is_link(&meta) {
                return None;
            }
            let modified = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            Some((modified, path))
        })
        .collect();
    files.sort_by_key(|b| std::cmp::Reverse(b.0));
    let (_, latest) = files.first()?;
    let bytes = fsutil::read_limited(latest, MAX_LOG_READ_BYTES).ok()?;
    let slice = if bytes.len() > MAX_LOG_TAIL_BYTES {
        &bytes[bytes.len() - MAX_LOG_TAIL_BYTES..]
    } else {
        &bytes
    };
    let text = String::from_utf8_lossy(slice);
    Some(redact_sensitive_text(&text))
}

/// Gera um arquivo `.zip` anonimizado com diagnóstico completo do DriverCalango.
pub fn export_support_bundle(
    report: &ScanReport,
    search: Option<&UpdateSearch>,
    user_paths: Option<&UserPaths>,
    system_paths: &SystemPaths,
    dest_zip: &Path,
) -> Result<SupportBundleSummary> {
    if let Some(parent) = dest_zip.parent()
        && !parent.as_os_str().is_empty()
    {
        fsutil::ensure_user_dir_nolink(parent)?;
    }

    let mut buffer = Cursor::new(Vec::new());
    let mut files_included = Vec::new();
    {
        let mut writer = zip::ZipWriter::new(&mut buffer);
        let opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .unix_permissions(0o644);

        let mut add_text = |name: &str, content: &str| -> Result<()> {
            writer
                .start_file(name, opts)
                .map_err(|e| CoreError::Policy(format!("erro ao criar {name} no .zip: {e}")))?;
            writer
                .write_all(content.as_bytes())
                .map_err(fsutil::io_error(dest_zip))?;
            files_included.push(name.to_owned());
            Ok(())
        };

        let clean_report = redact_report(report);
        let summary_md = redact_sensitive_text(&build_summary_markdown(&clean_report, search));
        add_text("summary.md", &summary_md)?;

        let scan_json =
            serde_json::to_string_pretty(&clean_report).map_err(|source| CoreError::Json {
                context: "scan anonimizado".into(),
                source,
            })?;
        add_text("scan-redacted.json", &redact_sensitive_text(&scan_json))?;

        if let Some(search) = search {
            let updates_json =
                serde_json::to_string_pretty(search).map_err(|source| CoreError::Json {
                    context: "atualizações".into(),
                    source,
                })?;
            add_text(
                "updates-redacted.json",
                &redact_sensitive_text(&updates_json),
            )?;
        }

        // Histórico recente (usuário + sistema)
        let mut audit_dirs: Vec<PathBuf> = Vec::new();
        if let Some(up) = user_paths {
            audit_dirs.push(up.audit.clone());
        }
        audit_dirs.push(PathBuf::from(&system_paths.audit));
        let audit_refs: Vec<&Path> = audit_dirs.iter().map(PathBuf::as_path).collect();
        let hist = history::load_history(&audit_refs, 50, true);
        let hist_json = history::export_history_json(&hist)?;
        add_text("history-redacted.json", &redact_sensitive_text(&hist_json))?;

        if let Some(up) = user_paths
            && let Some(log_tail) = read_recent_log_tail(&up.logs)
        {
            add_text("recent-log.txt", &log_tail)?;
        }

        writer
            .finish()
            .map_err(|e| CoreError::Policy(format!("erro ao finalizar pacote .zip: {e}")))?;
    }

    let zip_bytes = buffer.into_inner();
    fsutil::write_atomic(dest_zip, &zip_bytes)?;
    Ok(SupportBundleSummary {
        destination: dest_zip.to_path_buf(),
        files_included,
        total_bytes: zip_bytes.len() as u64,
    })
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use jiff::Timestamp;

    use super::*;
    use crate::model::{
        Capabilities, Inventory, Platform, SCHEMA_VERSION, ScanWarning, SystemInfo,
    };

    #[test]
    fn redacts_linux_and_windows_user_paths() {
        assert_eq!(
            redact_sensitive_text("erro em /home/alice/Documentos/driver.inf"),
            "erro em <HOME>/Documentos/driver.inf"
        );
        assert_eq!(
            redact_sensitive_text(r"falha em C:\Users\Bob\Downloads\net.inf"),
            r"falha em <HOME>\Downloads\net.inf"
        );
        assert_eq!(
            redact_sensitive_text(r#"{"path":"C:\\Users\\Bob\\AppData\\log.txt"}"#),
            r#"{"path":"<HOME>\\AppData\\log.txt"}"#
        );
    }

    #[test]
    fn exports_valid_redacted_support_zip() {
        let tmp = tempfile::tempdir().unwrap();
        let logs = tmp.path().join("logs");
        let audit = tmp.path().join("audit");
        std::fs::create_dir_all(&logs).unwrap();
        std::fs::create_dir_all(&audit).unwrap();
        std::fs::write(
            logs.join("calango.log"),
            "INFO scan started for /home/maria/proj\n",
        )
        .unwrap();

        let report = ScanReport {
            schema_version: SCHEMA_VERSION,
            id: uuid::Uuid::nil(),
            started_at: Timestamp::UNIX_EPOCH,
            finished_at: Timestamp::UNIX_EPOCH,
            system: SystemInfo {
                platform: Platform::Linux,
                os_name: "Ubuntu".into(),
                os_version: "24.04".into(),
                kernel: Some("6.8.0-45-generic".into()),
                arch: "x86_64".into(),
                distro: None,
                elevated: false,
                host: HostFingerprint::from_raw("secret-machine-id", "secret-boot-id"),
            },
            capabilities: Capabilities::default(),
            inventory: Inventory::default(),
            warnings: vec![ScanWarning {
                origin: "test".into(),
                message: "leitura falhou em /home/maria/.config".into(),
            }],
        };

        let user_paths = UserPaths {
            data: tmp.path().to_path_buf(),
            config: tmp.path().to_path_buf(),
            cache: tmp.path().to_path_buf(),
            logs,
            audit,
        };
        let sys_paths = SystemPaths::linux();
        let dest = tmp.path().join("suporte.zip");
        let summary =
            export_support_bundle(&report, None, Some(&user_paths), &sys_paths, &dest).unwrap();

        assert!(summary.total_bytes > 0);
        assert!(summary.files_included.iter().any(|f| f == "summary.md"));
        assert!(
            summary
                .files_included
                .iter()
                .any(|f| f == "scan-redacted.json")
        );
        assert!(
            summary
                .files_included
                .iter()
                .any(|f| f == "history-redacted.json")
        );
        assert!(summary.files_included.iter().any(|f| f == "recent-log.txt"));

        let file = std::fs::File::open(&dest).unwrap();
        let mut archive = zip::ZipArchive::new(file).unwrap();
        let mut scan_txt = String::new();
        archive
            .by_name("scan-redacted.json")
            .unwrap()
            .read_to_string(&mut scan_txt)
            .unwrap();
        assert!(!scan_txt.contains("secret-machine-id"));
        assert!(!scan_txt.contains("/home/maria"));
        assert!(scan_txt.contains("<HOME>"));

        let mut log_txt = String::new();
        archive
            .by_name("recent-log.txt")
            .unwrap()
            .read_to_string(&mut log_txt)
            .unwrap();
        assert!(!log_txt.contains("/home/maria"));
        assert!(log_txt.contains("<HOME>"));
    }
}
