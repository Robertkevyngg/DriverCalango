//! Fonte "pasta local de drivers": pacotes `.inf` que o usuário baixou do site oficial do
//! fabricante. O DriverCalango lê os `.inf` (sem executar nada), casa os Hardware IDs com os
//! dispositivos e oferece os pacotes mais novos que o driver instalado.
//!
//! Na instalação, o worker copia a pasta do pacote para a pasta protegida e verifica **a
//! cópia**: SHA-256 do `.inf` (o mesmo da busca) e assinatura WHQL/atestação da Microsoft no
//! catálogo `.cat` — só então o `pnputil` instala, a partir da cópia.

use std::cmp::Ordering;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::Duration;

static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_staging_dir(cache_root: &Path, prefix: &str, short_hex: &str) -> PathBuf {
    let seq = STAGING_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    cache_root.join(format!(
        ".tmp-{prefix}-{short_hex}-{}-{seq}",
        std::process::id()
    ))
}

use async_trait::async_trait;

use crate::error::{CoreError, Result};
use crate::exec::{CommandRunner, CommandSpec, Tool};
use crate::fsutil;
use crate::inf::{self, InfArch};
use crate::model::{
    Device, DeviceStatus, DriverOrigin, RebootRequirement, RiskLevel, ScanReport, SourceKind,
    SourceLocator, UpdateCandidate, UpdateKind, UpdateTarget,
};
use crate::plan::{PrivilegedAction, SignaturePolicy, WindowsAction};
use crate::platform::{Availability, PlannedInstall, SourceOutcome, TrustModel, UpdateSource};
use crate::progress::OpContext;
use crate::validate::{SafePath, Sha256Digest};

const MAX_DEPTH: usize = 8;
const MAX_INFS: usize = 5_000;
const MAX_INF_BYTES: u64 = 8 * 1024 * 1024;
const MAX_ARCHIVE_FILES: usize = 4_000;
const MAX_ARCHIVE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const EXTRACTED_DIR: &str = ".calango-extracted";

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !fsutil::is_link(&m) && m.is_dir())
}

/// Remove prefixo verbatim de unidade Windows (`\\?\C:\...` → `C:\...`), mantendo `\\?\UNC\...`
/// intocado para que `SafePath` continue recusando caminhos de rede UNC.
fn strip_windows_verbatim_drive(path: PathBuf) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/')
        {
            return PathBuf::from(rest);
        }
    }
    path
}

/// Extrai um arquivo `.zip` de driver (ex.: baixado da Intel/OEM/Microsoft) com proteção
/// contra path traversal (zip-slip), links simbólicos e bombas de descompressão.
fn extract_zip_safely(zip_path: &Path, cache_root: &Path) -> Result<PathBuf> {
    let (digest, _) = fsutil::sha256_file(zip_path)?;
    let hex = digest.to_string();
    let dest = cache_root.join(&hex[..16]);
    if is_real_dir(&dest) {
        return Ok(dest);
    }
    let file = fsutil::open_nofollow(zip_path)?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| {
        CoreError::Policy(format!(
            "arquivo ZIP inválido ({}): {e}",
            zip_path.display()
        ))
    })?;
    if archive.len() > MAX_ARCHIVE_FILES {
        return Err(CoreError::Policy(format!(
            "{} tem mais de {MAX_ARCHIVE_FILES} entradas",
            zip_path.display()
        )));
    }
    let staging = unique_staging_dir(cache_root, "zip", &hex[..16]);
    let _ = fsutil::remove_tree(&staging);
    fs::create_dir_all(&staging).map_err(fsutil::io_error(&staging))?;
    let extract_res: Result<()> = (|| {
        let mut total_bytes: u64 = 0;
        for i in 0..archive.len() {
            let mut entry = archive
                .by_index(i)
                .map_err(|e| CoreError::Policy(format!("erro lendo ZIP: {e}")))?;
            if entry.is_symlink() {
                continue;
            }
            let Some(rel) = entry.enclosed_name() else {
                return Err(CoreError::Policy(format!(
                    "caminho inválido dentro de {}",
                    zip_path.display()
                )));
            };
            let target = staging.join(rel);
            if entry.is_dir() {
                fs::create_dir_all(&target).map_err(fsutil::io_error(&target))?;
                continue;
            }
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(fsutil::io_error(parent))?;
            }
            let mut out = fs::File::create(&target).map_err(fsutil::io_error(&target))?;
            let mut buf = [0_u8; 32 * 1024];
            loop {
                let n = entry.read(&mut buf).map_err(fsutil::io_error(zip_path))?;
                if n == 0 {
                    break;
                }
                total_bytes = total_bytes.saturating_add(n as u64);
                if total_bytes > MAX_ARCHIVE_BYTES {
                    return Err(CoreError::Policy(format!(
                        "{} excede o limite de {} MiB descompactados",
                        zip_path.display(),
                        MAX_ARCHIVE_BYTES / (1024 * 1024)
                    )));
                }
                use std::io::Write as _;
                out.write_all(&buf[..n])
                    .map_err(fsutil::io_error(&target))?;
            }
        }
        Ok(())
    })();
    if let Err(err) = extract_res {
        let _ = fsutil::remove_tree(&staging);
        return Err(err);
    }
    if let Err(err) = fs::rename(&staging, &dest) {
        let _ = fsutil::remove_tree(&staging);
        // Outra varredura paralela pode ter extraído exatamente o mesmo hash primeiro.
        if is_real_dir(&dest) {
            return Ok(dest);
        }
        return Err(fsutil::io_error(&dest)(err));
    }
    Ok(dest)
}

/// Valida uma pasta extraída por ferramenta externa (`.cab`): sem symlinks/junções e dentro
/// dos limites de quantidade de arquivos e bytes.
fn validate_extracted_dir(root: &Path) -> Result<()> {
    fsutil::ensure_no_links(root)?;
    let mut pending = vec![root.to_path_buf()];
    let mut files = 0usize;
    let mut bytes = 0u64;
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).map_err(fsutil::io_error(&dir))? {
            let entry = entry.map_err(fsutil::io_error(&dir))?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(fsutil::io_error(&path))?;
            if fsutil::is_link(&meta) {
                return Err(CoreError::Policy(format!(
                    "link simbólico recusado em {}",
                    path.display()
                )));
            }
            if meta.is_dir() {
                pending.push(path);
            } else if meta.is_file() {
                files += 1;
                if files > MAX_ARCHIVE_FILES {
                    return Err(CoreError::Policy(format!(
                        "{} excede o limite de {MAX_ARCHIVE_FILES} arquivos",
                        root.display()
                    )));
                }
                bytes = bytes.saturating_add(meta.len());
                if bytes > MAX_ARCHIVE_BYTES {
                    return Err(CoreError::Policy(format!(
                        "{} excede o limite de {} MiB descompactados",
                        root.display(),
                        MAX_ARCHIVE_BYTES / (1024 * 1024)
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Extrai arquivos `.cab` baixados do Microsoft Update Catalog usando o `expand.exe` do Windows
/// em pasta temporária, validando links/limites antes de mover atomicamente para o cache.
/// Devolve `(pastas_extraidas_ativas, avisos)` para não ler lixo obsoleto em `.calango-extracted`.
async fn extract_cabs(
    folder: &Path,
    runner: &dyn CommandRunner,
    has_expand: bool,
    ctx: &OpContext,
) -> (Vec<PathBuf>, Vec<String>) {
    let mut extracted_dirs = Vec::new();
    let mut warnings = Vec::new();
    let entries = match fs::read_dir(folder) {
        Ok(e) => e,
        Err(_) => return (extracted_dirs, warnings),
    };
    let cache_root = folder.join(EXTRACTED_DIR);
    for entry in entries.flatten() {
        let path = entry.path();
        if !path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("cab"))
        {
            continue;
        }
        if !has_expand {
            warnings.push(format!(
                "{}: expand.exe não encontrado para extrair o pacote .cab",
                path.display()
            ));
            continue;
        }
        let Ok((digest, _)) = fsutil::sha256_file(&path) else {
            continue;
        };
        let hex = digest.to_string();
        let dest = cache_root.join(&hex[..16]);
        if is_real_dir(&dest) {
            extracted_dirs.push(dest);
            continue;
        }
        let staging = unique_staging_dir(&cache_root, "cab", &hex[..16]);
        let _ = fsutil::remove_tree(&staging);
        if let Err(err) = fs::create_dir_all(&staging) {
            warnings.push(format!("{}: {err}", staging.display()));
            continue;
        }
        let spec = CommandSpec::read_only(
            "win.expand-cab",
            Tool::Expand,
            format!("Extrair pacote .cab {}", path.display()),
        )
        .args(["-F:*", &path.to_string_lossy(), &staging.to_string_lossy()])
        .timeout(Duration::from_secs(180));
        match runner.run(&spec, ctx).await {
            Ok(out) if out.succeeded() => {
                if let Err(err) = validate_extracted_dir(&staging).and_then(|()| {
                    match fs::rename(&staging, &dest) {
                        Ok(()) => Ok(()),
                        Err(_) if is_real_dir(&dest) => Ok(()),
                        Err(err) => Err(fsutil::io_error(&dest)(err)),
                    }
                }) {
                    let _ = fsutil::remove_tree(&staging);
                    warnings.push(format!("{} recusado após extração: {err}", path.display()));
                } else {
                    let _ = fsutil::remove_tree(&staging);
                    extracted_dirs.push(dest);
                }
            }
            Ok(out) => {
                let _ = fsutil::remove_tree(&staging);
                warnings.push(format!(
                    "não foi possível extrair {}: {}",
                    path.display(),
                    out.stderr_summary()
                ));
            }
            Err(err) => {
                let _ = fsutil::remove_tree(&staging);
                warnings.push(format!(
                    "não foi possível extrair {}: {err}",
                    path.display()
                ));
            }
        }
    }
    (extracted_dirs, warnings)
}

/// Um `.inf` lido da pasta.
#[derive(Debug, Clone)]
pub(super) struct LocalPackage {
    pub path: PathBuf,
    pub sha256: Sha256Digest,
    pub class: Option<String>,
    pub provider: Option<String>,
    pub version: Option<String>,
    pub date: Option<jiff::civil::Date>,
    pub models: Vec<inf::InfModel>,
}

/// Percorre a pasta (sem seguir links) e lê os `.inf` que declaram catálogo (pacote assinado).
/// Pastas obsoletas dentro de `.calango-extracted` são ignoradas; apenas extrações de arquivos
/// `.zip`/`.cab` presentes agora (ou passadas em `extra_dirs`) são percorridas.
pub(super) fn read_folder(
    root: &Path,
    arch: InfArch,
    extra_dirs: &[PathBuf],
) -> Result<(Vec<LocalPackage>, Vec<String>)> {
    let mut packages = Vec::new();
    let mut problems = Vec::new();
    let mut pending = vec![(root.to_path_buf(), 0_usize)];
    for dir in extra_dirs {
        pending.push((dir.clone(), 1));
    }
    let mut visited = std::collections::BTreeSet::new();
    let mut seen = 0;
    while let Some((dir, depth)) = pending.pop() {
        if !visited.insert(dir.clone()) {
            continue;
        }
        if !is_real_dir(&dir) {
            problems.push(format!(
                "{}: ignorado (não é uma pasta regular ou é link simbólico)",
                dir.display()
            ));
            continue;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) => {
                problems.push(format!("{}: {err}", dir.display()));
                continue;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if fsutil::is_link(&meta) {
                continue;
            }
            if meta.is_dir() {
                if depth == 0 && path.file_name().is_some_and(|n| n == EXTRACTED_DIR) {
                    // Evita ressuscitar drivers de arquivos .zip/.cab já apagados.
                    continue;
                }
                if depth < MAX_DEPTH {
                    pending.push((path, depth + 1));
                }
                continue;
            }
            if path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
                && depth == 0
            {
                let cache_root = root.join(EXTRACTED_DIR);
                match extract_zip_safely(&path, &cache_root) {
                    Ok(extracted) => {
                        if !pending.iter().any(|(p, _)| p == &extracted) {
                            pending.push((extracted, depth + 1));
                        }
                    }
                    Err(err) => problems.push(err.to_string()),
                }
                continue;
            }
            let is_inf = path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("inf"));
            if !is_inf {
                continue;
            }
            seen += 1;
            if seen > MAX_INFS {
                problems.push(format!(
                    "mais de {MAX_INFS} arquivos .inf; o resto foi ignorado"
                ));
                return Ok((packages, problems));
            }
            let data = match fsutil::read_limited(&path, MAX_INF_BYTES) {
                Ok(data) => data,
                Err(err) => {
                    problems.push(err.to_string());
                    continue;
                }
            };
            let parsed = inf::parse(&data);
            if parsed.catalog_file(arch).is_none() {
                continue; // sem catálogo = sem assinatura: nunca oferecido
            }
            let models = parsed.models(arch);
            if models.is_empty() {
                continue;
            }
            let driver_ver = parsed.driver_ver();
            packages.push(LocalPackage {
                sha256: Sha256Digest::of(&data),
                class: parsed.class(),
                provider: parsed.provider(),
                version: driver_ver.as_ref().and_then(|d| d.version.clone()),
                date: driver_ver.and_then(|d| d.date),
                models,
                path,
            });
        }
    }
    packages.sort_by(|a, b| a.path.cmp(&b.path));
    Ok((packages, problems))
}

/// O pacote se aplica ao dispositivo? Prioriza `hardware_ids` específicos antes de cair para
/// `compatible_ids` genéricos (sem diferenciar maiúsculas). Devolve a descrição do modelo que casou.
fn matching_model<'a>(package: &'a LocalPackage, device: &Device) -> Option<&'a inf::InfModel> {
    package
        .models
        .iter()
        .find(|model| {
            model.hardware_ids.iter().any(|id| {
                device
                    .hardware_ids
                    .iter()
                    .any(|own| own.eq_ignore_ascii_case(id))
            })
        })
        .or_else(|| {
            package.models.iter().find(|model| {
                model.hardware_ids.iter().any(|id| {
                    device
                        .compatible_ids
                        .iter()
                        .any(|own| own.eq_ignore_ascii_case(id))
                })
            })
        })
}

/// Mais novo que o instalado? Sem driver instalado (código 28), qualquer pacote serve.
/// Em `restore_mode` (Kit de Formatação), também aceita substituir driver genérico `WindowsInbox`
/// (que costuma ter versão `10.0.26100.x` > OEM `6.0.x`) ou dispositivos com erro.
fn is_newer(package: &LocalPackage, device: &Device, restore_mode: bool) -> bool {
    let Some(candidate) = package.version.as_deref() else {
        return false;
    };
    if device.status == DeviceStatus::NoDriver || device.driver.is_none() {
        return true;
    }
    if restore_mode {
        if matches!(device.status, DeviceStatus::Error { .. }) {
            return true;
        }
        if device
            .driver
            .as_ref()
            .is_some_and(|d| d.origin == DriverOrigin::WindowsInbox)
        {
            return true;
        }
    }
    let current = device.driver.as_ref().and_then(|d| d.version.as_deref());
    match current {
        None => false,
        Some(current) => {
            inf::compare_driver_versions(candidate, current) == Some(Ordering::Greater)
        }
    }
}

pub(super) fn candidates(
    report: &ScanReport,
    packages: &[LocalPackage],
    restore_mode: bool,
) -> Vec<UpdateCandidate> {
    let mut out = Vec::new();
    for device in &report.inventory.devices {
        // Melhor pacote = versão mais alta entre os que se aplicam.
        let best = packages
            .iter()
            .filter_map(|p| matching_model(p, device).map(|m| (p, m)))
            .filter(|(p, _)| is_newer(p, device, restore_mode))
            .max_by(|(a, _), (b, _)| {
                let (a, b) = (
                    a.version.as_deref().unwrap_or("0"),
                    b.version.as_deref().unwrap_or("0"),
                );
                inf::compare_driver_versions(a, b).unwrap_or(Ordering::Equal)
            });
        let Some((package, model)) = best else {
            continue;
        };
        let hex = package.sha256.to_string();
        let provider = package
            .provider
            .clone()
            .unwrap_or_else(|| "fabricante".into());
        let is_firmware = package
            .class
            .as_deref()
            .is_some_and(|c| c.eq_ignore_ascii_case("firmware"))
            || device.class == crate::model::DeviceClass::Firmware;
        out.push(UpdateCandidate {
            id: format!("inf:{}@{}", &hex[..16], device.id.0),
            kind: if is_firmware {
                UpdateKind::Firmware
            } else {
                UpdateKind::Driver
            },
            target: UpdateTarget::Device(device.id.clone()),
            title: format!("{} ({provider}, pasta local)", model.description),
            current_version: device.driver.as_ref().and_then(|d| d.version.clone()),
            available_version: package.version.clone(),
            release_date: package.date,
            download_size: None,
            reboot: if is_firmware {
                RebootRequirement::Required
            } else {
                RebootRequirement::Possible
            },
            risk: if is_firmware {
                RiskLevel::High
            } else {
                RiskLevel::Medium
            },
            urgency: None,
            description: Some(format!("{}", package.path.display())),
            locator: SourceLocator::LocalInfRepository {
                inf_path: package.path.clone(),
                inf_sha256: hex,
            },
        });
    }
    out
}

#[derive(Debug)]
pub(super) struct LocalInfSource {
    pub folder: PathBuf,
    pub runner: Arc<dyn CommandRunner>,
    pub restore_mode: bool,
}

#[async_trait]
impl UpdateSource for LocalInfSource {
    fn kind(&self) -> SourceKind {
        SourceKind::LocalInfRepository
    }

    fn trust(&self) -> TrustModel {
        TrustModel::VerifiedByCalango
    }

    fn availability(&self, _report: &ScanReport) -> Availability {
        if self.folder.is_dir() {
            Availability::Ready
        } else {
            Availability::Unavailable {
                reason: format!("a pasta {} não existe", self.folder.display()),
            }
        }
    }

    async fn find_updates(&self, report: &ScanReport, ctx: &OpContext) -> Result<SourceOutcome> {
        let folder = if self.folder.is_absolute() {
            strip_windows_verbatim_drive(self.folder.clone())
        } else {
            strip_windows_verbatim_drive(
                fs::canonicalize(&self.folder)
                    .or_else(|_| std::env::current_dir().map(|cwd| cwd.join(&self.folder)))
                    .unwrap_or_else(|_| self.folder.clone()),
            )
        };
        let (cab_dirs, mut warnings) = extract_cabs(
            &folder,
            &*self.runner,
            report.capabilities.has(Tool::Expand),
            ctx,
        )
        .await;
        let arch = InfArch::from_arch(&report.system.arch);
        let (packages, problems) =
            tokio::task::spawn_blocking(move || read_folder(&folder, arch, &cab_dirs))
                .await
                .map_err(|e| {
                    CoreError::Unsupported(format!("leitura da pasta interrompida: {e}"))
                })??;
        warnings.extend(problems);
        Ok(SourceOutcome {
            candidates: candidates(report, &packages, self.restore_mode),
            warnings: warnings
                .into_iter()
                .map(|p| crate::platform::warning("pasta local", p))
                .collect(),
        })
    }

    /// Por pacote: verificar (fase Verify, aborta o plano se falhar) e instalar (Apply).
    fn plan_install(&self, candidates: &[UpdateCandidate]) -> Result<Vec<PlannedInstall>> {
        let mut by_inf: Vec<(SafePath, Sha256Digest, Vec<usize>)> = Vec::new();
        for (index, candidate) in candidates.iter().enumerate() {
            let SourceLocator::LocalInfRepository {
                inf_path,
                inf_sha256,
            } = &candidate.locator
            else {
                continue;
            };
            let path = SafePath::try_from(inf_path.to_string_lossy().into_owned())?;
            let digest = Sha256Digest::from_str(inf_sha256)?;
            match by_inf
                .iter_mut()
                .find(|(p, d, _)| p == &path && d == &digest)
            {
                Some((_, _, indices)) => indices.push(index),
                None => by_inf.push((path, digest, vec![index])),
            }
        }
        let mut planned = Vec::new();
        for (inf, inf_sha256, indices) in by_inf {
            planned.push(PlannedInstall::elevated(
                PrivilegedAction::Windows(WindowsAction::VerifyDriverPackage {
                    inf: inf.clone(),
                    inf_sha256,
                    // Drivers de kernel no Windows 10/11 precisam da assinatura da Microsoft
                    // (WHQL ou atestação): mesmo assinante nos dois casos.
                    policy: SignaturePolicy::RequireWhql,
                }),
                indices.clone(),
            ));
            planned.push(PlannedInstall::elevated(
                PrivilegedAction::Windows(WindowsAction::InstallDriverPackage { inf, inf_sha256 }),
                indices,
            ));
        }
        Ok(planned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Bus, DeviceClass, DeviceId, DriverInfo, DriverOrigin};

    const INF: &str = "[Version]\nSignature=\"$WINDOWS NT$\"\nClass=Net\nProvider=%Mfg%\n\
CatalogFile=net.cat\nDriverVer=05/14/2024,23.60.0.10\n\
[Manufacturer]\n%Mfg%=Models,NTamd64\n[Models.NTamd64]\n%Desc%=Inst,PCI\\VEN_8086&DEV_A0F0\n\
[Strings]\nMfg=\"Intel\"\nDesc=\"Wi-Fi AX201\"\n";

    fn device(version: Option<&str>) -> Device {
        Device {
            id: DeviceId(r"PCI\VEN_8086&DEV_A0F0&SUBSYS_00748086\3&11583659&0&A3".into()),
            name: "Wi-Fi".into(),
            class: DeviceClass::Wireless,
            bus: Bus::Pci,
            vendor: None,
            product: None,
            hardware_ids: vec![
                r"PCI\VEN_8086&DEV_A0F0&SUBSYS_00748086".into(),
                r"PCI\VEN_8086&DEV_A0F0".into(),
            ],
            compatible_ids: Vec::new(),
            status: DeviceStatus::Ok,
            driver: Some(DriverInfo {
                name: "Netwtw10".into(),
                module: None,
                provider: Some("Intel".into()),
                version: version.map(str::to_owned),
                date: None,
                inf_name: Some("oem12.inf".into()),
                signer: None,
                origin: DriverOrigin::WindowsOem,
                package: None,
            }),
        }
    }

    #[test]
    fn offers_only_newer_signed_packages_that_match_the_hardware() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp.path().join("intel")).unwrap();
        fs::write(tmp.path().join("intel").join("net.inf"), INF).unwrap();
        // Sem CatalogFile: ignorado.
        fs::write(
            tmp.path().join("unsigned.inf"),
            INF.replace("CatalogFile=net.cat\n", ""),
        )
        .unwrap();
        let (packages, problems) = read_folder(tmp.path(), InfArch::Amd64, &[]).unwrap();
        assert!(problems.is_empty());
        assert_eq!(packages.len(), 1);

        let older = device(Some("22.200.0.6"));
        let newer = device(Some("23.80.0.1"));
        assert!(is_newer(&packages[0], &older, false));
        assert!(!is_newer(&packages[0], &newer, false));
        // Em restore_mode, substitui driver genérico WindowsInbox mesmo com número maior.
        let mut inbox_high = device(Some("100.0.26100.1"));
        inbox_high.driver.as_mut().unwrap().origin = DriverOrigin::WindowsInbox;
        assert!(!is_newer(&packages[0], &inbox_high, false));
        assert!(is_newer(&packages[0], &inbox_high, true));
        assert!(matching_model(&packages[0], &older).is_some());

        let source = LocalInfSource {
            folder: tmp.path().into(),
            runner: Arc::new(crate::testing::FakeRunner::new()),
            restore_mode: false,
        };
        let mut report = crate::platform::windows::tests::empty_report();
        report.inventory.devices = vec![older];
        let found = candidates(&report, &packages, false);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].available_version.as_deref(), Some("23.60.0.10"));
        let planned = source.plan_install(&found).unwrap();
        assert_eq!(planned.len(), 2, "verificar + instalar");
    }

    #[test]
    fn extracts_zip_archive_and_matches_inf_inside() {
        use std::io::Write as _;
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("driver-update.zip");
        let file = fs::File::create(&zip_path).unwrap();
        let mut writer = zip::ZipWriter::new(file);
        writer
            .start_file("net.inf", zip::write::SimpleFileOptions::default())
            .unwrap();
        writer.write_all(INF.as_bytes()).unwrap();
        writer
            .start_file("net.cat", zip::write::SimpleFileOptions::default())
            .unwrap();
        writer.write_all(b"dummy-cat").unwrap();
        writer.finish().unwrap();

        let (packages, problems) = read_folder(tmp.path(), InfArch::Amd64, &[]).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].version.as_deref(), Some("23.60.0.10"));
    }

    #[test]
    fn firmware_class_inf_is_classified_as_high_risk_firmware_and_verbatim_prefix_stripped() {
        let tmp = tempfile::tempdir().unwrap();
        let fw_inf = INF.replace("Class=Net", "Class=Firmware");
        fs::write(tmp.path().join("fw.inf"), fw_inf).unwrap();
        let (packages, problems) = read_folder(tmp.path(), InfArch::Amd64, &[]).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].class.as_deref(), Some("Firmware"));

        let mut report = crate::platform::windows::tests::empty_report();
        report.inventory.devices = vec![device(Some("22.0.0.1"))];
        let found = candidates(&report, &packages, false);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, UpdateKind::Firmware);
        assert_eq!(found[0].risk, RiskLevel::High);
        assert_eq!(found[0].reboot, RebootRequirement::Required);

        assert_eq!(
            strip_windows_verbatim_drive(PathBuf::from(r"\\?\C:\Drivers\Intel")),
            PathBuf::from(r"C:\Drivers\Intel")
        );
        // UNC verbatim paths stay untouched (and remain rejected by SafePath).
        assert_eq!(
            strip_windows_verbatim_drive(PathBuf::from(r"\\?\UNC\server\share\drv")),
            PathBuf::from(r"\\?\UNC\server\share\drv")
        );
    }
}
