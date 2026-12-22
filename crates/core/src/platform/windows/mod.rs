//! Backend Windows: PowerShell 5.1 + CIM, `pnputil`, Windows Update Agent.
//!
//! Nenhuma API Win32/COM é chamada do Rust: tudo passa por scripts PowerShell embutidos
//! que devolvem JSON. Compila em qualquer SO — os testes rodam no Linux com saídas
//! capturadas (fixtures) do PowerShell.

mod choco;
mod compile;
mod driver_store;
mod inventory;
mod local_inf;
mod powershell;
mod scoop;
mod vendor;
mod windows_update;
mod winget;

use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;

use crate::backup::{
    BackupContent, BackupDraft, BackupEntry, BackupManifest, RestorePointStatus, is_safe_relative,
};
use crate::error::{CoreError, Result};
use crate::exec::{CommandOutput, CommandRunner, CommandSpec, Effect, Tool, ToolLocator};
use crate::fsutil;
use crate::inf;
use crate::integrity::{Evidence, IntegrityError, Verified};
use crate::model::{
    Capabilities, DeviceId, DriverStorePackage, Platform, ScanReport, UpdateTarget,
};
use crate::paths::SystemPaths;
use crate::plan::{
    CommonAction, PackageSpec, PrivilegedAction, SignaturePolicy, Step, UserAction, UserPlan,
    Verification, WindowsAction,
};
use crate::platform::{
    ActionNote, BackendEnv, PlatformBackend, ProbeOutcome, ScanOptions, ScanOutcome, SourceOptions,
    StepOutput, UpdateSource, compile_common, tool_statuses, wrong_platform,
};
use crate::progress::{OpContext, ProgressEvent};
use crate::validate::{BackupSlotName, DeviceInstanceId, OemInf, PackageName, RestorePointLabel};

const TOOLS: [Tool; 8] = [
    Tool::WindowsPowerShell,
    Tool::PnpUtil,
    Tool::Icacls,
    Tool::Expand,
    Tool::Schtasks,
    Tool::Winget,
    Tool::Choco,
    Tool::Scoop,
];

/// Assinante dos catálogos WHQL e de atestação (a Microsoft assina os dois).
const WHQL_SIGNER: &str = "Microsoft Windows Hardware Compatibility Publisher";

/// Opções do Windows Update.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WindowsUpdateOptions {
    /// Consultar o Windows Update da Microsoft mesmo com WSUS/política corporativa.
    /// Desligado por padrão: contornar a política da empresa é decisão do usuário.
    pub query_microsoft_directly: bool,
}

#[derive(Debug)]
pub struct WindowsBackend {
    runner: Arc<dyn CommandRunner>,
    locator: Arc<dyn ToolLocator>,
    paths: SystemPaths,
    wu: WindowsUpdateOptions,
    sources: SourceOptions,
}

impl WindowsBackend {
    pub fn new(env: BackendEnv) -> Self {
        Self {
            runner: env.runner,
            locator: env.locator,
            paths: env.system_paths,
            wu: env.windows_update,
            sources: env.sources,
        }
    }

    fn capabilities(&self) -> Capabilities {
        tool_statuses(&*self.locator, &TOOLS)
    }

    fn staging(draft: &BackupDraft) -> Result<&Path> {
        draft
            .slot
            .as_ref()
            .map(|s| s.staging_dir.as_path())
            .ok_or_else(|| CoreError::Policy("exportação fora da fase de backup".into()))
    }
}

/// Comando que inicia o worker (`exe __worker …`) e espera ele terminar; com `elevate`,
/// pelo UAC. Usado pelo `Elevator` do Windows.
pub(crate) fn launch_worker_spec(exe: &Path, arguments: &str, elevate: bool) -> CommandSpec {
    let base = CommandSpec {
        effect: Effect::Mutating,
        cancellable: false,
        timeout: Duration::from_secs(6 * 60 * 60),
        ..CommandSpec::read_only(
            "win.launch-worker",
            Tool::WindowsPowerShell,
            if elevate {
                "Pedir elevação (UAC) e iniciar o worker do DriverCalango"
            } else {
                "Iniciar o worker do DriverCalango"
            },
        )
    };
    powershell::command(
        base,
        &powershell::ELEVATE,
        &serde_json::json!({
            "exe": exe.to_string_lossy(),
            "arguments": arguments,
            "elevate": elevate,
        }),
    )
}

/// Resultado do `elevate.ps1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LaunchResult {
    Finished { exit_code: Option<i32> },
    Cancelled,
}

pub(crate) fn parse_launch(spec: &CommandSpec, output: &CommandOutput) -> Result<LaunchResult> {
    #[derive(Debug, Default, Deserialize)]
    #[serde(rename_all = "camelCase", default)]
    struct Data {
        elevation: Option<Launch>,
    }
    #[derive(Debug, Default, Deserialize)]
    #[serde(rename_all = "camelCase", default)]
    struct Launch {
        cancelled: bool,
        exit_code: Option<i32>,
    }
    let envelope = powershell::parse_envelope::<Data>(spec, output)?;
    if let Some(error) = envelope.errors.first() {
        return Err(CoreError::Tool {
            origin: "Start-Process",
            message: error.message.clone(),
        });
    }
    let launch = envelope.data.and_then(|d| d.elevation).unwrap_or_default();
    Ok(if launch.cancelled {
        LaunchResult::Cancelled
    } else {
        LaunchResult::Finished {
            exit_code: launch.exit_code,
        }
    })
}

#[async_trait]
impl PlatformBackend for WindowsBackend {
    fn platform(&self) -> Platform {
        Platform::Windows
    }

    async fn probe(&self, ctx: &OpContext) -> Result<ProbeOutcome> {
        let spec = powershell::read_only(
            "win.system",
            &powershell::SYSTEM,
            "Ler informações do sistema (PowerShell/CIM)",
            &serde_json::Value::Null,
        );
        let output = self.runner.run(&spec, ctx).await?;
        let envelope = powershell::parse_envelope::<inventory::SystemData>(&spec, &output)?;
        let warnings = envelope.warnings();
        let data = envelope.data.unwrap_or_default();
        let mut capabilities = self.capabilities();
        inventory::apply_capabilities(&data, &mut capabilities);
        Ok(ProbeOutcome {
            system: inventory::system_info(&data),
            capabilities,
            warnings,
        })
    }

    /// Uma única execução do PowerShell traz sistema + dispositivos + drivers.
    async fn scan(&self, options: &ScanOptions, ctx: &OpContext) -> Result<ScanOutcome> {
        ctx.emit(ProgressEvent::ScanPhase {
            name: "dispositivos e drivers (CIM)".into(),
        });
        let spec = powershell::read_only(
            "win.inventory",
            &powershell::INVENTORY,
            "Ler dispositivos e drivers (Win32_PnPEntity, Win32_PnPSignedDriver)",
            &serde_json::Value::Null,
        )
        .timeout(Duration::from_secs(180));
        let output = self.runner.run(&spec, ctx).await?;
        let envelope = powershell::parse_envelope::<inventory::InventoryData>(&spec, &output)?;
        let warnings = envelope.warnings();
        let data = envelope.data.unwrap_or_default();
        let mut capabilities = self.capabilities();
        inventory::apply_capabilities(&data.system, &mut capabilities);
        Ok(ScanOutcome {
            system: inventory::system_info(&data.system),
            capabilities,
            inventory: inventory::build_inventory(&data, options.include_virtual),
            warnings,
        })
    }

    fn update_sources(&self) -> Vec<Arc<dyn UpdateSource>> {
        let mut sources: Vec<Arc<dyn UpdateSource>> = vec![
            Arc::new(windows_update::WindowsUpdateSource {
                runner: Arc::clone(&self.runner),
                options: self.wu,
            }),
            Arc::new(winget::WingetSource {
                runner: Arc::clone(&self.runner),
                include_unknown: self.sources.winget_include_unknown,
            }),
            Arc::new(choco::ChocoSource {
                runner: Arc::clone(&self.runner),
            }),
            Arc::new(scoop::ScoopSource {
                runner: Arc::clone(&self.runner),
            }),
        ];
        if let Some(folder) = &self.sources.local_inf_dir {
            sources.push(Arc::new(local_inf::LocalInfSource {
                folder: folder.clone(),
                runner: Arc::clone(&self.runner),
                restore_mode: self.sources.restore_mode,
            }));
        }
        if self.sources.vendor_tools {
            sources.push(Arc::new(vendor::VendorToolsSource {
                runner: Arc::clone(&self.runner),
            }));
        }
        sources
    }

    /// Ponto de restauração + export dos pacotes **de terceiros** dos dispositivos-alvo +
    /// snapshot de pacotes Chocolatey. Drivers inbox não são exportados: o próprio Windows
    /// os restaura.
    fn plan_backup(
        &self,
        report: &ScanReport,
        targets: &[UpdateTarget],
        slot: &BackupSlotName,
    ) -> Result<Vec<PrivilegedAction>> {
        let label = RestorePointLabel::from_str(&format!(
            "DriverCalango: antes de {} alteração(ões)",
            targets.len()
        ))?;
        let mut actions = vec![PrivilegedAction::Windows(
            WindowsAction::CreateRestorePoint { label },
        )];
        let mut exported: Vec<OemInf> = Vec::new();
        let mut choco_packages: Vec<PackageName> = Vec::new();
        for target in targets {
            match target {
                UpdateTarget::Device(id) => {
                    let Some(inf) = report
                        .inventory
                        .device(id)
                        .and_then(|d| d.driver.as_ref()?.inf_name.as_deref())
                        .and_then(|inf| OemInf::from_str(inf).ok())
                    else {
                        continue;
                    };
                    if exported
                        .iter()
                        .any(|e| e.as_str().eq_ignore_ascii_case(inf.as_str()))
                    {
                        continue;
                    }
                    exported.push(inf.clone());
                    actions.push(PrivilegedAction::Windows(WindowsAction::ExportDriver {
                        published_name: inf,
                        slot: slot.clone(),
                        device: DeviceInstanceId::from_str(&id.0)?,
                    }));
                }
                UpdateTarget::App { id } => {
                    if let Some(name) = id.strip_prefix("choco:") {
                        let name = PackageName::from_str(name)?;
                        if !choco_packages.contains(&name) {
                            choco_packages.push(name);
                        }
                    }
                }
                UpdateTarget::Firmware { .. } | UpdateTarget::Package { .. } => {}
            }
        }
        if !choco_packages.is_empty() {
            actions.push(PrivilegedAction::Windows(WindowsAction::SnapshotChoco {
                slot: slot.clone(),
                packages: choco_packages,
            }));
        }
        actions.push(PrivilegedAction::Common(CommonAction::CommitBackup {
            slot: slot.clone(),
        }));
        Ok(actions)
    }

    /// Para cada driver exportado: devolve o pacote antigo e remove o que está instalado agora.
    /// Para pacotes Chocolatey no backup: restaura as versões registradas.
    fn plan_rollback(
        &self,
        report: &ScanReport,
        manifest: &Verified<BackupManifest>,
    ) -> Result<Vec<PrivilegedAction>> {
        let manifest = manifest.get();
        let mut actions = Vec::new();
        let mut choco_restore = Vec::new();
        let mut removed_oems = std::collections::BTreeSet::new();
        for entry in &manifest.entries {
            match &entry.content {
                BackupContent::ExportedDriver { published_name, .. } => {
                    let current = match &entry.target {
                        UpdateTarget::Device(id) => report
                            .inventory
                            .device(id)
                            .and_then(|d| d.driver.as_ref()?.inf_name.as_deref())
                            .and_then(|inf| OemInf::from_str(inf).ok()),
                        _ => None,
                    };
                    // Se 2 dispositivos antigos passaram a usar o mesmo oemNN.inf unificado,
                    // agenda a remoção desse oemNN.inf apenas uma vez (evita erro na 2ª remoção).
                    let remove = current.filter(|c| {
                        !c.as_str().eq_ignore_ascii_case(published_name.as_str())
                            && removed_oems.insert(c.as_str().to_ascii_lowercase())
                    });
                    actions.push(PrivilegedAction::Windows(WindowsAction::RestoreDriver {
                        backup: manifest.id.clone(),
                        published_name: published_name.clone(),
                        remove,
                    }));
                }
                BackupContent::ChocoPackage { name, version } => {
                    choco_restore.push(PackageSpec {
                        name: name.clone(),
                        version: Some(version.clone()),
                    });
                }
                _ => {}
            }
        }
        if !choco_restore.is_empty() {
            actions.push(PrivilegedAction::Windows(WindowsAction::ChocoRestore {
                packages: choco_restore,
            }));
        }
        Ok(actions)
    }

    fn compile(&self, action: &PrivilegedAction) -> Result<Vec<Step>> {
        match action {
            PrivilegedAction::Windows(windows) => compile::compile(windows, &self.paths),
            PrivilegedAction::Common(common) => Ok(compile_common(common)),
            PrivilegedAction::Linux(_) => Err(wrong_platform(Platform::Windows, action)),
        }
    }

    fn bootstrap(&self) -> Result<Vec<Step>> {
        compile::bootstrap(&self.paths)
    }

    fn after_action(
        &self,
        action: &PrivilegedAction,
        outputs: &[StepOutput],
        draft: &mut BackupDraft,
    ) -> Result<ActionNote> {
        let PrivilegedAction::Windows(action) = action else {
            return Ok(ActionNote::default());
        };
        match action {
            WindowsAction::CreateRestorePoint { .. } => {
                let (status, outcome) = restore_point_result(outputs)?;
                draft.restore_point = status;
                outcome.map(|()| ActionNote::default())
            }
            WindowsAction::ExportDriver {
                published_name,
                device,
                ..
            } => {
                let staging = Self::staging(draft)?.to_path_buf();
                let dir = staging.join("drivers").join(published_name.as_str());
                let files = fsutil::hashed_files(&dir, &staging)?;
                if files.is_empty() {
                    return Err(CoreError::Tool {
                        origin: "pnputil",
                        message: format!("nenhum arquivo exportado para {published_name}"),
                    });
                }
                // Fornecedor/versão/data vêm do .inf exportado (o nome original do pacote).
                let inf_file = files.iter().find(|f| {
                    f.path.parent() == Some(dir.strip_prefix(&staging).unwrap_or(&dir))
                        && f.path
                            .extension()
                            .is_some_and(|e| e.eq_ignore_ascii_case("inf"))
                });
                let parsed = match inf_file {
                    Some(file) => Some(inf::parse(&fsutil::read_limited(
                        &staging.join(&file.path),
                        8 * 1024 * 1024,
                    )?)),
                    None => None,
                };
                let driver_ver = parsed.as_ref().and_then(inf::InfFile::driver_ver);
                draft.entries.push(BackupEntry {
                    target: UpdateTarget::Device(DeviceId(device.to_string())),
                    content: BackupContent::ExportedDriver {
                        published_name: published_name.clone(),
                        inf_file: inf_file.and_then(|f| {
                            f.path.file_name().map(|n| n.to_string_lossy().into_owned())
                        }),
                        provider: parsed.as_ref().and_then(inf::InfFile::provider),
                        version: driver_ver.as_ref().and_then(|d| d.version.clone()),
                        date: driver_ver.and_then(|d| d.date),
                    },
                    files,
                });
                Ok(ActionNote::default())
            }
            WindowsAction::InstallWindowsUpdate { .. } => windows_update_result(outputs),
            WindowsAction::SnapshotChoco { packages, .. } => {
                if let Some(output) = StepOutput::find(outputs, choco::LIST_KEY) {
                    for (name, version) in choco::parse_list(&output.stdout_text()) {
                        if packages
                            .iter()
                            .any(|p| p.as_str().eq_ignore_ascii_case(name.as_str()))
                        {
                            draft.entries.push(BackupEntry {
                                target: UpdateTarget::App {
                                    id: format!("choco:{name}"),
                                },
                                content: BackupContent::ChocoPackage { name, version },
                                files: Vec::new(),
                            });
                        }
                    }
                }
                Ok(ActionNote::default())
            }
            _ => Ok(ActionNote::default()),
        }
    }

    async fn verify_signature(&self, check: &Verification, ctx: &OpContext) -> Result<Evidence> {
        let (params, policy, subject) = match check {
            Verification::Authenticode { path, policy } => {
                (serde_json::json!({ "path": path }), *policy, path)
            }
            Verification::DriverPackageSignature { inf, policy } => {
                // Quando o `.inf` copiado existe no disco (worker real no Windows), resolve
                // o `CatalogFile` pelo parser completo de INF do Rust (UTF-16/UTF-8, `[Strings]`,
                // `; comentários`, decorações `NTamd64`), recusa links e passa o `.cat` exato.
                let params = if inf.as_path().is_file() {
                    let catalog = resolve_staged_catalog(inf.as_path())?;
                    let pkg_dir = inf
                        .as_path()
                        .parent()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    serde_json::json!({
                        "path": catalog.to_string_lossy(),
                        "packageDir": pkg_dir,
                        "infName": inf.file_name(),
                    })
                } else {
                    serde_json::json!({
                        "inf": inf,
                        "infName": inf.file_name(),
                    })
                };
                (params, *policy, inf)
            }
            other => {
                return Err(CoreError::Unsupported(format!("verificação {other:?}")));
            }
        };
        let spec = powershell::read_only(
            "win.verify-signature",
            &powershell::VERIFY_SIGNATURE,
            format!("Verificar a assinatura Authenticode de {subject}"),
            &params,
        );
        let output = self.runner.run(&spec, ctx).await?;
        let envelope = powershell::parse_envelope::<SignatureData>(&spec, &output)?;
        let bad = |status: String| -> CoreError {
            IntegrityError::BadSignature {
                path: subject.as_path().to_path_buf(),
                status,
            }
            .into()
        };
        if let Some(error) = envelope.errors.first() {
            return Err(bad(error.message.clone()));
        }
        let signature = envelope
            .data
            .and_then(|d| d.signature)
            .ok_or_else(|| bad("sem resultado".into()))?;
        if signature.status != "Valid" {
            return Err(bad(format!(
                "{} ({})",
                signature.status,
                signature.message.unwrap_or_default()
            )));
        }
        let signer = signature.signer.unwrap_or_default();
        let issuer = signature.issuer.unwrap_or_default();
        let root_subject = signature.root_subject.unwrap_or_default();
        let whql = is_trusted_whql_chain(&signer, &issuer, &root_subject);
        if policy == SignaturePolicy::RequireWhql && !whql {
            return Err(IntegrityError::UntrustedSigner {
                path: subject.as_path().to_path_buf(),
                signer,
            }
            .into());
        }
        Ok(Evidence::Authenticode {
            signer,
            thumbprint: signature.thumbprint.unwrap_or_default(),
            whql,
        })
    }

    fn compile_user(&self, action: &UserAction) -> Result<Vec<Step>> {
        match action {
            UserAction::WingetUpgrade {
                id,
                version,
                origin,
                include_unknown,
            } => Ok(vec![Step::run(winget::upgrade_spec(
                id,
                version.as_ref(),
                *origin,
                *include_unknown,
            ))]),
            UserAction::WingetInstall { id } => Ok(vec![Step::run(winget::install_spec(id))]),
            UserAction::ScoopUpdate { name } => Ok(vec![Step::run(scoop::update_spec(name))]),
            UserAction::FlatpakUserUpdate { .. } | UserAction::BrewUpgrade { .. } => {
                Err(CoreError::Unsupported(action.describe()))
            }
        }
    }

    /// Versões instaladas agora dos apps do plano (winget e Scoop), antes de atualizar.
    async fn user_snapshot(&self, plan: &UserPlan, ctx: &OpContext) -> Result<serde_json::Value> {
        let mut out = serde_json::Map::new();
        let wanted_winget: Vec<&str> = plan
            .actions
            .iter()
            .filter_map(|a| match &a.action {
                UserAction::WingetUpgrade { id, .. } => Some(id.as_str()),
                _ => None,
            })
            .collect();
        if !wanted_winget.is_empty() {
            let rows: Vec<serde_json::Value> =
                winget::upgradable(&*self.runner, self.sources.winget_include_unknown, ctx)
                    .await?
                    .rows
                    .into_iter()
                    .filter(|row| wanted_winget.contains(&row.id.as_str()))
                    .map(|row| {
                        serde_json::json!({
                            "id": row.id,
                            "name": row.name,
                            "version": row.version,
                            "origin": row.origin,
                        })
                    })
                    .collect();
            out.insert("winget".into(), serde_json::Value::Array(rows));
        }
        let wanted_scoop: Vec<&str> = plan
            .actions
            .iter()
            .filter_map(|a| match &a.action {
                UserAction::ScoopUpdate { name } => Some(name.as_str()),
                _ => None,
            })
            .collect();
        if !wanted_scoop.is_empty() {
            let rows: Vec<serde_json::Value> = scoop::outdated(&*self.runner, ctx)
                .await?
                .into_iter()
                .filter(|row| wanted_scoop.contains(&row.name.as_str()))
                .map(|row| {
                    serde_json::json!({
                        "name": row.name,
                        "version": row.installed,
                    })
                })
                .collect();
            out.insert("scoop".into(), serde_json::Value::Array(rows));
        }
        Ok(if out.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::Value::Object(out)
        })
    }

    async fn list_driver_store(&self, ctx: &OpContext) -> Result<Vec<DriverStorePackage>> {
        driver_store::list_packages(&*self.runner, ctx).await
    }
}

/// Resolve o `CatalogFile` declarado em um `.inf` já copiado para a pasta protegida, usando o
/// parser completo (`inf.rs`) e recusando caminhos relativos inseguros ou links simbólicos.
fn resolve_staged_catalog(inf_path: &Path) -> Result<std::path::PathBuf> {
    let bytes = fsutil::read_limited(inf_path, 8 * 1024 * 1024)?;
    let parsed = inf::parse(&bytes);
    let arch = inf::InfArch::from_arch(std::env::consts::ARCH);
    let catalog = parsed.catalog_file(arch).ok_or_else(|| {
        CoreError::Integrity(IntegrityError::BadSignature {
            path: inf_path.to_path_buf(),
            status: "o .inf não declara CatalogFile".into(),
        })
    })?;
    let relative = Path::new(&catalog);
    if !is_safe_relative(relative) {
        return Err(CoreError::Integrity(IntegrityError::BadSignature {
            path: inf_path.to_path_buf(),
            status: "CatalogFile aponta para fora da pasta do pacote".into(),
        }));
    }
    let folder = inf_path.parent().ok_or_else(|| {
        CoreError::Policy(format!(
            "{} não está dentro de uma pasta",
            inf_path.display()
        ))
    })?;
    let full = folder.join(relative);
    // Confirma que existe e não é link simbólico/junção.
    let _ = fsutil::open_nofollow(&full)?;
    Ok(full)
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct SignatureData {
    signature: Option<SignatureResult>,
}

/// Confere se o `Subject` X.509 contém um RDN `CN=` satisfazendo `predicate`
/// (delimitado por início/`,` e fim/`,` em vez de substring solta).
fn cn_matches(subject: &str, predicate: impl Fn(&str) -> bool) -> bool {
    subject.split(',').any(|rdn| {
        rdn.trim()
            .strip_prefix("CN=")
            .is_some_and(|val| predicate(val.trim().trim_matches('"')))
    })
}

/// Valida toda a cadeia WHQL/Atestação da Microsoft:
/// - folha com `CN=Microsoft Windows Hardware Compatibility Publisher`;
/// - emissor com `CN` oficial da Microsoft (ex.: `Microsoft Windows Third Party Component CA ...`);
/// - raiz da cadeia **obrigatória** (não vazia) com `CN` oficial de CA raiz da Microsoft.
fn is_trusted_whql_chain(signer: &str, issuer: &str, root_subject: &str) -> bool {
    let valid_signer = cn_matches(signer, |cn| cn == WHQL_SIGNER);
    let valid_issuer = cn_matches(issuer, |cn| {
        cn.starts_with("Microsoft Windows ")
            || cn.starts_with("Microsoft Code Signing ")
            || cn.starts_with("Microsoft Root ")
    });
    let valid_root = !root_subject.trim().is_empty()
        && cn_matches(root_subject, |cn| {
            cn.starts_with("Microsoft Root Certificate Authority")
                || cn.starts_with("Microsoft Identity Verification Root Certificate Authority")
                || cn.starts_with("Microsoft ECC Root Certificate Authority")
        });
    valid_signer && valid_issuer && valid_root
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct SignatureResult {
    status: String,
    message: Option<String>,
    signer: Option<String>,
    thumbprint: Option<String>,
    issuer: Option<String>,
    root_subject: Option<String>,
}

/// Ponto de restauração: o número de sequência antes/depois diz se foi criado (o Windows só
/// avisa, sem erro, quando já existe um das últimas 24 h).
fn restore_point_result(outputs: &[StepOutput]) -> Result<(RestorePointStatus, Result<()>)> {
    #[derive(Debug, Default, Deserialize)]
    #[serde(rename_all = "camelCase", default)]
    struct Data {
        restore_point: Option<RestorePoint>,
    }
    #[derive(Debug, Default, Deserialize)]
    #[serde(rename_all = "camelCase", default)]
    struct RestorePoint {
        created: bool,
        sequence_number: u32,
    }
    let output = StepOutput::find(outputs, "win.restore-point")
        .ok_or_else(|| CoreError::Policy("sem saída do ponto de restauração".into()))?;
    let spec = CommandSpec::read_only("win.restore-point", Tool::WindowsPowerShell, "")
        .script("restore_point.ps1");
    let envelope = powershell::parse_envelope::<Data>(&spec, output)?;
    if let Some(error) = envelope.errors.first() {
        let status = RestorePointStatus::Failed {
            message: error.message.clone(),
        };
        let err = CoreError::Tool {
            origin: "Checkpoint-Computer",
            message: format!(
                "{} (a Proteção do Sistema pode estar desativada)",
                error.message
            ),
        };
        return Ok((status, Err(err)));
    }
    let point = envelope
        .data
        .and_then(|d| d.restore_point)
        .unwrap_or_default();
    Ok(if point.created {
        (
            RestorePointStatus::Created {
                sequence_number: point.sequence_number,
            },
            Ok(()),
        )
    } else {
        (
            RestorePointStatus::SkippedFrequencyLimit,
            Err(CoreError::Policy(
                "o Windows não criou um ponto de restauração novo (limite de um a cada 24 h); \
                 o backup dos drivers continua valendo — repita com --allow-without-restore-point \
                 para seguir sem ele"
                    .into(),
            )),
        )
    })
}

/// `ResultCode` do WUA: 2 = sucesso, 3 = sucesso com erros; o resto é falha.
fn windows_update_result(outputs: &[StepOutput]) -> Result<ActionNote> {
    #[derive(Debug, Default, Deserialize)]
    #[serde(rename_all = "camelCase", default)]
    struct Data {
        install: Option<Install>,
    }
    #[derive(Debug, Default, Deserialize)]
    #[serde(rename_all = "camelCase", default)]
    struct Install {
        result_code: i32,
        reboot_required: bool,
        hresult: i64,
    }
    let output = StepOutput::find(outputs, "win.wu-install")
        .ok_or_else(|| CoreError::Policy("sem saída do Windows Update".into()))?;
    let spec = CommandSpec::read_only("win.wu-install", Tool::WindowsPowerShell, "")
        .script("wu_install.ps1");
    let envelope = powershell::parse_envelope::<Data>(&spec, output)?;
    if let Some(error) = envelope.errors.first() {
        return Err(CoreError::Tool {
            origin: "Windows Update",
            message: error.message.clone(),
        });
    }
    let install = envelope.data.and_then(|d| d.install).unwrap_or_default();
    match install.result_code {
        2 | 3 => Ok(ActionNote {
            reboot_required: install.reboot_required,
            warning: (install.result_code == 3)
                .then(|| "o Windows Update concluiu com erros parciais".to_owned()),
        }),
        code => Err(CoreError::Tool {
            origin: "Windows Update",
            message: format!(
                "instalação falhou (ResultCode {code}, HRESULT 0x{:08X})",
                install.hresult as u32
            ),
        }),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::model::{SCHEMA_VERSION, SourceKind};
    use crate::testing::{FakeResponse, FakeRunner, FixedToolLocator};

    /// Relatório vazio de Windows (testes das fontes).
    pub(crate) fn empty_report() -> ScanReport {
        ScanReport {
            schema_version: SCHEMA_VERSION,
            id: uuid::Uuid::nil(),
            started_at: jiff::Timestamp::UNIX_EPOCH,
            finished_at: jiff::Timestamp::UNIX_EPOCH,
            system: inventory::system_info(&inventory::SystemData::default()),
            capabilities: tool_statuses(&FixedToolLocator::all(), &TOOLS),
            inventory: crate::model::Inventory::default(),
            warnings: Vec::new(),
        }
    }

    const INVENTORY: &str = include_str!("../../../tests/fixtures/windows/inventory_ptbr.json");
    const SEARCH: &str = include_str!("../../../tests/fixtures/windows/wu_search.json");

    fn backend(runner: FakeRunner) -> WindowsBackend {
        WindowsBackend::new(BackendEnv {
            runner: Arc::new(runner),
            locator: Arc::new(FixedToolLocator::all()),
            system_paths: SystemPaths::windows(r"C:\ProgramData"),
            windows_update: WindowsUpdateOptions::default(),
            sources: SourceOptions::default(),
        })
    }

    async fn report(backend: &WindowsBackend) -> ScanReport {
        let outcome = backend
            .scan(&ScanOptions::default(), &OpContext::detached())
            .await
            .unwrap();
        ScanReport {
            schema_version: SCHEMA_VERSION,
            id: uuid::Uuid::nil(),
            started_at: jiff::Timestamp::UNIX_EPOCH,
            finished_at: jiff::Timestamp::UNIX_EPOCH,
            system: outcome.system,
            capabilities: outcome.capabilities,
            inventory: outcome.inventory,
            warnings: outcome.warnings,
        }
    }

    #[tokio::test]
    async fn scan_runs_one_powershell_and_builds_the_inventory() {
        let runner = FakeRunner::new().on("win.inventory", FakeResponse::ok(INVENTORY));
        let backend = backend(runner);
        let report = report(&backend).await;
        assert_eq!(report.system.os_name, "Microsoft Windows 11 Pro");
        assert_eq!(report.inventory.devices.len(), 12);
        assert_eq!(
            report.warnings.len(),
            1,
            "erro da seção SystemRestore vira aviso"
        );
        assert!(report.capabilities.has(Tool::PnpUtil));
    }

    #[tokio::test]
    async fn windows_update_and_backup_plan() {
        let runner = FakeRunner::new()
            .on("win.inventory", FakeResponse::ok(INVENTORY))
            .on(windows_update::SEARCH_KEY, FakeResponse::ok(SEARCH));
        let backend = backend(runner);
        let report = report(&backend).await;
        let source = &backend.update_sources()[0];
        assert_eq!(source.kind(), SourceKind::WindowsUpdate);
        let found = source
            .find_updates(&report, &OpContext::detached())
            .await
            .unwrap();
        assert_eq!(found.candidates.len(), 4);

        let targets: Vec<UpdateTarget> =
            found.candidates.iter().map(|c| c.target.clone()).collect();
        let slot = BackupSlotName::from_str("20261127T120000Z-0193a3f2").unwrap();
        let actions = backend.plan_backup(&report, &targets, &slot).unwrap();
        let exported: Vec<&str> = actions
            .iter()
            .filter_map(|a| match a {
                PrivilegedAction::Windows(WindowsAction::ExportDriver {
                    published_name, ..
                }) => Some(published_name.as_str()),
                _ => None,
            })
            .collect();
        // NVIDIA (oem42), Wi-Fi (oem55) e firmware (oem3); o Realtek de áudio não casou.
        assert_eq!(exported, ["oem42.inf", "oem55.inf", "oem3.inf"]);
        assert!(matches!(
            actions.last(),
            Some(PrivilegedAction::Common(CommonAction::CommitBackup { .. }))
        ));
        for action in &actions {
            backend.compile(action).unwrap();
        }
    }

    #[tokio::test]
    async fn search_failure_is_an_error_not_an_empty_list() {
        let failed = r#"{"schema":1,"ok":false,"data":{"updates":null},"errors":[{"origin":"WindowsUpdate","message":"0x8024402C"}]}"#;
        let runner = FakeRunner::new()
            .on("win.inventory", FakeResponse::ok(INVENTORY))
            .on(windows_update::SEARCH_KEY, FakeResponse::ok(failed));
        let backend = backend(runner);
        let report = report(&backend).await;
        let err = backend.update_sources()[0]
            .find_updates(&report, &OpContext::detached())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("0x8024402C"));
    }

    #[tokio::test]
    async fn rollback_removes_the_new_driver() {
        let runner = FakeRunner::new().on("win.inventory", FakeResponse::ok(INVENTORY));
        let backend = backend(runner);
        let mut report = report(&backend).await;
        // Depois da atualização, a GPU usa oem57.inf.
        let gpu = report
            .inventory
            .devices
            .iter_mut()
            .find(|d| d.id.0.starts_with(r"PCI\VEN_10DE"))
            .unwrap();
        let target = UpdateTarget::Device(gpu.id.clone());
        let mut driver = gpu.driver.clone().unwrap();
        gpu.driver.as_mut().unwrap().inf_name = Some("oem57.inf".into());
        driver.inf_name = Some("oem42.inf".into());
        let manifest = BackupManifest {
            schema_version: SCHEMA_VERSION,
            id: crate::backup::BackupId(BackupSlotName::from_str("20261127T120000Z-01").unwrap()),
            plan_id: crate::plan::PlanId(uuid::Uuid::nil()),
            created_at: jiff::Timestamp::UNIX_EPOCH,
            system: report.system.clone(),
            restore_point: crate::backup::RestorePointStatus::Created { sequence_number: 7 },
            entries: vec![crate::backup::BackupEntry {
                target,
                content: BackupContent::ExportedDriver {
                    published_name: OemInf::from_str("oem42.inf").unwrap(),
                    inf_file: Some("nv_dispig.inf".into()),
                    provider: driver.provider.clone(),
                    version: driver.version.clone(),
                    date: driver.date,
                },
                files: Vec::new(),
            }],
        };
        let verified = Verified::new(
            manifest,
            crate::integrity::Evidence::BackupHashes { files: 3 },
        );
        let actions = backend.plan_rollback(&report, &verified).unwrap();
        assert!(matches!(
            &actions[..],
            [PrivilegedAction::Windows(WindowsAction::RestoreDriver { remove: Some(new), .. })] if new.as_str() == "oem57.inf"
        ));
    }

    #[test]
    fn whql_chain_validation_enforces_exact_microsoft_root_and_issuer() {
        let signer =
            "CN=Microsoft Windows Hardware Compatibility Publisher, O=Microsoft Corporation";
        assert!(is_trusted_whql_chain(
            signer,
            "CN=Microsoft Windows Third Party Component CA 2014, O=Microsoft Corporation",
            "CN=Microsoft Root Certificate Authority 2010, O=Microsoft Corporation"
        ));
        // Root vazio (X509Chain.Build falhou) deve ser recusado.
        assert!(!is_trusted_whql_chain(
            signer,
            "CN=Microsoft Windows Third Party Component CA 2014, O=Microsoft Corporation",
            ""
        ));
        // CN forjado contendo "Microsoft" sem ser Root CA da Microsoft deve ser recusado.
        assert!(!is_trusted_whql_chain(
            signer,
            "CN=Evil Microsoft Spoof CA, O=Attacker",
            "CN=Microsoft Fake Root, O=Attacker"
        ));
        assert!(!is_trusted_whql_chain(
            signer,
            "CN=Microsoft Windows Third Party Component CA 2014",
            "CN=SelfSigned, O=Microsoft Impostor"
        ));
        assert!(!is_trusted_whql_chain(
            "CN=Attacker, O=Microsoft Windows Hardware Compatibility Publisher",
            "CN=Microsoft Windows Third Party Component CA 2014",
            "CN=Microsoft Root Certificate Authority 2010"
        ));
    }
}
