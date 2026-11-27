//! Backend Linux: sysfs + `/proc` + ferramentas oficiais (`lspci`, `modinfo`, `dkms`,
//! `fwupdmgr`, `apt`/`dnf`/`pacman`, `ubuntu-drivers`).
//!
//! O sysfs é a fonte primária (não executa nada, não depende de pacote instalado); os
//! comandos só enriquecem. Cada fonte que falha vira [`ScanWarning`], nunca erro fatal.
//! Compila em qualquer SO: os testes usam `FakeFs` + `FakeRunner`.

mod compile;
mod dkms;
pub mod fs;
mod fwupd;
mod lspci;
mod modules;
mod packages;
mod sysfs;
mod system;
mod ubuntu_drivers;

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::task::JoinSet;

#[cfg(any(test, feature = "testing"))]
pub use fs::FakeFs;
pub use fs::{HostFs, RealFs};

use crate::backup::{BackupContent, BackupManifest};
use crate::error::Result;
use crate::exec::{CommandRunner, CommandSpec, ExecError, ExitMeaning, Tool, ToolLocator};
use crate::integrity::Verified;
use crate::model::{
    Capabilities, DriverOrigin, Inventory, KernelModule, Platform, ScanReport, ScanWarning,
    UpdateTarget,
};
use crate::paths::SystemPaths;
use crate::plan::{CommonAction, LinuxAction, PrivilegedAction, Step};
use crate::platform::{
    BackendEnv, PlatformBackend, ProbeOutcome, ScanOptions, ScanOutcome, Simulation, UpdateSource,
    compile_common, tool_statuses, warning, wrong_platform,
};
use crate::progress::{OpContext, ProgressEvent};
use crate::validate::{BackupSlotName, PackageName};

const TOOLS: [Tool; 14] = [
    Tool::Lspci,
    Tool::Lsusb,
    Tool::Modinfo,
    Tool::Fwupdmgr,
    Tool::AptGet,
    Tool::DpkgQuery,
    Tool::Dnf,
    Tool::Rpm,
    Tool::Pacman,
    Tool::Checkupdates,
    Tool::UbuntuDrivers,
    Tool::Dkms,
    Tool::Pkexec,
    Tool::Sudo,
];

#[derive(Debug)]
pub struct LinuxBackend {
    runner: Arc<dyn CommandRunner>,
    locator: Arc<dyn ToolLocator>,
    paths: SystemPaths,
    fs: Arc<dyn HostFs>,
}

impl LinuxBackend {
    pub fn new(env: BackendEnv) -> Self {
        Self::with_fs(env, Arc::new(RealFs))
    }

    /// Com um sistema de arquivos alternativo (testes: `FakeFs`).
    pub fn with_fs(env: BackendEnv, fs: Arc<dyn HostFs>) -> Self {
        Self {
            runner: env.runner,
            locator: env.locator,
            paths: env.system_paths,
            fs,
        }
    }

    fn capabilities(&self) -> Capabilities {
        tool_statuses(&*self.locator, &TOOLS)
    }

    async fn run_text(&self, spec: &CommandSpec, ctx: &OpContext) -> Result<String> {
        let output = self.runner.run(spec, ctx).await?;
        if output.succeeded() {
            Ok(output.stdout_text().into_owned())
        } else {
            Err(ExecError::failed(spec, &output).into())
        }
    }

    /// `modinfo` (em paralelo) só para os módulos que de fato servem a dispositivos.
    async fn enrich_with_modinfo(
        &self,
        inventory: &mut Inventory,
        ctx: &OpContext,
        warnings: &mut Vec<ScanWarning>,
    ) {
        let wanted: BTreeSet<String> = inventory
            .devices
            .iter()
            .filter_map(|d| d.driver.as_ref()?.module.clone())
            .filter(|m| modules::is_module_name(m))
            .collect();
        let mut tasks = JoinSet::new();
        for module in wanted {
            let runner = Arc::clone(&self.runner);
            let ctx = ctx.clone();
            tasks.spawn(async move {
                let spec = modules::modinfo_spec(&module);
                let result = runner.run(&spec, &ctx).await;
                (module, result)
            });
        }
        while let Some(joined) = tasks.join_next().await {
            let Ok((module, result)) = joined else {
                continue;
            };
            match result {
                Ok(output) if output.succeeded() => {
                    let info = modules::parse_modinfo(&output.stdout_text());
                    if let Some(loaded) = inventory
                        .kernel_modules
                        .iter_mut()
                        .find(|m| m.name == module)
                    {
                        modules::merge_modinfo(loaded, info);
                    }
                }
                Ok(output) => warnings.push(warning(
                    format!("modinfo {module}"),
                    output.stderr_summary(),
                )),
                Err(err) => warnings.push(warning(format!("modinfo {module}"), err.to_string())),
            }
        }
    }

    /// `dkms status`: marca módulos DKMS e avisa quando um não está instalado para o kernel atual.
    async fn apply_dkms(
        &self,
        kernel: Option<&str>,
        ctx: &OpContext,
        warnings: &mut Vec<ScanWarning>,
    ) -> BTreeSet<String> {
        let text = match self.run_text(&dkms::spec(), ctx).await {
            Ok(text) => text,
            Err(err) => {
                warnings.push(warning("dkms", err.to_string()));
                return BTreeSet::new();
            }
        };
        let entries = dkms::parse(&text);
        let mut installed_now = BTreeSet::new();
        for entry in &entries {
            if entry.kernel.as_deref() == kernel && entry.state == "installed" {
                installed_now.insert((entry.module.clone(), entry.version.clone()));
            }
        }
        let mut reported = BTreeSet::new();
        for entry in &entries {
            let key = (entry.module.clone(), entry.version.clone());
            if installed_now.contains(&key) || !reported.insert(key) {
                continue;
            }
            if entry.kernel.is_none() || entry.kernel.as_deref() == kernel {
                warnings.push(warning(
                    "dkms",
                    format!(
                        "o módulo DKMS {}/{} não está instalado para o kernel em uso (estado: {})",
                        entry.module, entry.version, entry.state
                    ),
                ));
            }
        }
        entries.into_iter().map(|e| e.module).collect()
    }

    async fn read_firmware(
        &self,
        inventory: &mut Inventory,
        capabilities: &mut Capabilities,
        ctx: &OpContext,
        warnings: &mut Vec<ScanWarning>,
    ) {
        let spec = fwupd::devices_spec();
        match self.runner.run(&spec, ctx).await {
            Ok(output) if output.meaning == ExitMeaning::NothingToDo => {
                capabilities.fwupd_daemon = Some(true);
            }
            Ok(output) if output.succeeded() => {
                capabilities.fwupd_daemon = Some(true);
                match fwupd::parse_devices(&output.stdout_text()) {
                    Ok(devices) => inventory.firmware = devices,
                    Err(err) => warnings.push(warning("fwupd", err.to_string())),
                }
            }
            Ok(output) => {
                capabilities.fwupd_daemon = Some(false);
                warnings.push(warning(
                    "fwupd",
                    format!("fwupdmgr falhou: {}", output.stderr_summary()),
                ));
            }
            Err(err) => {
                capabilities.fwupd_daemon = Some(false);
                warnings.push(warning("fwupd", err.to_string()));
            }
        }
    }
}

/// Copia versão, assinante e origem do módulo para o driver de cada dispositivo.
fn link_driver_info(inventory: &mut Inventory, dkms_modules: &BTreeSet<String>) {
    let Inventory {
        devices,
        kernel_modules,
        ..
    } = inventory;
    let by_name: BTreeMap<&str, &KernelModule> = kernel_modules
        .iter()
        .map(|m| (m.name.as_str(), m))
        .collect();
    for driver in devices.iter_mut().filter_map(|d| d.driver.as_mut()) {
        let Some(module) = driver.module.as_deref() else {
            continue;
        };
        let Some(loaded) = by_name.get(module) else {
            continue;
        };
        driver.version.clone_from(&loaded.version);
        driver.signer.clone_from(&loaded.signer);
        let dkms = dkms_modules.iter().any(|d| {
            module == d
                || module
                    .strip_prefix(d.as_str())
                    .is_some_and(|r| r.starts_with('_'))
        });
        driver.origin = match loaded.in_tree {
            Some(false) => DriverOrigin::KernelOutOfTree { dkms },
            Some(true) => DriverOrigin::KernelInTree,
            None => DriverOrigin::Unknown,
        };
    }
}

#[async_trait]
impl PlatformBackend for LinuxBackend {
    fn platform(&self) -> Platform {
        Platform::Linux
    }

    async fn probe(&self, _ctx: &OpContext) -> Result<ProbeOutcome> {
        let capabilities = self.capabilities();
        let (system, warnings) = system::read_system(&*self.fs, &capabilities);
        Ok(ProbeOutcome {
            system,
            capabilities,
            warnings,
        })
    }

    async fn scan(&self, options: &ScanOptions, ctx: &OpContext) -> Result<ScanOutcome> {
        let mut capabilities = self.capabilities();
        let (system, mut warnings) = system::read_system(&*self.fs, &capabilities);
        let mut inventory = Inventory::default();

        ctx.emit(ProgressEvent::ScanPhase { name: "PCI".into() });
        inventory.devices = sysfs::pci_devices(&*self.fs);
        if options.resolve_names && capabilities.has(Tool::Lspci) {
            match self.run_text(&lspci::spec(), ctx).await {
                Ok(text) => lspci::apply_names(&mut inventory.devices, &lspci::parse(&text)),
                Err(err) => warnings.push(warning("lspci", err.to_string())),
            }
        }
        if options.include_usb {
            ctx.emit(ProgressEvent::ScanPhase { name: "USB".into() });
            inventory.devices.extend(sysfs::usb_devices(&*self.fs));
        }

        let mut dkms_modules = BTreeSet::new();
        if options.include_kernel_modules {
            ctx.emit(ProgressEvent::ScanPhase {
                name: "módulos do kernel".into(),
            });
            match modules::read_loaded(&*self.fs) {
                Ok(loaded) => inventory.kernel_modules = loaded,
                Err(_) => warnings.push(warning(
                    "/proc/modules",
                    "indisponível (kernel sem suporte a módulos ou /proc restrito)",
                )),
            }
            if capabilities.has(Tool::Modinfo) && !inventory.kernel_modules.is_empty() {
                self.enrich_with_modinfo(&mut inventory, ctx, &mut warnings)
                    .await;
            }
            if capabilities.has(Tool::Dkms) {
                dkms_modules = self
                    .apply_dkms(system.kernel.as_deref(), ctx, &mut warnings)
                    .await;
            }
        }
        link_driver_info(&mut inventory, &dkms_modules);

        if options.include_firmware && capabilities.has(Tool::Fwupdmgr) {
            ctx.emit(ProgressEvent::ScanPhase {
                name: "firmware (fwupd)".into(),
            });
            self.read_firmware(&mut inventory, &mut capabilities, ctx, &mut warnings)
                .await;
        } else if options.include_firmware {
            warnings.push(warning(
                "fwupd",
                "fwupd não está instalado: firmware (UEFI, SSD, periféricos) não será verificado",
            ));
        }

        if let Some(manager) = system.distro.as_ref().and_then(|d| d.package_manager) {
            ctx.emit(ProgressEvent::ScanPhase {
                name: format!("pacotes ({manager})"),
            });
            match self.run_text(&packages::list_spec(manager), ctx).await {
                Ok(text) => inventory.driver_packages = packages::parse_installed(manager, &text),
                Err(err) => warnings.push(warning("pacotes", err.to_string())),
            }
        }

        warnings.sort_by(|a, b| a.origin.cmp(&b.origin));
        Ok(ScanOutcome {
            system,
            capabilities,
            inventory,
            warnings,
        })
    }

    fn update_sources(&self) -> Vec<Arc<dyn UpdateSource>> {
        vec![
            Arc::new(packages::DistroPackagesSource {
                runner: Arc::clone(&self.runner),
            }),
            Arc::new(fwupd::FwupdSource {
                runner: Arc::clone(&self.runner),
            }),
            Arc::new(ubuntu_drivers::UbuntuDriversSource {
                runner: Arc::clone(&self.runner),
            }),
        ]
    }

    /// Snapshot das versões atuais de **todos** os pacotes de driver/firmware/kernel (não só
    /// dos alvos: dependências também mudam) e, se houver firmware na lista, do fwupd.
    fn plan_backup(
        &self,
        report: &ScanReport,
        targets: &[UpdateTarget],
        slot: &BackupSlotName,
    ) -> Result<Vec<PrivilegedAction>> {
        let manager = report
            .system
            .distro
            .as_ref()
            .and_then(|d| d.package_manager);
        let packages = report
            .inventory
            .driver_packages
            .iter()
            .filter_map(|p| PackageName::from_str(&p.name).ok())
            .collect();
        let firmware = targets
            .iter()
            .any(|t| matches!(t, UpdateTarget::Firmware { .. }));
        Ok(vec![
            PrivilegedAction::Linux(LinuxAction::PrepareSecureStore),
            PrivilegedAction::Linux(LinuxAction::SnapshotState {
                slot: slot.clone(),
                manager,
                packages,
                firmware,
            }),
            PrivilegedAction::Common(CommonAction::CommitBackup { slot: slot.clone() }),
        ])
    }

    /// Volta só o que mudou desde o backup (versão atual ≠ versão registrada).
    fn plan_rollback(
        &self,
        report: &ScanReport,
        manifest: &Verified<BackupManifest>,
    ) -> Result<Vec<PrivilegedAction>> {
        let mut actions = Vec::new();
        for entry in &manifest.get().entries {
            match &entry.content {
                BackupContent::PackageVersions { manager, packages } => {
                    let changed: Vec<_> = packages
                        .iter()
                        .filter(|backed| {
                            let current = report
                                .inventory
                                .driver_packages
                                .iter()
                                .find(|p| p.name == backed.name.as_str())
                                .map(|p| p.version.as_str());
                            current != backed.version.as_ref().map(|v| v.as_str())
                        })
                        .cloned()
                        .collect();
                    if !changed.is_empty() {
                        actions.push(PrivilegedAction::Linux(LinuxAction::RestorePackages {
                            manager: *manager,
                            packages: changed,
                        }));
                    }
                }
                BackupContent::FirmwareVersion { device_id, version } => {
                    let current = report
                        .inventory
                        .firmware
                        .iter()
                        .find(|f| f.id == device_id.as_str())
                        .and_then(|f| f.version.as_deref());
                    if current != Some(version.as_str()) {
                        actions.push(PrivilegedAction::Linux(LinuxAction::FwupdDowngrade {
                            device_id: device_id.clone(),
                            version: version.clone(),
                        }));
                    }
                }
                BackupContent::ExportedDriver { .. } | BackupContent::KernelModules { .. } => {}
            }
        }
        Ok(actions)
    }

    fn compile(&self, action: &PrivilegedAction) -> Result<Vec<Step>> {
        match action {
            PrivilegedAction::Linux(linux) => compile::compile(linux, &self.paths),
            PrivilegedAction::Common(common) => Ok(compile_common(common)),
            PrivilegedAction::Windows(_) => Err(wrong_platform(Platform::Linux, action)),
        }
    }

    async fn simulate(
        &self,
        action: &PrivilegedAction,
        ctx: &OpContext,
    ) -> Result<Option<Simulation>> {
        packages::simulate(&*self.runner, action, ctx).await
    }
}

#[cfg(test)]
pub(crate) mod tests;
