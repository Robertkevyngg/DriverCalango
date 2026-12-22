//! Backend Linux: sysfs + `/proc` + ferramentas oficiais (`lspci`, `modinfo`, `dkms`,
//! `fwupdmgr`, `apt`/`dnf`/`pacman`, `ubuntu-drivers`).
//!
//! O sysfs é a fonte primária (não executa nada, não depende de pacote instalado); os
//! comandos só enriquecem. Cada fonte que falha vira [`ScanWarning`], nunca erro fatal.
//! Compila em qualquer SO: os testes usam `FakeFs` + `FakeRunner`.

mod brew;
mod compile;
mod dkms;
mod flatpak;
pub mod fs;
mod fwupd;
pub(crate) mod kernels;
mod lspci;
mod modules;
mod packages;
mod snap;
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

use crate::backup::{BackupContent, BackupDraft, BackupEntry, BackupManifest};
use crate::error::{CoreError, Result};
use crate::exec::{CommandRunner, CommandSpec, ExecError, ExitMeaning, Tool, ToolLocator};
use crate::integrity::Verified;
use crate::model::{
    Capabilities, DriverOrigin, FlatpakInstallation, InstalledApp, InstalledKernel, Inventory,
    KernelModule, OrphanReport, PackageManagerKind, Platform, ScanReport, ScanWarning,
    UpdateTarget,
};
use crate::paths::SystemPaths;
use crate::plan::{
    CommonAction, LinuxAction, PackageSpec, PrivilegedAction, Step, UserAction, UserPlan,
};
use crate::platform::{
    ActionNote, BackendEnv, PlatformBackend, ProbeOutcome, ScanOptions, ScanOutcome, Simulation,
    StepOutput, UpdateSource, compile_common, create_dir_step, tool_statuses, warning,
    wrong_platform,
};
use crate::progress::{OpContext, ProgressEvent};
use crate::validate::{
    BackupSlotName, FirmwareVersion, FlatpakCommit, FlatpakRef, FlatpakRemote, FwupdDeviceId,
    PACMAN_CACHE_DIR, PackageName, PacmanCacheFile, SnapName, SnapRevision,
};

const TOOLS: [Tool; 25] = [
    Tool::Lspci,
    Tool::Lsusb,
    Tool::Modinfo,
    Tool::Fwupdmgr,
    Tool::AptGet,
    Tool::DpkgQuery,
    Tool::Dnf,
    Tool::Zypper,
    Tool::Rpm,
    Tool::Pacman,
    Tool::Checkupdates,
    Tool::RpmOstree,
    Tool::TransactionalUpdate,
    Tool::UbuntuDrivers,
    Tool::Dkms,
    Tool::Pkexec,
    Tool::Sudo,
    Tool::Snap,
    Tool::Flatpak,
    Tool::Brew,
    Tool::NotifySend,
    Tool::Systemctl,
    Tool::Df,
    Tool::Mokutil,
    Tool::AptMark,
];

pub(super) const LSUSB_KEY: &str = "linux.lsusb";

fn lsusb_spec() -> CommandSpec {
    CommandSpec::read_only(
        LSUSB_KEY,
        Tool::Lsusb,
        "Ler nomes de dispositivos USB ausentes no sysfs (lsusb)",
    )
    .c_locale()
}

/// `Bus 001 Device 004: ID 8087:0026 Intel Corp. AX201 Bluetooth` → `(0x8087, 0x0026) => "Intel Corp. AX201 Bluetooth"`.
fn parse_lsusb(text: &str) -> BTreeMap<(u16, u16), String> {
    text.lines()
        .filter_map(|line| {
            let (_, after_id) = line.split_once(" ID ")?;
            let (vid_pid, name) = after_id.split_once(' ')?;
            let (vid, pid) = vid_pid.split_once(':')?;
            let vid = u16::from_str_radix(vid, 16).ok()?;
            let pid = u16::from_str_radix(pid, 16).ok()?;
            let name = name.trim();
            (!name.is_empty()).then(|| ((vid, pid), name.to_owned()))
        })
        .collect()
}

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

    async fn enrich_system_capabilities(&self, capabilities: &mut Capabilities, ctx: &OpContext) {
        if capabilities.has(Tool::Df) {
            if let Ok(out) = self.runner.run(&kernels::df_spec("/"), ctx).await
                && out.succeeded()
            {
                capabilities.free_disk_bytes =
                    kernels::parse_df_available_bytes(&out.stdout_text());
            }
            if let Ok(out) = self.runner.run(&kernels::df_spec("/boot"), ctx).await
                && out.succeeded()
            {
                capabilities.boot_free_bytes =
                    kernels::parse_df_available_bytes(&out.stdout_text());
            }
        }
        if capabilities.secure_boot == Some(true)
            && capabilities.has(Tool::Mokutil)
            && let Ok(out) = self.runner.run(&kernels::mokutil_spec(), ctx).await
        {
            capabilities.mok_enrolled =
                kernels::parse_mok_enrolled(&out.stdout_text(), out.meaning);
        }
    }

    /// Arch: arquivo exato de cada versão no cache local (`<nome>-<versão>-<arch>.pkg.tar.*`).
    fn pacman_cache_files(&self, specs: &[PackageSpec]) -> Result<Vec<PacmanCacheFile>> {
        let cached = self
            .fs
            .list_dir(std::path::Path::new(PACMAN_CACHE_DIR))
            .unwrap_or_default();
        let mut files = Vec::new();
        let mut missing = Vec::new();
        for spec in specs {
            let Some(version) = &spec.version else {
                continue;
            };
            let prefix = format!("{}-{version}-", spec.name);
            let found = cached.iter().find(|file| {
                file.strip_prefix(&prefix).is_some_and(|rest| {
                    !rest.contains('-')
                        && (rest.ends_with(".pkg.tar.zst") || rest.ends_with(".pkg.tar.xz"))
                })
            });
            match found {
                Some(file) => files.push(PacmanCacheFile::from_str(&format!(
                    "{PACMAN_CACHE_DIR}{file}"
                ))?),
                None => missing.push(format!("{} {version}", spec.name)),
            }
        }
        if !missing.is_empty() {
            return Err(CoreError::Unsupported(format!(
                "não estão mais no cache do pacman ({PACMAN_CACHE_DIR}): {}",
                missing.join(", ")
            )));
        }
        Ok(files)
    }

    async fn run_text(&self, spec: &CommandSpec, ctx: &OpContext) -> Result<String> {
        let output = self.runner.run(spec, ctx).await?;
        if output.succeeded() {
            Ok(output.stdout_text().into_owned())
        } else {
            Err(ExecError::failed(spec, &output).into())
        }
    }

    /// `modinfo` (em paralelo) só para os módulos carregados que de fato servem a dispositivos
    /// (drivers compilados built-in no kernel, como `pcieportdrv`, não estão em `/proc/modules`).
    async fn enrich_with_modinfo(
        &self,
        inventory: &mut Inventory,
        ctx: &OpContext,
        warnings: &mut Vec<ScanWarning>,
    ) {
        let loaded_names: BTreeSet<&str> = inventory
            .kernel_modules
            .iter()
            .map(|m| m.name.as_str())
            .collect();
        let wanted: BTreeSet<String> = inventory
            .devices
            .iter()
            .filter_map(|d| d.driver.as_ref()?.module.clone())
            .filter(|m| loaded_names.contains(m.as_str()) && modules::is_module_name(m))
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

    /// `dkms status`: marca módulos DKMS e detecta quaisquer módulos que não estejam
    /// compilados/instalados para o kernel atualmente em execução (incluindo módulos presentes
    /// apenas em kernels antigos após um upgrade de kernel).
    async fn apply_dkms(
        &self,
        kernel: Option<&str>,
        ctx: &OpContext,
        warnings: &mut Vec<ScanWarning>,
    ) -> (BTreeSet<String>, Vec<String>) {
        let text = match self.run_text(&dkms::spec(), ctx).await {
            Ok(text) => text,
            Err(err) => {
                warnings.push(warning("dkms", err.to_string()));
                return (BTreeSet::new(), Vec::new());
            }
        };
        let entries = dkms::parse(&text);
        let Some(current_kernel) = kernel else {
            let names = entries.into_iter().map(|e| e.module).collect();
            return (names, Vec::new());
        };
        let mut installed_now = BTreeSet::new();
        for entry in &entries {
            if entry.kernel.as_deref() == Some(current_kernel)
                && (entry.state == "installed" || entry.state.starts_with("installed"))
            {
                installed_now.insert(entry.module.clone());
            }
        }
        let mut reported = BTreeSet::new();
        let mut broken = Vec::new();
        for entry in &entries {
            if installed_now.contains(&entry.module) || !reported.insert(entry.module.clone()) {
                continue;
            }
            broken.push(format!("{}/{}", entry.module, entry.version));
            let reason = match &entry.kernel {
                Some(old_k) if old_k != current_kernel => format!(
                    "o módulo DKMS {}/{} está compilado apenas para o kernel {old_k} e falta no kernel em uso ({current_kernel})",
                    entry.module, entry.version
                ),
                _ => format!(
                    "o módulo DKMS {}/{} não está instalado para o kernel em uso (estado: {})",
                    entry.module, entry.version, entry.state
                ),
            };
            warnings.push(warning("dkms", reason));
        }
        let names = entries.into_iter().map(|e| e.module).collect();
        (names, broken)
    }

    async fn read_applications(
        &self,
        capabilities: &Capabilities,
        inventory: &mut Inventory,
        ctx: &OpContext,
        warnings: &mut Vec<ScanWarning>,
    ) {
        if capabilities.has(Tool::Snap) {
            match self.run_text(&snap::list_spec(), ctx).await {
                Ok(text) => {
                    inventory
                        .applications
                        .extend(
                            snap::parse_table(&text)
                                .into_iter()
                                .map(|row| InstalledApp {
                                    id: format!("snap:{}", row.name),
                                    name: row.name,
                                    version: Some(row.version),
                                    revision: Some(row.revision),
                                }),
                        )
                }
                Err(err) => warnings.push(warning("snap", err.to_string())),
            }
        }
        if capabilities.has(Tool::Flatpak) {
            for (installation, scope) in [
                (FlatpakInstallation::System, "system"),
                (FlatpakInstallation::User, "user"),
            ] {
                match self.run_text(&flatpak::list_spec(installation), ctx).await {
                    Ok(text) => {
                        inventory
                            .applications
                            .extend(flatpak::parse_rows(&text).into_iter().map(|row| {
                                InstalledApp {
                                    id: format!("flatpak:{scope}:{}", row.flatpak_ref),
                                    name: row
                                        .flatpak_ref
                                        .split('/')
                                        .nth(1)
                                        .unwrap_or(&row.flatpak_ref)
                                        .to_owned(),
                                    version: row.version,
                                    revision: row.commit,
                                }
                            }))
                    }
                    Err(err) => warnings.push(warning("flatpak", err.to_string())),
                }
            }
        }
    }

    async fn read_firmware(
        &self,
        inventory: &mut Inventory,
        capabilities: &mut Capabilities,
        ctx: &OpContext,
        warnings: &mut Vec<ScanWarning>,
    ) {
        // Detecta versão do fwupdmgr (1.x vs 2.x) para escolher sintaxe compatível em compile().
        if let Some(crate::model::ToolStatus::Available { version, .. }) =
            capabilities.tools.get_mut(&Tool::Fwupdmgr)
            && version.is_none()
            && let Ok(out) = self.runner.run(&fwupd::version_spec(), ctx).await
            && out.succeeded()
        {
            *version = fwupd::parse_version(&out.stdout_text());
        }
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
        let mod_norm = module.replace('-', "_");
        let dkms = dkms_modules.iter().any(|d| {
            let d_norm = d.replace('-', "_");
            mod_norm == d_norm
                || mod_norm
                    .strip_prefix(d_norm.as_str())
                    .is_some_and(|r| r.starts_with('_'))
                || d_norm
                    .strip_prefix(mod_norm.as_str())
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

    async fn probe(&self, ctx: &OpContext) -> Result<ProbeOutcome> {
        let mut capabilities = self.capabilities();
        let (system, warnings) = system::read_system(&*self.fs, &capabilities);
        capabilities.secure_boot = system::detect_secure_boot(&*self.fs);
        capabilities.power = system::detect_power(&*self.fs);
        capabilities.reboot_required =
            system::detect_reboot_required(&*self.fs, system.kernel.as_deref());
        self.enrich_system_capabilities(&mut capabilities, ctx)
            .await;
        Ok(ProbeOutcome {
            system,
            capabilities,
            warnings,
        })
    }

    async fn scan(&self, options: &ScanOptions, ctx: &OpContext) -> Result<ScanOutcome> {
        let mut capabilities = self.capabilities();
        let (system, mut warnings) = system::read_system(&*self.fs, &capabilities);
        capabilities.secure_boot = system::detect_secure_boot(&*self.fs);
        capabilities.power = system::detect_power(&*self.fs);
        capabilities.reboot_required =
            system::detect_reboot_required(&*self.fs, system.kernel.as_deref());
        self.enrich_system_capabilities(&mut capabilities, ctx)
            .await;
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
            let mut usb = sysfs::usb_devices(&*self.fs);
            let needs_names = usb
                .iter()
                .any(|d| d.product.as_ref().is_some_and(|p| p.name.is_none()));
            if needs_names && options.resolve_names && capabilities.has(Tool::Lsusb) {
                match self.run_text(&lsusb_spec(), ctx).await {
                    Ok(text) => {
                        let names = parse_lsusb(&text);
                        for device in &mut usb {
                            if let (Some(vendor), Some(product)) =
                                (&device.vendor, device.product.as_mut())
                                && product.name.is_none()
                                && let Some(name) = names.get(&(vendor.id, product.id))
                            {
                                device.name.clone_from(name);
                                product.name = Some(name.clone());
                            }
                        }
                    }
                    Err(err) => warnings.push(warning("lsusb", err.to_string())),
                }
            }
            inventory.devices.extend(usb);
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
                let (names, broken) = self
                    .apply_dkms(system.kernel.as_deref(), ctx, &mut warnings)
                    .await;
                dkms_modules = names;
                inventory.broken_dkms_modules = broken;
            }
        }
        link_driver_info(&mut inventory, &dkms_modules);
        if capabilities.secure_boot == Some(true) {
            let unsigned: Vec<&str> = inventory
                .devices
                .iter()
                .filter_map(|d| d.driver.as_ref())
                .filter(|d| {
                    matches!(d.origin, DriverOrigin::KernelOutOfTree { .. }) && d.signer.is_none()
                })
                .map(|d| d.name.as_str())
                .collect();
            if !unsigned.is_empty() {
                warnings.push(warning(
                    "Secure Boot",
                    format!(
                        "Secure Boot ativo com módulo(s) fora da árvore sem assinatura ({}); \
                         atualizações de DKMS/drivers proprietários exigem chave MOK registrada",
                        unsigned.join(", ")
                    ),
                ));
            }
        }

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
                Ok(text) => {
                    let (drivers, others) = packages::parse_all(manager, &text, Some(&system.arch))
                        .into_iter()
                        .partition(|p| p.category.is_some());
                    inventory.driver_packages = drivers;
                    inventory.system_packages = others;
                }
                Err(err) => warnings.push(warning("pacotes", err.to_string())),
            }
        }

        if capabilities.has(Tool::Snap) || capabilities.has(Tool::Flatpak) {
            ctx.emit(ProgressEvent::ScanPhase {
                name: "aplicativos (snap/Flatpak)".into(),
            });
            self.read_applications(&capabilities, &mut inventory, ctx, &mut warnings)
                .await;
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
        let runner = || Arc::clone(&self.runner);
        vec![
            Arc::new(packages::DistroPackagesSource { runner: runner() }),
            Arc::new(fwupd::FwupdSource { runner: runner() }),
            Arc::new(ubuntu_drivers::UbuntuDriversSource { runner: runner() }),
            Arc::new(packages::SystemPackagesSource { runner: runner() }),
            Arc::new(snap::SnapSource { runner: runner() }),
            Arc::new(flatpak::FlatpakSource { runner: runner() }),
            Arc::new(brew::BrewSource { runner: runner() }),
        ]
    }

    /// Snapshot das versões atuais de **todos** os pacotes de driver/firmware/kernel (não só
    /// dos alvos: dependências também mudam), dos pacotes, snaps e Flatpaks do sistema que
    /// são alvo e, se houver firmware na lista, do fwupd. No Arch (`pacman -Syu`), registra
    /// todos os pacotes instalados porque a atualização é sempre do sistema inteiro.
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
        let mut seen_packages: BTreeSet<PackageName> = BTreeSet::new();
        let mut packages: Vec<PackageName> = Vec::new();
        for p in &report.inventory.driver_packages {
            if let Ok(name) = PackageName::from_str(&p.name)
                && seen_packages.insert(name.clone())
            {
                packages.push(name);
            }
        }
        let mut has_package_target = false;
        let (mut snaps, mut flatpaks) = (Vec::new(), Vec::new());
        for target in targets {
            match target {
                UpdateTarget::Package { name } => {
                    has_package_target = true;
                    if let Ok(name) = PackageName::from_str(name)
                        && seen_packages.insert(name.clone())
                    {
                        packages.push(name);
                    }
                }
                UpdateTarget::App { id } => {
                    if let Some(name) = id.strip_prefix("snap:") {
                        snaps.push(SnapName::from_str(name)?);
                    } else if let Some(r) = id.strip_prefix("flatpak:system:") {
                        flatpaks.push(FlatpakRef::from_str(r)?);
                    }
                }
                UpdateTarget::Device(_) | UpdateTarget::Firmware { .. } => {}
            }
        }
        if manager == Some(PackageManagerKind::Pacman) && has_package_target {
            for pkg in &report.inventory.system_packages {
                if let Ok(name) = PackageName::from_str(&pkg.name)
                    && seen_packages.insert(name.clone())
                {
                    packages.push(name);
                }
            }
        }
        let firmware = targets
            .iter()
            .any(|t| matches!(t, UpdateTarget::Firmware { .. }));
        Ok(vec![
            PrivilegedAction::Linux(LinuxAction::SnapshotState {
                slot: slot.clone(),
                manager,
                packages,
                firmware,
                snaps,
                flatpaks,
            }),
            PrivilegedAction::Common(CommonAction::CommitBackup { slot: slot.clone() }),
        ])
    }

    /// Volta só o que mudou desde o backup. Pacotes: uma transação por gerenciador (no Arch,
    /// pelos arquivos do cache local); firmware, snaps e Flatpaks: uma ação por item.
    fn plan_rollback(
        &self,
        report: &ScanReport,
        manifest: &Verified<BackupManifest>,
    ) -> Result<Vec<PrivilegedAction>> {
        // Em distros RPM (Fedora/openSUSE), múltiplos `kernel-core` podem estar instalados
        // ao mesmo tempo: consideramos o pacote já na versão desejada se QUALQUER instância
        // instalada bater com a versão registrada no backup.
        let has_version = |name: &str, wanted: Option<&str>| {
            let mut installed = report
                .inventory
                .driver_packages
                .iter()
                .chain(&report.inventory.system_packages)
                .filter(|p| p.name == name)
                .peekable();
            match wanted {
                Some(w) => installed.any(|p| p.version == w),
                None => installed.peek().is_none(),
            }
        };
        let current_app = |id: &str| {
            report
                .inventory
                .applications
                .iter()
                .find(|a| a.id == id)
                .and_then(|a| a.revision.as_deref())
        };
        let mut packages: BTreeMap<PackageManagerKind, Vec<PackageSpec>> = BTreeMap::new();
        let mut actions = Vec::new();
        for entry in &manifest.get().entries {
            match &entry.content {
                BackupContent::PackageVersions {
                    manager,
                    packages: backed,
                } => {
                    for spec in backed {
                        let wanted = spec.version.as_ref().map(|v| v.as_str());
                        if !has_version(spec.name.as_str(), wanted) {
                            packages.entry(*manager).or_default().push(spec.clone());
                        }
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
                            legacy_fwupd: fwupd::is_legacy_v1(report),
                        }));
                    }
                }
                BackupContent::SnapRevision { snap, revision, .. } => {
                    if current_app(&format!("snap:{snap}")) != Some(revision.as_str()) {
                        actions.push(PrivilegedAction::Linux(LinuxAction::SnapRevert {
                            snap: snap.clone(),
                            revision: revision.clone(),
                        }));
                    }
                }
                BackupContent::FlatpakCommit {
                    flatpak_ref,
                    commit,
                    ..
                } => {
                    if current_app(&format!("flatpak:system:{flatpak_ref}"))
                        != Some(commit.as_str())
                    {
                        actions.push(PrivilegedAction::Linux(LinuxAction::FlatpakRollback {
                            flatpak_ref: flatpak_ref.clone(),
                            commit: commit.clone(),
                        }));
                    }
                }
                BackupContent::ExportedDriver { .. }
                | BackupContent::KernelModules { .. }
                | BackupContent::ChocoPackage { .. } => {}
            }
        }
        let mut package_actions = Vec::new();
        for (manager, specs) in packages {
            package_actions.push(match manager {
                PackageManagerKind::Pacman => {
                    PrivilegedAction::Linux(LinuxAction::RestoreFromPacmanCache {
                        files: self.pacman_cache_files(&specs)?,
                    })
                }
                manager => PrivilegedAction::Linux(LinuxAction::RestorePackages {
                    manager,
                    packages: specs,
                }),
            });
        }
        package_actions.extend(actions);
        Ok(package_actions)
    }

    fn compile(&self, action: &PrivilegedAction) -> Result<Vec<Step>> {
        match action {
            PrivilegedAction::Linux(linux) => compile::compile(linux),
            PrivilegedAction::Common(common) => Ok(compile_common(common)),
            PrivilegedAction::Windows(_) => Err(wrong_platform(Platform::Linux, action)),
        }
    }

    /// `/var/lib/drivercalango`, `backups/` e `/var/log/drivercalango` legíveis pelo usuário
    /// (`0755`, root escreve / usuário lê — permite `calango history` e a aba Histórico sem root);
    /// `runs/` permanece restrito ao root (`0700`).
    fn bootstrap(&self) -> Result<Vec<Step>> {
        Ok(vec![
            create_dir_step(&self.paths.root, false)?,
            create_dir_step(&self.paths.backups, false)?,
            create_dir_step(&self.paths.runs, true)?,
            create_dir_step(&self.paths.audit, false)?,
        ])
    }

    fn after_action(
        &self,
        action: &PrivilegedAction,
        outputs: &[StepOutput],
        draft: &mut BackupDraft,
    ) -> Result<ActionNote> {
        let PrivilegedAction::Linux(linux_action) = action else {
            return Ok(ActionNote::default());
        };
        let LinuxAction::SnapshotState {
            manager,
            packages,
            snaps,
            flatpaks,
            ..
        } = linux_action
        else {
            // Sinaliza reinício pendente quando ações de kernel/firmware/GPU/DKMS concluem
            // ou quando o sistema operacional criou `/run/reboot-required`.
            let needs_reboot = match linux_action {
                LinuxAction::FwupdUpdate { .. }
                | LinuxAction::FwupdDowngrade { .. }
                | LinuxAction::UbuntuDriversInstall { .. }
                | LinuxAction::DkmsAutoinstall { .. } => true,
                LinuxAction::UpgradePackages {
                    manager,
                    packages: pkgs,
                }
                | LinuxAction::InstallPackages {
                    manager,
                    packages: pkgs,
                }
                | LinuxAction::RestorePackages {
                    manager,
                    packages: pkgs,
                } => pkgs.iter().any(|p| {
                    matches!(
                        packages::classify(*manager, p.name.as_str()),
                        Some(
                            crate::model::PackageCategory::Kernel
                                | crate::model::PackageCategory::Microcode
                                | crate::model::PackageCategory::GpuDriver
                                | crate::model::PackageCategory::KernelModule
                        )
                    )
                }),
                _ => false,
            } || system::detect_reboot_required(
                &*self.fs,
                system::read_kernel(&*self.fs).as_deref(),
            ) == Some(true);
            return Ok(ActionNote {
                reboot_required: needs_reboot,
                warning: None,
            });
        };
        if let (Some(manager), Some(output)) = (manager, StepOutput::find(outputs, "pkg.snapshot"))
        {
            let host_arch = system::read_arch(&*self.fs);
            for spec in packages::parse_snapshot(*manager, &output.stdout_text(), Some(&host_arch))
            {
                if !packages.contains(&spec.name) {
                    continue;
                }
                draft.entries.push(BackupEntry {
                    target: UpdateTarget::Package {
                        name: spec.name.to_string(),
                    },
                    content: BackupContent::PackageVersions {
                        manager: *manager,
                        packages: vec![spec],
                    },
                    files: Vec::new(),
                });
            }
        }
        if let Some(output) = StepOutput::find(outputs, fwupd::DEVICES_KEY)
            && output.succeeded()
        {
            for device in fwupd::parse_devices(&output.stdout_text())? {
                if !device.flags.iter().any(|f| f == "updatable") {
                    continue;
                }
                let (Ok(device_id), Some(Ok(version))) = (
                    FwupdDeviceId::from_str(&device.id),
                    device.version.as_deref().map(FirmwareVersion::from_str),
                ) else {
                    continue;
                };
                draft.entries.push(BackupEntry {
                    target: UpdateTarget::Firmware {
                        device_id: device.id.clone(),
                    },
                    content: BackupContent::FirmwareVersion { device_id, version },
                    files: Vec::new(),
                });
            }
        }
        if let Some(output) = StepOutput::find(outputs, snap::LIST_KEY) {
            for row in snap::parse_table(&output.stdout_text()) {
                let (Ok(snap), Ok(revision)) = (
                    SnapName::from_str(&row.name),
                    SnapRevision::from_str(&row.revision),
                ) else {
                    continue;
                };
                if snaps.contains(&snap) {
                    draft.entries.push(BackupEntry {
                        target: UpdateTarget::App {
                            id: format!("snap:{snap}"),
                        },
                        content: BackupContent::SnapRevision {
                            snap,
                            revision,
                            version: Some(row.version),
                        },
                        files: Vec::new(),
                    });
                }
            }
        }
        if let Some(output) = StepOutput::find(outputs, flatpak::LIST_KEY) {
            for row in flatpak::parse_rows(&output.stdout_text()) {
                let (Ok(flatpak_ref), Some(Ok(commit))) = (
                    FlatpakRef::from_str(&row.flatpak_ref),
                    row.commit.as_deref().map(FlatpakCommit::from_str),
                ) else {
                    continue;
                };
                if flatpaks.contains(&flatpak_ref) {
                    let remote = row
                        .remote
                        .as_deref()
                        .and_then(|r| FlatpakRemote::from_str(r).ok());
                    draft.entries.push(BackupEntry {
                        target: UpdateTarget::App {
                            id: format!("flatpak:system:{flatpak_ref}"),
                        },
                        content: BackupContent::FlatpakCommit {
                            flatpak_ref,
                            commit,
                            remote,
                        },
                        files: Vec::new(),
                    });
                }
            }
        }
        Ok(ActionNote::default())
    }

    fn compile_user(&self, action: &UserAction) -> Result<Vec<Step>> {
        match action {
            UserAction::FlatpakUserUpdate {
                flatpak_ref,
                commit,
            } => Ok(vec![Step::run(flatpak::update_spec(
                FlatpakInstallation::User,
                flatpak_ref,
                commit.as_ref(),
                format!("Atualizar o Flatpak do usuário {flatpak_ref}"),
            ))]),
            UserAction::BrewUpgrade { name, kind } => {
                Ok(vec![Step::run(brew::upgrade_spec(name, *kind))])
            }
            other => Err(CoreError::Unsupported(other.describe())),
        }
    }

    /// Commits/versões atuais dos aplicativos do usuário (Flatpak `--user`, Homebrew) antes de atualizar.
    async fn user_snapshot(&self, plan: &UserPlan, ctx: &OpContext) -> Result<serde_json::Value> {
        let mut out = serde_json::Map::new();
        let wanted_flatpaks: Vec<&str> = plan
            .actions
            .iter()
            .filter_map(|a| match &a.action {
                UserAction::FlatpakUserUpdate { flatpak_ref, .. } => Some(flatpak_ref.as_str()),
                _ => None,
            })
            .collect();
        if !wanted_flatpaks.is_empty() {
            let text = self
                .run_text(&flatpak::list_spec(FlatpakInstallation::User), ctx)
                .await?;
            let rows: Vec<serde_json::Value> = flatpak::parse_rows(&text)
                .into_iter()
                .filter(|r| wanted_flatpaks.contains(&r.flatpak_ref.as_str()))
                .map(|r| {
                    serde_json::json!({ "ref": r.flatpak_ref, "version": r.version, "commit": r.commit })
                })
                .collect();
            out.insert("flatpak_user".into(), serde_json::Value::Array(rows));
        }
        let wanted_brew: Vec<&str> = plan
            .actions
            .iter()
            .filter_map(|a| match &a.action {
                UserAction::BrewUpgrade { name, .. } => Some(name.as_str()),
                _ => None,
            })
            .collect();
        if !wanted_brew.is_empty() {
            let text = self.run_text(&brew::outdated_spec(), ctx).await?;
            let rows: Vec<serde_json::Value> = brew::parse_outdated(&text)?
                .into_iter()
                .filter(|r| wanted_brew.contains(&r.name.as_str()))
                .map(|r| serde_json::json!({ "name": r.name, "kind": r.kind, "version": r.installed }))
                .collect();
            out.insert("brew".into(), serde_json::Value::Array(rows));
        }
        Ok(if out.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::Value::Object(out)
        })
    }

    async fn simulate(
        &self,
        action: &PrivilegedAction,
        ctx: &OpContext,
    ) -> Result<Option<Simulation>> {
        packages::simulate(&*self.runner, action, ctx).await
    }

    async fn list_old_kernels(
        &self,
        report: &ScanReport,
        ctx: &OpContext,
    ) -> Result<Vec<InstalledKernel>> {
        let manager = report
            .system
            .distro
            .as_ref()
            .and_then(|d| d.package_manager);
        kernels::list_installed_kernels(
            &*self.runner,
            &report.capabilities,
            manager,
            report.system.kernel.as_deref(),
            ctx,
        )
        .await
    }

    async fn check_orphans(&self, report: &ScanReport, ctx: &OpContext) -> Result<OrphanReport> {
        let manager = report
            .system
            .distro
            .as_ref()
            .and_then(|d| d.package_manager);
        kernels::check_orphans(&*self.runner, &report.capabilities, manager, ctx).await
    }

    async fn list_os_holds(&self, report: &ScanReport, ctx: &OpContext) -> Result<Vec<String>> {
        let manager = report
            .system
            .distro
            .as_ref()
            .and_then(|d| d.package_manager);
        kernels::list_os_holds(&*self.runner, &report.capabilities, manager, ctx).await
    }
}

#[cfg(test)]
pub(crate) mod tests;
