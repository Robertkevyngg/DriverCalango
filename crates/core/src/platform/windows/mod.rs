//! Backend Windows: PowerShell 5.1 + CIM, `pnputil`, Windows Update Agent.
//!
//! Nenhuma API Win32/COM é chamada do Rust: tudo passa por scripts PowerShell embutidos
//! que devolvem JSON. Compila em qualquer SO — os testes rodam no Linux com saídas
//! capturadas (fixtures) do PowerShell.

mod compile;
mod inventory;
mod powershell;
mod windows_update;

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use crate::backup::{BackupContent, BackupManifest};
use crate::error::Result;
use crate::exec::{CommandRunner, Tool, ToolLocator};
use crate::integrity::Verified;
use crate::model::{Capabilities, Platform, ScanReport, UpdateTarget};
use crate::paths::SystemPaths;
use crate::plan::{CommonAction, PrivilegedAction, Step, WindowsAction};
use crate::platform::{
    BackendEnv, PlatformBackend, ProbeOutcome, ScanOptions, ScanOutcome, UpdateSource,
    compile_common, tool_statuses, wrong_platform,
};
use crate::progress::{OpContext, ProgressEvent};
use crate::validate::{BackupSlotName, OemInf, RestorePointLabel};

const TOOLS: [Tool; 3] = [Tool::WindowsPowerShell, Tool::PnpUtil, Tool::Icacls];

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
}

impl WindowsBackend {
    pub fn new(env: BackendEnv) -> Self {
        Self {
            runner: env.runner,
            locator: env.locator,
            paths: env.system_paths,
            wu: env.windows_update,
        }
    }

    fn capabilities(&self) -> Capabilities {
        tool_statuses(&*self.locator, &TOOLS)
    }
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
        vec![Arc::new(windows_update::WindowsUpdateSource {
            runner: Arc::clone(&self.runner),
            options: self.wu,
        })]
    }

    /// Ponto de restauração + export dos pacotes **de terceiros** dos dispositivos-alvo.
    /// Drivers inbox não são exportados: o próprio Windows os restaura.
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
        let mut actions = vec![
            PrivilegedAction::Windows(WindowsAction::PrepareSecureStore),
            PrivilegedAction::Windows(WindowsAction::CreateRestorePoint { label }),
        ];
        let mut exported: Vec<OemInf> = Vec::new();
        for target in targets {
            let UpdateTarget::Device(id) = target else {
                continue;
            };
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
            }));
        }
        actions.push(PrivilegedAction::Common(CommonAction::CommitBackup {
            slot: slot.clone(),
        }));
        Ok(actions)
    }

    /// Para cada driver exportado: devolve o pacote antigo e remove o que está instalado agora.
    fn plan_rollback(
        &self,
        report: &ScanReport,
        manifest: &Verified<BackupManifest>,
    ) -> Result<Vec<PrivilegedAction>> {
        let manifest = manifest.get();
        Ok(manifest
            .entries
            .iter()
            .filter_map(|entry| {
                let BackupContent::ExportedDriver { published_name, .. } = &entry.content else {
                    return None;
                };
                let current = match &entry.target {
                    UpdateTarget::Device(id) => report
                        .inventory
                        .device(id)
                        .and_then(|d| d.driver.as_ref()?.inf_name.as_deref())
                        .and_then(|inf| OemInf::from_str(inf).ok()),
                    _ => None,
                };
                let remove =
                    current.filter(|c| !c.as_str().eq_ignore_ascii_case(published_name.as_str()));
                Some(PrivilegedAction::Windows(WindowsAction::RestoreDriver {
                    backup: manifest.id.clone(),
                    published_name: published_name.clone(),
                    remove,
                }))
            })
            .collect())
    }

    fn compile(&self, action: &PrivilegedAction) -> Result<Vec<Step>> {
        match action {
            PrivilegedAction::Windows(windows) => compile::compile(windows, &self.paths, self.wu),
            PrivilegedAction::Common(common) => Ok(compile_common(common)),
            PrivilegedAction::Linux(_) => Err(wrong_platform(Platform::Windows, action)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{SCHEMA_VERSION, SourceKind};
    use crate::testing::{FakeResponse, FakeRunner, FixedToolLocator};

    const INVENTORY: &str = include_str!("../../../tests/fixtures/windows/inventory_ptbr.json");
    const SEARCH: &str = include_str!("../../../tests/fixtures/windows/wu_search.json");

    fn backend(runner: FakeRunner) -> WindowsBackend {
        WindowsBackend::new(BackendEnv {
            runner: Arc::new(runner),
            locator: Arc::new(FixedToolLocator::all()),
            system_paths: SystemPaths::windows(r"C:\ProgramData"),
            windows_update: WindowsUpdateOptions::default(),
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
                    driver: Box::new(driver),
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
}
