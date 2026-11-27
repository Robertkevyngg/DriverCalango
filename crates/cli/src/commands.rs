//! Implementação dos subcomandos.

use std::fmt;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use serde_json::json;

use calango_core::audit::{AuditSink, JsonlAuditSink};
use calango_core::engine::{Engine, EngineConfig, PlanPreview, Selection};
use calango_core::exec::{
    AuditingRunner, CommandRunner, DryRunRunner, ProcessRunner, SystemToolLocator, ToolLocator,
};
use calango_core::model::{DriverOrigin, ScanReport, UpdateTarget};
use calango_core::paths::{SystemPaths, UserPaths};
use calango_core::platform::windows::WindowsUpdateOptions;
use calango_core::platform::{BackendEnv, ScanOptions, native_backend};
use calango_core::progress::OpContext;

use crate::args::{BackupArgs, ScanArgs, SourceArgs, UpdateArgs, UpdatesArgs};
use crate::render;

/// Erro de uso (vira exit code 2, como os erros do clap).
#[derive(Debug)]
pub struct UsageError(pub String);

impl fmt::Display for UsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UsageError {}

pub struct Session {
    pub json: bool,
    pub ctx: OpContext,
    pub user_paths: Option<UserPaths>,
}

impl Session {
    /// Runner real → auditoria → dry-run. Na Etapa 2 o `DryRunRunner` fica sempre por fora:
    /// nenhum comando com efeito colateral consegue rodar, nem por engano.
    fn engine(
        &self,
        sources: Option<&SourceArgs>,
        allow_without_restore_point: bool,
    ) -> Result<Engine> {
        let locator: Arc<dyn ToolLocator> = Arc::new(SystemToolLocator::new());
        let mut runner: Arc<dyn CommandRunner> = Arc::new(ProcessRunner::new(Arc::clone(&locator)));
        let audit: Option<Arc<dyn AuditSink>> = self
            .user_paths
            .as_ref()
            .map(|p| Arc::new(JsonlAuditSink::new(&p.audit)) as Arc<dyn AuditSink>);
        if let Some(sink) = &audit {
            runner = Arc::new(AuditingRunner::new(runner, Arc::clone(sink)));
        }
        let runner: Arc<dyn CommandRunner> = Arc::new(DryRunRunner::new(runner));
        let backend = native_backend(BackendEnv {
            runner,
            locator,
            system_paths: SystemPaths::native(),
            windows_update: WindowsUpdateOptions {
                query_microsoft_directly: sources.is_some_and(|s| s.windows_update_direct),
            },
        })?;
        let engine = Engine::new(
            backend,
            EngineConfig {
                allow_without_restore_point,
                ..EngineConfig::default()
            },
        );
        Ok(match audit {
            Some(sink) => engine.with_audit(sink),
            None => engine,
        })
    }

    fn print_json(value: &impl serde::Serialize) -> Result<()> {
        println!("{}", serde_json::to_string_pretty(value)?);
        Ok(())
    }

    /// Guarda o último scan na pasta de dados (útil para diagnóstico e para a GUI).
    fn save_report(&self, report: &ScanReport) {
        let Some(paths) = &self.user_paths else {
            return;
        };
        let result = std::fs::create_dir_all(&paths.data).and_then(|()| {
            std::fs::write(
                paths.data.join("last-scan.json"),
                serde_json::to_vec_pretty(report).unwrap_or_default(),
            )
        });
        if let Err(err) = result {
            tracing::warn!(error = %err, "não foi possível salvar o relatório do scan");
        }
    }

    pub async fn scan(&self, args: &ScanArgs) -> Result<()> {
        let engine = self.engine(None, false)?;
        let options = ScanOptions {
            include_usb: !args.no_usb,
            include_firmware: !args.no_firmware,
            include_kernel_modules: !args.no_modules,
            include_virtual: args.all_devices,
            ..ScanOptions::default()
        };
        let report = engine
            .scan(&options, &self.ctx)
            .await
            .context("falha no scan")?;
        self.save_report(&report);
        if self.json {
            Self::print_json(&report)
        } else {
            render::scan(&report);
            Ok(())
        }
    }

    pub async fn updates(&self, args: &UpdatesArgs) -> Result<()> {
        let engine = self.engine(Some(&args.sources), false)?;
        let report = engine
            .scan(&ScanOptions::default(), &self.ctx)
            .await
            .context("falha no scan")?;
        self.save_report(&report);
        let only: Vec<_> = args.sources.sources.iter().map(|&s| s.into()).collect();
        let search = engine.find_updates(&report, &only, &self.ctx).await;
        if self.json {
            Self::print_json(&search)
        } else {
            render::updates(&search);
            Ok(())
        }
    }

    pub async fn update(&self, args: &UpdateArgs) -> Result<()> {
        require_dry_run(args.dry_run, "update")?;
        let engine = self.engine(Some(&args.sources), args.allow_without_restore_point)?;
        let report = engine
            .scan(&ScanOptions::default(), &self.ctx)
            .await
            .context("falha no scan")?;
        let only: Vec<_> = args.sources.sources.iter().map(|&s| s.into()).collect();
        let search = engine.find_updates(&report, &only, &self.ctx).await;
        for source in search.sources.iter().filter(|s| s.error.is_some()) {
            tracing::warn!(
                "fonte {} falhou: {}",
                render::source_name(source.kind),
                source.error.as_deref().unwrap_or_default()
            );
        }

        let selection = if args.all {
            Selection::AllSafe
        } else if !args.candidate.is_empty() {
            Selection::Candidates(args.candidate.clone())
        } else {
            Selection::Targets(args.target.clone())
        };
        let mut outcome = Engine::select(&search.candidates, &selection);
        if args.all {
            // `--all` também aceita `--candidate`/`--target` para somar itens de risco alto.
            let extra = Engine::select(
                &search.candidates,
                &Selection::Candidates(args.candidate.clone()),
            );
            outcome.selected.extend(extra.selected);
            outcome.unknown.extend(extra.unknown);
            outcome
                .excluded_high_risk
                .retain(|c| !outcome.selected.iter().any(|s| s.id == c.id));
        }
        if !outcome.unknown.is_empty() {
            return Err(UsageError(format!(
                "não encontrado entre as atualizações disponíveis: {} (veja `calango updates`)",
                outcome.unknown.join(", ")
            ))
            .into());
        }
        if outcome.selected.is_empty() {
            if self.json {
                return Self::print_json(
                    &json!({ "preview": null, "excluded_high_risk": outcome.excluded_high_risk }),
                );
            }
            println!("Nada a atualizar.");
            if !outcome.excluded_high_risk.is_empty() {
                println!("Há atualizações de risco alto fora de --all; veja `calango updates`.");
            }
            return Ok(());
        }

        let plan = engine.plan_update(&report, &outcome.selected)?;
        let preview = engine.preview(&plan, &self.ctx).await?;
        self.show_preview(&preview, Some(&outcome))
    }

    pub async fn backup(&self, args: &BackupArgs) -> Result<()> {
        require_dry_run(args.dry_run, "backup")?;
        let engine = self.engine(None, false)?;
        let report = engine
            .scan(&ScanOptions::default(), &self.ctx)
            .await
            .context("falha no scan")?;
        let targets = if args.all {
            all_backup_targets(&report)
        } else {
            resolve_targets(&report, &args.target)?
        };
        if targets.is_empty() {
            println!(
                "Nada para fazer backup (nenhum driver de terceiro ou pacote de driver encontrado)."
            );
            return Ok(());
        }
        let plan = engine.plan_backup(&report, &targets)?;
        let preview = engine.preview(&plan, &self.ctx).await?;
        self.show_preview(&preview, None)
    }

    fn show_preview(
        &self,
        preview: &PlanPreview,
        selection: Option<&calango_core::engine::SelectionOutcome>,
    ) -> Result<()> {
        if self.json {
            return Self::print_json(&json!({
                "preview": preview,
                "excluded_high_risk": selection.map(|s| &s.excluded_high_risk),
            }));
        }
        render::preview(preview, selection);
        println!("A aplicação real chega na Etapa 3 (worker elevado); nada foi alterado.");
        Ok(())
    }

    pub async fn doctor(&self) -> Result<()> {
        let engine = self.engine(None, false)?;
        let probe = engine.probe(&self.ctx).await?;
        let system_paths = SystemPaths::native();
        if self.json {
            return Self::print_json(&json!({
                "system": probe.system,
                "capabilities": probe.capabilities,
                "warnings": probe.warnings,
                "user_paths": self.user_paths.as_ref().map(|p| json!({
                    "data": p.data, "config": p.config, "cache": p.cache, "logs": p.logs, "audit": p.audit,
                })),
                "system_paths": { "backups": system_paths.backups, "audit": system_paths.audit },
            }));
        }
        render::doctor(&probe.system, &probe.capabilities, &probe.warnings);
        println!();
        if let Some(paths) = &self.user_paths {
            println!("Logs:       {}", paths.logs.display());
            println!("Auditoria:  {}", paths.audit.display());
            println!("Dados:      {}", paths.data.display());
        }
        println!(
            "Backups:    {} (só administrador/root escreve)",
            system_paths.backups
        );
        Ok(())
    }
}

fn require_dry_run(dry_run: bool, command: &str) -> Result<()> {
    if dry_run {
        Ok(())
    } else {
        Err(UsageError(format!(
            "nesta versão `calango {command}` só simula: use --dry-run (a aplicação real chega na Etapa 3)"
        ))
        .into())
    }
}

/// Windows: dispositivos com driver de terceiro. Linux: pacotes de driver + firmware atualizável.
fn all_backup_targets(report: &ScanReport) -> Vec<UpdateTarget> {
    let devices = report
        .inventory
        .devices
        .iter()
        .filter(|d| {
            matches!(
                d.driver.as_ref().map(|x| &x.origin),
                Some(DriverOrigin::WindowsOem)
            )
        })
        .map(|d| UpdateTarget::Device(d.id.clone()));
    let packages = report
        .inventory
        .driver_packages
        .iter()
        .map(|p| UpdateTarget::Package {
            name: p.name.clone(),
        });
    let firmware = report
        .inventory
        .firmware
        .iter()
        .filter(|f| f.flags.iter().any(|flag| flag == "updatable"))
        .map(|f| UpdateTarget::Firmware {
            device_id: f.id.clone(),
        });
    devices.chain(packages).chain(firmware).collect()
}

fn resolve_targets(report: &ScanReport, wanted: &[String]) -> Result<Vec<UpdateTarget>> {
    let mut targets = Vec::new();
    let mut unknown = Vec::new();
    for item in wanted {
        let inventory = &report.inventory;
        if let Some(device) = inventory
            .devices
            .iter()
            .find(|d| d.id.0.eq_ignore_ascii_case(item))
        {
            targets.push(UpdateTarget::Device(device.id.clone()));
        } else if inventory.firmware.iter().any(|f| &f.id == item) {
            targets.push(UpdateTarget::Firmware {
                device_id: item.clone(),
            });
        } else if inventory.driver_packages.iter().any(|p| &p.name == item) {
            targets.push(UpdateTarget::Package { name: item.clone() });
        } else {
            unknown.push(item.as_str());
        }
    }
    if unknown.is_empty() {
        Ok(targets)
    } else {
        Err(UsageError(format!(
            "não encontrado no scan: {} (veja `calango scan`)",
            unknown.join(", ")
        ))
        .into())
    }
}
