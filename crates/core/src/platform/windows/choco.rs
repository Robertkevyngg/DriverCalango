//! Aplicativos via Chocolatey (`%ProgramData%\chocolatey\bin\choco.exe`).
//!
//! `choco outdated --limit-output` retorna linhas `nome|atual|disponível|fixado` sem
//! localização; a instalação roda no worker elevado com versão fixada (o Chocolatey confere
//! os checksums do instalador contra o pacote do repositório oficial).

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use crate::error::Result;
use crate::exec::{CommandRunner, CommandSpec, ExecError, ExitMeaning, Tool};
use crate::model::{
    RebootRequirement, RiskLevel, ScanReport, SourceKind, SourceLocator, UpdateCandidate,
    UpdateKind, UpdateTarget,
};
use crate::plan::{PackageSpec, PrivilegedAction, WindowsAction};
use crate::platform::{
    Availability, PlannedInstall, SourceOutcome, TrustModel, UpdateSource, warning,
};
use crate::progress::OpContext;
use crate::validate::{PackageName, PackageVersion};

pub(super) const OUTDATED_KEY: &str = "choco.outdated";
pub(super) const LIST_KEY: &str = "choco.list";

/// Com `useEnhancedExitCodes` ativo no Chocolatey, `choco outdated` retorna código `2`
/// justamente quando **há** pacotes desatualizados (não quando está tudo em dia!).
const OUTDATED_FOUND: i32 = 2;

pub(super) fn outdated_spec() -> CommandSpec {
    CommandSpec::read_only(
        OUTDATED_KEY,
        Tool::Choco,
        "Listar aplicativos desatualizados (choco outdated)",
    )
    .args(["outdated", "--limit-output", "--no-color"])
    .exit_code(OUTDATED_FOUND, ExitMeaning::Success)
    .timeout(Duration::from_secs(180))
}

pub(super) fn list_spec() -> CommandSpec {
    CommandSpec::read_only(
        LIST_KEY,
        Tool::Choco,
        "Registrar versões instaladas (choco list)",
    )
    .args(["list", "--limit-output", "--no-color"])
    .timeout(Duration::from_secs(120))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ChocoOutdated {
    pub name: String,
    pub current: String,
    pub available: String,
    pub pinned: bool,
}

/// Linhas `nome|versão_atual|versão_disponível|true|false` de `choco outdated --limit-output`.
pub(super) fn parse_outdated(text: &str) -> Vec<ChocoOutdated> {
    text.lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.trim().split('|').collect();
            let [name, current, available, pinned] = parts.as_slice() else {
                return None;
            };
            if name.is_empty() || available.is_empty() {
                return None;
            }
            Some(ChocoOutdated {
                name: (*name).to_owned(),
                current: (*current).to_owned(),
                available: (*available).to_owned(),
                pinned: pinned.eq_ignore_ascii_case("true"),
            })
        })
        .collect()
}

/// Linhas `nome|versão` de `choco list --limit-output`.
pub(super) fn parse_list(text: &str) -> Vec<(PackageName, PackageVersion)> {
    text.lines()
        .filter_map(|line| {
            let (name, version) = line.trim().split_once('|')?;
            Some((
                PackageName::from_str(name).ok()?,
                PackageVersion::from_str(version).ok()?,
            ))
        })
        .collect()
}

#[derive(Debug)]
pub(super) struct ChocoSource {
    pub runner: Arc<dyn CommandRunner>,
}

#[async_trait]
impl UpdateSource for ChocoSource {
    fn kind(&self) -> SourceKind {
        SourceKind::Chocolatey
    }

    fn trust(&self) -> TrustModel {
        TrustModel::DelegatedToTool {
            verifier: "Chocolatey (checksums conferidos contra o pacote do repositório)",
        }
    }

    fn availability(&self, report: &ScanReport) -> Availability {
        if report.capabilities.has(Tool::Choco) {
            Availability::Ready
        } else {
            Availability::Unavailable {
                reason: "Chocolatey não está instalado".into(),
            }
        }
    }

    async fn find_updates(&self, _report: &ScanReport, ctx: &OpContext) -> Result<SourceOutcome> {
        let spec = outdated_spec();
        let output = self.runner.run(&spec, ctx).await?;
        let rows = match output.meaning {
            ExitMeaning::NothingToDo => Vec::new(),
            _ if output.succeeded() => parse_outdated(&output.stdout_text()),
            _ => return Err(ExecError::failed(&spec, &output).into()),
        };
        let mut candidates = Vec::new();
        let mut pinned_names = Vec::new();
        for row in rows {
            if row.pinned {
                pinned_names.push(format!(
                    "{} ({} -> {})",
                    row.name, row.current, row.available
                ));
                continue;
            }
            if PackageName::from_str(&row.name).is_err()
                || PackageVersion::from_str(&row.available).is_err()
            {
                continue;
            }
            let id = format!("choco:{}", row.name);
            candidates.push(UpdateCandidate {
                id: id.clone(),
                kind: UpdateKind::Application,
                target: UpdateTarget::App { id },
                title: format!("{} (Chocolatey)", row.name),
                current_version: (!row.current.is_empty()).then_some(row.current),
                available_version: Some(row.available.clone()),
                release_date: None,
                download_size: None,
                reboot: RebootRequirement::No,
                risk: RiskLevel::Low,
                urgency: None,
                description: None,
                locator: SourceLocator::Chocolatey {
                    name: row.name,
                    version: row.available,
                },
            });
        }
        let mut warnings = Vec::new();
        if !pinned_names.is_empty() {
            warnings.push(warning(
                "Chocolatey",
                format!(
                    "pacote(s) fixado(s) com atualização ignorados: {}",
                    pinned_names.join(", ")
                ),
            ));
        }
        Ok(SourceOutcome {
            candidates,
            warnings,
        })
    }

    fn plan_install(&self, candidates: &[UpdateCandidate]) -> Result<Vec<PlannedInstall>> {
        let mut packages = Vec::new();
        let mut indices = Vec::new();
        for (index, candidate) in candidates.iter().enumerate() {
            if let SourceLocator::Chocolatey { name, version } = &candidate.locator {
                packages.push(PackageSpec {
                    name: PackageName::from_str(name)?,
                    version: Some(PackageVersion::from_str(version)?),
                });
                indices.push(index);
            }
        }
        if packages.is_empty() {
            return Ok(Vec::new());
        }
        Ok(vec![PlannedInstall::elevated(
            PrivilegedAction::Windows(WindowsAction::ChocoUpgrade { packages }),
            indices,
        )])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{FakeResponse, FakeRunner};

    #[test]
    fn parses_outdated_and_list_output() {
        let out = "git|2.44.0|2.45.1|false\n\
                   nodejs-lts|20.11.0|20.12.2|true\n\
                   7zip|23.01|24.05|false\n\
                   linha inválida\n";
        let rows = parse_outdated(out);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].name, "git");
        assert!(!rows[0].pinned);
        assert!(rows[1].pinned);

        let installed = parse_list("git|2.44.0\n7zip|23.01\n");
        assert_eq!(installed.len(), 2);
        assert_eq!(installed[0].0.as_str(), "git");
        assert_eq!(installed[0].1.as_str(), "2.44.0");
    }

    #[tokio::test]
    async fn source_reports_candidates_and_warns_about_pinned_apps() {
        let runner = FakeRunner::new().on(
            OUTDATED_KEY,
            FakeResponse::ok("git|2.44.0|2.45.1|false\nnodejs|20.0.0|22.0.0|true\n"),
        );
        let source = ChocoSource {
            runner: Arc::new(runner),
        };
        let report = crate::platform::windows::tests::empty_report();
        let outcome = source
            .find_updates(&report, &OpContext::detached())
            .await
            .unwrap();
        assert_eq!(outcome.candidates.len(), 1);
        assert_eq!(outcome.candidates[0].id, "choco:git");
        assert_eq!(outcome.warnings.len(), 1);
        assert!(outcome.warnings[0].message.contains("nodejs"));
    }

    #[tokio::test]
    async fn enhanced_exit_code_2_reports_outdated_packages() {
        let runner = FakeRunner::new().on(
            OUTDATED_KEY,
            FakeResponse::exit(2, "7zip|23.01|24.05|false\n"),
        );
        let source = ChocoSource {
            runner: Arc::new(runner),
        };
        let report = crate::platform::windows::tests::empty_report();
        let outcome = source
            .find_updates(&report, &OpContext::detached())
            .await
            .unwrap();
        assert_eq!(outcome.candidates.len(), 1);
        assert_eq!(outcome.candidates[0].id, "choco:7zip");
    }
}
