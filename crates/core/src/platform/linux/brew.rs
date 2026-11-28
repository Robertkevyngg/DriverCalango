//! Homebrew no Linux (`brew outdated --json=v2`): fórmulas e casks, **sempre sem root**
//! (o próprio Homebrew recusa rodar como root e confere o SHA-256 de cada garrafa/download).

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;

use crate::error::{CoreError, Result};
use crate::exec::{CommandRunner, CommandSpec, Effect, ExecError, Tool};
use crate::model::{
    BrewKind, RebootRequirement, RiskLevel, ScanReport, SourceKind, SourceLocator, UpdateCandidate,
    UpdateKind, UpdateTarget,
};
use crate::plan::UserAction;
use crate::platform::{
    Availability, PlannedInstall, SourceOutcome, TrustModel, UpdateSource, warning,
};
use crate::progress::OpContext;
use crate::validate::BrewName;

pub(super) const OUTDATED_KEY: &str = "brew.outdated";

pub(super) fn outdated_spec() -> CommandSpec {
    CommandSpec::read_only(
        OUTDATED_KEY,
        Tool::Brew,
        "Listar fórmulas e casks desatualizados (brew outdated --json=v2)",
    )
    .args(["outdated", "--json=v2"])
    .env("HOMEBREW_NO_AUTO_UPDATE", "1")
    .c_locale()
    .timeout(Duration::from_secs(180))
}

pub(super) fn upgrade_spec(name: &BrewName, kind: BrewKind) -> CommandSpec {
    let mut spec = CommandSpec {
        effect: Effect::Mutating,
        cancellable: false,
        timeout: CommandSpec::INSTALL_TIMEOUT,
        ..CommandSpec::read_only(
            "brew.upgrade",
            Tool::Brew,
            format!("Atualizar {name} (Homebrew)"),
        )
    }
    .arg("upgrade")
    .env("HOMEBREW_NO_AUTO_UPDATE", "1")
    .c_locale();
    if kind == BrewKind::Cask {
        spec = spec.arg("--cask");
    }
    spec.arg(name.as_str())
}

#[derive(Debug, Default, Deserialize)]
struct OutdatedJson {
    #[serde(default)]
    formulae: Vec<FormulaJson>,
    #[serde(default)]
    casks: Vec<CaskJson>,
}

#[derive(Debug, Default, Deserialize)]
struct FormulaJson {
    name: String,
    #[serde(default)]
    installed_versions: Vec<String>,
    current_version: Option<String>,
    #[serde(default)]
    pinned: bool,
}

#[derive(Debug, Default, Deserialize)]
struct CaskJson {
    name: String,
    #[serde(default)]
    installed_versions: Vec<String>,
    current_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BrewOutdated {
    pub name: String,
    pub kind: BrewKind,
    pub installed: Option<String>,
    pub available: String,
    pub pinned: bool,
}

pub(super) fn parse_outdated(text: &str) -> Result<Vec<BrewOutdated>> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let parsed: OutdatedJson = serde_json::from_str(trimmed).map_err(|source| CoreError::Json {
        context: "saída do brew outdated".into(),
        source,
    })?;
    let mut out = Vec::new();
    for f in parsed.formulae {
        let Some(available) = f.current_version.filter(|v| !v.is_empty()) else {
            continue;
        };
        out.push(BrewOutdated {
            name: f.name,
            kind: BrewKind::Formula,
            installed: f.installed_versions.last().cloned(),
            available,
            pinned: f.pinned,
        });
    }
    for c in parsed.casks {
        let Some(available) = c.current_version.filter(|v| !v.is_empty()) else {
            continue;
        };
        out.push(BrewOutdated {
            name: c.name,
            kind: BrewKind::Cask,
            installed: c.installed_versions.last().cloned(),
            available,
            pinned: false,
        });
    }
    Ok(out)
}

#[derive(Debug)]
pub(super) struct BrewSource {
    pub runner: Arc<dyn CommandRunner>,
}

#[async_trait]
impl UpdateSource for BrewSource {
    fn kind(&self) -> SourceKind {
        SourceKind::Brew
    }

    fn trust(&self) -> TrustModel {
        TrustModel::DelegatedToTool {
            verifier: "Homebrew (SHA-256 verificado contra as fórmulas oficiais)",
        }
    }

    fn availability(&self, report: &ScanReport) -> Availability {
        if report.capabilities.has(Tool::Brew) {
            Availability::Ready
        } else {
            Availability::Unavailable {
                reason: "Homebrew não está instalado".into(),
            }
        }
    }

    async fn find_updates(&self, _report: &ScanReport, ctx: &OpContext) -> Result<SourceOutcome> {
        let spec = outdated_spec();
        let output = self.runner.run(&spec, ctx).await?;
        if !output.succeeded() {
            return Err(ExecError::failed(&spec, &output).into());
        }
        let rows = parse_outdated(&output.stdout_text())?;
        let mut candidates = Vec::new();
        let mut pinned = Vec::new();
        for row in rows {
            if row.pinned {
                pinned.push(format!(
                    "{} ({} -> {})",
                    row.name,
                    row.installed.as_deref().unwrap_or("?"),
                    row.available
                ));
                continue;
            }
            if BrewName::from_str(&row.name).is_err() {
                continue;
            }
            let (kind_label, prefix) = match row.kind {
                BrewKind::Formula => ("Homebrew", "brew"),
                BrewKind::Cask => ("Homebrew cask", "brew-cask"),
            };
            let id = format!("{prefix}:{}", row.name);
            candidates.push(UpdateCandidate {
                id: id.clone(),
                kind: UpdateKind::Application,
                target: UpdateTarget::App { id },
                title: format!("{} ({kind_label})", row.name),
                current_version: row.installed,
                available_version: Some(row.available.clone()),
                release_date: None,
                download_size: None,
                reboot: RebootRequirement::No,
                risk: RiskLevel::Low,
                urgency: None,
                description: None,
                locator: SourceLocator::Brew {
                    name: row.name,
                    kind: row.kind,
                    version: row.available,
                },
            });
        }
        let mut warnings = Vec::new();
        if !pinned.is_empty() {
            warnings.push(warning(
                "Homebrew",
                format!(
                    "fórmula(s) fixada(s) com atualização ignoradas: {}",
                    pinned.join(", ")
                ),
            ));
        }
        Ok(SourceOutcome {
            candidates,
            warnings,
        })
    }

    fn plan_install(&self, candidates: &[UpdateCandidate]) -> Result<Vec<PlannedInstall>> {
        let mut planned = Vec::new();
        for (index, candidate) in candidates.iter().enumerate() {
            if let SourceLocator::Brew { name, kind, .. } = &candidate.locator {
                planned.push(PlannedInstall::user(
                    UserAction::BrewUpgrade {
                        name: BrewName::from_str(name)?,
                        kind: *kind,
                    },
                    vec![index],
                ));
            }
        }
        Ok(planned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{FakeResponse, FakeRunner};

    #[test]
    fn parses_brew_outdated_json_formulae_and_casks() {
        let json = r#"{
            "formulae": [
                {"name": "ripgrep", "installed_versions": ["14.0.3"], "current_version": "14.1.1", "pinned": false},
                {"name": "node", "installed_versions": ["20.10.0"], "current_version": "22.0.0", "pinned": true}
            ],
            "casks": [
                {"name": "font-fira-code", "installed_versions": ["6.2"], "current_version": "6.3"}
            ]
        }"#;
        let rows = parse_outdated(json).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].name, "ripgrep");
        assert_eq!(rows[0].kind, BrewKind::Formula);
        assert!(rows[1].pinned);
        assert_eq!(rows[2].kind, BrewKind::Cask);
    }

    #[tokio::test]
    async fn brew_upgrades_run_without_elevation_and_warn_on_pinned() {
        let json = r#"{
            "formulae": [
                {"name": "ripgrep", "installed_versions": ["14.0.3"], "current_version": "14.1.1", "pinned": false},
                {"name": "node", "installed_versions": ["20.10.0"], "current_version": "22.0.0", "pinned": true}
            ],
            "casks": []
        }"#;
        let source = BrewSource {
            runner: Arc::new(FakeRunner::new().on(OUTDATED_KEY, FakeResponse::ok(json))),
        };
        let report = crate::platform::linux::tests::laptop_report(
            &crate::platform::linux::tests::laptop_backend(
                Arc::new(crate::platform::linux::tests::laptop_runner()),
                crate::testing::FixedToolLocator::all(),
            ),
        )
        .await;
        let outcome = source
            .find_updates(&report, &OpContext::detached())
            .await
            .unwrap();
        assert_eq!(outcome.candidates.len(), 1);
        assert_eq!(outcome.candidates[0].id, "brew:ripgrep");
        assert_eq!(outcome.warnings.len(), 1);
        let spec = upgrade_spec(&BrewName::from_str("ripgrep").unwrap(), BrewKind::Formula);
        assert_eq!(spec.privilege, crate::exec::Privilege::User);
        assert!(BrewName::from_str("oven-sh/bun/bun").is_ok());
    }
}
