//! Aplicativos portáteis de usuário via Scoop (`%USERPROFILE%\scoop\shims\scoop.cmd`).
//!
//! Roda **sempre sem elevação** (assim como `winget` e `brew`): o Scoop instala e atualiza
//! aplicativos na pasta pessoal do usuário conferindo o hash SHA-256 do manifesto do bucket.

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use crate::error::Result;
use crate::exec::{CommandRunner, CommandSpec, Effect, ExecError, Tool};
use crate::model::{
    RebootRequirement, RiskLevel, ScanReport, SourceKind, SourceLocator, UpdateCandidate,
    UpdateKind, UpdateTarget,
};
use crate::plan::UserAction;
use crate::platform::{
    Availability, PlannedInstall, SourceOutcome, TrustModel, UpdateSource, warning,
};
use crate::progress::OpContext;
use crate::validate::PackageName;

pub(super) const STATUS_KEY: &str = "scoop.status";

pub(super) fn status_spec() -> CommandSpec {
    CommandSpec::read_only(
        STATUS_KEY,
        Tool::Scoop,
        "Listar aplicativos desatualizados (scoop status)",
    )
    .args(["status", "--local"])
    .timeout(Duration::from_secs(120))
}

pub(super) fn update_spec(name: &PackageName) -> CommandSpec {
    CommandSpec {
        effect: Effect::Mutating,
        cancellable: false,
        timeout: CommandSpec::INSTALL_TIMEOUT,
        ..CommandSpec::read_only(
            "scoop.update",
            Tool::Scoop,
            format!("Atualizar {name} (Scoop)"),
        )
    }
    .args(["update", name.as_str()])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ScoopOutdated {
    pub name: String,
    pub installed: String,
    pub latest: String,
    pub held: bool,
}

/// Tabela de `scoop status`:
/// ```text
/// Name   Installed Version Latest Version Missing Dependencies Info
/// ----   ----------------- -------------- -------------------- ----
/// git    2.45.0            2.46.0
/// python 3.12.1            3.12.4                              Held package
/// ```
pub(super) fn parse_status(text: &str) -> Vec<ScoopOutdated> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        let trimmed = lines[index].trim();
        let is_sep = trimmed.len() >= 10
            && trimmed.chars().all(|c| c == '-' || c.is_ascii_whitespace())
            && trimmed.contains("---");
        if !is_sep {
            index += 1;
            continue;
        }
        // Usa os blocos de `----` como início exato de cada coluna.
        let mut starts = Vec::new();
        let mut in_dash = false;
        for (i, ch) in lines[index].chars().enumerate() {
            if ch == '-' && !in_dash {
                starts.push(i);
                in_dash = true;
            } else if ch != '-' {
                in_dash = false;
            }
        }
        index += 1;
        if starts.len() < 3 {
            continue;
        }
        while index < lines.len() {
            let row = lines[index];
            if row.trim().is_empty() {
                break;
            }
            let chars: Vec<char> = row.chars().collect();
            let col = |i: usize| -> String {
                let from = starts[i].min(chars.len());
                let to = starts
                    .get(i + 1)
                    .copied()
                    .unwrap_or(chars.len())
                    .min(chars.len());
                chars[from..to].iter().collect::<String>().trim().to_owned()
            };
            let name = col(0);
            let installed = col(1);
            let latest = col(2);
            let info = if starts.len() >= 5 {
                col(4)
            } else {
                String::new()
            };
            let valid_token = |v: &str| !v.is_empty() && !v.contains(' ');
            if valid_token(&name)
                && valid_token(&installed)
                && valid_token(&latest)
                && installed != latest
            {
                let held = info.to_ascii_lowercase().contains("held");
                out.push(ScoopOutdated {
                    name,
                    installed,
                    latest,
                    held,
                });
            }
            index += 1;
        }
    }
    out
}

pub(super) async fn outdated(
    runner: &dyn CommandRunner,
    ctx: &OpContext,
) -> Result<Vec<ScoopOutdated>> {
    let spec = status_spec();
    let output = runner.run(&spec, ctx).await?;
    if output.succeeded() {
        Ok(parse_status(&output.stdout_text()))
    } else {
        Err(ExecError::failed(&spec, &output).into())
    }
}

#[derive(Debug)]
pub(super) struct ScoopSource {
    pub runner: Arc<dyn CommandRunner>,
}

#[async_trait]
impl UpdateSource for ScoopSource {
    fn kind(&self) -> SourceKind {
        SourceKind::Scoop
    }

    fn trust(&self) -> TrustModel {
        TrustModel::DelegatedToTool {
            verifier: "Scoop (SHA-256 conferido contra o manifesto do bucket)",
        }
    }

    fn availability(&self, report: &ScanReport) -> Availability {
        if report.capabilities.has(Tool::Scoop) {
            Availability::Ready
        } else {
            Availability::Unavailable {
                reason: "Scoop não está instalado".into(),
            }
        }
    }

    async fn find_updates(&self, _report: &ScanReport, ctx: &OpContext) -> Result<SourceOutcome> {
        let rows = outdated(&*self.runner, ctx).await?;
        let mut candidates = Vec::new();
        let mut held = Vec::new();
        for row in rows {
            if row.held {
                held.push(row.name);
                continue;
            }
            if PackageName::from_str(&row.name).is_err() {
                continue;
            }
            candidates.push(UpdateCandidate {
                id: format!("scoop:{}", row.name),
                kind: UpdateKind::Application,
                target: UpdateTarget::App {
                    id: format!("scoop:{}", row.name),
                },
                title: format!("{} (Scoop)", row.name),
                current_version: Some(row.installed),
                available_version: Some(row.latest.clone()),
                release_date: None,
                download_size: None,
                reboot: RebootRequirement::No,
                risk: RiskLevel::Low,
                urgency: None,
                description: None,
                locator: SourceLocator::Scoop {
                    name: row.name,
                    version: row.latest,
                },
            });
        }
        let mut warnings = Vec::new();
        if !held.is_empty() {
            warnings.push(warning(
                "Scoop",
                format!("pacote(s) travado(s) (`scoop hold`): {}", held.join(", ")),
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
            if let SourceLocator::Scoop { name, .. } = &candidate.locator {
                planned.push(PlannedInstall::user(
                    UserAction::ScoopUpdate {
                        name: PackageName::from_str(name)?,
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

    #[test]
    fn parses_scoop_status_table_and_detects_held() {
        let text = "\
Updates are available for:

Name   Installed Version Latest Version Missing Dependencies Info
----   ----------------- -------------- -------------------- ----
git    2.45.0            2.46.0
ripgrep 14.0.0           14.1.1
python 3.12.1            3.12.4                              Held package
";
        let rows = parse_status(text);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].name, "git");
        assert_eq!(rows[0].latest, "2.46.0");
        assert!(!rows[0].held);
        assert_eq!(rows[2].name, "python");
        assert!(rows[2].held);

        let spec = update_spec(&PackageName::from_str("git").unwrap());
        assert_eq!(spec.privilege, crate::exec::Privilege::User);
    }
}
