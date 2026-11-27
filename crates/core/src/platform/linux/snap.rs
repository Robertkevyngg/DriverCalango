//! Snaps: `snap list` (instalados), `snap refresh --list` (atualizações pendentes, sem root),
//! `snap refresh`/`snap revert` no worker. O snapd verifica as asserções assinadas da loja.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use crate::error::Result;
use crate::exec::{CommandRunner, CommandSpec, ExecError, Tool};
use crate::model::{
    RebootRequirement, RiskLevel, ScanReport, SourceKind, SourceLocator, UpdateCandidate,
    UpdateKind, UpdateTarget,
};
use crate::plan::{LinuxAction, PrivilegedAction};
use crate::platform::{Availability, PlannedInstall, SourceOutcome, TrustModel, UpdateSource};
use crate::progress::OpContext;
use crate::validate::SnapName;

pub(super) const LIST_KEY: &str = "snap.list";
pub(super) const REFRESH_LIST_KEY: &str = "snap.refresh-list";

pub(super) fn list_spec() -> CommandSpec {
    CommandSpec::read_only(LIST_KEY, Tool::Snap, "Listar snaps instalados (snap list)")
        .arg("list")
        .c_locale()
}

pub(super) fn refresh_list_spec() -> CommandSpec {
    CommandSpec::read_only(
        REFRESH_LIST_KEY,
        Tool::Snap,
        "Listar atualizações de snaps (snap refresh --list)",
    )
    .args(["refresh", "--list"])
    .c_locale()
    .timeout(Duration::from_secs(120))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SnapRow {
    pub name: String,
    pub version: String,
    pub revision: String,
    pub publisher: Option<String>,
}

/// Tabelas `Name  Version  Rev  …  Publisher  Notes` (`snap list` e `snap refresh --list`).
/// Nenhum campo tem espaço, então as colunas saem do cabeçalho.
pub(super) fn parse_table(text: &str) -> Vec<SnapRow> {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let Some(header) = lines.next() else {
        return Vec::new();
    };
    let titles: Vec<&str> = header.split_whitespace().collect();
    let column = |name: &str| titles.iter().position(|t| *t == name);
    let (Some(name_at), Some(version_at), Some(rev_at)) =
        (column("Name"), column("Version"), column("Rev"))
    else {
        return Vec::new();
    };
    let publisher_at = column("Publisher");
    lines
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < titles.len().saturating_sub(1) {
                return None;
            }
            Some(SnapRow {
                name: (*fields.get(name_at)?).to_owned(),
                version: (*fields.get(version_at)?).to_owned(),
                revision: (*fields.get(rev_at)?).to_owned(),
                publisher: publisher_at
                    .and_then(|i| fields.get(i))
                    .map(|p| p.trim_end_matches(['✓', '*', '✪']).to_owned())
                    .filter(|p| !p.is_empty() && p != "-"),
            })
        })
        .collect()
}

#[derive(Debug)]
pub(super) struct SnapSource {
    pub runner: Arc<dyn CommandRunner>,
}

async fn run_table(
    runner: &dyn CommandRunner,
    spec: &CommandSpec,
    ctx: &OpContext,
) -> Result<Vec<SnapRow>> {
    let output = runner.run(spec, ctx).await?;
    if !output.succeeded() {
        return Err(ExecError::failed(spec, &output).into());
    }
    Ok(parse_table(&output.stdout_text()))
}

#[async_trait]
impl UpdateSource for SnapSource {
    fn kind(&self) -> SourceKind {
        SourceKind::Snap
    }

    fn trust(&self) -> TrustModel {
        TrustModel::DelegatedToTool {
            verifier: "snapd (asserções assinadas da Snap Store)",
        }
    }

    fn availability(&self, report: &ScanReport) -> Availability {
        if report.capabilities.has(Tool::Snap) {
            Availability::Ready
        } else {
            Availability::Unavailable {
                reason: "snap não está instalado".into(),
            }
        }
    }

    async fn find_updates(&self, _report: &ScanReport, ctx: &OpContext) -> Result<SourceOutcome> {
        let installed: BTreeMap<String, SnapRow> = run_table(&*self.runner, &list_spec(), ctx)
            .await?
            .into_iter()
            .map(|row| (row.name.clone(), row))
            .collect();
        let pending = run_table(&*self.runner, &refresh_list_spec(), ctx).await?;
        let candidates = pending
            .into_iter()
            .filter(|row| SnapName::from_str(&row.name).is_ok())
            .map(|row| {
                let current = installed.get(&row.name);
                UpdateCandidate {
                    id: format!("snap:{}", row.name),
                    kind: UpdateKind::Application,
                    target: UpdateTarget::App {
                        id: format!("snap:{}", row.name),
                    },
                    title: format!("{} (snap)", row.name),
                    current_version: current.map(|c| c.version.clone()),
                    available_version: Some(row.version.clone()),
                    release_date: None,
                    download_size: None,
                    reboot: RebootRequirement::No,
                    risk: RiskLevel::Low,
                    urgency: None,
                    description: row.publisher.clone().map(|p| format!("publicado por {p}")),
                    locator: SourceLocator::Snap {
                        name: row.name,
                        revision: row.revision,
                    },
                }
            })
            .collect();
        Ok(SourceOutcome {
            candidates,
            warnings: Vec::new(),
        })
    }

    /// Uma transação com todos os snaps escolhidos.
    fn plan_install(&self, candidates: &[UpdateCandidate]) -> Result<Vec<PlannedInstall>> {
        let mut snaps = Vec::new();
        let mut indices = Vec::new();
        for (index, candidate) in candidates.iter().enumerate() {
            if let SourceLocator::Snap { name, .. } = &candidate.locator {
                snaps.push(SnapName::from_str(name)?);
                indices.push(index);
            }
        }
        if snaps.is_empty() {
            return Ok(Vec::new());
        }
        Ok(vec![PlannedInstall::elevated(
            PrivilegedAction::Linux(LinuxAction::SnapRefresh { snaps }),
            indices,
        )])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_snap_list_and_refresh_list() {
        let list = "Name      Version          Rev    Tracking         Publisher   Notes\n\
core22    20240408         1380   latest/stable    canonical✓  base\n\
firefox   124.0.2-1        4136   latest/stable/…  mozilla✓    -\n\
snapd     2.62             21465  latest/stable    canonical✓  snapd\n";
        let rows = parse_table(list);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1].name, "firefox");
        assert_eq!(rows[1].revision, "4136");
        assert_eq!(rows[1].publisher.as_deref(), Some("mozilla"));

        let refresh = "Name     Version    Rev   Size   Publisher   Notes\n\
firefox  125.0.2-1  4173  284MB  mozilla✓    -\n";
        let pending = parse_table(refresh);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].version, "125.0.2-1");
        assert!(parse_table("All snaps up to date.\n").is_empty());
    }
}
