//! Flatpak: instalações do sistema (atualizadas pelo worker, como root) e do usuário
//! (atualizadas sem elevação). O Flatpak verifica a assinatura GPG dos repositórios.
//!
//! Com `FLATPAK_FANCY_OUTPUT=0` (e stdout que não é terminal) as tabelas saem separadas por
//! TAB e sem cabeçalho; `:f` nas colunas de commit desliga a abreviação.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use crate::error::Result;
use crate::exec::{CommandRunner, CommandSpec, ExecError, Tool};
use crate::model::{
    FlatpakInstallation, RebootRequirement, RiskLevel, ScanReport, SourceKind, SourceLocator,
    UpdateCandidate, UpdateKind, UpdateTarget,
};
use crate::plan::{LinuxAction, PrivilegedAction, UserAction};
use crate::platform::{Availability, PlannedInstall, SourceOutcome, TrustModel, UpdateSource};
use crate::progress::OpContext;
use crate::validate::{FlatpakCommit, FlatpakRef, FlatpakRemote};

pub(super) const LIST_KEY: &str = "flatpak.list";
pub(super) const UPDATES_KEY: &str = "flatpak.remote-ls-updates";

const fn flag(installation: FlatpakInstallation) -> &'static str {
    match installation {
        FlatpakInstallation::System => "--system",
        FlatpakInstallation::User => "--user",
    }
}

pub(super) fn list_spec(installation: FlatpakInstallation) -> CommandSpec {
    CommandSpec::read_only(
        LIST_KEY,
        Tool::Flatpak,
        "Listar Flatpaks instalados (flatpak list)",
    )
    .args([
        "list",
        flag(installation),
        "--columns=ref,version,active:f,origin",
    ])
    .env("FLATPAK_FANCY_OUTPUT", "0")
    .c_locale()
}

pub(super) fn updates_spec(installation: FlatpakInstallation) -> CommandSpec {
    CommandSpec::read_only(
        UPDATES_KEY,
        Tool::Flatpak,
        "Listar atualizações de Flatpaks (flatpak remote-ls --updates)",
    )
    .args([
        "remote-ls",
        "--updates",
        flag(installation),
        "--columns=ref,version,commit:f",
    ])
    .env("FLATPAK_FANCY_OUTPUT", "0")
    .c_locale()
    .timeout(Duration::from_secs(180))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FlatpakRow {
    pub flatpak_ref: String,
    pub version: Option<String>,
    pub commit: Option<String>,
    pub remote: Option<String>,
}

/// Linhas `ref\tversão\tcommit[\torigem]`; ignora um eventual cabeçalho e refs inválidas.
pub(super) fn parse_rows(text: &str) -> Vec<FlatpakRow> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split('\t').map(str::trim);
            let flatpak_ref = fields.next()?.to_owned();
            FlatpakRef::from_str(&flatpak_ref).ok()?;
            let version = fields.next().filter(|v| !v.is_empty()).map(str::to_owned);
            let commit = fields
                .next()
                .filter(|c| FlatpakCommit::from_str(c).is_ok())
                .map(str::to_owned);
            let remote = fields
                .next()
                .filter(|r| FlatpakRemote::from_str(r).is_ok())
                .map(str::to_owned);
            Some(FlatpakRow {
                flatpak_ref,
                version,
                commit,
                remote,
            })
        })
        .collect()
}

/// `app/org.mozilla.firefox/x86_64/stable` → `org.mozilla.firefox`.
fn app_id(flatpak_ref: &str) -> &str {
    flatpak_ref.split('/').nth(1).unwrap_or(flatpak_ref)
}

#[derive(Debug)]
pub(super) struct FlatpakSource {
    pub runner: Arc<dyn CommandRunner>,
}

impl FlatpakSource {
    async fn rows(&self, spec: &CommandSpec, ctx: &OpContext) -> Result<Vec<FlatpakRow>> {
        let output = self.runner.run(spec, ctx).await?;
        if !output.succeeded() {
            return Err(ExecError::failed(spec, &output).into());
        }
        Ok(parse_rows(&output.stdout_text()))
    }
}

#[async_trait]
impl UpdateSource for FlatpakSource {
    fn kind(&self) -> SourceKind {
        SourceKind::Flatpak
    }

    fn trust(&self) -> TrustModel {
        TrustModel::DelegatedToTool {
            verifier: "Flatpak (assinatura GPG do repositório)",
        }
    }

    fn availability(&self, report: &ScanReport) -> Availability {
        if report.capabilities.has(Tool::Flatpak) {
            Availability::Ready
        } else {
            Availability::Unavailable {
                reason: "flatpak não está instalado".into(),
            }
        }
    }

    async fn find_updates(&self, _report: &ScanReport, ctx: &OpContext) -> Result<SourceOutcome> {
        let mut candidates = Vec::new();
        let mut warnings = Vec::new();
        for installation in [FlatpakInstallation::System, FlatpakInstallation::User] {
            let installed: BTreeMap<String, FlatpakRow> =
                match self.rows(&list_spec(installation), ctx).await {
                    Ok(rows) => rows
                        .into_iter()
                        .map(|r| (r.flatpak_ref.clone(), r))
                        .collect(),
                    Err(err) => {
                        warnings.push(crate::platform::warning("flatpak", err.to_string()));
                        continue;
                    }
                };
            if installed.is_empty() {
                continue;
            }
            let updates = match self.rows(&updates_spec(installation), ctx).await {
                Ok(rows) => rows,
                Err(err) => {
                    warnings.push(crate::platform::warning("flatpak", err.to_string()));
                    continue;
                }
            };
            let scope = match installation {
                FlatpakInstallation::System => "system",
                FlatpakInstallation::User => "user",
            };
            for row in updates {
                let current = installed.get(&row.flatpak_ref);
                let id = format!("flatpak:{scope}:{}", row.flatpak_ref);
                candidates.push(UpdateCandidate {
                    id: id.clone(),
                    kind: UpdateKind::Application,
                    target: UpdateTarget::App { id },
                    title: format!(
                        "{} (Flatpak{})",
                        app_id(&row.flatpak_ref),
                        if installation == FlatpakInstallation::User {
                            ", usuário"
                        } else {
                            ""
                        }
                    ),
                    current_version: current.and_then(|c| c.version.clone()),
                    available_version: row.version.clone(),
                    release_date: None,
                    download_size: None,
                    reboot: RebootRequirement::No,
                    risk: RiskLevel::Low,
                    urgency: None,
                    description: None,
                    locator: SourceLocator::Flatpak {
                        installation,
                        flatpak_ref: row.flatpak_ref,
                        commit: row.commit,
                    },
                });
            }
        }
        Ok(SourceOutcome {
            candidates,
            warnings,
        })
    }

    fn plan_install(&self, candidates: &[UpdateCandidate]) -> Result<Vec<PlannedInstall>> {
        let mut planned = Vec::new();
        for (index, candidate) in candidates.iter().enumerate() {
            let SourceLocator::Flatpak {
                installation,
                flatpak_ref,
                commit,
            } = &candidate.locator
            else {
                continue;
            };
            let flatpak_ref = FlatpakRef::from_str(flatpak_ref)?;
            let commit = commit.as_deref().map(FlatpakCommit::from_str).transpose()?;
            planned.push(match installation {
                FlatpakInstallation::System => PlannedInstall::elevated(
                    PrivilegedAction::Linux(LinuxAction::FlatpakUpdate {
                        flatpak_ref,
                        commit,
                    }),
                    vec![index],
                ),
                FlatpakInstallation::User => PlannedInstall::user(
                    UserAction::FlatpakUserUpdate {
                        flatpak_ref,
                        commit,
                    },
                    vec![index],
                ),
            });
        }
        Ok(planned)
    }
}

/// Comando de atualização (sistema: no worker; usuário: sem elevação).
pub(super) fn update_spec(
    installation: FlatpakInstallation,
    flatpak_ref: &FlatpakRef,
    commit: Option<&FlatpakCommit>,
    purpose: String,
) -> CommandSpec {
    let base = match installation {
        FlatpakInstallation::System => {
            CommandSpec::privileged("flatpak.update", Tool::Flatpak, purpose)
        }
        FlatpakInstallation::User => CommandSpec {
            effect: crate::exec::Effect::Mutating,
            cancellable: false,
            timeout: CommandSpec::INSTALL_TIMEOUT,
            ..CommandSpec::read_only("flatpak.update-user", Tool::Flatpak, purpose)
        },
    };
    let mut spec = base
        .args(["update", flag(installation), "--noninteractive", "-y"])
        .env("FLATPAK_FANCY_OUTPUT", "0")
        .c_locale();
    if let Some(commit) = commit {
        spec = spec.arg(format!("--commit={commit}"));
    }
    spec.arg(flatpak_ref.as_str())
}

/// Instala um Flatpak do sistema (restauração de Kit de Formatação).
pub(super) fn install_spec(
    installation: FlatpakInstallation,
    flatpak_ref: &FlatpakRef,
    remote: Option<&FlatpakRemote>,
    purpose: String,
) -> CommandSpec {
    let mut spec = CommandSpec::privileged("flatpak.install", Tool::Flatpak, purpose)
        .args([
            "install",
            flag(installation),
            "--noninteractive",
            "-y",
            "--or-update",
        ])
        .env("FLATPAK_FANCY_OUTPUT", "0")
        .c_locale();
    if let Some(remote) = remote {
        spec = spec.arg(remote.as_str());
    }
    spec.arg(flatpak_ref.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tab_separated_rows() {
        let commit = "a".repeat(64);
        let text = format!(
            "Ref\tVersion\tActive commit\n\
app/org.mozilla.firefox/x86_64/stable\t125.0.2\t{commit}\n\
runtime/org.gnome.Platform/x86_64/46\t\t{commit}\n\
lixo sem tab\n"
        );
        let rows = parse_rows(&text);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].version.as_deref(), Some("125.0.2"));
        assert_eq!(rows[1].version, None);
        assert_eq!(rows[1].commit.as_deref(), Some(commit.as_str()));
        assert_eq!(app_id(&rows[0].flatpak_ref), "org.mozilla.firefox");
    }

    #[test]
    fn user_updates_never_need_elevation() {
        let r = FlatpakRef::from_str("app/org.x/x86_64/stable").unwrap();
        let user = update_spec(FlatpakInstallation::User, &r, None, "t".into());
        assert_eq!(user.privilege, crate::exec::Privilege::User);
        assert!(user.args.contains(&"--user".to_owned()));
        let system = update_spec(FlatpakInstallation::System, &r, None, "t".into());
        assert_eq!(system.privilege, crate::exec::Privilege::Elevated);
    }
}
