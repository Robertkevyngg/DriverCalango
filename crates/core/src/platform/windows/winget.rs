//! Aplicativos via winget (repositório `winget` da Microsoft), **sempre sem elevação**: o
//! `winget.exe` é um alias na pasta do usuário, e instaladores que precisam de administrador
//! pedem o UAC por conta própria. O winget confere o SHA-256 do instalador contra o manifesto.
//!
//! O winget não tem saída JSON para `upgrade`: a tabela é lida pelas posições das colunas no
//! cabeçalho (que é traduzido, por isso nenhum título é comparado).

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use crate::error::Result;
use crate::exec::{CommandRunner, CommandSpec, Effect, ExecError, ExitMeaning, Tool};
use crate::model::{
    RebootRequirement, RiskLevel, ScanReport, SourceKind, SourceLocator, UpdateCandidate,
    UpdateKind, UpdateTarget,
};
use crate::plan::UserAction;
use crate::platform::{Availability, PlannedInstall, SourceOutcome, TrustModel, UpdateSource};
use crate::progress::OpContext;
use crate::validate::{PackageVersion, WingetId};

pub(super) const UPGRADE_LIST_KEY: &str = "winget.upgrade-list";

/// `APPINSTALLER_CLI_ERROR_NO_APPLICATIONS_FOUND` / `…_UPDATE_NOT_APPLICABLE`.
pub(super) const NO_APPLICATIONS_FOUND: i32 = -1_978_335_212;
pub(super) const UPDATE_NOT_APPLICABLE: i32 = -1_978_335_189;
/// `APPINSTALLER_CLI_ERROR_INSTALL_REBOOT_REQUIRED_TO_FINISH`.
const REBOOT_REQUIRED_TO_FINISH: i32 = -1_978_334_967;

/// Opções comuns: só o repositório `winget` (o `msstore` exige aceitar termos da loja) e
/// nenhuma pergunta interativa (o stdin é fechado).
const COMMON: [&str; 4] = [
    "--source",
    "winget",
    "--disable-interactivity",
    "--accept-source-agreements",
];

pub(super) fn upgrade_list_spec() -> CommandSpec {
    CommandSpec::read_only(
        UPGRADE_LIST_KEY,
        Tool::Winget,
        "Listar aplicativos com atualização (winget upgrade)",
    )
    .arg("upgrade")
    .args(COMMON)
    .exit_code(NO_APPLICATIONS_FOUND, ExitMeaning::NothingToDo)
    .exit_code(UPDATE_NOT_APPLICABLE, ExitMeaning::NothingToDo)
    .timeout(Duration::from_secs(180))
}

/// Instalação/atualização sem elevação, não cancelável no meio.
fn mutating(key: &'static str, purpose: String) -> CommandSpec {
    CommandSpec {
        effect: Effect::Mutating,
        cancellable: false,
        timeout: CommandSpec::INSTALL_TIMEOUT,
        ..CommandSpec::read_only(key, Tool::Winget, purpose)
    }
    .exit_code(UPDATE_NOT_APPLICABLE, ExitMeaning::NothingToDo)
    .exit_code(
        REBOOT_REQUIRED_TO_FINISH,
        ExitMeaning::SuccessRebootRequired,
    )
}

pub(super) fn upgrade_spec(id: &WingetId, version: Option<&PackageVersion>) -> CommandSpec {
    let mut spec = mutating("winget.upgrade", format!("Atualizar {id} (winget)")).args([
        "upgrade",
        "--id",
        id.as_str(),
        "--exact",
    ]);
    if let Some(version) = version {
        spec = spec.args(["--version", version.as_str()]);
    }
    spec.args(COMMON)
        .args(["--silent", "--accept-package-agreements"])
}

pub(super) fn install_spec(id: &WingetId) -> CommandSpec {
    mutating("winget.install", format!("Instalar {id} (winget)"))
        .args(["install", "--id", id.as_str(), "--exact"])
        .args(COMMON)
        .args(["--silent", "--accept-package-agreements"])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WingetRow {
    pub name: String,
    pub id: String,
    pub version: String,
    pub available: String,
}

/// O que sobra de uma linha depois das animações de progresso (`\r` + spinner/barras).
fn clean(line: &str) -> &str {
    line.rsplit('\r').next().unwrap_or(line).trim_end()
}

/// Inícios de coluna (em caracteres) a partir do cabeçalho.
fn column_starts(header: &str) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut previous_space = true;
    for (index, c) in header.chars().enumerate() {
        if !c.is_whitespace() && previous_space {
            starts.push(index);
        }
        previous_space = c.is_whitespace();
    }
    starts
}

fn slice(chars: &[char], start: usize, end: Option<usize>) -> String {
    let end = end.unwrap_or(chars.len()).min(chars.len());
    chars
        .get(start.min(chars.len())..end)
        .map(|part| part.iter().collect::<String>().trim().to_owned())
        .unwrap_or_default()
}

/// Tabelas de `winget upgrade` (pode haver duas: a segunda lista pacotes "fixados").
pub(super) fn parse_upgrade_table(text: &str) -> Vec<WingetRow> {
    let lines: Vec<&str> = text.lines().map(clean).collect();
    let mut rows = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        let line = lines[index].trim();
        let is_separator = line.len() >= 10 && line.chars().all(|c| c == '-');
        if !is_separator || index == 0 {
            index += 1;
            continue;
        }
        let header = lines[index - 1];
        let starts = column_starts(header);
        index += 1;
        if starts.len() < 4 {
            continue;
        }
        while index < lines.len() {
            let row = lines[index];
            let chars: Vec<char> = row.chars().collect();
            // Fim da tabela: linha vazia ou resumo ("3 upgrades available.").
            if row.trim().is_empty() || chars.len() <= starts[3] {
                break;
            }
            let column = |i: usize| slice(&chars, starts[i], starts.get(i + 1).copied());
            let (name, id, version, available) = (column(0), column(1), column(2), column(3));
            let token = |v: &str| !v.is_empty() && !v.contains(' ');
            if token(&id) && token(&version) && token(&available) {
                rows.push(WingetRow {
                    name,
                    id,
                    version,
                    available,
                });
            }
            index += 1;
        }
    }
    rows
}

#[derive(Debug)]
pub(super) struct WingetSource {
    pub runner: Arc<dyn CommandRunner>,
}

/// Lista de `winget upgrade` (vazia quando o winget diz que não há nada).
pub(super) async fn upgradable(
    runner: &dyn CommandRunner,
    ctx: &OpContext,
) -> Result<Vec<WingetRow>> {
    let spec = upgrade_list_spec();
    let output = runner.run(&spec, ctx).await?;
    match output.meaning {
        ExitMeaning::NothingToDo => Ok(Vec::new()),
        _ if output.succeeded() => Ok(parse_upgrade_table(&output.stdout_text())),
        _ => Err(ExecError::failed(&spec, &output).into()),
    }
}

#[async_trait]
impl UpdateSource for WingetSource {
    fn kind(&self) -> SourceKind {
        SourceKind::Winget
    }

    fn trust(&self) -> TrustModel {
        TrustModel::DelegatedToTool {
            verifier: "winget (SHA-256 do instalador conferido contra o manifesto do repositório)",
        }
    }

    fn availability(&self, report: &ScanReport) -> Availability {
        if report.capabilities.has(Tool::Winget) {
            Availability::Ready
        } else {
            Availability::Unavailable {
                reason: "winget não encontrado (instale o \"Instalador de Aplicativo\" da Microsoft Store)".into(),
            }
        }
    }

    async fn find_updates(&self, _report: &ScanReport, ctx: &OpContext) -> Result<SourceOutcome> {
        let candidates = upgradable(&*self.runner, ctx)
            .await?
            .into_iter()
            .filter(|row| WingetId::from_str(&row.id).is_ok())
            .map(|row| UpdateCandidate {
                id: format!("winget:{}", row.id),
                kind: UpdateKind::Application,
                target: UpdateTarget::App {
                    id: format!("winget:{}", row.id),
                },
                title: row.name.trim_end_matches('…').to_owned(),
                current_version: Some(row.version),
                available_version: Some(row.available.clone()),
                release_date: None,
                download_size: None,
                reboot: RebootRequirement::No,
                risk: RiskLevel::Low,
                urgency: None,
                description: Some(row.id.clone()),
                locator: SourceLocator::Winget {
                    id: row.id,
                    version: Some(row.available),
                },
            })
            .collect();
        Ok(SourceOutcome {
            candidates,
            warnings: Vec::new(),
        })
    }

    fn plan_install(&self, candidates: &[UpdateCandidate]) -> Result<Vec<PlannedInstall>> {
        let mut planned = Vec::new();
        for (index, candidate) in candidates.iter().enumerate() {
            if let SourceLocator::Winget { id, version } = &candidate.locator {
                planned.push(PlannedInstall::user(
                    UserAction::WingetUpgrade {
                        id: WingetId::from_str(id)?,
                        // Versão fora do alfabeto seguro: atualiza para a mais nova.
                        version: version
                            .as_deref()
                            .and_then(|v| PackageVersion::from_str(v).ok()),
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
    fn parses_localized_tables_with_progress_noise() {
        let text = "   - \r   \\ \r\
Nome                              ID                         Versão      Disponível  Origem\r\n\
--------------------------------------------------------------------------------------------\r\n\
Mozilla Firefox (x64 pt-BR)       Mozilla.Firefox.pt-BR      124.0.1     125.0.2     winget\r\n\
7-Zip 23.01 (x64)                 7zip.7zip                  23.01       24.05       winget\r\n\
Microsoft Visual C++ 2015-2022 R… Microsoft.VCRedist.2015+   14.36.32532 14.40.33810 winget\r\n\
3 atualizações disponíveis.\r\n\
\r\n\
Os pacotes a seguir têm uma atualização, mas exigem destino explícito:\r\n\
Nome          ID              Versão  Disponível  Origem\r\n\
---------------------------------------------------------\r\n\
Git           Git.Git         2.44.0  2.45.1      winget\r\n";
        let rows = parse_upgrade_table(text);
        let ids: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "Mozilla.Firefox.pt-BR",
                "7zip.7zip",
                "Microsoft.VCRedist.2015+",
                "Git.Git"
            ]
        );
        assert_eq!(rows[0].name, "Mozilla Firefox (x64 pt-BR)");
        assert_eq!(rows[1].version, "23.01");
        assert_eq!(rows[3].available, "2.45.1");
    }

    #[test]
    fn upgrades_run_without_elevation_and_pin_the_version() {
        let id = WingetId::from_str("Mozilla.Firefox").unwrap();
        let version = PackageVersion::from_str("125.0.2").unwrap();
        let spec = upgrade_spec(&id, Some(&version));
        assert_eq!(spec.privilege, crate::exec::Privilege::User);
        assert_eq!(spec.effect, Effect::Mutating);
        assert!(spec.args.windows(2).any(|w| w == ["--version", "125.0.2"]));
        assert!(!spec.args.iter().any(|a| a.contains("msstore")));
        assert!(
            !spec
                .args
                .iter()
                .any(|a| a == "--force" || a == "--ignore-security-hash")
        );
    }
}
