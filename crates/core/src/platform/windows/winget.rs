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
    RebootRequirement, RiskLevel, ScanReport, ScanWarning, SourceKind, SourceLocator,
    UpdateCandidate, UpdateKind, UpdateTarget, WingetOrigin,
};
use crate::plan::UserAction;
use crate::platform::{
    Availability, PlannedInstall, SourceOutcome, TrustModel, UpdateSource, warning,
};
use crate::progress::OpContext;
use crate::validate::{PackageVersion, WingetId};

pub(super) const UPGRADE_LIST_KEY: &str = "winget.upgrade-list";

/// `APPINSTALLER_CLI_ERROR_NO_APPLICATIONS_FOUND` / `…_UPDATE_NOT_APPLICABLE`.
pub(super) const NO_APPLICATIONS_FOUND: i32 = -1_978_335_212;
pub(super) const UPDATE_NOT_APPLICABLE: i32 = -1_978_335_189;
/// `APPINSTALLER_CLI_ERROR_PACKAGE_ALREADY_INSTALLED` (`0x8A150061`).
const PACKAGE_ALREADY_INSTALLED: i32 = -1_978_335_135;
/// `APPINSTALLER_CLI_ERROR_INSTALL_REBOOT_REQUIRED_TO_FINISH` (`0x8A150109`).
const REBOOT_REQUIRED_TO_FINISH: i32 = -1_978_334_967;
/// `APPINSTALLER_CLI_ERROR_INSTALL_REBOOT_INITIATED` (`0x8A15010A`).
const REBOOT_INITIATED: i32 = -1_978_334_966;
/// `ERROR_SUCCESS_REBOOT_REQUIRED` (MSI/instalador subjacente).
const MSI_REBOOT_REQUIRED: i32 = 3010;

/// Sem perguntas interativas (stdin fechado) e aceita os termos das fontes oficiais
/// (`winget` e `msstore`).
const NON_INTERACTIVE: [&str; 2] = ["--disable-interactivity", "--accept-source-agreements"];

pub(super) fn upgrade_list_spec(include_unknown: bool) -> CommandSpec {
    let mut spec = CommandSpec::read_only(
        UPGRADE_LIST_KEY,
        Tool::Winget,
        "Listar aplicativos com atualização (winget upgrade)",
    )
    .arg("upgrade");
    if include_unknown {
        spec = spec.arg("--include-unknown");
    }
    spec.args(NON_INTERACTIVE)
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
    .exit_code(PACKAGE_ALREADY_INSTALLED, ExitMeaning::NothingToDo)
    .exit_code(MSI_REBOOT_REQUIRED, ExitMeaning::SuccessRebootRequired)
    .exit_code(
        REBOOT_REQUIRED_TO_FINISH,
        ExitMeaning::SuccessRebootRequired,
    )
    .exit_code(REBOOT_INITIATED, ExitMeaning::SuccessRebootRequired)
}

pub(super) fn upgrade_spec(
    id: &WingetId,
    version: Option<&PackageVersion>,
    origin: WingetOrigin,
    include_unknown: bool,
) -> CommandSpec {
    let mut spec = mutating("winget.upgrade", format!("Atualizar {id} (winget)")).args([
        "upgrade",
        "--id",
        id.as_str(),
        "--exact",
        "--source",
        origin.source_arg(),
    ]);
    if let Some(version) = version {
        spec = spec.args(["--version", version.as_str()]);
    }
    if include_unknown {
        spec = spec.arg("--include-unknown");
    }
    spec.args(NON_INTERACTIVE)
        .args(["--silent", "--accept-package-agreements"])
}

pub(super) fn install_spec(id: &WingetId) -> CommandSpec {
    mutating("winget.install", format!("Instalar {id} (winget)"))
        .args([
            "install",
            "--id",
            id.as_str(),
            "--exact",
            "--source",
            "winget",
        ])
        .args(NON_INTERACTIVE)
        .args(["--silent", "--accept-package-agreements"])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WingetRow {
    pub name: String,
    pub id: String,
    /// `None` quando o winget reporta `Unknown` / `Desconhecido`.
    pub version: Option<String>,
    pub available: String,
    pub origin: WingetOrigin,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct ParsedWinget {
    pub rows: Vec<WingetRow>,
    pub warnings: Vec<ScanWarning>,
}

/// O que sobra de uma linha depois das animações de progresso (`\r` + spinner/barras).
fn clean(line: &str) -> &str {
    line.rsplit('\r').next().unwrap_or(line).trim_end()
}

/// Inícios de coluna (em caracteres) a partir do cabeçalho.
/// Prefere separadores de 2+ espaços (evita quebrar cabeçalhos de duas palavras como
/// "Available Version" / "ID do pacote") e cai para 1+ espaço se a tabela estiver apertada.
fn column_starts(header: &str) -> Vec<usize> {
    let chars: Vec<char> = header.chars().collect();
    let mut wide = Vec::new();
    let mut spaces = 2_usize;
    for (index, &c) in chars.iter().enumerate() {
        if c.is_whitespace() {
            spaces += 1;
        } else {
            if spaces >= 2 {
                wide.push(index);
            }
            spaces = 0;
        }
    }
    if wide.len() >= 4 {
        return wide;
    }
    let mut starts = Vec::new();
    let mut previous_space = true;
    for (index, &c) in chars.iter().enumerate() {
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

fn is_unknown_version(v: &str) -> bool {
    matches!(
        v.to_ascii_lowercase().as_str(),
        "" | "unknown" | "desconhecido" | "desconhecida" | "unbekannt" | "inconnu" | "desconocido"
    )
}

/// Aceita versão simples (`124.0.1`), `< 124.0.1` (versão estimada pelo winget) ou `Unknown`.
fn normalize_current_version(raw: &str) -> Option<Option<String>> {
    let trimmed = raw.trim();
    if is_unknown_version(trimmed) {
        return Some(None);
    }
    let rest = trimmed.strip_prefix('<').map(str::trim).unwrap_or(trimmed);
    if !rest.is_empty() && !rest.contains(' ') {
        Some(Some(trimmed.to_owned()))
    } else {
        None
    }
}

fn parse_origin(raw: &str) -> Option<WingetOrigin> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "winget" => Some(WingetOrigin::Winget),
        "msstore" => Some(WingetOrigin::MsStore),
        _ => None,
    }
}

fn is_footer_warning(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    line.contains("--include-unknown")
        || lower.contains("pins that prevent")
        || (lower.contains("fixa") && lower.contains("atualiza"))
}

/// Tabelas de `winget upgrade` (inclusive a segunda tabela de pacotes que exigem destino
/// explícito, fontes `winget` + `msstore`, versões `< X.Y.Z` e avisos no rodapé).
pub(super) fn parse_upgrade_output(text: &str) -> ParsedWinget {
    let lines: Vec<&str> = text.lines().map(clean).collect();
    let mut out = ParsedWinget::default();
    let mut index = 0;
    while index < lines.len() {
        let line = lines[index].trim();
        let is_separator = line.len() >= 10 && line.chars().all(|c| c == '-');
        if !is_separator || index == 0 {
            if is_footer_warning(line) {
                out.warnings.push(warning("winget", line.to_owned()));
            }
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
            let trimmed = row.trim();
            let chars: Vec<char> = row.chars().collect();
            // Fim da tabela: linha vazia, aviso de rodapé ou resumo ("3 upgrades available.").
            if trimmed.is_empty() || is_footer_warning(trimmed) || chars.len() <= starts[3] {
                break;
            }
            let column = |i: usize| slice(&chars, starts[i], starts.get(i + 1).copied());
            let (name, id, version_raw, available) = (column(0), column(1), column(2), column(3));
            let origin_raw = if starts.len() >= 5 {
                column(4)
            } else {
                String::new()
            };
            let token = |v: &str| !v.is_empty() && !v.contains(' ');
            if token(&id)
                && token(&available)
                && let Some(version) = normalize_current_version(&version_raw)
                && let Some(origin) = parse_origin(&origin_raw)
            {
                out.rows.push(WingetRow {
                    name,
                    id,
                    version,
                    available,
                    origin,
                });
            }
            index += 1;
        }
    }
    out
}

#[derive(Debug)]
pub(super) struct WingetSource {
    pub runner: Arc<dyn CommandRunner>,
    pub include_unknown: bool,
}

/// Lista de `winget upgrade` (vazia quando o winget diz que não há nada).
pub(super) async fn upgradable(
    runner: &dyn CommandRunner,
    include_unknown: bool,
    ctx: &OpContext,
) -> Result<ParsedWinget> {
    let spec = upgrade_list_spec(include_unknown);
    let output = runner.run(&spec, ctx).await?;
    match output.meaning {
        ExitMeaning::NothingToDo => Ok(ParsedWinget::default()),
        _ if output.succeeded() => Ok(parse_upgrade_output(&output.stdout_text())),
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
            verifier: "winget / Microsoft Store (SHA-256 ou assinatura verificada pela Microsoft)",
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
        let parsed = upgradable(&*self.runner, self.include_unknown, ctx).await?;
        let mut seen = std::collections::BTreeSet::new();
        let candidates = parsed
            .rows
            .into_iter()
            .filter(|row| WingetId::from_str(&row.id).is_ok() && seen.insert(row.id.clone()))
            .map(|row| {
                let unknown_current = row.version.is_none();
                let title_base = row.name.trim_end_matches('…').to_owned();
                let title = match row.origin {
                    WingetOrigin::Winget => title_base,
                    WingetOrigin::MsStore => format!("{title_base} (Microsoft Store)"),
                };
                let description = if unknown_current {
                    Some(format!(
                        "{} (versão instalada não informada pelo instalador)",
                        row.id
                    ))
                } else {
                    Some(row.id.clone())
                };
                UpdateCandidate {
                    id: format!("winget:{}", row.id),
                    kind: UpdateKind::Application,
                    target: UpdateTarget::App {
                        id: format!("winget:{}", row.id),
                    },
                    title,
                    current_version: row.version,
                    available_version: Some(row.available.clone()),
                    release_date: None,
                    download_size: None,
                    reboot: RebootRequirement::No,
                    risk: RiskLevel::Low,
                    urgency: None,
                    description,
                    locator: SourceLocator::Winget {
                        id: row.id,
                        version: Some(row.available),
                        origin: row.origin,
                        unknown_current,
                    },
                }
            })
            .collect();
        Ok(SourceOutcome {
            candidates,
            warnings: parsed.warnings,
        })
    }

    fn plan_install(&self, candidates: &[UpdateCandidate]) -> Result<Vec<PlannedInstall>> {
        let mut planned = Vec::new();
        for (index, candidate) in candidates.iter().enumerate() {
            if let SourceLocator::Winget {
                id,
                version,
                origin,
                unknown_current,
            } = &candidate.locator
            {
                planned.push(PlannedInstall::user(
                    UserAction::WingetUpgrade {
                        id: WingetId::from_str(id)?,
                        // Versão fora do alfabeto seguro ou `msstore` (onde o winget ignora
                        // versões): atualiza para a mais nova do repositório oficial.
                        version: (*origin == WingetOrigin::Winget)
                            .then(|| {
                                version
                                    .as_deref()
                                    .and_then(|v| PackageVersion::from_str(v).ok())
                            })
                            .flatten(),
                        origin: *origin,
                        include_unknown: *unknown_current,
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
    fn parses_localized_tables_with_progress_noise_less_than_and_msstore() {
        let text = "   - \r   \\ \r\
Nome                              ID                         Versão      Disponível  Origem\r\n\
--------------------------------------------------------------------------------------------\r\n\
Mozilla Firefox (x64 pt-BR)       Mozilla.Firefox.pt-BR      124.0.1     125.0.2     winget\r\n\
7-Zip 23.01 (x64)                 7zip.7zip                  < 23.01     24.05       winget\r\n\
Microsoft Visual C++ 2015-2022 R… Microsoft.VCRedist.2015+   14.36.32532 14.40.33810 winget\r\n\
WhatsApp                          9NKSQGP7F2NH               Desconhecido 2.2420.1   msstore\r\n\
4 atualizações disponíveis.\r\n\
\r\n\
Os pacotes a seguir têm uma atualização, mas exigem destino explícito:\r\n\
Nome          ID              Versão  Disponível  Origem\r\n\
---------------------------------------------------------\r\n\
Git           Git.Git         2.44.0  2.45.1      winget\r\n\
2 package(s) have version numbers that cannot be determined. Use --include-unknown to see all results.\r\n";
        let parsed = parse_upgrade_output(text);
        let ids: Vec<&str> = parsed.rows.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "Mozilla.Firefox.pt-BR",
                "7zip.7zip",
                "Microsoft.VCRedist.2015+",
                "9NKSQGP7F2NH",
                "Git.Git"
            ]
        );
        assert_eq!(parsed.rows[0].name, "Mozilla Firefox (x64 pt-BR)");
        assert_eq!(parsed.rows[1].version.as_deref(), Some("< 23.01"));
        assert_eq!(parsed.rows[3].version, None);
        assert_eq!(parsed.rows[3].origin, WingetOrigin::MsStore);
        assert_eq!(parsed.rows[4].available, "2.45.1");
        assert_eq!(parsed.warnings.len(), 1);
    }

    #[test]
    fn upgrades_run_without_elevation_and_pin_the_version() {
        let id = WingetId::from_str("Mozilla.Firefox").unwrap();
        let version = PackageVersion::from_str("125.0.2").unwrap();
        let spec = upgrade_spec(&id, Some(&version), WingetOrigin::Winget, false);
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

        let store_id = WingetId::from_str("9NKSQGP7F2NH").unwrap();
        let store_spec = upgrade_spec(&store_id, None, WingetOrigin::MsStore, true);
        assert!(
            store_spec
                .args
                .windows(2)
                .any(|w| w == ["--source", "msstore"])
        );
        assert!(store_spec.args.contains(&"--include-unknown".to_owned()));
    }
}
