//! fwupd/LVFS: inventário e atualizações de firmware (`fwupdmgr … --json`).
//!
//! Chaves conferidas no código do fwupd (`libfwupd/fwupd-enums-private.h`): `Devices`,
//! `DeviceId`, `Guid`, `Plugin`, `Flags`, `Releases`, `Version`, `Urgency`, `RemoteId`…
//! A desserialização é tolerante (campos ausentes viram padrão; desconhecidos são ignorados)
//! porque o formato evolui entre versões do fwupd.

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use jiff::Timestamp;
use jiff::civil::Date;
use jiff::tz::TimeZone;
use serde::Deserialize;

use crate::error::{CoreError, Result};
use crate::exec::{CommandRunner, CommandSpec, ExecError, ExitMeaning, Tool};
use crate::model::{
    FirmwareDevice, RebootRequirement, RiskLevel, ScanReport, SourceKind, SourceLocator,
    UpdateCandidate, UpdateKind, UpdateTarget, Urgency,
};
use crate::plan::{LinuxAction, PrivilegedAction};
use crate::platform::{
    Availability, PlannedInstall, SourceOutcome, TrustModel, UpdateSource, one_or_many,
};
use crate::progress::OpContext;
use crate::validate::{FirmwareVersion, FwupdDeviceId};

pub(super) const DEVICES_KEY: &str = "fwupd.get-devices";
pub(super) const UPDATES_KEY: &str = "fwupd.get-updates";
pub(super) const VERSION_KEY: &str = "fwupd.version";

/// Consulta a versão do `fwupdmgr` para distinguir `fwupd 1.x` (Ubuntu 24.04/Debian 12) de `2.x`.
pub(super) fn version_spec() -> CommandSpec {
    CommandSpec::read_only(
        VERSION_KEY,
        Tool::Fwupdmgr,
        "Ler versão instalada do fwupdmgr",
    )
    .arg("--version")
    .c_locale()
}

/// Extrai a versão do daemon/cliente `fwupd` (ex.: `"2.1.6"` ou `"1.9.16"`) da saída de `fwupdmgr --version`.
pub(super) fn parse_version(text: &str) -> Option<String> {
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        let matches_header = lower.contains("org.freedesktop.fwupd")
            || lower.contains("client version")
            || lower.contains("daemon version");
        if matches_header
            && let Some(tok) = line
                .split_whitespace()
                .rev()
                .find(|t| t.chars().next().is_some_and(|c| c.is_ascii_digit()) && t.contains('.'))
        {
            return Some(tok.to_owned());
        }
    }
    None
}

/// `true` quando a versão detectada do `fwupdmgr` é `1.x` (onde `fwupdmgr install <id> <ver>`
/// não existe e deve ser usado `fwupdmgr update <id>` / `downgrade <id>`).
pub(super) fn is_legacy_v1(report: &ScanReport) -> bool {
    let Some(crate::model::ToolStatus::Available {
        version: Some(ver), ..
    }) = report.capabilities.tools.get(&Tool::Fwupdmgr)
    else {
        return false;
    };
    ver.split('.')
        .next()
        .and_then(|m| m.parse::<u32>().ok())
        .is_some_and(|major| major < 2)
}

/// Consulta somente-leitura. `--no-unreported-check` evita a pergunta interativa sobre
/// relatórios pendentes (o stdin é fechado: uma pergunta travaria o comando).
pub(super) fn devices_spec() -> CommandSpec {
    CommandSpec::read_only(
        DEVICES_KEY,
        Tool::Fwupdmgr,
        "Listar dispositivos de firmware (fwupd)",
    )
    .args(["get-devices", "--json", "--no-unreported-check"])
    .c_locale()
    .exit_code(2, ExitMeaning::NothingToDo)
    .exit_code(3, ExitMeaning::NothingToDo)
}

/// `--no-metadata-check` só aqui (consulta): sem ele o fwupd pergunta se quer baixar
/// metadados quando estão antigos. Nas instalações a checagem continua ativa.
pub(super) fn updates_spec() -> CommandSpec {
    CommandSpec::read_only(
        UPDATES_KEY,
        Tool::Fwupdmgr,
        "Buscar atualizações de firmware no LVFS (fwupd)",
    )
    .args([
        "get-updates",
        "--json",
        "--no-unreported-check",
        "--no-metadata-check",
    ])
    .c_locale()
    .exit_code(2, ExitMeaning::NothingToDo)
    .exit_code(3, ExitMeaning::NothingToDo)
    .timeout(Duration::from_secs(120))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct FwupdJson {
    #[serde(default)]
    devices: Vec<DeviceJson>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct DeviceJson {
    name: Option<String>,
    device_id: Option<String>,
    #[serde(deserialize_with = "one_or_many")]
    guid: Vec<String>,
    version: Option<String>,
    vendor: Option<String>,
    plugin: Option<String>,
    #[serde(alias = "Protocols", deserialize_with = "one_or_many")]
    protocol: Vec<String>,
    #[serde(deserialize_with = "one_or_many")]
    flags: Vec<String>,
    releases: Vec<ReleaseJson>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct ReleaseJson {
    version: Option<String>,
    summary: Option<String>,
    description: Option<String>,
    urgency: Option<String>,
    size: Option<u64>,
    created: Option<i64>,
    remote_id: Option<String>,
    #[serde(deserialize_with = "one_or_many")]
    flags: Vec<String>,
}

fn parse_json(text: &str) -> Result<FwupdJson> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(FwupdJson::default());
    }
    serde_json::from_str(text).map_err(|source| CoreError::Json {
        context: "saída do fwupdmgr".into(),
        source,
    })
}

pub(super) fn parse_devices(text: &str) -> Result<Vec<FirmwareDevice>> {
    Ok(parse_json(text)?
        .devices
        .into_iter()
        .filter_map(|d| {
            Some(FirmwareDevice {
                id: d.device_id?,
                name: d.name.unwrap_or_else(|| "Dispositivo sem nome".into()),
                vendor: d.vendor,
                version: d.version,
                plugin: d.plugin,
                guids: d.guid,
                flags: d.flags,
            })
        })
        .collect())
}

pub(super) fn parse_updates(text: &str, legacy_fwupd: bool) -> Result<Vec<UpdateCandidate>> {
    Ok(parse_json(text)?
        .devices
        .into_iter()
        .filter_map(|d| candidate(d, legacy_fwupd))
        .collect())
}

fn candidate(device: DeviceJson, legacy_fwupd: bool) -> Option<UpdateCandidate> {
    let device_id = device.device_id.clone()?;
    // O fwupd lista as releases da mais nova para a mais antiga.
    let release = device
        .releases
        .iter()
        .find(|r| r.flags.iter().any(|f| f == "is-upgrade"))
        .or_else(|| device.releases.first())?;
    let version = release.version.clone()?;
    let name = device.name.clone().unwrap_or_else(|| "Firmware".into());
    let current = device.version.clone();
    let needs_reboot = device
        .flags
        .iter()
        .any(|f| f == "needs-reboot" || f == "needs-shutdown");

    let description = [
        release.summary.clone(),
        release.description.as_deref().map(strip_markup),
    ]
    .into_iter()
    .flatten()
    .filter(|s| !s.is_empty())
    .collect::<Vec<_>>()
    .join("\n");

    Some(UpdateCandidate {
        id: format!("fwupd:{device_id}"),
        kind: UpdateKind::Firmware,
        target: UpdateTarget::Firmware {
            device_id: device_id.clone(),
        },
        title: format!("{name} (firmware)"),
        current_version: current,
        available_version: Some(version.clone()),
        release_date: release.created.and_then(date_from_unix),
        download_size: release.size,
        reboot: if needs_reboot {
            RebootRequirement::Required
        } else {
            RebootRequirement::No
        },
        risk: risk(&device),
        urgency: release.urgency.as_deref().and_then(urgency),
        description: (!description.is_empty()).then_some(description),
        locator: SourceLocator::Fwupd {
            device_id,
            version,
            remote_id: release.remote_id.clone(),
            legacy_fwupd,
        },
    })
}

/// Firmware do sistema (UEFI, flash SPI, ME) = risco alto: fica fora de "atualizar tudo".
fn risk(device: &DeviceJson) -> RiskLevel {
    let plugin = device.plugin.as_deref().unwrap_or("").replace('-', "_");
    let system_plugin = plugin.starts_with("uefi")
        || matches!(
            plugin.as_str(),
            "flashrom" | "intel_me" | "intel_spi" | "amd_psp"
        );
    let system_protocol = device
        .protocol
        .iter()
        .any(|p| p.starts_with("org.uefi") || p.starts_with("org.flashrom"));
    if system_plugin || system_protocol {
        RiskLevel::High
    } else if device.flags.iter().any(|f| f == "internal") {
        RiskLevel::Medium
    } else {
        RiskLevel::Low
    }
}

fn urgency(value: &str) -> Option<Urgency> {
    match value {
        "low" => Some(Urgency::Low),
        "medium" => Some(Urgency::Medium),
        "high" => Some(Urgency::High),
        "critical" => Some(Urgency::Critical),
        _ => None,
    }
}

fn date_from_unix(seconds: i64) -> Option<Date> {
    Some(
        Timestamp::from_second(seconds)
            .ok()?
            .to_zoned_datetime(TimeZone::UTC)
            .date(),
    )
}

/// As notas do LVFS vêm em marcação AppStream (`<p>`, `<ul><li>`); vira texto simples.
fn strip_markup(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('<') {
        out.push_str(&rest[..start]);
        let Some(end) = rest[start..].find('>') else {
            break;
        };
        let tag = &rest[start + 1..start + end];
        if tag.starts_with("li") {
            out.push_str("\n• ");
        } else if tag.starts_with("/p") || tag.starts_with("/ul") {
            out.push('\n');
        }
        rest = &rest[start + end + 1..];
    }
    out.push_str(rest);
    out.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Fonte fwupd/LVFS.
#[derive(Debug)]
pub(super) struct FwupdSource {
    pub runner: Arc<dyn CommandRunner>,
}

#[async_trait]
impl UpdateSource for FwupdSource {
    fn kind(&self) -> SourceKind {
        SourceKind::Fwupd
    }

    fn trust(&self) -> TrustModel {
        TrustModel::DelegatedToTool {
            verifier: "fwupd (assinaturas do LVFS)",
        }
    }

    fn availability(&self, report: &ScanReport) -> Availability {
        if !report.capabilities.has(Tool::Fwupdmgr) {
            Availability::Unavailable {
                reason: "fwupd não está instalado".into(),
            }
        } else if report.capabilities.fwupd_daemon == Some(false) {
            Availability::Unavailable {
                reason: "o daemon do fwupd não respondeu".into(),
            }
        } else {
            Availability::Ready
        }
    }

    async fn find_updates(&self, report: &ScanReport, ctx: &OpContext) -> Result<SourceOutcome> {
        let spec = updates_spec();
        let output = self.runner.run(&spec, ctx).await?;
        let stderr_lower = output.stderr_text().to_ascii_lowercase();
        let mut warnings = Vec::new();
        if stderr_lower.contains("metadata")
            || stderr_lower.contains("refresh")
            || stderr_lower.contains("expired")
        {
            warnings.push(crate::platform::warning(
                "fwupd",
                "metadados do LVFS podem estar desatualizados; rode `fwupdmgr refresh` para conferir novas versões de firmware",
            ));
        }
        let legacy = is_legacy_v1(report);
        match output.meaning {
            ExitMeaning::NothingToDo => Ok(SourceOutcome {
                candidates: Vec::new(),
                warnings,
            }),
            _ if output.succeeded() => Ok(SourceOutcome {
                candidates: parse_updates(&output.stdout_text(), legacy)?,
                warnings,
            }),
            _ => Err(ExecError::failed(&spec, &output).into()),
        }
    }

    fn plan_install(&self, candidates: &[UpdateCandidate]) -> Result<Vec<PlannedInstall>> {
        candidates
            .iter()
            .enumerate()
            .filter_map(|(i, c)| match &c.locator {
                SourceLocator::Fwupd {
                    device_id,
                    version,
                    legacy_fwupd,
                    ..
                } => Some((i, device_id, version, *legacy_fwupd)),
                _ => None,
            })
            .map(|(i, device_id, version, legacy_fwupd)| {
                Ok(PlannedInstall::elevated(
                    PrivilegedAction::Linux(LinuxAction::FwupdUpdate {
                        device_id: FwupdDeviceId::from_str(device_id)?,
                        version: FirmwareVersion::from_str(version)?,
                        legacy_fwupd,
                    }),
                    vec![i],
                ))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UPDATES: &str = include_str!("../../../tests/fixtures/linux/fwupd_get_updates.json");
    const DEVICES: &str = include_str!("../../../tests/fixtures/linux/fwupd_get_devices.json");

    #[test]
    fn parses_devices() {
        let devices = parse_devices(DEVICES).unwrap();
        assert_eq!(devices.len(), 3);
        assert_eq!(devices[0].name, "System Firmware");
        assert!(devices[0].flags.iter().any(|f| f == "updatable"));
    }

    #[test]
    fn system_firmware_is_high_risk_and_needs_reboot() {
        let candidates = parse_updates(UPDATES, false).unwrap();
        assert_eq!(candidates.len(), 2);
        let uefi = &candidates[0];
        assert_eq!(uefi.risk, RiskLevel::High);
        assert_eq!(uefi.reboot, RebootRequirement::Required);
        assert_eq!(uefi.available_version.as_deref(), Some("0.1.33"));
        assert_eq!(uefi.urgency, Some(Urgency::High));
        assert!(uefi.description.as_deref().unwrap().contains("• "));
        let receiver = &candidates[1];
        assert_eq!(receiver.risk, RiskLevel::Low);
        assert_eq!(receiver.reboot, RebootRequirement::No);
    }

    #[test]
    fn plan_install_pins_the_shown_version() {
        let candidates = parse_updates(UPDATES, false).unwrap();
        let source = FwupdSource {
            runner: Arc::new(crate::testing::FakeRunner::new()),
        };
        let planned = source.plan_install(&candidates).unwrap();
        assert_eq!(planned.len(), 2);
        assert!(matches!(
            &planned[0].action,
            crate::platform::PlanAction::Elevated(PrivilegedAction::Linux(LinuxAction::FwupdUpdate { version, legacy_fwupd: false, .. })) if version.as_str() == "0.1.33"
        ));
    }

    #[test]
    fn parses_fwupd_v1_and_v2_versions() {
        assert_eq!(
            parse_version("runtime   org.freedesktop.fwupd         2.1.6\n").as_deref(),
            Some("2.1.6")
        );
        assert_eq!(
            parse_version("client version:\t1.9.16\n").as_deref(),
            Some("1.9.16")
        );
    }

    #[test]
    fn empty_output_means_no_devices() {
        assert!(parse_updates("", false).unwrap().is_empty());
    }
}
