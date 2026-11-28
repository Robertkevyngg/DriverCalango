//! Fonte Windows Update (`Microsoft.Update.Session`, via `wu_search.ps1`).

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use uuid::Uuid;

use super::WindowsUpdateOptions;
use super::powershell::{self, list};
use crate::error::{CoreError, Result};
use crate::exec::{CommandRunner, Tool};
use crate::model::{
    DeviceId, Inventory, RebootRequirement, RiskLevel, ScanReport, SourceKind, SourceLocator,
    UpdateCandidate, UpdateKind, UpdateTarget,
};
use crate::plan::{PrivilegedAction, WindowsAction};
use crate::platform::{
    Availability, PlannedInstall, SourceOutcome, TrustModel, UpdateSource, warning,
};
use crate::progress::OpContext;

pub(super) const SEARCH_KEY: &str = "win.wu-search";

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct SearchData {
    #[serde(deserialize_with = "list")]
    updates: Vec<WuUpdate>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct WuUpdate {
    update_id: Option<String>,
    revision: Option<u32>,
    title: Option<String>,
    description: Option<String>,
    driver_class: Option<String>,
    driver_hardware_id: Option<String>,
    driver_model: Option<String>,
    driver_date: Option<String>,
    max_download_size: Option<u64>,
    /// `InstallationBehavior.RebootBehavior`: 0 nunca, 1 sempre, 2 pode pedir.
    reboot_behavior: Option<u8>,
}

#[derive(Debug)]
pub(super) struct WindowsUpdateSource {
    pub runner: Arc<dyn CommandRunner>,
    pub options: WindowsUpdateOptions,
}

impl WindowsUpdateSource {
    fn spec(&self) -> crate::exec::CommandSpec {
        powershell::read_only(
            SEARCH_KEY,
            &powershell::WU_SEARCH,
            "Buscar drivers no Windows Update (pode levar alguns minutos)",
            &serde_json::json!({ "direct": self.options.query_microsoft_directly }),
        )
        .timeout(Duration::from_secs(15 * 60))
    }
}

#[async_trait]
impl UpdateSource for WindowsUpdateSource {
    fn kind(&self) -> SourceKind {
        SourceKind::WindowsUpdate
    }

    fn trust(&self) -> TrustModel {
        TrustModel::DelegatedToTool {
            verifier: "Windows Update Agent (pacotes assinados pela Microsoft)",
        }
    }

    fn availability(&self, report: &ScanReport) -> Availability {
        if !report.capabilities.has(Tool::WindowsPowerShell) {
            Availability::Unavailable {
                reason: "Windows PowerShell 5.1 não encontrado".into(),
            }
        } else if report.capabilities.windows_update_managed == Some(true)
            && !self.options.query_microsoft_directly
        {
            Availability::Degraded {
                reason: "atualizações gerenciadas por WSUS/política: o servidor da empresa pode não oferecer drivers".into(),
            }
        } else {
            Availability::Ready
        }
    }

    async fn find_updates(&self, report: &ScanReport, ctx: &OpContext) -> Result<SourceOutcome> {
        let spec = self.spec();
        let output = self.runner.run(&spec, ctx).await?;
        let envelope = powershell::parse_envelope::<SearchData>(&spec, &output)?;
        let mut warnings = envelope.warnings();
        let first_error = envelope.errors.first().map(|e| e.message.clone());
        let updates = envelope.data.map(|d| d.updates).unwrap_or_default();
        if !envelope.ok && updates.is_empty() {
            // A busca em si falhou (sem rede, serviço desativado, WSUS inacessível…).
            return Err(CoreError::Tool {
                origin: "Windows Update",
                message: first_error.unwrap_or_else(|| "falha desconhecida".into()),
            });
        }
        let candidates: Vec<UpdateCandidate> = updates
            .into_iter()
            .filter_map(|update| {
                let candidate = candidate(update, &report.inventory);
                if candidate.is_none() {
                    warnings.push(warning(
                        "Windows Update",
                        "atualização sem UpdateID ignorada",
                    ));
                }
                candidate
            })
            .collect();
        if candidates.iter().any(|c| c.kind == UpdateKind::Firmware)
            && let Some(power) = report.capabilities.power
            && !power.on_ac
        {
            let pct = power
                .battery_percent
                .map_or_else(String::new, |p| format!(" ({p}%)"));
            warnings.push(warning(
                "Energia",
                format!(
                    "há atualização de firmware (UEFI/BIOS), mas o PC está na bateria{pct}; \
                     conecte o carregador antes de aplicar"
                ),
            ));
        }
        Ok(SourceOutcome {
            candidates,
            warnings,
        })
    }

    fn plan_install(&self, candidates: &[UpdateCandidate]) -> Result<Vec<PlannedInstall>> {
        let direct = self.options.query_microsoft_directly;
        Ok(candidates
            .iter()
            .enumerate()
            .filter_map(|(i, c)| match &c.locator {
                SourceLocator::WindowsUpdate {
                    update_id,
                    revision,
                } => Some(PlannedInstall::elevated(
                    PrivilegedAction::Windows(WindowsAction::InstallWindowsUpdate {
                        update_id: *update_id,
                        revision: *revision,
                        direct,
                    }),
                    vec![i],
                )),
                _ => None,
            })
            .collect())
    }
}

fn candidate(update: WuUpdate, inventory: &Inventory) -> Option<UpdateCandidate> {
    let update_id = Uuid::from_str(update.update_id.as_deref()?).ok()?;
    let title = update.title.clone().unwrap_or_else(|| "Driver".into());
    let hardware_id = update.driver_hardware_id.clone().unwrap_or_default();
    let device = matching_device(inventory, &hardware_id);
    let class = update.driver_class.clone().unwrap_or_default();
    Some(UpdateCandidate {
        id: format!("wu:{update_id}"),
        kind: if class.eq_ignore_ascii_case("firmware") {
            UpdateKind::Firmware
        } else {
            UpdateKind::Driver
        },
        target: UpdateTarget::Device(
            device.map_or_else(|| DeviceId(hardware_id.clone()), |d| d.id.clone()),
        ),
        current_version: device.and_then(|d| d.driver.as_ref()?.version.clone()),
        available_version: version_from_title(&title),
        release_date: update.driver_date.as_deref().and_then(|d| d.parse().ok()),
        download_size: update.max_download_size,
        reboot: match update.reboot_behavior {
            Some(0) => RebootRequirement::No,
            Some(1) => RebootRequirement::Required,
            _ => RebootRequirement::Possible,
        },
        risk: match class.to_ascii_lowercase().as_str() {
            "firmware" => RiskLevel::High,
            "display" | "net" | "system" | "scsiadapter" | "hdc" => RiskLevel::Medium,
            _ => RiskLevel::Low,
        },
        urgency: None,
        description: update
            .description
            .or(update.driver_model)
            .filter(|d| !d.is_empty()),
        title,
        locator: SourceLocator::WindowsUpdate {
            update_id,
            revision: update.revision.unwrap_or(0),
        },
    })
}

/// HardwareID do WUA casado (sem diferenciar maiúsculas) com HardwareIDs ou CompatibleIDs.
fn matching_device<'a>(
    inventory: &'a Inventory,
    hardware_id: &str,
) -> Option<&'a crate::model::Device> {
    if hardware_id.is_empty() {
        return None;
    }
    let matches = |ids: &[String]| ids.iter().any(|id| id.eq_ignore_ascii_case(hardware_id));
    inventory
        .devices
        .iter()
        .find(|d| matches(&d.hardware_ids))
        .or_else(|| {
            inventory
                .devices
                .iter()
                .find(|d| matches(&d.compatible_ids))
        })
}

/// O WUA não expõe a versão do driver; ela vem no fim do título:
/// `NVIDIA - Display - 31.0.15.5244` → `31.0.15.5244`.
fn version_from_title(title: &str) -> Option<String> {
    let last = title.rsplit(" - ").next()?.trim();
    let parts: Vec<&str> = last.split('.').collect();
    ((2..=4).contains(&parts.len())
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())))
    .then(|| last.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::windows::inventory::{InventoryData, build_inventory};
    use crate::platform::windows::powershell::Envelope;

    const INVENTORY: &str = include_str!("../../../tests/fixtures/windows/inventory_ptbr.json");
    const SEARCH: &str = include_str!("../../../tests/fixtures/windows/wu_search.json");

    fn inventory() -> Inventory {
        let envelope: Envelope<InventoryData> = serde_json::from_str(INVENTORY).unwrap();
        build_inventory(envelope.data.as_ref().unwrap(), false)
    }

    fn candidates() -> Vec<UpdateCandidate> {
        let envelope: Envelope<SearchData> = serde_json::from_str(SEARCH).unwrap();
        let inventory = inventory();
        envelope
            .data
            .unwrap()
            .updates
            .into_iter()
            .filter_map(|u| candidate(u, &inventory))
            .collect()
    }

    #[test]
    fn matches_updates_to_devices_and_reads_version_from_title() {
        let all = candidates();
        assert_eq!(all.len(), 4);
        let nvidia = &all[0];
        assert!(
            matches!(&nvidia.target, UpdateTarget::Device(id) if id.0.starts_with(r"PCI\VEN_10DE&DEV_2520"))
        );
        assert_eq!(nvidia.current_version.as_deref(), Some("31.0.15.5222"));
        assert_eq!(nvidia.available_version.as_deref(), Some("31.0.15.5244"));
        assert_eq!(nvidia.reboot, RebootRequirement::Possible);
        assert_eq!(nvidia.risk, RiskLevel::Medium);
    }

    #[test]
    fn uefi_firmware_is_high_risk_and_requires_reboot() {
        let firmware = &candidates()[2];
        assert_eq!(firmware.kind, UpdateKind::Firmware);
        assert_eq!(firmware.risk, RiskLevel::High);
        assert_eq!(firmware.reboot, RebootRequirement::Required);
    }

    #[test]
    fn unmatched_updates_keep_the_hardware_id_as_target() {
        let unmatched = &candidates()[3];
        assert!(
            matches!(&unmatched.target, UpdateTarget::Device(id) if id.0.starts_with("HDAUDIO"))
        );
        assert_eq!(unmatched.current_version, None);
    }

    #[test]
    fn version_parsing() {
        assert_eq!(
            version_from_title("Intel - Net - 23.60.0.10").as_deref(),
            Some("23.60.0.10")
        );
        assert_eq!(version_from_title("Atualização de driver"), None);
        assert_eq!(version_from_title("X - Y - 1.2.3.4.5"), None);
    }
}
