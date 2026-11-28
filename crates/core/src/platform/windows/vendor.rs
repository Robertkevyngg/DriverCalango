//! Ferramenta oficial de drivers do fabricante da GPU (NVIDIA/Intel/AMD) ou do notebook/PC
//! OEM (Dell/Lenovo/HP), instalada pelo winget. **Desligada por padrão.** Só é oferecida quando:
//! 1. há GPU ou fabricante OEM correspondente no inventário;
//! 2. a ferramenta ainda não está instalada (`winget list --id … --exact`);
//! 3. o pacote existe no repositório `winget` com aquele id **e** a ficha dele cita o
//!    fabricante (`winget show --id … --exact`), conferido agora, a cada busca.
//!
//! O DriverCalango não fala com APIs de download dos fabricantes (não documentadas, mudam sem
//! aviso): quem baixa e verifica o driver é a ferramenta oficial.

use std::str::FromStr;
use std::sync::Arc;

use async_trait::async_trait;

use super::winget::NO_APPLICATIONS_FOUND;
use crate::error::Result;
use crate::exec::{CommandRunner, CommandSpec, ExitMeaning, Tool};
use crate::model::{
    DeviceClass, RebootRequirement, RiskLevel, ScanReport, SourceKind, SourceLocator,
    UpdateCandidate, UpdateKind, UpdateTarget,
};
use crate::plan::UserAction;
use crate::platform::{
    Availability, PlannedInstall, SourceOutcome, TrustModel, UpdateSource, warning,
};
use crate::progress::OpContext;
use crate::validate::WingetId;

pub(super) const LIST_KEY: &str = "winget.list-id";
pub(super) const SHOW_KEY: &str = "winget.show-id";

/// (id PCI do fabricante, nome, ids no winget em ordem de preferência, página oficial)
const GPU_VENDORS: [(u16, &str, &[&str], &str); 3] = [
    (
        0x10de,
        "NVIDIA",
        &["Nvidia.NVIDIAApp", "Nvidia.GeForceExperience"],
        "https://www.nvidia.com/Download/index.aspx",
    ),
    (
        0x8086,
        "Intel",
        &["Intel.IntelDriverAndSupportAssistant"],
        "https://www.intel.com/content/www/us/en/support/detect.html",
    ),
    (
        0x1002,
        "AMD",
        &["AMD.Software.Adrenalin"],
        "https://www.amd.com/en/support/download/drivers.html",
    ),
];

/// (palavras-chave no Manufacturer, nome, ids no winget, página oficial)
const OEM_VENDORS: [(&[&str], &str, &[&str], &str); 3] = [
    (
        &["dell"],
        "Dell",
        &["Dell.CommandUpdate", "Dell.CommandUpdate.Universal"],
        "https://www.dell.com/support/home",
    ),
    (
        &["lenovo"],
        "Lenovo",
        &["Lenovo.SystemUpdate"],
        "https://pcsupport.lenovo.com/",
    ),
    (
        &["hewlett-packard", "hp inc", "hp ", "hp"],
        "HP",
        &["HP.SupportAssistant"],
        "https://support.hp.com/",
    ),
];

fn list_spec(id: &str) -> CommandSpec {
    CommandSpec::read_only(
        LIST_KEY,
        Tool::Winget,
        format!("Conferir se {id} está instalado (winget list)"),
    )
    .args(["list", "--id", id, "--exact", "--source", "winget"])
    .args(["--disable-interactivity", "--accept-source-agreements"])
    .exit_code(NO_APPLICATIONS_FOUND, ExitMeaning::NothingToDo)
}

fn show_spec(id: &str) -> CommandSpec {
    CommandSpec::read_only(
        SHOW_KEY,
        Tool::Winget,
        format!("Conferir o pacote {id} no repositório (winget show)"),
    )
    .args(["show", "--id", id, "--exact", "--source", "winget"])
    .args(["--disable-interactivity", "--accept-source-agreements"])
    .exit_code(NO_APPLICATIONS_FOUND, ExitMeaning::NothingToDo)
}

/// Fabricantes de GPU presentes.
fn gpu_vendors(report: &ScanReport) -> Vec<u16> {
    let mut vendors: Vec<u16> = report
        .inventory
        .devices
        .iter()
        .filter(|d| d.class == DeviceClass::Display)
        .filter_map(|d| d.vendor.as_ref().map(|v| v.id))
        .collect();
    vendors.sort_unstable();
    vendors.dedup();
    vendors
}

/// Fabricante OEM do computador (Dell, Lenovo, HP…), se reconhecido.
fn oem_vendor(
    report: &ScanReport,
) -> Option<(&'static str, &'static [&'static str], &'static str)> {
    let raw = report.capabilities.hardware_vendor.as_deref()?.trim();
    if raw.is_empty() {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    OEM_VENDORS.iter().find_map(|(needles, name, ids, page)| {
        let matched = needles.iter().any(|needle| {
            if *needle == "hp" {
                lower == "hp" || lower.starts_with("hp ") || lower.starts_with("hp-")
            } else {
                lower == *needle || lower.contains(needle)
            }
        });
        matched.then_some((*name, *ids, *page))
    })
}

async fn resolve_vendor_candidate(
    runner: &dyn CommandRunner,
    name: &str,
    ids: &[&str],
    page: &str,
    scope_desc: &str,
    ctx: &OpContext,
    outcome: &mut SourceOutcome,
) -> Result<()> {
    let mut found_or_installed = false;
    for id in ids {
        let listed = runner.run(&list_spec(id), ctx).await?;
        if listed.meaning == ExitMeaning::Success && listed.stdout_text().contains(id) {
            found_or_installed = true;
            break; // já instalada: as atualizações dela vêm pela fonte winget
        }
        let shown = runner.run(&show_spec(id), ctx).await?;
        let text = shown.stdout_text();
        let verified = shown.meaning == ExitMeaning::Success
            && text.contains(id)
            && text
                .to_ascii_lowercase()
                .contains(&name.to_ascii_lowercase());
        if !verified {
            continue;
        }
        outcome.candidates.push(UpdateCandidate {
            id: format!("vendor:{id}"),
            kind: UpdateKind::Application,
            target: UpdateTarget::App {
                id: format!("winget:{id}"),
            },
            title: format!("Ferramenta oficial de drivers da {name} ({id})"),
            current_version: None,
            available_version: None,
            release_date: None,
            download_size: None,
            reboot: RebootRequirement::No,
            risk: RiskLevel::Low,
            urgency: None,
            description: Some(format!(
                "Mantém os drivers {scope_desc} atualizados com as versões oficiais da {name}. \
                 Página oficial: {page}"
            )),
            locator: SourceLocator::VendorTool {
                winget_id: (*id).to_owned(),
            },
        });
        found_or_installed = true;
        break;
    }
    if !found_or_installed {
        outcome.warnings.push(warning(
            "fabricante",
            format!("{name}: sem ferramenta oficial disponível no winget; drivers em {page}"),
        ));
    }
    Ok(())
}

#[derive(Debug)]
pub(super) struct VendorToolsSource {
    pub runner: Arc<dyn CommandRunner>,
}

#[async_trait]
impl UpdateSource for VendorToolsSource {
    fn kind(&self) -> SourceKind {
        SourceKind::VendorTools
    }

    fn trust(&self) -> TrustModel {
        TrustModel::DelegatedToTool {
            verifier: "winget (hash do instalador) e a própria ferramenta do fabricante",
        }
    }

    fn availability(&self, report: &ScanReport) -> Availability {
        if !report.capabilities.has(Tool::Winget) {
            return Availability::Unavailable {
                reason: "precisa do winget".into(),
            };
        }
        let has_gpu = gpu_vendors(report)
            .iter()
            .any(|v| GPU_VENDORS.iter().any(|(id, ..)| id == v));
        if has_gpu || oem_vendor(report).is_some() {
            Availability::Ready
        } else {
            Availability::Unavailable {
                reason: "nenhuma GPU (NVIDIA/Intel/AMD) nem PC OEM (Dell/Lenovo/HP) identificado"
                    .into(),
            }
        }
    }

    async fn find_updates(&self, report: &ScanReport, ctx: &OpContext) -> Result<SourceOutcome> {
        let mut outcome = SourceOutcome::default();
        for vendor in gpu_vendors(report) {
            let Some((_, name, ids, page)) = GPU_VENDORS.iter().find(|(id, ..)| *id == vendor)
            else {
                continue;
            };
            resolve_vendor_candidate(
                &*self.runner,
                name,
                ids,
                page,
                &format!("da GPU {name}"),
                ctx,
                &mut outcome,
            )
            .await?;
        }
        if let Some((name, ids, page)) = oem_vendor(report) {
            resolve_vendor_candidate(
                &*self.runner,
                name,
                ids,
                page,
                &format!("e firmware do equipamento {name}"),
                ctx,
                &mut outcome,
            )
            .await?;
        }
        Ok(outcome)
    }

    fn plan_install(&self, candidates: &[UpdateCandidate]) -> Result<Vec<PlannedInstall>> {
        let mut planned = Vec::new();
        for (index, candidate) in candidates.iter().enumerate() {
            if let SourceLocator::VendorTool { winget_id } = &candidate.locator {
                planned.push(PlannedInstall::user(
                    UserAction::WingetInstall {
                        id: WingetId::from_str(winget_id)?,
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

    #[tokio::test]
    async fn offers_the_tool_only_when_verified_and_missing() {
        let mut report = crate::platform::windows::tests::empty_report();
        report.inventory.devices.push(crate::model::Device {
            id: crate::model::DeviceId(r"PCI\VEN_10DE&DEV_2520\4&1".into()),
            name: "NVIDIA GeForce RTX 3060".into(),
            class: DeviceClass::Display,
            bus: crate::model::Bus::Pci,
            vendor: Some(crate::model::HwId {
                id: 0x10de,
                name: None,
            }),
            product: None,
            hardware_ids: Vec::new(),
            compatible_ids: Vec::new(),
            status: crate::model::DeviceStatus::Ok,
            driver: None,
        });
        let runner = FakeRunner::new()
            .on(LIST_KEY, FakeResponse::exit(NO_APPLICATIONS_FOUND, ""))
            // O primeiro id não existe mais; o segundo existe e é da NVIDIA.
            .on_args(
                SHOW_KEY,
                &[
                    "show",
                    "--id",
                    "Nvidia.NVIDIAApp",
                    "--exact",
                    "--source",
                    "winget",
                    "--disable-interactivity",
                    "--accept-source-agreements",
                ],
                FakeResponse::exit(NO_APPLICATIONS_FOUND, ""),
            )
            .on(
                SHOW_KEY,
                FakeResponse::ok(
                    "Encontrado GeForce Experience [Nvidia.GeForceExperience]\n\
                     Fornecedor: NVIDIA Corporation\n",
                ),
            );
        let source = VendorToolsSource {
            runner: Arc::new(runner),
        };
        let found = source
            .find_updates(&report, &OpContext::detached())
            .await
            .unwrap();
        assert_eq!(found.candidates.len(), 1);
        assert_eq!(found.candidates[0].id, "vendor:Nvidia.GeForceExperience");
        let planned = source.plan_install(&found.candidates).unwrap();
        assert!(matches!(
            &planned[0].action,
            crate::platform::PlanAction::User(UserAction::WingetInstall { .. })
        ));
    }

    #[tokio::test]
    async fn offers_oem_utility_for_dell_and_warns_for_missing_amd_package() {
        let mut report = crate::platform::windows::tests::empty_report();
        report.capabilities.hardware_vendor = Some("Dell Inc.".into());
        report.inventory.devices.push(crate::model::Device {
            id: crate::model::DeviceId(r"PCI\VEN_1002&DEV_744C\4&1".into()),
            name: "AMD Radeon RX 7900".into(),
            class: DeviceClass::Display,
            bus: crate::model::Bus::Pci,
            vendor: Some(crate::model::HwId {
                id: 0x1002,
                name: None,
            }),
            product: None,
            hardware_ids: Vec::new(),
            compatible_ids: Vec::new(),
            status: crate::model::DeviceStatus::Ok,
            driver: None,
        });
        let runner = FakeRunner::new()
            .on(LIST_KEY, FakeResponse::exit(NO_APPLICATIONS_FOUND, ""))
            .on_args(
                SHOW_KEY,
                &[
                    "show",
                    "--id",
                    "Dell.CommandUpdate",
                    "--exact",
                    "--source",
                    "winget",
                    "--disable-interactivity",
                    "--accept-source-agreements",
                ],
                FakeResponse::ok(
                    "Found Dell Command | Update [Dell.CommandUpdate]\nPublisher: Dell Inc.\n",
                ),
            )
            .on(SHOW_KEY, FakeResponse::exit(NO_APPLICATIONS_FOUND, ""));
        let source = VendorToolsSource {
            runner: Arc::new(runner),
        };
        assert_eq!(source.availability(&report), Availability::Ready);
        let found = source
            .find_updates(&report, &OpContext::detached())
            .await
            .unwrap();
        assert_eq!(found.candidates.len(), 1);
        assert_eq!(found.candidates[0].id, "vendor:Dell.CommandUpdate");
        assert!(
            found.warnings.iter().any(|w| w.message.contains("AMD")),
            "AMD sem pacote no winget deve avisar o link oficial"
        );
    }
}
