//! `LinuxAction` → passos concretos. Função pura: o `--dry-run` mostra exatamente o que o
//! worker elevado executará.

use super::{fwupd, packages};
use crate::error::{CoreError, Result};
use crate::exec::{CommandSpec, ExitMeaning, Tool};
use crate::model::PackageManagerKind;
use crate::paths::SystemPaths;
use crate::plan::{LinuxAction, PackageSpec, RecordOp, Step};
use crate::platform::safe_path;
use crate::validate::PackageName;

/// Conflito de arquivo de configuração: mantém o do usuário, sem perguntar (como o
/// `unattended-upgrades`). Não desliga nenhuma verificação de assinatura.
const APT_KEEP_CONFIG: [&str; 4] = [
    "-o",
    "Dpkg::Options::=--force-confdef",
    "-o",
    "Dpkg::Options::=--force-confold",
];

pub(super) fn compile(action: &LinuxAction, paths: &SystemPaths) -> Result<Vec<Step>> {
    use PackageManagerKind::{Apt, Dnf, Pacman};
    Ok(match action {
        LinuxAction::PrepareSecureStore => vec![
            create_dir(&paths.root)?,
            create_dir(&paths.backups)?,
            create_dir(&paths.audit)?,
        ],
        LinuxAction::RefreshPackageIndex { manager } => vec![Step::run(match manager {
            Apt => privileged(
                "pkg.refresh",
                Tool::AptGet,
                "Atualizar o índice de pacotes (apt-get update)",
            )
            .arg("update"),
            Dnf => privileged(
                "pkg.refresh",
                Tool::Dnf,
                "Atualizar os metadados (dnf makecache)",
            )
            .arg("makecache"),
            Pacman => {
                return Err(CoreError::Policy(
                    "no Arch o índice só é sincronizado junto com `pacman -Syu`".into(),
                ));
            }
        })],
        LinuxAction::SnapshotState {
            slot,
            manager,
            packages,
            firmware,
        } => {
            let mut steps = Vec::new();
            if let Some(manager) = manager
                && !packages.is_empty()
            {
                steps.push(Step::run(snapshot_spec(*manager, packages)));
            }
            if *firmware {
                steps.push(Step::run(fwupd::devices_spec()));
            }
            steps.push(Step::record(
                format!("Gravar state.json (versões atuais) no backup {slot}"),
                RecordOp::StateSnapshot { slot: slot.clone() },
            ));
            steps
        }
        LinuxAction::UpgradePackages { manager, packages } => {
            let spec = match manager {
                Apt => apt("pkg.upgrade", "Atualizar pacotes (apt-get)")
                    .arg("--only-upgrade")
                    .args(pinned_all(Apt, packages)),
                Dnf => privileged("pkg.upgrade", Tool::Dnf, "Atualizar pacotes (dnf)")
                    .args(["upgrade", "-y"])
                    .args(pinned_all(Dnf, packages)),
                Pacman => privileged(
                    "pkg.upgrade",
                    Tool::Pacman,
                    "Atualizar o sistema inteiro (pacman -Syu; o Arch não suporta atualização parcial)",
                )
                .args(["-Syu", "--noconfirm"]),
            };
            vec![Step::run(spec)]
        }
        LinuxAction::InstallPackages { manager, packages } => {
            let spec = match manager {
                Apt => {
                    apt("pkg.install", "Instalar pacotes (apt-get)").args(pinned_all(Apt, packages))
                }
                Dnf => privileged("pkg.install", Tool::Dnf, "Instalar pacotes (dnf)")
                    .args(["install", "-y"])
                    .args(pinned_all(Dnf, packages)),
                // Sem `-y`: instalar um pacote novo com o banco atual não é atualização parcial.
                Pacman => privileged("pkg.install", Tool::Pacman, "Instalar pacotes (pacman)")
                    .args(["-S", "--needed", "--noconfirm"])
                    .args(packages.iter().map(|p| p.name.to_string())),
            };
            vec![Step::run(spec)]
        }
        LinuxAction::RestorePackages { manager, packages } => {
            let spec = match manager {
                Apt => apt(
                    "pkg.restore",
                    "Voltar pacotes às versões do backup (apt-get)",
                )
                .arg("--allow-downgrades")
                .args(pinned_all(Apt, packages)),
                Dnf => privileged(
                    "pkg.restore",
                    Tool::Dnf,
                    "Voltar pacotes às versões do backup (dnf)",
                )
                .args(["downgrade", "-y"])
                .args(pinned_all(Dnf, packages)),
                Pacman => {
                    return Err(CoreError::Unsupported(
                        "rollback no Arch usa os pacotes do cache local (Etapa 3)".into(),
                    ));
                }
            };
            vec![Step::run(spec)]
        }
        LinuxAction::UbuntuDriversInstall { driver } => vec![Step::run(
            privileged(
                "ubuntu-drivers.install",
                Tool::UbuntuDrivers,
                format!("Instalar o driver {driver} (ubuntu-drivers)"),
            )
            .args(["install", driver.as_str()])
            .env("DEBIAN_FRONTEND", "noninteractive"),
        )],
        LinuxAction::DkmsAutoinstall { kernel } => vec![Step::run(
            privileged(
                "dkms.autoinstall",
                Tool::Dkms,
                format!("Recompilar módulos DKMS para {kernel}"),
            )
            .args(["autoinstall", "-k", kernel.as_str()]),
        )],
        LinuxAction::FwupdUpdate { device_id, version } => vec![Step::run(fwupd_install(
            device_id.as_str(),
            version.as_str(),
            false,
        ))],
        LinuxAction::FwupdDowngrade { device_id, version } => vec![Step::run(fwupd_install(
            device_id.as_str(),
            version.as_str(),
            true,
        ))],
    })
}

fn privileged(
    key: &'static str,
    tool: Tool,
    purpose: impl Into<std::borrow::Cow<'static, str>>,
) -> CommandSpec {
    CommandSpec::privileged(key, tool, purpose).c_locale()
}

/// `apt-get install -y <manter configs>` sem perguntas (debconf não interativo).
fn apt(key: &'static str, purpose: &'static str) -> CommandSpec {
    privileged(key, Tool::AptGet, purpose)
        .args(["install", "-y"])
        .args(APT_KEEP_CONFIG)
        .env("DEBIAN_FRONTEND", "noninteractive")
}

fn pinned_all(manager: PackageManagerKind, specs: &[PackageSpec]) -> Vec<String> {
    specs.iter().map(|p| packages::pinned(manager, p)).collect()
}

/// Versões atuais dos pacotes, lidas dentro do worker no momento do backup.
fn snapshot_spec(manager: PackageManagerKind, names: &[PackageName]) -> CommandSpec {
    let names = names.iter().map(ToString::to_string);
    let spec = match manager {
        PackageManagerKind::Apt => CommandSpec::read_only(
            "pkg.snapshot",
            Tool::DpkgQuery,
            "Registrar versões instaladas (dpkg-query)",
        )
        .args([
            "-W",
            r"-f=${Package}\t${Version}\t${Architecture}\t${Status}\n",
        ])
        .args(names),
        PackageManagerKind::Dnf => CommandSpec::read_only(
            "pkg.snapshot",
            Tool::Rpm,
            "Registrar versões instaladas (rpm)",
        )
        .args([
            "-q",
            "--qf",
            r"%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\tinstalled\n",
        ])
        .args(names),
        PackageManagerKind::Pacman => CommandSpec::read_only(
            "pkg.snapshot",
            Tool::Pacman,
            "Registrar versões instaladas (pacman)",
        )
        .arg("-Q")
        .args(names),
    };
    // 1 = algum pacote não está mais instalado: o snapshot registra os demais.
    spec.c_locale().exit_code(1, ExitMeaning::Success)
}

/// `fwupdmgr install <id> <versão>`: a versão fixada é a que o dry-run mostrou.
fn fwupd_install(device_id: &str, version: &str, downgrade: bool) -> CommandSpec {
    let purpose = if downgrade {
        format!("Voltar o firmware para {version} (fwupd)")
    } else {
        format!("Instalar o firmware {version} (fwupd)")
    };
    let mut spec = privileged("fwupd.install", Tool::Fwupdmgr, purpose)
        .args([
            "install",
            device_id,
            version,
            "--assume-yes",
            "--no-reboot-check",
        ])
        .exit_code(2, ExitMeaning::NothingToDo);
    if downgrade {
        spec = spec.arg("--allow-older");
    }
    spec
}

fn create_dir(path: &str) -> Result<Step> {
    Ok(Step::record(
        format!("Criar {path} (root, 0700)"),
        RecordOp::CreateDir {
            path: safe_path(path.to_owned())?,
        },
    ))
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::*;
    use crate::plan::StepKind;
    use crate::validate::{
        BackupSlotName, FirmwareVersion, FwupdDeviceId, KernelRelease, PackageVersion,
        UbuntuDriverName,
    };

    fn spec(name: &str, version: Option<&str>) -> PackageSpec {
        PackageSpec {
            name: PackageName::from_str(name).unwrap(),
            version: version.map(|v| PackageVersion::from_str(v).unwrap()),
        }
    }

    pub(crate) fn sample_actions() -> Vec<LinuxAction> {
        let fw = FwupdDeviceId::from_str("362301da643102b9f38477387e2193e57abaa590").unwrap();
        let mut actions = vec![
            LinuxAction::PrepareSecureStore,
            LinuxAction::SnapshotState {
                slot: BackupSlotName::from_str("20261127T120000Z-0193a3f2").unwrap(),
                manager: Some(PackageManagerKind::Apt),
                packages: vec![PackageName::from_str("linux-firmware").unwrap()],
                firmware: true,
            },
            LinuxAction::UbuntuDriversInstall {
                driver: UbuntuDriverName::from_str("nvidia:560").unwrap(),
            },
            LinuxAction::DkmsAutoinstall {
                kernel: KernelRelease::from_str("6.8.0-47-generic").unwrap(),
            },
            LinuxAction::FwupdUpdate {
                device_id: fw.clone(),
                version: FirmwareVersion::from_str("RQR12.11_B0032").unwrap(),
            },
            LinuxAction::FwupdDowngrade {
                device_id: fw,
                version: FirmwareVersion::from_str("RQR12.10_B0032").unwrap(),
            },
        ];
        for manager in [
            PackageManagerKind::Apt,
            PackageManagerKind::Dnf,
            PackageManagerKind::Pacman,
        ] {
            let packages = vec![spec("linux-firmware", Some("20241110-1"))];
            actions.push(LinuxAction::UpgradePackages {
                manager,
                packages: packages.clone(),
            });
            actions.push(LinuxAction::InstallPackages {
                manager,
                packages: vec![spec("nvidia-driver-560", None)],
            });
            if manager != PackageManagerKind::Pacman {
                actions.push(LinuxAction::RefreshPackageIndex { manager });
                actions.push(LinuxAction::RestorePackages { manager, packages });
            }
        }
        actions
    }

    fn all_specs() -> Vec<(LinuxAction, CommandSpec)> {
        sample_actions()
            .into_iter()
            .flat_map(|action| {
                compile(&action, &SystemPaths::linux())
                    .unwrap()
                    .into_iter()
                    .filter_map(move |step| match step.kind {
                        StepKind::Run(spec) => Some((action.clone(), spec)),
                        _ => None,
                    })
            })
            .collect()
    }

    #[test]
    fn never_generates_flags_that_disable_verification() {
        const FORBIDDEN: [&str; 9] = [
            "--force",
            "--force-yes",
            "--allow-unauthenticated",
            "--nogpgcheck",
            "--no-gpg-check",
            "--no-safety-check",
            "--no-metadata-check",
            "--allow-reinstall",
            "-Sy",
        ];
        for (action, spec) in all_specs() {
            for arg in &spec.args {
                assert!(!FORBIDDEN.contains(&arg.as_str()), "{arg} em {action:?}");
                if arg == "--allow-downgrades" {
                    assert!(matches!(action, LinuxAction::RestorePackages { .. }));
                }
                if arg == "--allow-older" {
                    assert!(matches!(action, LinuxAction::FwupdDowngrade { .. }));
                }
            }
        }
    }

    #[test]
    fn installs_are_privileged_mutating_and_pinned() {
        for (action, spec) in all_specs() {
            if matches!(
                action,
                LinuxAction::UpgradePackages { .. }
                    | LinuxAction::InstallPackages { .. }
                    | LinuxAction::FwupdUpdate { .. }
            ) {
                assert!(!spec.cancellable, "{action:?}");
                assert_eq!(spec.privilege, crate::exec::Privilege::Elevated);
            }
        }
        let upgrade = compile(
            &LinuxAction::UpgradePackages {
                manager: PackageManagerKind::Apt,
                packages: vec![spec("linux-firmware", Some("20241110-1"))],
            },
            &SystemPaths::linux(),
        )
        .unwrap();
        let StepKind::Run(apt) = &upgrade[0].kind else {
            panic!("esperado comando")
        };
        assert!(apt.args.contains(&"linux-firmware=20241110-1".to_owned()));
    }

    #[test]
    fn arch_never_partial_upgrades_or_refreshes_alone() {
        assert!(
            compile(
                &LinuxAction::RefreshPackageIndex {
                    manager: PackageManagerKind::Pacman
                },
                &SystemPaths::linux()
            )
            .is_err()
        );
    }

    #[test]
    fn compiled_commands_snapshot() {
        let rendered: Vec<serde_json::Value> = sample_actions()
            .iter()
            .map(|action| {
                let steps = compile(action, &SystemPaths::linux()).unwrap();
                serde_json::json!({
                    "action": action,
                    "steps": steps.iter().map(|s| match &s.kind {
                        StepKind::Run(spec) => serde_json::json!({
                            "run": format!("{} {}", spec.tool, spec.args.join(" ")),
                            "env": spec.env,
                        }),
                        other => serde_json::to_value(other).unwrap(),
                    }).collect::<Vec<_>>(),
                })
            })
            .collect();
        insta::assert_json_snapshot!(rendered);
    }
}
