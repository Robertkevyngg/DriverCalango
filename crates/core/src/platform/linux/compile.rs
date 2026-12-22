//! `LinuxAction` → passos concretos. Função pura: o `--dry-run` mostra exatamente o que o
//! worker elevado executará.

use super::{flatpak, fwupd, packages, snap};
use crate::error::{CoreError, Result};
use crate::exec::{CommandSpec, ExitMeaning, Tool};
use crate::model::{FlatpakInstallation, PackageManagerKind};
use crate::plan::{LinuxAction, PackageSpec, RecordOp, Step};
use crate::validate::PackageName;

/// Conflito de arquivo de configuração: mantém o do usuário, sem perguntar (como o
/// `unattended-upgrades`). Não desliga nenhuma verificação de assinatura.
const APT_KEEP_CONFIG: [&str; 4] = [
    "-o",
    "Dpkg::Options::=--force-confdef",
    "-o",
    "Dpkg::Options::=--force-confold",
];

pub(super) fn compile(action: &LinuxAction) -> Result<Vec<Step>> {
    use PackageManagerKind::{Apt, Dnf, Pacman, Zypper};
    Ok(match action {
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
            Zypper => privileged(
                "pkg.refresh",
                Tool::Zypper,
                "Atualizar os repositórios (zypper refresh)",
            )
            .args(["--non-interactive", "refresh"]),
            Pacman => {
                return Err(CoreError::Policy(
                    "no Arch o índice só é sincronizado junto com `pacman -Syu`".into(),
                ));
            }
        })],
        LinuxAction::FwupdRefresh => vec![Step::run(
            privileged(
                "fwupd.refresh",
                Tool::Fwupdmgr,
                "Atualizar os metadados locais de firmware (fwupdmgr refresh)",
            )
            .arg("refresh")
            .exit_code(2, ExitMeaning::NothingToDo),
        )],
        LinuxAction::SnapshotState {
            slot,
            manager,
            packages,
            firmware,
            snaps,
            flatpaks,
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
            if !snaps.is_empty() {
                steps.push(Step::run(snap::list_spec()));
            }
            if !flatpaks.is_empty() {
                steps.push(Step::run(flatpak::list_spec(FlatpakInstallation::System)));
            }
            steps.push(Step::record(
                format!("Registrar as versões atuais no manifesto do backup {slot}"),
                RecordOp::StateSnapshot { slot: slot.clone() },
            ));
            steps
        }
        LinuxAction::UpgradePackages { manager, packages } => {
            let spec = match manager {
                Apt => apt("pkg.upgrade", "Atualizar pacotes (apt-get)")
                    .args(["--only-upgrade", "--"])
                    .args(pinned_all(Apt, packages)),
                Dnf => privileged("pkg.upgrade", Tool::Dnf, "Atualizar pacotes (dnf)")
                    .args(["upgrade", "-y", "--"])
                    .args(pinned_all(Dnf, packages)),
                Zypper => privileged("pkg.upgrade", Tool::Zypper, "Atualizar pacotes (zypper)")
                    .args(["--non-interactive", "update", "--"])
                    .args(pinned_all(Zypper, packages))
                    .exit_code(102, ExitMeaning::SuccessRebootRequired)
                    .exit_code(103, ExitMeaning::Success),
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
                Apt => apt("pkg.install", "Instalar pacotes (apt-get)")
                    .arg("--")
                    .args(pinned_all(Apt, packages)),
                Dnf => privileged("pkg.install", Tool::Dnf, "Instalar pacotes (dnf)")
                    .args(["install", "-y", "--"])
                    .args(pinned_all(Dnf, packages)),
                Zypper => privileged("pkg.install", Tool::Zypper, "Instalar pacotes (zypper)")
                    .args(["--non-interactive", "install", "--"])
                    .args(pinned_all(Zypper, packages))
                    .exit_code(102, ExitMeaning::SuccessRebootRequired)
                    .exit_code(103, ExitMeaning::Success),
                // Sem `-y`: instalar um pacote novo com o banco atual não é atualização parcial.
                Pacman => privileged("pkg.install", Tool::Pacman, "Instalar pacotes (pacman)")
                    .args(["-S", "--needed", "--noconfirm", "--"])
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
                .args(["--allow-downgrades", "--"])
                .args(pinned_all(Apt, packages)),
                Dnf => privileged(
                    "pkg.restore",
                    Tool::Dnf,
                    "Voltar pacotes às versões do backup (dnf)",
                )
                .args(["downgrade", "-y", "--"])
                .args(pinned_all(Dnf, packages)),
                Zypper => privileged(
                    "pkg.restore",
                    Tool::Zypper,
                    "Voltar pacotes às versões do backup (zypper)",
                )
                .args(["--non-interactive", "install", "--oldpackage", "--"])
                .args(pinned_all(Zypper, packages))
                .exit_code(102, ExitMeaning::SuccessRebootRequired)
                .exit_code(103, ExitMeaning::Success),
                Pacman => {
                    return Err(CoreError::Unsupported(
                        "no Arch o rollback reinstala os arquivos do cache do pacman (RestoreFromPacmanCache)"
                            .into(),
                    ));
                }
            };
            vec![Step::run(spec)]
        }
        LinuxAction::RestoreFromPacmanCache { files } => vec![Step::run(
            privileged(
                "pkg.restore-cache",
                Tool::Pacman,
                "Reinstalar as versões do backup a partir do cache do pacman",
            )
            .args(["-U", "--noconfirm"])
            .args(files.iter().map(ToString::to_string)),
        )],
        LinuxAction::SnapRefresh { snaps } => vec![Step::run(
            privileged("snap.refresh", Tool::Snap, "Atualizar snaps (snap refresh)")
                .arg("refresh")
                .args(snaps.iter().map(ToString::to_string)),
        )],
        LinuxAction::SnapInstall { snaps } => vec![Step::run(
            privileged(
                "snap.install",
                Tool::Snap,
                "Instalar snaps do kit (snap install)",
            )
            .arg("install")
            .args(snaps.iter().map(ToString::to_string)),
        )],
        LinuxAction::SnapRevert { snap, revision } => vec![Step::run(
            privileged(
                "snap.revert",
                Tool::Snap,
                format!("Voltar o snap {snap} para a revisão {revision}"),
            )
            .args(["revert", snap.as_str(), &format!("--revision={revision}")]),
        )],
        LinuxAction::FlatpakUpdate {
            flatpak_ref,
            commit,
        } => vec![Step::run(flatpak::update_spec(
            FlatpakInstallation::System,
            flatpak_ref,
            commit.as_ref(),
            format!("Atualizar o Flatpak {flatpak_ref}"),
        ))],
        LinuxAction::FlatpakInstall {
            flatpak_ref,
            remote,
        } => vec![Step::run(flatpak::install_spec(
            FlatpakInstallation::System,
            flatpak_ref,
            remote.as_ref(),
            format!("Instalar o Flatpak {flatpak_ref} do kit"),
        ))],
        LinuxAction::FlatpakRollback {
            flatpak_ref,
            commit,
        } => vec![Step::run(flatpak::update_spec(
            FlatpakInstallation::System,
            flatpak_ref,
            Some(commit),
            format!("Voltar o Flatpak {flatpak_ref} ao commit do backup"),
        ))],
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
        LinuxAction::FwupdUpdate {
            device_id,
            version,
            legacy_fwupd,
        } => vec![Step::run(fwupd_install(
            device_id.as_str(),
            version.as_str(),
            false,
            *legacy_fwupd,
        ))],
        LinuxAction::FwupdDowngrade {
            device_id,
            version,
            legacy_fwupd,
        } => vec![Step::run(fwupd_install(
            device_id.as_str(),
            version.as_str(),
            true,
            *legacy_fwupd,
        ))],
        LinuxAction::PinPackages {
            manager,
            packages,
            pin,
        } => {
            let names = packages.iter().map(ToString::to_string);
            let spec = match manager {
                Apt => privileged(
                    "pkg.pin",
                    Tool::AptMark,
                    if *pin {
                        "Travar pacotes no APT (apt-mark hold)"
                    } else {
                        "Destravar pacotes no APT (apt-mark unhold)"
                    },
                )
                .arg(if *pin { "hold" } else { "unhold" })
                .args(names),
                Dnf => privileged(
                    "pkg.pin",
                    Tool::Dnf,
                    if *pin {
                        "Travar pacotes no DNF (dnf versionlock add)"
                    } else {
                        "Destravar pacotes no DNF (dnf versionlock delete)"
                    },
                )
                .args(["versionlock", if *pin { "add" } else { "delete" }, "-y"])
                .args(names),
                Zypper => privileged(
                    "pkg.pin",
                    Tool::Zypper,
                    if *pin {
                        "Travar pacotes no Zypper (zypper addlock)"
                    } else {
                        "Destravar pacotes no Zypper (zypper removelock)"
                    },
                )
                .args([
                    "--non-interactive",
                    if *pin { "addlock" } else { "removelock" },
                ])
                .args(names),
                Pacman => {
                    return Err(CoreError::Unsupported(
                        "no Arch/pacman o travamento de pacotes é feito via IgnorePkg em /etc/pacman.conf; use a trava do DriverCalango"
                            .into(),
                    ));
                }
            };
            vec![Step::run(spec)]
        }
        LinuxAction::RemoveOldKernels { manager, packages } => {
            let names = packages.iter().map(ToString::to_string);
            let spec = match manager {
                Apt => privileged(
                    "pkg.purge-kernels",
                    Tool::AptGet,
                    "Remover pacotes de kernel antigos (apt-get purge)",
                )
                .args(["purge", "-y", "--"])
                .args(names)
                .env("DEBIAN_FRONTEND", "noninteractive"),
                Dnf => privileged(
                    "pkg.purge-kernels",
                    Tool::Dnf,
                    "Remover pacotes de kernel antigos (dnf remove)",
                )
                .args(["remove", "-y", "--"])
                .args(names),
                Zypper => privileged(
                    "pkg.purge-kernels",
                    Tool::Zypper,
                    "Remover pacotes de kernel antigos (zypper remove)",
                )
                .args(["--non-interactive", "remove", "--"])
                .args(names)
                .exit_code(102, ExitMeaning::SuccessRebootRequired)
                .exit_code(103, ExitMeaning::Success),
                Pacman => {
                    return Err(CoreError::Unsupported(
                        "limpeza automática de kernels antigos não se aplica ao Arch/pacman".into(),
                    ));
                }
            };
            vec![Step::run(spec)]
        }
        LinuxAction::AutoremovePackages { manager } => {
            let spec = match manager {
                Apt => privileged(
                    "pkg.autoremove",
                    Tool::AptGet,
                    "Remover dependências órfãs (apt-get autoremove)",
                )
                .args(["autoremove", "-y"])
                .env("DEBIAN_FRONTEND", "noninteractive"),
                Dnf => privileged(
                    "pkg.autoremove",
                    Tool::Dnf,
                    "Remover dependências órfãs (dnf autoremove)",
                )
                .args(["autoremove", "-y"]),
                Zypper | Pacman => {
                    return Err(CoreError::Unsupported(format!(
                        "limpeza automática de órfãos (autoremove) não é suportada para {manager}"
                    )));
                }
            };
            vec![Step::run(spec)]
        }
        LinuxAction::RemoveDisabledSnaps { snaps } => snaps
            .iter()
            .map(|entry| {
                Step::run(
                    privileged(
                        "snap.remove-revision",
                        Tool::Snap,
                        format!(
                            "Remover revisão desabilitada {} do snap {}",
                            entry.revision, entry.snap
                        ),
                    )
                    .args([
                        "remove",
                        entry.snap.as_str(),
                        &format!("--revision={}", entry.revision),
                    ]),
                )
            })
            .collect(),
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
            r"-f=${binary:Package}\t${Version}\t${Architecture}\t${Status}\n",
        ])
        .args(names),
        PackageManagerKind::Dnf | PackageManagerKind::Zypper => CommandSpec::read_only(
            "pkg.snapshot",
            Tool::Rpm,
            "Registrar versões instaladas (rpm)",
        )
        // `rpm -qa` sempre sai com 0 (diferente de `rpm -q <pkgs>`, que retorna a contagem de
        // pacotes ausentes e abortava quando >= 2 pacotes ainda não estavam instalados).
        .args([
            "-qa",
            "--qf",
            r"%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\tinstalled\n",
        ]),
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

/// `fwupd >= 2.0`: `fwupdmgr install <id> <versão>` (versão exata mostrada no dry-run).
/// `fwupd 1.x` (Ubuntu 24.04/Debian 12/RHEL 9): `fwupdmgr update <id>` / `downgrade <id>`.
fn fwupd_install(
    device_id: &str,
    version: &str,
    downgrade: bool,
    legacy_fwupd: bool,
) -> CommandSpec {
    let purpose = if downgrade {
        format!("Voltar o firmware para {version} (fwupd)")
    } else {
        format!("Instalar o firmware {version} (fwupd)")
    };
    if legacy_fwupd {
        let subcmd = if downgrade { "downgrade" } else { "update" };
        let mut spec = privileged("fwupd.install", Tool::Fwupdmgr, purpose)
            .args([subcmd, device_id, "--assume-yes", "--no-reboot-check"])
            .exit_code(2, ExitMeaning::NothingToDo);
        if downgrade {
            spec = spec.arg("--allow-older");
        }
        return spec;
    }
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

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::*;
    use crate::plan::StepKind;
    use crate::validate::{
        BackupSlotName, FirmwareVersion, FlatpakCommit, FlatpakRef, FwupdDeviceId, KernelRelease,
        PackageVersion, PacmanCacheFile, SnapName, SnapRevision, UbuntuDriverName,
    };

    fn spec(name: &str, version: Option<&str>) -> PackageSpec {
        PackageSpec {
            name: PackageName::from_str(name).unwrap(),
            version: version.map(|v| PackageVersion::from_str(v).unwrap()),
        }
    }

    pub(crate) fn sample_actions() -> Vec<LinuxAction> {
        let fw = FwupdDeviceId::from_str("362301da643102b9f38477387e2193e57abaa590").unwrap();
        let flatpak = FlatpakRef::from_str("app/org.mozilla.firefox/x86_64/stable").unwrap();
        let commit = FlatpakCommit::from_str(&"ab".repeat(32)).unwrap();
        let mut actions = vec![
            LinuxAction::SnapshotState {
                slot: BackupSlotName::from_str("20261127T120000Z-0193a3f2").unwrap(),
                manager: Some(PackageManagerKind::Apt),
                packages: vec![PackageName::from_str("linux-firmware").unwrap()],
                firmware: true,
                snaps: vec![SnapName::from_str("firefox").unwrap()],
                flatpaks: vec![flatpak.clone()],
            },
            LinuxAction::RestoreFromPacmanCache {
                files: vec![
                    PacmanCacheFile::from_str(
                        "/var/cache/pacman/pkg/linux-6.11.5.arch1-1-x86_64.pkg.tar.zst",
                    )
                    .unwrap(),
                ],
            },
            LinuxAction::SnapRefresh {
                snaps: vec![SnapName::from_str("firefox").unwrap()],
            },
            LinuxAction::SnapRevert {
                snap: SnapName::from_str("firefox").unwrap(),
                revision: SnapRevision::from_str("4136").unwrap(),
            },
            LinuxAction::FlatpakUpdate {
                flatpak_ref: flatpak.clone(),
                commit: Some(commit.clone()),
            },
            LinuxAction::FlatpakRollback {
                flatpak_ref: flatpak,
                commit,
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
                legacy_fwupd: false,
            },
            LinuxAction::FwupdDowngrade {
                device_id: fw,
                version: FirmwareVersion::from_str("RQR12.10_B0032").unwrap(),
                legacy_fwupd: false,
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
                compile(&action)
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
        let upgrade = compile(&LinuxAction::UpgradePackages {
            manager: PackageManagerKind::Apt,
            packages: vec![spec("linux-firmware", Some("20241110-1"))],
        })
        .unwrap();
        let StepKind::Run(apt) = &upgrade[0].kind else {
            panic!("esperado comando")
        };
        assert!(apt.args.contains(&"linux-firmware=20241110-1".to_owned()));
    }

    #[test]
    fn arch_never_partial_upgrades_or_refreshes_alone() {
        assert!(
            compile(&LinuxAction::RefreshPackageIndex {
                manager: PackageManagerKind::Pacman
            })
            .is_err()
        );
    }

    #[test]
    fn zypper_commands_are_privileged_pinned_and_safe() {
        let actions = [
            LinuxAction::RefreshPackageIndex {
                manager: PackageManagerKind::Zypper,
            },
            LinuxAction::UpgradePackages {
                manager: PackageManagerKind::Zypper,
                packages: vec![spec("kernel-firmware", Some("20241110-1"))],
            },
            LinuxAction::InstallPackages {
                manager: PackageManagerKind::Zypper,
                packages: vec![spec("nvidia-driver", None)],
            },
            LinuxAction::RestorePackages {
                manager: PackageManagerKind::Zypper,
                packages: vec![spec("kernel-firmware", Some("20241001-1"))],
            },
        ];
        for action in &actions {
            let steps = compile(action).unwrap();
            let StepKind::Run(spec) = &steps[0].kind else {
                panic!("esperado comando zypper");
            };
            assert_eq!(spec.privilege, crate::exec::Privilege::Elevated);
            assert!(!spec.cancellable);
            assert!(
                !spec
                    .args
                    .iter()
                    .any(|a| a == "--no-gpg-checks" || a == "--force")
            );
            if !matches!(action, LinuxAction::RefreshPackageIndex { .. }) {
                assert_eq!(
                    spec.meaning_of(Some(102)),
                    ExitMeaning::SuccessRebootRequired
                );
                assert_eq!(spec.meaning_of(Some(103)), ExitMeaning::Success);
            }
        }
    }

    #[test]
    fn compiled_commands_snapshot() {
        let rendered: Vec<serde_json::Value> = sample_actions()
            .iter()
            .map(|action| {
                let steps = compile(action).unwrap();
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

    #[test]
    fn pin_kernel_cleanup_and_orphan_actions_compile_safely() {
        let pin = compile(&LinuxAction::PinPackages {
            manager: PackageManagerKind::Apt,
            packages: vec![PackageName::from_str("nvidia-driver-560").unwrap()],
            pin: true,
        })
        .unwrap();
        let StepKind::Run(spec) = &pin[0].kind else {
            panic!("esperado comando apt-mark");
        };
        assert_eq!(spec.tool, Tool::AptMark);
        assert_eq!(spec.args, ["hold", "nvidia-driver-560"]);
        assert_eq!(spec.privilege, crate::exec::Privilege::Elevated);

        let purge = compile(&LinuxAction::RemoveOldKernels {
            manager: PackageManagerKind::Apt,
            packages: vec![PackageName::from_str("linux-image-6.8.0-44-generic").unwrap()],
        })
        .unwrap();
        let StepKind::Run(spec) = &purge[0].kind else {
            panic!("esperado comando apt-get purge");
        };
        assert_eq!(spec.tool, Tool::AptGet);
        assert_eq!(
            spec.args,
            ["purge", "-y", "--", "linux-image-6.8.0-44-generic"]
        );

        let autoremove = compile(&LinuxAction::AutoremovePackages {
            manager: PackageManagerKind::Apt,
        })
        .unwrap();
        let StepKind::Run(spec) = &autoremove[0].kind else {
            panic!("esperado comando apt-get autoremove");
        };
        assert_eq!(spec.args, ["autoremove", "-y"]);

        let snap_rm = compile(&LinuxAction::RemoveDisabledSnaps {
            snaps: vec![crate::plan::SnapRemoval {
                snap: SnapName::from_str("firefox").unwrap(),
                revision: SnapRevision::from_str("4136").unwrap(),
            }],
        })
        .unwrap();
        let StepKind::Run(spec) = &snap_rm[0].kind else {
            panic!("esperado comando snap remove");
        };
        assert_eq!(spec.tool, Tool::Snap);
        assert_eq!(spec.args, ["remove", "firefox", "--revision=4136"]);
    }
}
