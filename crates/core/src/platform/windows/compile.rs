//! `WindowsAction` → passos concretos. Função pura (os caminhos vêm de [`SystemPaths`], com
//! barras invertidas mesmo quando o teste roda no Linux).

use std::time::Duration;

use super::choco;
use super::powershell::{self, PsScript};
use crate::error::Result;
use crate::exec::{CommandSpec, ExitMeaning, Tool};
use crate::paths::SystemPaths;
use crate::plan::{PackageSpec, RecordOp, Step, Verification, WindowsAction};
use crate::platform::{create_dir_step, safe_path};
use crate::validate::{SafePath, Sha256Digest};

/// SIDs bem conhecidos (nomes como "Administradores" são localizados).
const ADMINISTRATORS: &str = "*S-1-5-32-544";
const SYSTEM: &str = "*S-1-5-18";
const USERS: &str = "*S-1-5-32-545";

/// Pasta protegida, sempre antes de qualquer plano: cria, recusa junções/links plantados por
/// quem criou a pasta antes (ProgramData aceita pastas de qualquer usuário) e redefine dono
/// e ACL por SID — Administradores e SYSTEM escrevem, Usuários só leem.
pub(super) fn bootstrap(paths: &SystemPaths) -> Result<Vec<Step>> {
    let root_path = safe_path(paths.root.clone())?;
    let mut steps = vec![
        create_dir_step(&paths.root, false)?,
        Step::record(
            format!("Recusar links e junções dentro de {}", paths.root),
            RecordOp::EnsureNoLinks {
                path: root_path.clone(),
            },
        ),
        // Passo não-recursivo com `/L`: fixa dono e ACL apenas na pasta raiz primeiro,
        // fechando a janela de corrida ("squatting" em ProgramData) sem nunca seguir links.
        Step::run(
            icacls("Tornar Administradores donos da raiz protegida (sem seguir links)").args([
                paths.root.as_str(),
                "/setowner",
                ADMINISTRATORS,
                "/L",
                "/C",
                "/Q",
            ]),
        ),
        Step::run(
            icacls("Restringir a ACL da raiz: Administradores e SYSTEM escrevem, Usuários só leem")
                .args([
                    paths.root.as_str(),
                    "/inheritance:r",
                    "/grant:r",
                    &format!("{ADMINISTRATORS}:(OI)(CI)F"),
                    &format!("{SYSTEM}:(OI)(CI)F"),
                    &format!("{USERS}:(OI)(CI)RX"),
                    "/L",
                    "/C",
                    "/Q",
                ]),
        ),
        // Revalida após fechar escrita de usuários comuns na raiz e antes de qualquer `/T`.
        Step::record(
            format!("Revalidar ausência de links dentro de {}", paths.root),
            RecordOp::EnsureNoLinks { path: root_path },
        ),
    ];
    for dir in [&paths.backups, &paths.audit, &paths.runs] {
        steps.push(create_dir_step(dir, false)?);
    }
    // Propaga dono e ACL recursivamente com `/L` (nunca segue links simbólicos ou junções).
    steps.push(Step::run(
        icacls("Tornar Administradores donos da pasta protegida").args([
            paths.root.as_str(),
            "/setowner",
            ADMINISTRATORS,
            "/T",
            "/L",
            "/C",
            "/Q",
        ]),
    ));
    steps.push(Step::run(
        icacls("Restringir a ACL: Administradores e SYSTEM escrevem, Usuários só leem").args([
            paths.root.as_str(),
            "/inheritance:r",
            "/grant:r",
            &format!("{ADMINISTRATORS}:(OI)(CI)F"),
            &format!("{SYSTEM}:(OI)(CI)F"),
            &format!("{USERS}:(OI)(CI)RX"),
            "/T",
            "/L",
            "/C",
            "/Q",
        ]),
    ));
    // Cópias de pacotes locais: nem leitura para Usuários (o worker copia de uma pasta do
    // usuário; mesmo que alguém o engane para copiar um arquivo protegido, ninguém o lê ali).
    let packages = paths.join(&paths.runs, &["packages"]);
    steps.push(create_dir_step(&packages, true)?);
    steps.push(Step::run(
        icacls("Pacotes copiados: só Administradores e SYSTEM acessam").args([
            packages.as_str(),
            "/inheritance:r",
            "/grant:r",
            &format!("{ADMINISTRATORS}:(OI)(CI)F"),
            &format!("{SYSTEM}:(OI)(CI)F"),
            "/T",
            "/L",
            "/C",
            "/Q",
        ]),
    ));
    let worker_tmp = paths.join(&paths.runs, &["tmp"]);
    steps.push(create_dir_step(&worker_tmp, true)?);
    steps.push(Step::run(
        icacls("Pasta temporária do worker: só Administradores e SYSTEM acessam").args([
            worker_tmp.as_str(),
            "/inheritance:r",
            "/grant:r",
            &format!("{ADMINISTRATORS}:(OI)(CI)F"),
            &format!("{SYSTEM}:(OI)(CI)F"),
            "/T",
            "/L",
            "/C",
            "/Q",
        ]),
    ));
    Ok(steps)
}

/// Cópia de um pacote local dentro da pasta protegida: `runs\packages\<sha256[..16]>\`.
fn staged(
    paths: &SystemPaths,
    inf: &SafePath,
    digest: &Sha256Digest,
) -> Result<(SafePath, SafePath)> {
    let hex = digest.to_string();
    let dir = paths.join(&paths.runs, &["packages", &hex[..16]]);
    let staged_inf = paths.join(&dir, &[inf.file_name()]);
    Ok((safe_path(dir)?, safe_path(staged_inf)?))
}

pub(super) fn compile(action: &WindowsAction, paths: &SystemPaths) -> Result<Vec<Step>> {
    Ok(match action {
        WindowsAction::CreateRestorePoint { label } => vec![Step::run(
            privileged_script(
                "win.restore-point",
                &powershell::RESTORE_POINT,
                format!("Criar ponto de restauração \"{label}\""),
                &serde_json::json!({ "label": label }),
            )
            .timeout(Duration::from_secs(10 * 60)),
        )],
        WindowsAction::ExportDriver {
            published_name,
            slot,
            ..
        } => {
            let dir = paths.join(
                &paths.backup_staging(slot),
                &["drivers", published_name.as_str()],
            );
            vec![
                Step::record(
                    format!("Criar {dir}"),
                    RecordOp::CreateDir {
                        path: safe_path(dir.clone())?,
                        private: false,
                    },
                ),
                Step::run(
                    pnputil(format!(
                        "Exportar o pacote {published_name} do Driver Store"
                    ))
                    .args([
                        "/export-driver",
                        published_name.as_str(),
                        dir.as_str(),
                    ]),
                ),
            ]
        }
        WindowsAction::VerifyDriverPackage {
            inf,
            inf_sha256,
            policy,
        } => {
            let (dir, copy) = staged(paths, inf, inf_sha256)?;
            let source = inf
                .parent()
                .map_or_else(|| inf.to_string(), |p| p.to_string());
            vec![
                Step::record(
                    format!("Copiar o pacote de {source} para {dir} (só administradores escrevem)"),
                    RecordOp::StagePackage {
                        inf: inf.clone(),
                        dest: dir,
                    },
                ),
                Step::verify(
                    format!("Conferir o SHA-256 de {copy}"),
                    Verification::Sha256 {
                        path: copy.clone(),
                        expected: *inf_sha256,
                    },
                ),
                Step::verify(
                    format!(
                        "Verificar a assinatura ({policy}) do catálogo referenciado por {copy}"
                    ),
                    Verification::DriverPackageSignature {
                        inf: copy,
                        policy: *policy,
                    },
                ),
            ]
        }
        WindowsAction::InstallDriverPackage { inf, inf_sha256 } => {
            // Instala a cópia verificada; o hash é conferido de novo logo antes.
            let (_, copy) = staged(paths, inf, inf_sha256)?;
            vec![
                Step::verify(
                    format!("Conferir o SHA-256 de {copy} antes de instalar"),
                    Verification::Sha256 {
                        path: copy.clone(),
                        expected: *inf_sha256,
                    },
                ),
                Step::run(
                    pnputil(format!("Instalar o pacote de driver {copy}"))
                        .args(["/add-driver", copy.as_str(), "/install"])
                        .exit_code(259, ExitMeaning::NothingToDo),
                ),
            ]
        }
        WindowsAction::InstallWindowsUpdate {
            update_id,
            revision,
            direct,
        } => vec![Step::run(privileged_script(
            "win.wu-install",
            &powershell::WU_INSTALL,
            format!("Baixar e instalar pelo Windows Update a atualização {update_id}"),
            &serde_json::json!({
                "updateId": update_id,
                "revision": revision,
                "direct": direct,
            }),
        ))],
        WindowsAction::RestoreDriver {
            backup,
            published_name,
            remove,
        } => {
            let exported = paths.join(
                &paths.backup_dir(&backup.0),
                &["drivers", published_name.as_str(), "*.inf"],
            );
            let mut steps = vec![
                Step::verify(
                    format!("Conferir os SHA-256 do backup {backup}"),
                    Verification::BackupIntact {
                        backup: backup.clone(),
                    },
                ),
                // Primeiro devolve o antigo ao Driver Store; depois remove o novo, e o PnP
                // reinstala o melhor que sobrou — o antigo. Exit code 259 (`ERROR_NO_MORE_ITEMS`)
                // é esperado aqui enquanto o driver mais novo ainda estiver ativo.
                Step::run(
                    pnputil(format!("Reinstalar {published_name} a partir do backup"))
                        .args(["/add-driver", exported.as_str(), "/subdirs", "/install"])
                        .exit_code(259, ExitMeaning::NothingToDo),
                ),
            ];
            if let Some(new) = remove {
                steps.push(Step::run(
                    pnputil(format!("Remover o driver novo ({new})")).args([
                        "/delete-driver",
                        new.as_str(),
                        "/uninstall",
                    ]),
                ));
                steps.push(Step::run(
                    pnputil("Reescanear dispositivos PnP para vincular o driver restaurado".into())
                        .arg("/scan-devices"),
                ));
            }
            steps
        }
        WindowsAction::SnapshotChoco { slot, packages } => {
            let mut steps = Vec::new();
            if !packages.is_empty() {
                steps.push(Step::run(choco::list_spec()));
            }
            steps.push(Step::record(
                format!("Registrar as versões Chocolatey no manifesto do backup {slot}"),
                RecordOp::StateSnapshot { slot: slot.clone() },
            ));
            steps
        }
        WindowsAction::ChocoUpgrade { packages } => packages
            .iter()
            .map(|pkg| Step::run(choco_upgrade(pkg, false)))
            .collect(),
        WindowsAction::ChocoRestore { packages } => packages
            .iter()
            .map(|pkg| Step::run(choco_upgrade(pkg, true)))
            .collect(),
        WindowsAction::DeleteDriverPackage { published_name } => vec![Step::run(
            pnputil(format!(
                "Remover pacote antigo {published_name} do Driver Store (sem /force)"
            ))
            .args(["/delete-driver", published_name.as_str()]),
        )],
    })
}

fn choco_upgrade(pkg: &PackageSpec, downgrade: bool) -> CommandSpec {
    let purpose = if downgrade {
        format!("Voltar {} para a versão do backup (Chocolatey)", pkg.name)
    } else {
        format!("Atualizar {} (Chocolatey)", pkg.name)
    };
    let mut spec = CommandSpec::privileged("choco.upgrade", Tool::Choco, purpose)
        .args([
            "upgrade",
            pkg.name.as_str(),
            "-y",
            "--no-progress",
            "--no-color",
        ])
        .exit_code(2, ExitMeaning::NothingToDo)
        .exit_code(1641, ExitMeaning::SuccessRebootRequired)
        .exit_code(3010, ExitMeaning::SuccessRebootRequired);
    if let Some(version) = &pkg.version {
        spec = spec.args(["--version", version.as_str()]);
    }
    if downgrade {
        spec = spec.arg("--allow-downgrade");
    }
    spec
}

fn pnputil(purpose: String) -> CommandSpec {
    CommandSpec::privileged("win.pnputil", Tool::PnpUtil, purpose)
        .exit_code(3010, ExitMeaning::SuccessRebootRequired)
}

fn icacls(purpose: &'static str) -> CommandSpec {
    CommandSpec::privileged("win.icacls", Tool::Icacls, purpose).timeout(Duration::from_secs(300))
}

fn privileged_script(
    key: &'static str,
    script: &PsScript,
    purpose: String,
    params: &serde_json::Value,
) -> CommandSpec {
    powershell::command(
        CommandSpec::privileged(key, Tool::WindowsPowerShell, purpose),
        script,
        params,
    )
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::*;
    use crate::backup::BackupId;
    use crate::exec::{Privilege, display_args};
    use crate::plan::{SignaturePolicy, StepKind};
    use crate::validate::{BackupSlotName, DeviceInstanceId, OemInf, RestorePointLabel};

    fn paths() -> SystemPaths {
        SystemPaths::windows(r"C:\ProgramData")
    }

    fn sample_actions() -> Vec<WindowsAction> {
        let slot = BackupSlotName::from_str("20261127T120000Z-0193a3f2").unwrap();
        let inf = SafePath::from_str(r"C:\Drivers\Intel\Netwtw10.inf").unwrap();
        let digest = Sha256Digest::of(b"inf");
        vec![
            WindowsAction::CreateRestorePoint {
                label: RestorePointLabel::from_str("DriverCalango: antes de 1 alteração").unwrap(),
            },
            WindowsAction::ExportDriver {
                published_name: OemInf::from_str("oem42.inf").unwrap(),
                slot: slot.clone(),
                device: DeviceInstanceId::from_str(
                    r"PCI\VEN_10DE&DEV_2520&SUBSYS_0A1C1028\4&1A2B3C4D&0&0008",
                )
                .unwrap(),
            },
            WindowsAction::VerifyDriverPackage {
                inf: inf.clone(),
                inf_sha256: digest,
                policy: SignaturePolicy::RequireWhql,
            },
            WindowsAction::InstallDriverPackage {
                inf,
                inf_sha256: digest,
            },
            WindowsAction::InstallWindowsUpdate {
                update_id: uuid::Uuid::from_str("5f3cb6a2-8d4e-4f61-9c0b-2e7a1d93c4b8").unwrap(),
                revision: 201,
                direct: false,
            },
            WindowsAction::RestoreDriver {
                backup: BackupId(slot),
                published_name: OemInf::from_str("oem42.inf").unwrap(),
                remove: Some(OemInf::from_str("oem57.inf").unwrap()),
            },
        ]
    }

    #[test]
    fn every_mutating_command_is_privileged() {
        for action in sample_actions() {
            for step in compile(&action, &paths()).unwrap() {
                if let StepKind::Run(spec) = step.kind {
                    assert_eq!(spec.privilege, Privilege::Elevated, "{action:?}");
                    assert!(!spec.cancellable);
                }
            }
        }
    }

    #[test]
    fn install_rechecks_the_hash_right_before_pnputil() {
        let steps = compile(&sample_actions()[3], &paths()).unwrap();
        assert!(matches!(
            steps[0].kind,
            StepKind::Verify(Verification::Sha256 { .. })
        ));
        assert!(matches!(steps[1].kind, StepKind::Run(_)));
    }

    #[test]
    fn local_packages_are_verified_and_installed_from_the_protected_copy() {
        let actions = sample_actions();
        let verify = compile(&actions[2], &paths()).unwrap();
        let install = compile(&actions[3], &paths()).unwrap();
        let StepKind::Record(RecordOp::StagePackage { dest, .. }) = &verify[0].kind else {
            panic!("primeiro passo deve copiar o pacote");
        };
        assert!(
            dest.as_str()
                .starts_with(r"C:\ProgramData\DriverCalango\runs\packages\")
        );
        let StepKind::Run(pnputil) = &install[1].kind else {
            panic!("esperado pnputil");
        };
        assert!(
            pnputil.args[1].starts_with(dest.as_str()),
            "{:?}",
            pnputil.args
        );
    }

    #[test]
    fn direct_windows_update_flag_is_preserved_in_the_action_itself() {
        let action = WindowsAction::InstallWindowsUpdate {
            update_id: uuid::Uuid::from_str("5f3cb6a2-8d4e-4f61-9c0b-2e7a1d93c4b8").unwrap(),
            revision: 1,
            direct: true,
        };
        let steps = compile(&action, &paths()).unwrap();
        let StepKind::Run(spec) = &steps[0].kind else {
            panic!("esperado powershell");
        };
        assert!(spec.env["DRIVERCALANGO_PARAMS"].contains("\"direct\":true"));
    }

    #[test]
    fn bootstrap_refuses_links_before_changing_acls() {
        let steps = bootstrap(&paths()).unwrap();
        let no_links = steps
            .iter()
            .position(|s| matches!(s.kind, StepKind::Record(RecordOp::EnsureNoLinks { .. })))
            .unwrap();
        let first_icacls = steps
            .iter()
            .position(|s| matches!(&s.kind, StepKind::Run(spec) if spec.tool == Tool::Icacls))
            .unwrap();
        assert!(no_links < first_icacls);
    }

    #[test]
    fn compiled_commands_snapshot() {
        let rendered: Vec<serde_json::Value> = sample_actions()
            .iter()
            .map(|action| {
                let steps = compile(action, &paths()).unwrap();
                serde_json::json!({
                    "action": action,
                    "steps": steps.iter().map(|s| match &s.kind {
                        StepKind::Run(spec) => serde_json::json!({
                            "run": format!("{} {}", spec.tool, display_args(spec).join(" ")),
                            "env": spec.env,
                            "exit_codes": spec.exit_codes,
                        }),
                        other => serde_json::to_value(other).unwrap(),
                    }).collect::<Vec<_>>(),
                })
            })
            .collect();
        insta::assert_json_snapshot!(rendered);
    }

    #[test]
    fn delete_driver_package_never_passes_force() {
        let action = WindowsAction::DeleteDriverPackage {
            published_name: OemInf::from_str("oem12.inf").unwrap(),
        };
        let steps = compile(&action, &paths()).unwrap();
        assert_eq!(steps.len(), 1);
        let StepKind::Run(spec) = &steps[0].kind else {
            panic!("esperado pnputil");
        };
        assert_eq!(spec.tool, Tool::PnpUtil);
        assert_eq!(spec.args, ["/delete-driver", "oem12.inf"]);
        assert_eq!(spec.privilege, Privilege::Elevated);
    }
}
