//! `WindowsAction` → passos concretos. Função pura (os caminhos vêm de [`SystemPaths`], com
//! barras invertidas mesmo quando o teste roda no Linux).

use std::time::Duration;

use super::WindowsUpdateOptions;
use super::powershell::{self, PsScript};
use crate::error::Result;
use crate::exec::{CommandSpec, ExitMeaning, Tool};
use crate::paths::SystemPaths;
use crate::plan::{RecordOp, Step, Verification, WindowsAction};
use crate::platform::safe_path;

/// SIDs bem conhecidos (nomes como "Administradores" são localizados).
const ADMINISTRATORS: &str = "*S-1-5-32-544";
const SYSTEM: &str = "*S-1-5-18";
const USERS: &str = "*S-1-5-32-545";

pub(super) fn compile(
    action: &WindowsAction,
    paths: &SystemPaths,
    wu: WindowsUpdateOptions,
) -> Result<Vec<Step>> {
    Ok(match action {
        WindowsAction::PrepareSecureStore => {
            let mut steps = Vec::new();
            for dir in [&paths.root, &paths.backups, &paths.audit, &paths.runs] {
                steps.push(Step::record(
                    format!("Criar {dir}"),
                    RecordOp::CreateDir {
                        path: safe_path(dir.clone())?,
                    },
                ));
            }
            // Dono = Administradores: se um usuário comum tiver criado a pasta antes
            // ("squatting" em ProgramData), ele perde o controle sobre ela.
            steps.push(Step::run(
                icacls("Tornar Administradores donos da pasta protegida").args([
                    paths.root.as_str(),
                    "/setowner",
                    ADMINISTRATORS,
                    "/T",
                    "/C",
                    "/Q",
                ]),
            ));
            steps.push(Step::run(
                icacls("Restringir a ACL: Administradores e SYSTEM escrevem, Usuários só leem")
                    .args([
                        paths.root.as_str(),
                        "/inheritance:r",
                        "/grant:r",
                        &format!("{ADMINISTRATORS}:(OI)(CI)F"),
                        &format!("{SYSTEM}:(OI)(CI)F"),
                        &format!("{USERS}:(OI)(CI)RX"),
                        "/T",
                        "/C",
                        "/Q",
                    ]),
            ));
            steps
        }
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
        } => vec![
            Step::verify(
                format!("Conferir o SHA-256 de {inf}"),
                Verification::Sha256 {
                    path: inf.clone(),
                    expected: *inf_sha256,
                },
            ),
            Step::verify(
                format!("Verificar a assinatura ({policy}) do catálogo referenciado por {inf}"),
                Verification::DriverPackageSignature {
                    inf: inf.clone(),
                    policy: *policy,
                },
            ),
        ],
        WindowsAction::InstallDriverPackage { inf, inf_sha256 } => vec![
            // Conferido de novo imediatamente antes de instalar (sem TOCTOU).
            Step::verify(
                format!("Conferir o SHA-256 de {inf} antes de instalar"),
                Verification::Sha256 {
                    path: inf.clone(),
                    expected: *inf_sha256,
                },
            ),
            Step::run(pnputil(format!("Instalar o pacote de driver {inf}")).args([
                "/add-driver",
                inf.as_str(),
                "/install",
            ])),
        ],
        WindowsAction::InstallWindowsUpdate {
            update_id,
            revision,
        } => vec![Step::run(privileged_script(
            "win.wu-install",
            &powershell::WU_INSTALL,
            format!("Baixar e instalar pelo Windows Update a atualização {update_id}"),
            &serde_json::json!({
                "updateId": update_id,
                "revision": revision,
                "direct": wu.query_microsoft_directly,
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
                // reinstala o melhor que sobrou — o antigo.
                Step::run(
                    pnputil(format!("Reinstalar {published_name} a partir do backup")).args([
                        "/add-driver",
                        exported.as_str(),
                        "/subdirs",
                        "/install",
                    ]),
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
            }
            steps
        }
    })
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
    use crate::validate::{BackupSlotName, OemInf, RestorePointLabel, SafePath, Sha256Digest};

    fn paths() -> SystemPaths {
        SystemPaths::windows(r"C:\ProgramData")
    }

    fn sample_actions() -> Vec<WindowsAction> {
        let slot = BackupSlotName::from_str("20261127T120000Z-0193a3f2").unwrap();
        let inf = SafePath::from_str(r"C:\Drivers\Intel\Netwtw10.inf").unwrap();
        let digest = Sha256Digest::of(b"inf");
        vec![
            WindowsAction::PrepareSecureStore,
            WindowsAction::CreateRestorePoint {
                label: RestorePointLabel::from_str("DriverCalango: antes de 1 alteração").unwrap(),
            },
            WindowsAction::ExportDriver {
                published_name: OemInf::from_str("oem42.inf").unwrap(),
                slot: slot.clone(),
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
            for step in compile(&action, &paths(), WindowsUpdateOptions::default()).unwrap() {
                if let StepKind::Run(spec) = step.kind {
                    assert_eq!(spec.privilege, Privilege::Elevated, "{action:?}");
                    assert!(!spec.cancellable);
                }
            }
        }
    }

    #[test]
    fn install_rechecks_the_hash_right_before_pnputil() {
        let steps = compile(
            &sample_actions()[4],
            &paths(),
            WindowsUpdateOptions::default(),
        )
        .unwrap();
        assert!(matches!(
            steps[0].kind,
            StepKind::Verify(Verification::Sha256 { .. })
        ));
        assert!(matches!(steps[1].kind, StepKind::Run(_)));
    }

    #[test]
    fn compiled_commands_snapshot() {
        let rendered: Vec<serde_json::Value> = sample_actions()
            .iter()
            .map(|action| {
                let steps = compile(action, &paths(), WindowsUpdateOptions::default()).unwrap();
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
}
