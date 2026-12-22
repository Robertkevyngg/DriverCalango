//! Linux: limpeza segura de kernels antigos, saúde de órfãos (`apt autoremove` / revisões
//! desabilitadas de Snap), leitura de holds do SO (`apt-mark` / `zypper` / `dnf`), espaço em
//! disco (`df`) e verificação de chave MOK (`mokutil`).

use std::cmp::Ordering;

use crate::error::{CoreError, Result};
use crate::exec::{CommandRunner, CommandSpec, ExitMeaning, Tool};
use crate::model::{Capabilities, DisabledSnap, InstalledKernel, OrphanReport, PackageManagerKind};
use crate::progress::OpContext;

pub(super) const DF_KEY: &str = "linux.df";
pub(super) const MOKUTIL_KEY: &str = "linux.mokutil";
pub(super) const KERNELS_LIST_KEY: &str = "linux.kernels.list";
pub(super) const APT_AUTOREMOVE_SIM_KEY: &str = "linux.apt.autoremove-sim";
pub(super) const SNAP_LIST_ALL_KEY: &str = "linux.snap.list-all";
pub(super) const OS_HOLDS_KEY: &str = "linux.pkg.holds";

pub(super) fn df_spec(path: &str) -> CommandSpec {
    CommandSpec::read_only(
        DF_KEY,
        Tool::Df,
        format!("Consultar espaço livre em {path} (df)"),
    )
    .args(["-PB1", path])
    .c_locale()
}

/// Analisa a saída de `df -PB1 <path>` e devolve os bytes disponíveis (coluna 4 = Available).
pub(super) fn parse_df_available_bytes(text: &str) -> Option<u64> {
    let data_line = text.lines().skip(1).find(|line| !line.trim().is_empty())?;
    let cols: Vec<&str> = data_line.split_whitespace().collect();
    // POSIX `df -PB1`: Filesystem 1B-blocks Used Available Capacity Mounted-on
    cols.get(3)?.parse::<u64>().ok()
}

pub(super) fn mokutil_spec() -> CommandSpec {
    CommandSpec::read_only(
        MOKUTIL_KEY,
        Tool::Mokutil,
        "Consultar chaves MOK registradas (mokutil --list-enrolled)",
    )
    .arg("--list-enrolled")
    .c_locale()
    // `mokutil --list-enrolled` sai com 255 quando nenhuma chave MOK foi registrada ainda.
    .exit_code(255, ExitMeaning::NothingToDo)
}

pub(super) fn parse_mok_enrolled(text: &str, meaning: ExitMeaning) -> Option<bool> {
    if meaning == ExitMeaning::NothingToDo {
        return Some(false);
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("moklistrt is empty") || lower.contains("mok is empty") {
        return Some(false);
    }
    if lower.contains("sha1 fingerprint") || lower.contains("subject:") || lower.contains("[key ") {
        return Some(true);
    }
    None
}

/// Verifica se o nome de pacote corresponde a um pacote versionado de kernel (nunca um
/// metapacote como `linux-image-generic` ou `linux-image-amd64`).
pub fn is_versioned_kernel_package(name: &str) -> bool {
    let prefixes = [
        "linux-image-unsigned-",
        "linux-image-",
        "linux-headers-",
        "linux-modules-extra-",
        "linux-modules-",
        "kernel-core-",
        "kernel-default-",
        "kernel-modules-",
        "kernel-",
    ];
    let Some(rest) = prefixes.iter().find_map(|p| name.strip_prefix(p)) else {
        return false;
    };
    rest.chars().next().is_some_and(|c| c.is_ascii_digit())
}

fn extract_kernel_version(package: &str) -> String {
    for prefix in [
        "linux-image-unsigned-",
        "linux-image-",
        "kernel-core-",
        "kernel-default-",
        "kernel-",
    ] {
        if let Some(rest) = package.strip_prefix(prefix) {
            return rest.to_owned();
        }
    }
    package.to_owned()
}

fn compare_kernel_versions(a: &str, b: &str) -> Ordering {
    let parse_nums = |s: &str| -> Vec<u64> {
        s.split(|c: char| !c.is_ascii_digit())
            .filter(|t| !t.is_empty())
            .filter_map(|t| t.parse::<u64>().ok())
            .collect()
    };
    let na = parse_nums(a);
    let nb = parse_nums(b);
    na.cmp(&nb).then_with(|| a.cmp(b))
}

fn matches_running(kernel_version: &str, running: Option<&str>) -> bool {
    let Some(running) = running.map(str::trim).filter(|r| !r.is_empty()) else {
        return false;
    };
    kernel_version == running
        || running.starts_with(kernel_version)
        || kernel_version.starts_with(running)
}

/// Classifica os kernels instalados: marca o em execução (`running`), mantém o mais novo
/// restante como `fallback`, e marca os mais antigos como `removable`.
pub(super) fn classify_kernels(
    raw: Vec<(String, u64)>,
    running_kernel: Option<&str>,
) -> Vec<InstalledKernel> {
    let mut kernels: Vec<InstalledKernel> = raw
        .into_iter()
        .filter(|(pkg, _)| is_versioned_kernel_package(pkg))
        .map(|(package, size_bytes)| {
            let version = extract_kernel_version(&package);
            let running = matches_running(&version, running_kernel);
            InstalledKernel {
                package,
                version,
                size_bytes,
                running,
                fallback: false,
                removable: false,
            }
        })
        .collect();
    // Ordena do mais recente para o mais antigo.
    kernels.sort_by(|a, b| {
        compare_kernel_versions(&b.version, &a.version).then_with(|| a.package.cmp(&b.package))
    });
    kernels.dedup_by(|a, b| a.package == b.package);

    let has_running = kernels.iter().any(|k| k.running);
    let mut fallback_assigned = false;
    for k in &mut kernels {
        if k.running {
            continue;
        }
        if !fallback_assigned {
            k.fallback = true;
            fallback_assigned = true;
        } else if has_running {
            // Só marca para remoção se identificamos com certeza o kernel em execução!
            k.removable = true;
        }
    }
    kernels
}

pub(super) fn parse_dpkg_kernels(text: &str) -> Vec<(String, u64)> {
    text.lines()
        .filter_map(|line| {
            let mut cols = line.split('\t');
            let pkg = cols.next()?.trim();
            let status = cols.next()?.trim();
            let kb = cols
                .next()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);
            if status != "install ok installed" {
                return None;
            }
            if !pkg.starts_with("linux-image-") {
                return None;
            }
            Some((pkg.to_owned(), kb.saturating_mul(1024)))
        })
        .collect()
}

pub(super) fn parse_rpm_kernels(text: &str) -> Vec<(String, u64)> {
    text.lines()
        .filter_map(|line| {
            let (pkg, size_str) = line.split_once('\t')?;
            let pkg = pkg.trim();
            let size = size_str.trim().parse::<u64>().unwrap_or(0);
            Some((pkg.to_owned(), size))
        })
        .collect()
}

pub(super) async fn list_installed_kernels(
    runner: &dyn CommandRunner,
    capabilities: &Capabilities,
    manager: Option<PackageManagerKind>,
    running_kernel: Option<&str>,
    ctx: &OpContext,
) -> Result<Vec<InstalledKernel>> {
    let Some(manager) = manager else {
        return Ok(Vec::new());
    };
    match manager {
        PackageManagerKind::Apt => {
            if !capabilities.has(Tool::DpkgQuery) {
                return Ok(Vec::new());
            }
            let spec = CommandSpec::read_only(
                KERNELS_LIST_KEY,
                Tool::DpkgQuery,
                "Listar pacotes de kernel instalados (dpkg-query)",
            )
            .args([
                "-W",
                "-f=${Package}\t${Status}\t${Installed-Size}\n",
                "linux-image-*",
            ])
            .c_locale()
            .exit_code(1, ExitMeaning::NothingToDo);
            let out = runner.run(&spec, ctx).await?;
            if out.meaning == ExitMeaning::NothingToDo {
                return Ok(Vec::new());
            }
            Ok(classify_kernels(
                parse_dpkg_kernels(&out.stdout_text()),
                running_kernel,
            ))
        }
        PackageManagerKind::Dnf | PackageManagerKind::Zypper => {
            if !capabilities.has(Tool::Rpm) {
                return Ok(Vec::new());
            }
            let spec = CommandSpec::read_only(
                KERNELS_LIST_KEY,
                Tool::Rpm,
                "Listar pacotes de kernel instalados (rpm)",
            )
            .args([
                "-q",
                "--qf",
                "%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\t%{SIZE}\n",
                "kernel-core",
                "kernel-default",
            ])
            .c_locale()
            .exit_code(1, ExitMeaning::Success);
            let out = runner.run(&spec, ctx).await?;
            Ok(classify_kernels(
                parse_rpm_kernels(&out.stdout_text()),
                running_kernel,
            ))
        }
        PackageManagerKind::Pacman => Ok(Vec::new()),
    }
}

/// Analisa `apt-get -s autoremove` (somente-leitura) e extrai os nomes de pacotes `Remv <pkg>`.
pub(super) fn parse_apt_autoremove_sim(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Remv ")
            && let Some(pkg) = rest.split_whitespace().next()
            && !pkg.is_empty()
            && !out.iter().any(|p| p == pkg)
        {
            out.push(pkg.to_owned());
        }
    }
    out.sort();
    out
}

/// Analisa `snap list --all` e extrai revisões antigas com `disabled` na coluna `Notes`.
pub(super) fn parse_disabled_snaps(text: &str) -> Vec<DisabledSnap> {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let Some(header) = lines.next() else {
        return Vec::new();
    };
    let titles: Vec<&str> = header.split_whitespace().collect();
    let col = |name: &str| titles.iter().position(|t| *t == name);
    let (Some(name_i), Some(ver_i), Some(rev_i), Some(notes_i)) =
        (col("Name"), col("Version"), col("Rev"), col("Notes"))
    else {
        return Vec::new();
    };
    lines
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let notes = *fields.get(notes_i)?;
            if !notes.split(',').any(|tag| tag.trim() == "disabled") {
                return None;
            }
            Some(DisabledSnap {
                name: (*fields.get(name_i)?).to_owned(),
                version: (*fields.get(ver_i)?).to_owned(),
                revision: (*fields.get(rev_i)?).to_owned(),
            })
        })
        .collect()
}

pub(super) async fn check_orphans(
    runner: &dyn CommandRunner,
    capabilities: &Capabilities,
    manager: Option<PackageManagerKind>,
    ctx: &OpContext,
) -> Result<OrphanReport> {
    let mut report = OrphanReport::default();
    if manager == Some(PackageManagerKind::Apt) && capabilities.has(Tool::AptGet) {
        let spec = CommandSpec::read_only(
            APT_AUTOREMOVE_SIM_KEY,
            Tool::AptGet,
            "Simular limpeza de pacotes órfãos (apt-get -s autoremove)",
        )
        .args(["-s", "autoremove"])
        .c_locale();
        if let Ok(out) = runner.run(&spec, ctx).await
            && out.succeeded()
        {
            report.apt_autoremove = parse_apt_autoremove_sim(&out.stdout_text());
        }
    }
    if capabilities.has(Tool::Snap) {
        let spec = CommandSpec::read_only(
            SNAP_LIST_ALL_KEY,
            Tool::Snap,
            "Listar revisões antigas desabilitadas de Snaps (snap list --all)",
        )
        .args(["list", "--all"])
        .c_locale();
        if let Ok(out) = runner.run(&spec, ctx).await
            && out.succeeded()
        {
            report.disabled_snaps = parse_disabled_snaps(&out.stdout_text());
        }
    }
    Ok(report)
}

pub(super) async fn list_os_holds(
    runner: &dyn CommandRunner,
    capabilities: &Capabilities,
    manager: Option<PackageManagerKind>,
    ctx: &OpContext,
) -> Result<Vec<String>> {
    let Some(manager) = manager else {
        return Ok(Vec::new());
    };
    match manager {
        PackageManagerKind::Apt if capabilities.has(Tool::AptMark) => {
            let spec = CommandSpec::read_only(
                OS_HOLDS_KEY,
                Tool::AptMark,
                "Listar pacotes travados no APT (apt-mark showhold)",
            )
            .arg("showhold")
            .c_locale();
            let out = runner.run(&spec, ctx).await?;
            if !out.succeeded() {
                return Err(CoreError::Policy(out.stderr_summary()));
            }
            Ok(out
                .stdout_text()
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect())
        }
        PackageManagerKind::Zypper if capabilities.has(Tool::Zypper) => {
            let spec = CommandSpec::read_only(
                OS_HOLDS_KEY,
                Tool::Zypper,
                "Listar travas de pacotes (zypper locks)",
            )
            .args(["--non-interactive", "locks"])
            .c_locale();
            let out = runner.run(&spec, ctx).await?;
            if !out.succeeded() {
                return Ok(Vec::new());
            }
            Ok(out
                .stdout_text()
                .lines()
                .filter_map(|line| {
                    let cols: Vec<&str> = line.split('|').map(str::trim).collect();
                    if cols.len() >= 2
                        && cols[0].chars().all(|c| c.is_ascii_digit())
                        && !cols[0].is_empty()
                    {
                        Some(cols[1].to_owned())
                    } else {
                        None
                    }
                })
                .collect())
        }
        PackageManagerKind::Dnf if capabilities.has(Tool::Dnf) => {
            let spec = CommandSpec::read_only(
                OS_HOLDS_KEY,
                Tool::Dnf,
                "Listar travas do DNF (dnf versionlock list)",
            )
            .args(["versionlock", "list"])
            .c_locale();
            let Ok(out) = runner.run(&spec, ctx).await else {
                return Ok(Vec::new());
            };
            if !out.succeeded() {
                return Ok(Vec::new());
            }
            Ok(out
                .stdout_text()
                .lines()
                .map(str::trim)
                .filter(|l| {
                    !l.is_empty() && !l.starts_with("Last metadata") && !l.starts_with("Updating")
                })
                .map(str::to_owned)
                .collect())
        }
        _ => Ok(Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_df_and_mokutil_outputs() {
        let df_out = "Filesystem     1B-blocks        Used   Available Capacity Mounted on\n\
                      /dev/nvme0n1p2 250000000000 100000000000 150000000000 40% /\n";
        assert_eq!(parse_df_available_bytes(df_out), Some(150_000_000_000));
        assert_eq!(
            parse_mok_enrolled("[key 1]\nSHA1 Fingerprint: ab:cd", ExitMeaning::Success),
            Some(true)
        );
        assert_eq!(
            parse_mok_enrolled("MokListRT is empty", ExitMeaning::NothingToDo),
            Some(false)
        );
    }

    #[test]
    fn classifies_old_kernels_preserving_running_and_fallback() {
        let dpkg = "\
linux-image-generic\tinstall ok installed\t16
linux-image-6.8.0-44-generic\tinstall ok installed\t15000
linux-image-6.8.0-45-generic\tinstall ok installed\t15200
linux-image-6.8.0-47-generic\tinstall ok installed\t15500
linux-image-6.8.0-48-generic\tinstall ok installed\t15600
linux-image-6.8.0-40-generic\tdeinstall ok config-files\t0
";
        let kernels = classify_kernels(parse_dpkg_kernels(dpkg), Some("6.8.0-48-generic"));
        assert_eq!(kernels.len(), 4, "meta-pacote e deinstall ficam de fora");
        assert!(kernels[0].running && !kernels[0].removable);
        assert_eq!(kernels[0].package, "linux-image-6.8.0-48-generic");
        assert!(kernels[1].fallback && !kernels[1].removable);
        assert_eq!(kernels[1].package, "linux-image-6.8.0-47-generic");
        assert!(kernels[2].removable);
        assert!(kernels[3].removable);
    }

    #[test]
    fn parses_apt_autoremove_and_disabled_snaps() {
        let apt = "Reading package lists...\n\
                   Remv libold-dev [1.2-1]\n\
                   Remv linux-headers-6.8.0-44 [6.8.0-44.44]\n";
        assert_eq!(
            parse_apt_autoremove_sim(apt),
            vec!["libold-dev", "linux-headers-6.8.0-44"]
        );

        let snaps = "\
Name     Version  Rev   Tracking       Publisher   Notes
firefox  131.0    5091  latest/stable  mozilla✓    -
firefox  130.0    4955  latest/stable  mozilla✓    disabled
core22   20240823 1612  latest/stable  canonical✓  base,disabled
";
        let disabled = parse_disabled_snaps(snaps);
        assert_eq!(disabled.len(), 2);
        assert_eq!(disabled[0].name, "firefox");
        assert_eq!(disabled[0].revision, "4955");
        assert_eq!(disabled[1].name, "core22");
    }
}
