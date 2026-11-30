//! Pacotes da distro: quais interessam (regras declarativas em `driver_packages.json`),
//! versões instaladas e atualizações disponíveis.
//!
//! O Rust **nunca compara versões de pacote**: as regras do dpkg, do rpm e do pacman são
//! complexas e diferentes entre si. Quem diz se há atualização é o próprio gerenciador
//! (`apt-get -s`, `dnf check-update`, `checkupdates`).

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;

use crate::error::Result;
use crate::exec::{CommandRunner, CommandSpec, ExecError, ExitMeaning, Tool};
use crate::model::{
    PackageCategory, PackageManagerKind, PackageRef, RebootRequirement, RiskLevel, ScanReport,
    SourceKind, SourceLocator, UpdateCandidate, UpdateKind, UpdateTarget,
};
use crate::plan::{LinuxAction, PackageSpec, PrivilegedAction};
use crate::platform::{
    Availability, PlannedInstall, Simulation, SourceOutcome, TrustModel, UpdateSource, warning,
};
use crate::progress::OpContext;
use crate::validate::{PackageName, PackageVersion};

pub(super) const LIST_KEY: &str = "pkg.list-installed";
pub(super) const CHECK_KEY: &str = "pkg.check-updates";
pub(super) const SIMULATE_KEY: &str = "pkg.simulate";

#[derive(Debug, Deserialize)]
struct Rules {
    apt: Vec<Rule>,
    dnf: Vec<Rule>,
    zypper: Vec<Rule>,
    pacman: Vec<Rule>,
}

#[derive(Debug, Deserialize)]
struct Rule {
    #[serde(rename = "match")]
    matcher: Matcher,
    value: String,
    category: PackageCategory,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Matcher {
    Exact,
    Prefix,
    Suffix,
}

static RULES: LazyLock<Rules> = LazyLock::new(|| {
    serde_json::from_str(include_str!("driver_packages.json"))
        .expect("driver_packages.json embutido é válido (coberto por teste)")
});

/// Converte a arquitetura do kernel/Rust (`x86_64`, `aarch64`, …) para o nome Debian
/// (`amd64`, `arm64`, …) usado em `${binary:Package}`.
pub(super) fn deb_arch(arch: &str) -> Option<&'static str> {
    match arch {
        "x86_64" | "amd64" => Some("amd64"),
        "aarch64" | "arm64" => Some("arm64"),
        "x86" | "i686" | "i386" => Some("i386"),
        "arm" | "armv7l" | "armhf" => Some("armhf"),
        "riscv64" => Some("riscv64"),
        "ppc64le" | "powerpc64le" => Some("ppc64el"),
        "s390x" => Some("s390x"),
        _ => None,
    }
}

/// Remove `:<arch_nativa>` emitido por `dpkg-query` (`${binary:Package}`) em pacotes
/// `Multi-Arch: same`, mantendo arquiteturas estrangeiras (ex.: `libgl1:i386`).
pub(super) fn normalize_apt_name<'a>(name: &'a str, native_deb_arch: Option<&str>) -> &'a str {
    if let (Some(native), Some((base, arch))) = (native_deb_arch, name.split_once(':'))
        && arch == native
    {
        return base;
    }
    name
}

/// Categoria do pacote segundo as regras; `None` = não interessa.
pub(super) fn classify(manager: PackageManagerKind, name: &str) -> Option<PackageCategory> {
    let base = if manager == PackageManagerKind::Apt {
        name.split_once(':').map_or(name, |(b, _)| b)
    } else {
        name
    };
    let rules = match manager {
        PackageManagerKind::Apt => &RULES.apt,
        PackageManagerKind::Dnf => &RULES.dnf,
        PackageManagerKind::Zypper => &RULES.zypper,
        PackageManagerKind::Pacman => &RULES.pacman,
    };
    rules
        .iter()
        .find(|rule| match rule.matcher {
            Matcher::Exact => base == rule.value,
            Matcher::Prefix => base.starts_with(&rule.value),
            Matcher::Suffix => base.ends_with(&rule.value),
        })
        .map(|rule| rule.category)
}

pub(super) fn list_spec(manager: PackageManagerKind) -> CommandSpec {
    match manager {
        PackageManagerKind::Apt => CommandSpec::read_only(
            LIST_KEY,
            Tool::DpkgQuery,
            "Listar pacotes instalados (dpkg-query)",
        )
        .args([
            "-W",
            r"-f=${binary:Package}\t${Version}\t${Architecture}\t${Status}\n",
        ]),
        PackageManagerKind::Dnf | PackageManagerKind::Zypper => {
            CommandSpec::read_only(LIST_KEY, Tool::Rpm, "Listar pacotes instalados (rpm)").args([
                "-qa",
                "--qf",
                r"%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\tinstalled\n",
            ])
        }
        PackageManagerKind::Pacman => {
            CommandSpec::read_only(LIST_KEY, Tool::Pacman, "Listar pacotes instalados (pacman)")
                .arg("-Q")
        }
    }
    .c_locale()
}

/// Pacotes instalados (`nome versão arquitetura`), sem os removidos com config restante.
fn parse_rows(
    manager: PackageManagerKind,
    text: &str,
    native_arch: Option<&str>,
) -> Vec<(String, String, Option<String>)> {
    let native_deb = (manager == PackageManagerKind::Apt)
        .then(|| native_arch.and_then(deb_arch))
        .flatten();
    text.lines()
        .filter_map(|line| {
            let (name, version, arch) = match manager {
                PackageManagerKind::Apt | PackageManagerKind::Dnf | PackageManagerKind::Zypper => {
                    let mut fields = line.split('\t');
                    let name = fields.next()?;
                    let version = fields.next()?;
                    let arch = fields.next().filter(|a| !a.is_empty() && *a != "(none)");
                    // dpkg: "install ok installed" (e não "deinstall ok config-files").
                    if fields.next()?.split_whitespace().last() != Some("installed") {
                        return None;
                    }
                    let name = if manager == PackageManagerKind::Apt {
                        normalize_apt_name(name, native_deb)
                    } else {
                        name
                    };
                    (name, version, arch)
                }
                PackageManagerKind::Pacman => {
                    let (name, version) = line.trim().split_once(' ')?;
                    (name, version, None)
                }
            };
            let version = match manager {
                PackageManagerKind::Dnf | PackageManagerKind::Zypper => {
                    version.strip_prefix("0:").unwrap_or(version)
                }
                _ => version,
            };
            Some((name.to_owned(), version.to_owned(), arch.map(str::to_owned)))
        })
        .collect()
}

/// Todos os pacotes instalados; `category` preenchida só para os que casam com as regras.
pub(super) fn parse_all(
    manager: PackageManagerKind,
    text: &str,
    native_arch: Option<&str>,
) -> Vec<PackageRef> {
    parse_rows(manager, text, native_arch)
        .into_iter()
        .map(|(name, version, arch)| PackageRef {
            manager,
            category: classify(manager, &name),
            name,
            version,
            arch,
        })
        .collect()
}

/// Pacotes instalados que casam com as regras.
#[cfg(test)]
pub(super) fn parse_installed(
    manager: PackageManagerKind,
    text: &str,
    native_arch: Option<&str>,
) -> Vec<PackageRef> {
    parse_all(manager, text, native_arch)
        .into_iter()
        .filter(|p| p.category.is_some())
        .collect()
}

/// Versões lidas pelo worker no momento do backup (mesmo formato da listagem).
pub(super) fn parse_snapshot(
    manager: PackageManagerKind,
    text: &str,
    native_arch: Option<&str>,
) -> Vec<PackageSpec> {
    parse_rows(manager, text, native_arch)
        .into_iter()
        .filter_map(|(name, version, _)| {
            Some(PackageSpec {
                name: PackageName::from_str(&name).ok()?,
                version: Some(PackageVersion::from_str(&version).ok()?),
            })
        })
        .collect()
}

pub(super) fn check_spec(
    manager: PackageManagerKind,
    packages: &[&str],
    has_checkupdates: bool,
) -> CommandSpec {
    let spec = match manager {
        PackageManagerKind::Apt => CommandSpec::read_only(
            CHECK_KEY,
            Tool::AptGet,
            "Simular a atualização dos pacotes de driver/firmware (apt-get -s, sem root)",
        )
        .args(["-s", "install", "--only-upgrade", "--"])
        .args(packages.iter().copied())
        .timeout(Duration::from_secs(120)),
        PackageManagerKind::Dnf => CommandSpec::read_only(
            CHECK_KEY,
            Tool::Dnf,
            "Verificar atualizações (dnf check-update)",
        )
        .args(["check-update", "-q", "--"])
        .args(packages.iter().copied())
        .exit_code(100, ExitMeaning::Success)
        .exit_code(0, ExitMeaning::NothingToDo)
        .timeout(Duration::from_secs(300)),
        PackageManagerKind::Zypper => CommandSpec::read_only(
            CHECK_KEY,
            Tool::Zypper,
            "Verificar atualizações (zypper list-updates)",
        )
        .args(["--non-interactive", "--no-refresh", "list-updates"])
        .exit_code(106, ExitMeaning::Success)
        .timeout(Duration::from_secs(180)),
        PackageManagerKind::Pacman if has_checkupdates => CommandSpec::read_only(
            CHECK_KEY,
            Tool::Checkupdates,
            "Verificar atualizações sem tocar no banco do sistema (checkupdates)",
        )
        .exit_code(2, ExitMeaning::NothingToDo)
        .timeout(Duration::from_secs(300)),
        PackageManagerKind::Pacman => CommandSpec::read_only(
            CHECK_KEY,
            Tool::Pacman,
            "Verificar atualizações na base local (pacman -Qu)",
        )
        .arg("-Qu")
        .exit_code(1, ExitMeaning::NothingToDo),
    };
    spec.c_locale()
}

pub(super) const CHECK_ALL_KEY: &str = "pkg.check-all";

/// Todas as atualizações disponíveis (não só as de driver), sem root.
pub(super) fn check_all_spec(manager: PackageManagerKind, has_checkupdates: bool) -> CommandSpec {
    let spec = match manager {
        PackageManagerKind::Apt => CommandSpec::read_only(
            CHECK_ALL_KEY,
            Tool::AptGet,
            "Simular a atualização de todos os pacotes (apt-get -s --with-new-pkgs upgrade, sem root)",
        )
        .args(["-s", "--with-new-pkgs", "upgrade"])
        .timeout(Duration::from_secs(180)),
        PackageManagerKind::Dnf => CommandSpec::read_only(
            CHECK_ALL_KEY,
            Tool::Dnf,
            "Verificar atualizações de todos os pacotes (dnf check-update)",
        )
        .args(["check-update", "-q"])
        .exit_code(100, ExitMeaning::Success)
        .exit_code(0, ExitMeaning::NothingToDo)
        .timeout(Duration::from_secs(300)),
        PackageManagerKind::Zypper => CommandSpec::read_only(
            CHECK_ALL_KEY,
            Tool::Zypper,
            "Verificar atualizações de todos os pacotes (zypper list-updates)",
        )
        .args(["--non-interactive", "--no-refresh", "list-updates"])
        .exit_code(106, ExitMeaning::Success)
        .timeout(Duration::from_secs(180)),
        PackageManagerKind::Pacman if has_checkupdates => CommandSpec::read_only(
            CHECK_ALL_KEY,
            Tool::Checkupdates,
            "Verificar atualizações sem tocar no banco do sistema (checkupdates)",
        )
        .exit_code(2, ExitMeaning::NothingToDo)
        .timeout(Duration::from_secs(300)),
        PackageManagerKind::Pacman => CommandSpec::read_only(
            CHECK_ALL_KEY,
            Tool::Pacman,
            "Verificar atualizações na base local (pacman -Qu)",
        )
        .arg("-Qu")
        .exit_code(1, ExitMeaning::NothingToDo),
    };
    spec.c_locale()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ChangeKind {
    Install,
    Remove,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Change {
    pub kind: ChangeKind,
    pub name: String,
    pub current: Option<String>,
    pub new: Option<String>,
    pub arch: Option<String>,
}

/// Linhas `Inst`/`Remv` da simulação do apt (formato conferido numa saída real):
/// `Inst nome [atual] (nova Origem:24.04/noble-updates, Origem:24.04/noble-security [amd64]) []`
pub(super) fn parse_apt_simulation(text: &str) -> Vec<Change> {
    text.lines().filter_map(parse_apt_line).collect()
}

/// Pacotes listados após `"The following packages have been kept back:"` (ex.: atualizações
/// faseadas no Ubuntu ou atualizações que exigiriam remover outro pacote).
pub(super) fn parse_apt_kept_back(text: &str) -> Vec<String> {
    let mut kept = Vec::new();
    let mut in_section = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("The following packages have been kept back:")
            || trimmed.starts_with("The following upgrades have been deferred due to phasing:")
        {
            in_section = true;
            continue;
        }
        if in_section {
            if line.starts_with(' ') || line.starts_with('\t') {
                kept.extend(trimmed.split_whitespace().map(str::to_owned));
            } else {
                in_section = false;
            }
        }
    }
    kept.sort();
    kept.dedup();
    kept
}

fn parse_apt_line(line: &str) -> Option<Change> {
    let (kind, rest) = match line.strip_prefix("Inst ") {
        Some(rest) => (ChangeKind::Install, rest),
        None => (ChangeKind::Remove, line.strip_prefix("Remv ")?),
    };
    let (name, mut rest) = rest
        .split_once(' ')
        .map_or((rest, ""), |(n, r)| (n, r.trim_start()));
    let mut current = None;
    if let Some((old, after)) = rest.strip_prefix('[').and_then(|r| r.split_once(']')) {
        current = Some(old.to_owned());
        rest = after.trim_start();
    }
    let (mut new, mut arch) = (None, None);
    if let Some((inside, _)) = rest.strip_prefix('(').and_then(|r| r.split_once(')')) {
        new = inside.split_whitespace().next().map(str::to_owned);
        arch = inside
            .rfind('[')
            .and_then(|i| inside[i + 1..].split_once(']'))
            .map(|(a, _)| a.to_owned());
    }
    Some(Change {
        kind,
        name: name.to_owned(),
        current,
        new,
        arch,
    })
}

/// `nome.arch   versão-release   repositório`; suporta linhas quebradas (nome longo sozinho na
/// linha seguido por `versão  repositório` na próxima) e para em "Obsoleting Packages".
pub(super) fn parse_dnf_check_update(text: &str) -> Vec<Change> {
    let mut changes = Vec::new();
    let mut pending_nevra: Option<&str> = None;
    for line in text.lines() {
        if line.starts_with("Obsoleting") {
            break;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        match cols.as_slice() {
            [nevra] if nevra.contains('.') && !line.starts_with(char::is_whitespace) => {
                pending_nevra = Some(*nevra);
            }
            [version, _repo] if pending_nevra.is_some() => {
                if let Some((name, arch)) = pending_nevra.take().and_then(|n| n.rsplit_once('.')) {
                    changes.push(Change {
                        kind: ChangeKind::Install,
                        name: name.to_owned(),
                        current: None,
                        new: Some((*version).to_owned()),
                        arch: Some(arch.to_owned()),
                    });
                }
            }
            [nevra, version, _repo] => {
                pending_nevra = None;
                let Some((name, arch)) = nevra.rsplit_once('.') else {
                    continue;
                };
                changes.push(Change {
                    kind: ChangeKind::Install,
                    name: name.to_owned(),
                    current: None,
                    new: Some((*version).to_owned()),
                    arch: Some(arch.to_owned()),
                });
            }
            _ => {
                pending_nevra = None;
            }
        }
    }
    changes
}

/// `zypper list-updates`: `v | Repo | Name | Current Version | Available Version | Arch`.
pub(super) fn parse_zypper_updates(text: &str) -> Vec<Change> {
    text.lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split('|').map(str::trim).collect();
            if cols.len() < 6 || cols[0] != "v" {
                return None;
            }
            let (name, current, available, arch) = (cols[2], cols[3], cols[4], cols[5]);
            if name.is_empty() || available.is_empty() {
                return None;
            }
            Some(Change {
                kind: ChangeKind::Install,
                name: name.to_owned(),
                current: (!current.is_empty()).then(|| current.to_owned()),
                new: Some(available.to_owned()),
                arch: (!arch.is_empty()).then(|| arch.to_owned()),
            })
        })
        .collect()
}

/// `checkupdates` / `pacman -Qu`: `nome atual -> nova` (pacotes `[ignored]` ficam de fora).
pub(super) fn parse_pacman_updates(text: &str) -> Vec<Change> {
    text.lines()
        .filter(|line| !line.contains("[ignored]"))
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            let [name, current, "->", new] = cols.as_slice() else {
                return None;
            };
            Some(Change {
                kind: ChangeKind::Install,
                name: (*name).to_owned(),
                current: Some((*current).to_owned()),
                new: Some((*new).to_owned()),
                arch: None,
            })
        })
        .collect()
}

fn candidate(pkg: &PackageRef, new_version: &str) -> UpdateCandidate {
    let category = pkg.category.unwrap_or(PackageCategory::Firmware);
    UpdateCandidate {
        id: format!("pkg:{}", pkg.name),
        kind: match category {
            PackageCategory::Firmware | PackageCategory::Microcode => UpdateKind::Firmware,
            PackageCategory::GpuDriver | PackageCategory::KernelModule => UpdateKind::Driver,
            PackageCategory::Kernel => UpdateKind::Package,
        },
        target: UpdateTarget::Package {
            name: pkg.name.clone(),
        },
        title: format!(
            "{} ({})",
            pkg.name,
            match category {
                PackageCategory::Kernel => "kernel",
                PackageCategory::Firmware => "firmware",
                PackageCategory::Microcode => "microcódigo da CPU",
                PackageCategory::GpuDriver => "driver de vídeo",
                PackageCategory::KernelModule => "módulo DKMS",
            }
        ),
        current_version: Some(pkg.version.clone()),
        available_version: Some(new_version.to_owned()),
        release_date: None,
        download_size: None,
        reboot: match category {
            PackageCategory::Kernel | PackageCategory::Microcode | PackageCategory::GpuDriver => {
                RebootRequirement::Required
            }
            PackageCategory::Firmware | PackageCategory::KernelModule => {
                RebootRequirement::Possible
            }
        },
        risk: match category {
            PackageCategory::Kernel | PackageCategory::GpuDriver => RiskLevel::Medium,
            _ => RiskLevel::Low,
        },
        urgency: None,
        description: None,
        locator: SourceLocator::DistroPackages {
            manager: pkg.manager,
            name: pkg.name.clone(),
            version: new_version.to_owned(),
        },
    }
}

/// Argumento de pacote com versão fixada no formato de cada gerenciador.
pub(super) fn pinned(manager: PackageManagerKind, spec: &PackageSpec) -> String {
    match (&spec.version, manager) {
        (Some(v), PackageManagerKind::Apt | PackageManagerKind::Zypper) => {
            format!("{}={v}", spec.name)
        }
        (Some(v), PackageManagerKind::Dnf) => format!("{}-{v}", spec.name),
        _ => spec.name.to_string(),
    }
}

/// Fonte "pacotes da distro": kernel, `linux-firmware`, microcódigo, drivers proprietários, DKMS.
#[derive(Debug)]
pub(super) struct DistroPackagesSource {
    pub runner: Arc<dyn CommandRunner>,
}

impl DistroPackagesSource {
    /// Visibilidade somente leitura para distros imutáveis (`rpm-ostree` / `transactional-update`).
    async fn check_immutable(&self, report: &ScanReport, ctx: &OpContext) -> Result<SourceOutcome> {
        let mut warnings = Vec::new();
        if report.capabilities.has(Tool::RpmOstree) {
            let spec = CommandSpec::read_only(
                "pkg.rpm-ostree-check",
                Tool::RpmOstree,
                "Verificar atualizações da imagem do sistema (rpm-ostree upgrade --check)",
            )
            .args(["upgrade", "--check"])
            .exit_code(77, ExitMeaning::NothingToDo)
            .c_locale()
            .timeout(Duration::from_secs(180));
            let output = self.runner.run(&spec, ctx).await?;
            if output.meaning == ExitMeaning::NothingToDo {
                return Ok(SourceOutcome::default());
            }
            if !output.succeeded() {
                return Err(ExecError::failed(&spec, &output).into());
            }
            if let Some(summary) = parse_rpm_ostree_check(&output.stdout_text()) {
                warnings.push(warning("rpm-ostree", summary));
            }
            return Ok(SourceOutcome {
                candidates: Vec::new(),
                warnings,
            });
        }
        if report.capabilities.has(Tool::TransactionalUpdate)
            && report.capabilities.has(Tool::Zypper)
        {
            let spec = check_all_spec(PackageManagerKind::Zypper, false);
            let output = self.runner.run(&spec, ctx).await?;
            if output.succeeded() && output.meaning != ExitMeaning::NothingToDo {
                let changes = parse_zypper_updates(&output.stdout_text());
                if !changes.is_empty() {
                    let driver_count = changes
                        .iter()
                        .filter(|c| classify(PackageManagerKind::Zypper, &c.name).is_some())
                        .count();
                    warnings.push(warning(
                        "transactional-update",
                        format!(
                            "{} atualização(ões) pendente(s) ({driver_count} de kernel/driver/firmware). \
                             Em distros imutáveis openSUSE, aplique via `sudo transactional-update up` e reinicie.",
                            changes.len()
                        ),
                    ));
                }
            }
        }
        Ok(SourceOutcome {
            candidates: Vec::new(),
            warnings,
        })
    }
}

pub(super) fn parse_rpm_ostree_check(text: &str) -> Option<String> {
    let mut version: Option<&str> = None;
    let mut diff: Option<&str> = None;
    let mut in_update = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("AvailableUpdate:") {
            in_update = true;
            continue;
        }
        if !in_update {
            continue;
        }
        if let Some(v) = trimmed.strip_prefix("Version:") {
            version = Some(v.trim());
        } else if let Some(d) = trimmed.strip_prefix("Diff:") {
            diff = Some(d.trim());
        }
    }
    match (version, diff) {
        (Some(v), Some(d)) => Some(format!(
            "Atualização de imagem disponível no rpm-ostree: {v} ({d}). Execute `rpm-ostree upgrade` e reinicie."
        )),
        (Some(v), None) => Some(format!(
            "Atualização de imagem disponível no rpm-ostree: {v}. Execute `rpm-ostree upgrade` e reinicie."
        )),
        (None, Some(d)) => Some(format!(
            "Atualização de imagem disponível no rpm-ostree ({d}). Execute `rpm-ostree upgrade` e reinicie."
        )),
        (None, None) => None,
    }
}

fn manager_of(report: &ScanReport) -> Option<PackageManagerKind> {
    report.system.distro.as_ref()?.package_manager
}

#[async_trait]
impl UpdateSource for DistroPackagesSource {
    fn kind(&self) -> SourceKind {
        SourceKind::DistroPackages
    }

    fn trust(&self) -> TrustModel {
        TrustModel::DelegatedToTool {
            verifier: "gerenciador de pacotes da distro (assinaturas GPG dos repositórios)",
        }
    }

    fn availability(&self, report: &ScanReport) -> Availability {
        if report.system.distro.as_ref().is_some_and(|d| d.immutable) {
            if report.capabilities.has(Tool::RpmOstree) {
                return Availability::Degraded {
                    reason: "distro imutável (rpm-ostree): visibilidade somente leitura; aplique atualizações com `rpm-ostree upgrade`".into(),
                };
            }
            if report.capabilities.has(Tool::TransactionalUpdate) {
                return Availability::Degraded {
                    reason: "distro imutável (transactional-update): visibilidade somente leitura; aplique com `sudo transactional-update up`".into(),
                };
            }
            return Availability::Unavailable {
                reason: "distro Linux imutável: atualizações do sistema base são gerenciadas via rpm-ostree / transactional-update".into(),
            };
        }
        match manager_of(report) {
            None => Availability::Unavailable {
                reason: "gerenciador de pacotes não identificado (apt, dnf, zypper ou pacman)"
                    .into(),
            },
            Some(PackageManagerKind::Pacman) if !report.capabilities.has(Tool::Checkupdates) => {
                Availability::Degraded {
                    reason: "sem `checkupdates` (pacman-contrib): usando a base local, que pode estar desatualizada".into(),
                }
            }
            Some(_) => Availability::Ready,
        }
    }

    async fn find_updates(&self, report: &ScanReport, ctx: &OpContext) -> Result<SourceOutcome> {
        if report.system.distro.as_ref().is_some_and(|d| d.immutable) {
            return self.check_immutable(report, ctx).await;
        }
        let Some(manager) = manager_of(report) else {
            return Ok(SourceOutcome::default());
        };
        let installed: BTreeMap<&str, &PackageRef> = report
            .inventory
            .driver_packages
            .iter()
            .filter(|p| p.manager == manager && PackageName::from_str(&p.name).is_ok())
            .map(|p| (p.name.as_str(), p))
            .collect();
        if installed.is_empty() {
            return Ok(SourceOutcome::default());
        }

        let names: Vec<&str> = installed.keys().copied().collect();
        let spec = check_spec(manager, &names, report.capabilities.has(Tool::Checkupdates));
        let output = self.runner.run(&spec, ctx).await?;
        let text = output.stdout_text();
        let changes = match output.meaning {
            ExitMeaning::NothingToDo => Vec::new(),
            _ if output.succeeded() => match manager {
                PackageManagerKind::Apt => parse_apt_simulation(&text),
                PackageManagerKind::Dnf => parse_dnf_check_update(&text),
                PackageManagerKind::Zypper => parse_zypper_updates(&text),
                PackageManagerKind::Pacman => parse_pacman_updates(&text),
            },
            _ => return Err(ExecError::failed(&spec, &output).into()),
        };

        let candidates = changes
            .iter()
            .filter(|c| c.kind == ChangeKind::Install)
            .filter(|c| manager != PackageManagerKind::Apt || c.current.is_some())
            .filter_map(|c| {
                Some(candidate(
                    installed.get(c.name.as_str())?,
                    c.new.as_deref()?,
                ))
            })
            .collect::<Vec<_>>();

        let mut warnings = Vec::new();
        if manager == PackageManagerKind::Pacman && !candidates.is_empty() {
            warnings.push(warning(
                "pacman",
                "no Arch não existe atualização parcial: aplicar estes itens executa `pacman -Syu` (sistema inteiro)",
            ));
        }
        if report.capabilities.secure_boot == Some(true)
            && candidates.iter().any(|c| c.kind == UpdateKind::Driver)
        {
            warnings.push(warning(
                "Secure Boot",
                "UEFI Secure Boot ativo: atualizações de drivers proprietários/DKMS exigem chave \
                 MOK registrada para carregar após reiniciar",
            ));
        }
        Ok(SourceOutcome {
            candidates,
            warnings,
        })
    }

    fn plan_install(&self, candidates: &[UpdateCandidate]) -> Result<Vec<PlannedInstall>> {
        let mut by_manager: BTreeMap<PackageManagerKind, (Vec<PackageSpec>, Vec<usize>)> =
            BTreeMap::new();
        for (index, candidate) in candidates.iter().enumerate() {
            if let SourceLocator::DistroPackages {
                manager,
                name,
                version,
            } = &candidate.locator
            {
                let entry = by_manager.entry(*manager).or_default();
                entry.0.push(PackageSpec {
                    name: PackageName::from_str(name)?,
                    version: Some(PackageVersion::from_str(version)?),
                });
                entry.1.push(index);
            }
        }
        Ok(by_manager
            .into_iter()
            .map(|(manager, (packages, indices))| {
                PlannedInstall::elevated(
                    PrivilegedAction::Linux(LinuxAction::UpgradePackages { manager, packages }),
                    indices,
                )
            })
            .collect())
    }
}

/// Fonte "pacotes do sistema": todos os pacotes que **não** são de driver/firmware/kernel
/// (navegador, bibliotecas, ferramentas), pelo mesmo gerenciador e com versões fixadas.
#[derive(Debug)]
pub(super) struct SystemPackagesSource {
    pub runner: Arc<dyn CommandRunner>,
}

#[async_trait]
impl UpdateSource for SystemPackagesSource {
    fn kind(&self) -> SourceKind {
        SourceKind::SystemPackages
    }

    fn trust(&self) -> TrustModel {
        TrustModel::DelegatedToTool {
            verifier: "gerenciador de pacotes da distro (assinaturas GPG dos repositórios)",
        }
    }

    fn availability(&self, report: &ScanReport) -> Availability {
        if report.system.distro.as_ref().is_some_and(|d| d.immutable) {
            return Availability::Unavailable {
                reason: "distro Linux imutável: atualizações do sistema base são gerenciadas via rpm-ostree / transactional-update".into(),
            };
        }
        match manager_of(report) {
            None => Availability::Unavailable {
                reason: "gerenciador de pacotes não identificado (apt, dnf, zypper ou pacman)"
                    .into(),
            },
            Some(PackageManagerKind::Pacman) if !report.capabilities.has(Tool::Checkupdates) => {
                Availability::Degraded {
                    reason: "sem `checkupdates` (pacman-contrib): usando a base local, que pode estar desatualizada".into(),
                }
            }
            Some(_) => Availability::Ready,
        }
    }

    async fn find_updates(&self, report: &ScanReport, ctx: &OpContext) -> Result<SourceOutcome> {
        let Some(manager) = manager_of(report) else {
            return Ok(SourceOutcome::default());
        };
        let spec = check_all_spec(manager, report.capabilities.has(Tool::Checkupdates));
        let output = self.runner.run(&spec, ctx).await?;
        let text = output.stdout_text();
        let changes = match output.meaning {
            ExitMeaning::NothingToDo => Vec::new(),
            _ if output.succeeded() => match manager {
                PackageManagerKind::Apt => parse_apt_simulation(&text),
                PackageManagerKind::Dnf => parse_dnf_check_update(&text),
                PackageManagerKind::Zypper => parse_zypper_updates(&text),
                PackageManagerKind::Pacman => parse_pacman_updates(&text),
            },
            _ => return Err(ExecError::failed(&spec, &output).into()),
        };
        let drivers: std::collections::BTreeSet<&str> = report
            .inventory
            .driver_packages
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        let installed: BTreeMap<&str, &PackageRef> = report
            .inventory
            .system_packages
            .iter()
            .map(|p| (p.name.as_str(), p))
            .collect();
        let mut seen = std::collections::BTreeSet::new();
        let candidates = changes
            .iter()
            .filter(|c| c.kind == ChangeKind::Install)
            .filter(|c| !drivers.contains(c.name.as_str()) && classify(manager, &c.name).is_none())
            .filter(|c| manager != PackageManagerKind::Apt || c.current.is_some())
            .filter(|c| PackageName::from_str(&c.name).is_ok())
            .filter(|c| seen.insert(c.name.clone()))
            .filter_map(|c| {
                let new = c.new.as_deref()?;
                let current = c
                    .current
                    .clone()
                    .or_else(|| installed.get(c.name.as_str()).map(|p| p.version.clone()));
                Some(UpdateCandidate {
                    id: format!("sys:{}", c.name),
                    kind: UpdateKind::Package,
                    target: UpdateTarget::Package {
                        name: c.name.clone(),
                    },
                    title: c.name.clone(),
                    current_version: current,
                    available_version: Some(new.to_owned()),
                    release_date: None,
                    download_size: None,
                    reboot: RebootRequirement::No,
                    risk: RiskLevel::Low,
                    urgency: None,
                    description: None,
                    locator: SourceLocator::SystemPackages {
                        manager,
                        name: c.name.clone(),
                        version: new.to_owned(),
                    },
                })
            })
            .collect::<Vec<_>>();
        let mut warnings = Vec::new();
        if manager == PackageManagerKind::Apt && output.succeeded() {
            let kept = parse_apt_kept_back(&text);
            if !kept.is_empty() {
                warnings.push(warning(
                    "apt",
                    format!(
                        "pacote(s) retido(s) pelo apt (atualização faseada ou requer remoção): {}",
                        kept.join(", ")
                    ),
                ));
            }
        }
        if manager == PackageManagerKind::Pacman && !candidates.is_empty() {
            warnings.push(warning(
                "pacman",
                "no Arch não existe atualização parcial: aplicar qualquer item executa `pacman -Syu` (sistema inteiro)",
            ));
        }
        Ok(SourceOutcome {
            candidates,
            warnings,
        })
    }

    fn plan_install(&self, candidates: &[UpdateCandidate]) -> Result<Vec<PlannedInstall>> {
        let mut by_manager: BTreeMap<PackageManagerKind, (Vec<PackageSpec>, Vec<usize>)> =
            BTreeMap::new();
        for (index, candidate) in candidates.iter().enumerate() {
            if let SourceLocator::SystemPackages {
                manager,
                name,
                version,
            } = &candidate.locator
            {
                let entry = by_manager.entry(*manager).or_default();
                entry.0.push(PackageSpec {
                    name: PackageName::from_str(name)?,
                    version: Some(PackageVersion::from_str(version)?),
                });
                entry.1.push(index);
            }
        }
        Ok(by_manager
            .into_iter()
            .map(|(manager, (packages, indices))| {
                PlannedInstall::elevated(
                    PrivilegedAction::Linux(LinuxAction::UpgradePackages { manager, packages }),
                    indices,
                )
            })
            .collect())
    }
}

/// Simulação nativa do apt (sem root): mostra também as dependências que mudariam.
pub(super) async fn simulate(
    runner: &dyn CommandRunner,
    action: &PrivilegedAction,
    ctx: &OpContext,
) -> Result<Option<Simulation>> {
    // Mesmas opções de seleção do comando real (compile.rs), trocando `-y` por `-s`.
    let (mode, packages) = match action {
        PrivilegedAction::Linux(LinuxAction::UpgradePackages {
            manager: PackageManagerKind::Apt,
            packages,
        }) => (Some("--only-upgrade"), packages),
        PrivilegedAction::Linux(LinuxAction::InstallPackages {
            manager: PackageManagerKind::Apt,
            packages,
        }) => (None, packages),
        PrivilegedAction::Linux(LinuxAction::RestorePackages {
            manager: PackageManagerKind::Apt,
            packages,
        }) => (Some("--allow-downgrades"), packages),
        _ => return Ok(None),
    };
    let spec = CommandSpec::read_only(
        SIMULATE_KEY,
        Tool::AptGet,
        "Simular a transação (apt-get -s, sem root)",
    )
    .args(["-s", "install"])
    .args(mode)
    .arg("--")
    .args(packages.iter().map(|p| pinned(PackageManagerKind::Apt, p)))
    .c_locale()
    .timeout(Duration::from_secs(120));
    let output = runner.run(&spec, ctx).await?;
    let lines = if output.succeeded() {
        output
            .stdout_text()
            .lines()
            .filter(|l| {
                l.starts_with("Inst ") || l.starts_with("Remv ") || l.contains(" upgraded,")
            })
            .map(str::to_owned)
            .collect()
    } else {
        vec![format!("a simulação falhou: {}", output.stderr_summary())]
    };
    Ok(Some(Simulation {
        tool: Tool::AptGet,
        title: "Simulação do apt, executada agora sem root".into(),
        lines,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_rules_parse_and_classify() {
        assert_eq!(
            classify(PackageManagerKind::Apt, "linux-firmware"),
            Some(PackageCategory::Firmware)
        );
        assert_eq!(
            classify(PackageManagerKind::Apt, "nvidia-driver-550"),
            Some(PackageCategory::GpuDriver)
        );
        assert_eq!(
            classify(PackageManagerKind::Apt, "v4l2loopback-dkms"),
            Some(PackageCategory::KernelModule)
        );
        assert_eq!(classify(PackageManagerKind::Apt, "bash"), None);
        assert_eq!(
            classify(PackageManagerKind::Pacman, "linux"),
            Some(PackageCategory::Kernel)
        );
        assert_eq!(
            classify(PackageManagerKind::Pacman, "linux-api-headers"),
            None
        );
        assert_eq!(
            classify(PackageManagerKind::Dnf, "iwlwifi-mvm-firmware"),
            Some(PackageCategory::Firmware)
        );
    }

    #[test]
    fn parses_dpkg_listing_and_ignores_removed_packages() {
        let text = "bash\t5.2.21-2ubuntu4\tamd64\tinstall ok installed\n\
linux-firmware\t20240318.git3b128b60-0ubuntu2.3\tamd64\tinstall ok installed\n\
nvidia-driver-535\t535.183.01-0ubuntu0.24.04.1\tamd64\tdeinstall ok config-files\n\
nvidia-driver-550\t550.120-0ubuntu0.24.04.1\tamd64\tinstall ok installed\n";
        let pkgs = parse_installed(PackageManagerKind::Apt, text, Some("x86_64"));
        let names: Vec<&str> = pkgs.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["linux-firmware", "nvidia-driver-550"]);
        assert_eq!(pkgs[0].category, Some(PackageCategory::Firmware));
    }

    #[test]
    fn normalizes_apt_multiarch_same_and_keeps_foreign_arch() {
        let text = concat!(
            "libc6:amd64\t2.39-0ubuntu8\tamd64\tinstall ok installed\n",
            "libc6:i386\t2.39-0ubuntu8\ti386\tinstall ok installed\n",
            "nvidia-driver-550:amd64\t550.120-0ubuntu0.24.04.1\tamd64\tinstall ok installed\n",
            "nvidia-driver-550:i386\t550.120-0ubuntu0.24.04.1\ti386\tinstall ok installed\n",
        );
        let all = parse_all(PackageManagerKind::Apt, text, Some("x86_64"));
        let names: Vec<&str> = all.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "libc6",
                "libc6:i386",
                "nvidia-driver-550",
                "nvidia-driver-550:i386"
            ]
        );
        assert_eq!(all[2].category, Some(PackageCategory::GpuDriver));
        assert_eq!(all[3].category, Some(PackageCategory::GpuDriver));

        let snap = parse_snapshot(PackageManagerKind::Apt, text, Some("x86_64"));
        let snap_names: Vec<&str> = snap.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            snap_names,
            [
                "libc6",
                "libc6:i386",
                "nvidia-driver-550",
                "nvidia-driver-550:i386"
            ]
        );
    }

    #[test]
    fn parses_rpm_ostree_upgrade_check_summary() {
        let out = concat!(
            "State: idle\n",
            "AvailableUpdate:\n",
            "  Version: 41.20261128.0 (2026-11-28T01:00:00Z)\n",
            "  Commit: deadbeef\n",
            "  Diff: 12 upgraded, 1 added\n",
        );
        let summary = parse_rpm_ostree_check(out).expect("deveria detectar update");
        assert!(summary.contains("41.20261128.0"));
        assert!(summary.contains("12 upgraded, 1 added"));
        assert!(parse_rpm_ostree_check("No updates available.\n").is_none());
    }

    #[test]
    fn rpm_epoch_zero_is_hidden() {
        let pkgs = parse_installed(
            PackageManagerKind::Dnf,
            "kernel-core\t0:6.11.5-300.fc41\tx86_64\tinstalled\n",
            Some("x86_64"),
        );
        assert_eq!(pkgs[0].version, "6.11.5-300.fc41");
    }

    /// Linhas copiadas de uma execução real de `apt-get -s install --only-upgrade`.
    #[test]
    fn parses_real_apt_simulation() {
        let text = "NOTE: This is only a simulation!\n\
8 upgraded, 0 newly installed, 0 to remove and 38 not upgraded.\n\
Inst libgprofng0 [2.42-4ubuntu2.10] (2.42-4ubuntu2.11 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64]) []\n\
Inst binutils-x86-64-linux-gnu [2.42-4ubuntu2.10] (2.42-4ubuntu2.11 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64]) [binutils:amd64 ]\n\
Inst linux-image-6.8.0-47-generic (6.8.0-47.47 Ubuntu:24.04/noble-updates [amd64])\n\
Conf libgprofng0 (2.42-4ubuntu2.11 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\n\
Remv linux-image-6.8.0-40-generic [6.8.0-40.40]\n";
        let changes = parse_apt_simulation(text);
        assert_eq!(changes.len(), 4);
        assert_eq!(changes[0].name, "libgprofng0");
        assert_eq!(changes[0].current.as_deref(), Some("2.42-4ubuntu2.10"));
        assert_eq!(changes[0].new.as_deref(), Some("2.42-4ubuntu2.11"));
        assert_eq!(changes[0].arch.as_deref(), Some("amd64"));
        assert_eq!(changes[2].current, None, "pacote novo (dependência)");
        assert_eq!(changes[3].kind, ChangeKind::Remove);
    }

    #[test]
    fn parses_dnf_and_pacman_listings() {
        let dnf = "\nkernel-core.x86_64          6.11.6-300.fc41          updates\n\
linux-firmware.noarch       20241110-1.fc41          updates\n\
Obsoleting Packages\n\
kernel.x86_64  6.11.6-300.fc41  updates\n";
        let changes = parse_dnf_check_update(dnf);
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0].name, "kernel-core");
        assert_eq!(changes[1].arch.as_deref(), Some("noarch"));

        let pacman =
            "linux 6.11.5.arch1-1 -> 6.11.6.arch1-1\nnvidia 565.57.01-1 -> 565.77-1 [ignored]\n";
        let changes = parse_pacman_updates(pacman);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].new.as_deref(), Some("6.11.6.arch1-1"));
    }

    #[test]
    fn parses_apt_kept_back_and_phased_packages() {
        let text = concat!(
            "Reading package lists...\n",
            "The following packages have been kept back:\n",
            "  firefox libgl1:i386\n",
            "  mesa-vulkan-drivers\n",
            "The following upgrades have been deferred due to phasing:\n",
            "  gnome-shell\n",
            "0 upgraded, 0 newly installed, 0 to remove and 4 not upgraded.\n",
        );
        assert_eq!(
            parse_apt_kept_back(text),
            [
                "firefox",
                "gnome-shell",
                "libgl1:i386",
                "mesa-vulkan-drivers"
            ]
        );
    }

    #[test]
    fn parses_zypper_list_updates_and_classifies() {
        let zypper = "\
Loading repository data...
Reading installed packages...
S | Repository       | Name            | Current Version | Available Version | Arch
--+------------------+-----------------+-----------------+-------------------+-------
v | Main Update Repo | kernel-default  | 6.11.4-1.1      | 6.11.5-1.1        | x86_64
v | Main Update Repo | MozillaFirefox  | 131.0-1.1       | 132.0-1.1         | x86_64
";
        let changes = parse_zypper_updates(zypper);
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0].name, "kernel-default");
        assert_eq!(changes[0].new.as_deref(), Some("6.11.5-1.1"));
        assert_eq!(
            classify(PackageManagerKind::Zypper, "kernel-default"),
            Some(PackageCategory::Kernel)
        );
        assert_eq!(classify(PackageManagerKind::Zypper, "MozillaFirefox"), None);
    }
}
