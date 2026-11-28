//! Sistema: `/etc/os-release`, kernel, identificação da máquina/boot e privilégio.

use std::collections::BTreeMap;
use std::path::Path;

use super::fs::{HostFs, read_trimmed};
use crate::exec::Tool;
use crate::model::{
    Capabilities, DistroInfo, HostFingerprint, PackageManagerKind, Platform, ScanWarning,
    SystemInfo,
};
use crate::platform::warning;

pub(super) fn read_system(fs: &dyn HostFs, caps: &Capabilities) -> (SystemInfo, Vec<ScanWarning>) {
    let mut warnings = Vec::new();

    let os_release = ["/etc/os-release", "/usr/lib/os-release"]
        .iter()
        .find_map(|path| fs.read_to_string(Path::new(path)).ok())
        .map(|text| parse_os_release(&text))
        .unwrap_or_else(|| {
            warnings.push(warning(
                "os-release",
                "sem /etc/os-release: distro desconhecida",
            ));
            BTreeMap::new()
        });
    let get = |key: &str| os_release.get(key).cloned();

    let distro = get("ID").map(|id| {
        let id_like: Vec<String> = get("ID_LIKE")
            .map(|v| v.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
        DistroInfo {
            package_manager: detect_package_manager(&id, &id_like, caps),
            id,
            id_like,
            version_id: get("VERSION_ID"),
        }
    });

    let kernel = read_trimmed(fs, Path::new("/proc/sys/kernel/osrelease"));
    let arch = read_trimmed(fs, Path::new("/proc/sys/kernel/arch"))
        .unwrap_or_else(|| std::env::consts::ARCH.to_owned());

    let machine_id = ["/etc/machine-id", "/var/lib/dbus/machine-id"]
        .iter()
        .find_map(|path| read_trimmed(fs, Path::new(path)))
        .or_else(|| read_trimmed(fs, Path::new("/proc/sys/kernel/hostname")))
        .unwrap_or_default();
    let boot_id =
        read_trimmed(fs, Path::new("/proc/sys/kernel/random/boot_id")).unwrap_or_default();
    if machine_id.is_empty() || boot_id.is_empty() {
        warnings.push(warning(
            "machine-id",
            "não foi possível identificar a máquina/boot; planos podem ser recusados",
        ));
    }

    let info = SystemInfo {
        platform: Platform::Linux,
        os_name: get("PRETTY_NAME")
            .or_else(|| get("NAME"))
            .unwrap_or_else(|| "Linux".into()),
        os_version: get("VERSION_ID").unwrap_or_default(),
        kernel,
        arch,
        distro,
        elevated: effective_uid(fs) == Some(0),
        host: HostFingerprint::from_raw(&machine_id, &boot_id),
    };
    (info, warnings)
}

/// `KEY=valor`, com aspas simples/duplas e escapes de `\` dentro de aspas duplas.
pub(super) fn parse_os_release(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| line.split_once('='))
        .map(|(key, raw)| (key.trim().to_owned(), unquote(raw.trim())))
        .collect()
}

fn unquote(raw: &str) -> String {
    if let Some(inner) = raw.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            match (c, chars.clone().next()) {
                ('\\', Some(next @ ('"' | '\\' | '$' | '`'))) => {
                    out.push(next);
                    chars.next();
                }
                _ => out.push(c),
            }
        }
        out
    } else if let Some(inner) = raw.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')) {
        inner.to_owned()
    } else {
        raw.to_owned()
    }
}

/// Família da distro (`ID`/`ID_LIKE`) primeiro; se desconhecida, a ferramenta presente.
pub(super) fn detect_package_manager(
    id: &str,
    id_like: &[String],
    caps: &Capabilities,
) -> Option<PackageManagerKind> {
    let family = std::iter::once(id).chain(id_like.iter().map(String::as_str));
    let usable = |kind: PackageManagerKind| match kind {
        PackageManagerKind::Apt => caps.has(Tool::AptGet) && caps.has(Tool::DpkgQuery),
        PackageManagerKind::Dnf => caps.has(Tool::Dnf) && caps.has(Tool::Rpm),
        PackageManagerKind::Zypper => caps.has(Tool::Zypper) && caps.has(Tool::Rpm),
        PackageManagerKind::Pacman => caps.has(Tool::Pacman),
    };
    for name in family {
        let kind = match name {
            "debian" | "ubuntu" | "linuxmint" | "pop" | "elementary" | "zorin" | "kali" => {
                PackageManagerKind::Apt
            }
            "fedora" | "rhel" | "centos" | "rocky" | "almalinux" | "nobara" => {
                PackageManagerKind::Dnf
            }
            "opensuse" | "opensuse-tumbleweed" | "opensuse-leap" | "suse" | "sles" => {
                PackageManagerKind::Zypper
            }
            "arch" | "manjaro" | "endeavouros" | "cachyos" | "garuda" => PackageManagerKind::Pacman,
            _ => continue,
        };
        if usable(kind) {
            return Some(kind);
        }
    }
    [
        PackageManagerKind::Apt,
        PackageManagerKind::Dnf,
        PackageManagerKind::Zypper,
        PackageManagerKind::Pacman,
    ]
    .into_iter()
    .find(|&kind| usable(kind))
}

/// `Uid:` de `/proc/self/status`: real, **efetivo**, salvo, fs.
fn effective_uid(fs: &dyn HostFs) -> Option<u32> {
    let status = fs.read_to_string(Path::new("/proc/self/status")).ok()?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

pub(super) fn is_ubuntu_like(info: &SystemInfo) -> bool {
    info.distro
        .as_ref()
        .is_some_and(|d| d.id == "ubuntu" || d.id_like.iter().any(|like| like == "ubuntu"))
}

/// Variável UEFI `SecureBoot` em `/sys/firmware/efi/efivars` (legível sem root):
/// 4 bytes de atributos + 1 byte de valor (`1` = ativo, `0` = desativado).
pub(super) fn detect_secure_boot(fs: &dyn HostFs) -> Option<bool> {
    const EFIVAR: &str =
        "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";
    let bytes = fs.read_bytes(Path::new(EFIVAR)).ok()?;
    match bytes.get(4).copied() {
        Some(1) => Some(true),
        Some(0) => Some(false),
        _ => None,
    }
}

/// Detecta sinalização padrão de reinício pendente no Linux (Debian/Ubuntu/derivadas).
pub(super) fn detect_reboot_required(fs: &dyn HostFs) -> Option<bool> {
    let pending = ["/var/run/reboot-required", "/run/reboot-required"]
        .iter()
        .any(|p| fs.read_bytes(Path::new(p)).is_ok());
    Some(pending)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ToolStatus;

    fn caps(tools: &[Tool]) -> Capabilities {
        let mut caps = Capabilities::default();
        for &tool in tools {
            caps.tools.insert(
                tool,
                ToolStatus::Available {
                    path: "/usr/bin/x".into(),
                    version: None,
                },
            );
        }
        caps
    }

    #[test]
    fn parses_quotes_and_escapes() {
        let parsed = parse_os_release(
            "# comentário\nNAME=\"Linux Mint\"\nID=linuxmint\nID_LIKE=\"ubuntu debian\"\n\
             VERSION_ID='22'\nPRETTY_NAME=\"Mint \\\"Wilma\\\"\"\n",
        );
        assert_eq!(parsed["NAME"], "Linux Mint");
        assert_eq!(parsed["ID_LIKE"], "ubuntu debian");
        assert_eq!(parsed["VERSION_ID"], "22");
        assert_eq!(parsed["PRETTY_NAME"], "Mint \"Wilma\"");
    }

    #[test]
    fn package_manager_follows_id_like_and_requires_the_tools() {
        let apt = caps(&[Tool::AptGet, Tool::DpkgQuery]);
        let mint_like = ["ubuntu".to_owned(), "debian".to_owned()];
        assert_eq!(
            detect_package_manager("linuxmint", &mint_like, &apt),
            Some(PackageManagerKind::Apt)
        );
        let dnf = caps(&[Tool::Dnf, Tool::Rpm]);
        assert_eq!(
            detect_package_manager("fedora", &[], &dnf),
            Some(PackageManagerKind::Dnf)
        );
        // Distro desconhecida: cai para a ferramenta presente.
        let pacman = caps(&[Tool::Pacman]);
        assert_eq!(
            detect_package_manager("algumacoisa", &[], &pacman),
            Some(PackageManagerKind::Pacman)
        );
        // Ubuntu sem apt (container mínimo): nenhum.
        assert_eq!(detect_package_manager("ubuntu", &[], &caps(&[])), None);
    }
}
