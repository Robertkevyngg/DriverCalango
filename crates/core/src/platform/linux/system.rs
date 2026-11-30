//! Sistema: `/etc/os-release`, kernel, identificação da máquina/boot e privilégio.

use std::collections::BTreeMap;
use std::path::Path;

use super::fs::{HostFs, read_trimmed};
use crate::exec::Tool;
use crate::model::{
    Capabilities, DistroInfo, HostFingerprint, PackageManagerKind, Platform, PowerStatus,
    ScanWarning, SystemInfo,
};
use crate::platform::warning;

pub(super) fn read_kernel(fs: &dyn HostFs) -> Option<String> {
    read_trimmed(fs, Path::new("/proc/sys/kernel/osrelease"))
}

pub(super) fn read_arch(fs: &dyn HostFs) -> String {
    read_trimmed(fs, Path::new("/proc/sys/kernel/arch"))
        .unwrap_or_else(|| std::env::consts::ARCH.to_owned())
}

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

    let immutable = detect_immutable(fs);
    let distro = get("ID").map(|id| {
        let id_like: Vec<String> = get("ID_LIKE")
            .map(|v| v.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
        DistroInfo {
            package_manager: if immutable {
                None
            } else {
                detect_package_manager(&id, &id_like, caps)
            },
            id,
            id_like,
            version_id: get("VERSION_ID"),
            immutable,
        }
    });

    let kernel = read_kernel(fs);
    let arch = read_arch(fs);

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

/// Detecta distros Linux imutáveis (`/usr` somente leitura): Fedora Silverblue/Kinoite/Bazzite
/// (`/run/ostree-booted`), openSUSE MicroOS/Aeon (`transactional-update`) e SteamOS.
pub(super) fn detect_immutable(fs: &dyn HostFs) -> bool {
    [
        "/run/ostree-booted",
        "/usr/sbin/transactional-update",
        "/etc/steamos-release",
    ]
    .iter()
    .any(|p| fs.exists(Path::new(p)))
}

/// Detecta bateria e alimentação AC no Linux lendo `/sys/class/power_supply/*` via [`HostFs`].
/// Retorna `None` em desktops sem bateria (mesmo comportamento do Windows).
pub(super) fn detect_power(fs: &dyn HostFs) -> Option<PowerStatus> {
    let root = Path::new("/sys/class/power_supply");
    let entries = fs.list_dir(root).ok()?;
    let mut has_battery = false;
    let mut mains_online = false;
    let mut battery_charging_or_full = false;
    let mut any_discharging = false;
    let mut pct_sum: u32 = 0;
    let mut pct_count: u32 = 0;

    for name in entries {
        let dir = root.join(&name);
        let Some(kind) = read_trimmed(fs, &dir.join("type")) else {
            continue;
        };
        if kind.eq_ignore_ascii_case("Mains") || kind.to_ascii_uppercase().starts_with("USB") {
            if read_trimmed(fs, &dir.join("online")).as_deref() == Some("1") {
                mains_online = true;
            }
        } else if kind.eq_ignore_ascii_case("Battery") {
            // Ignora baterias de periféricos (mouse/teclado/joystick): só considera baterias do sistema.
            if let Some(scope) = read_trimmed(fs, &dir.join("scope"))
                && !scope.eq_ignore_ascii_case("System")
            {
                continue;
            }
            has_battery = true;
            if let Some(cap) = read_trimmed(fs, &dir.join("capacity"))
                && let Ok(v) = cap.parse::<u8>()
                && v <= 100
            {
                pct_sum += u32::from(v);
                pct_count += 1;
            }
            if let Some(status) = read_trimmed(fs, &dir.join("status")) {
                if status == "Discharging" {
                    any_discharging = true;
                } else if matches!(status.as_str(), "Charging" | "Full" | "Not charging") {
                    battery_charging_or_full = true;
                }
            }
        }
    }

    if !has_battery {
        return None;
    }
    let battery_percent = (pct_count > 0).then(|| (pct_sum / pct_count) as u8);
    Some(PowerStatus {
        on_ac: mains_online || (!any_discharging && battery_charging_or_full),
        battery_percent,
    })
}

/// Detecta reinício pendente multi-distro no Linux:
/// - Debian/Ubuntu/derivadas: `/var/run/reboot-required` ou `/run/reboot-required`
/// - openSUSE: `/run/reboot-needed` ou `/boot/do_purge_kernels`
/// - Universal (Arch, Fedora, Gentoo…): `/usr/lib/modules/<kernel-em-uso>` removido após upgrade do kernel
pub(super) fn detect_reboot_required(
    fs: &dyn HostFs,
    running_kernel: Option<&str>,
) -> Option<bool> {
    let flag_file = [
        "/var/run/reboot-required",
        "/run/reboot-required",
        "/run/reboot-needed",
        "/boot/do_purge_kernels",
    ]
    .iter()
    .any(|p| fs.exists(Path::new(p)));
    if flag_file {
        return Some(true);
    }
    if let Some(kernel) = running_kernel {
        let roots = [Path::new("/usr/lib/modules"), Path::new("/lib/modules")];
        let any_root_present = roots
            .iter()
            .any(|r| fs.list_dir(r).is_ok_and(|entries| !entries.is_empty()));
        if any_root_present {
            let current_exists = roots.iter().any(|r| fs.exists(&r.join(kernel)));
            if !current_exists {
                return Some(true);
            }
        }
    }
    Some(false)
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

    #[test]
    fn detects_linux_power_immutable_and_multidistro_reboot() {
        use crate::platform::linux::FakeFs;

        // Notebook na bateria a 62%.
        let fs_bat = FakeFs::default()
            .file("/sys/class/power_supply/AC/type", "Mains\n")
            .file("/sys/class/power_supply/AC/online", "0\n")
            .file("/sys/class/power_supply/BAT0/type", "Battery\n")
            .file("/sys/class/power_supply/BAT0/capacity", "62\n")
            .file("/sys/class/power_supply/BAT0/status", "Discharging\n");
        let p = detect_power(&fs_bat).unwrap();
        assert!(!p.on_ac);
        assert_eq!(p.battery_percent, Some(62));

        // Notebook dual-battery (ThinkPad) fora da tomada: BAT0 descarregando + BAT1 Not charging -> bateria!
        let fs_dual = FakeFs::default()
            .file("/sys/class/power_supply/AC/type", "Mains\n")
            .file("/sys/class/power_supply/AC/online", "0\n")
            .file("/sys/class/power_supply/BAT0/type", "Battery\n")
            .file("/sys/class/power_supply/BAT0/capacity", "40\n")
            .file("/sys/class/power_supply/BAT0/status", "Discharging\n")
            .file("/sys/class/power_supply/BAT1/type", "Battery\n")
            .file("/sys/class/power_supply/BAT1/capacity", "80\n")
            .file("/sys/class/power_supply/BAT1/status", "Not charging\n");
        let p_dual = detect_power(&fs_dual).unwrap();
        assert!(!p_dual.on_ac);
        assert_eq!(p_dual.battery_percent, Some(60));

        // Carregador USB_PD conectado -> on_ac = true.
        let fs_usb_pd = FakeFs::default()
            .file("/sys/class/power_supply/ucsi-source/type", "USB_PD\n")
            .file("/sys/class/power_supply/ucsi-source/online", "1\n")
            .file("/sys/class/power_supply/BAT0/type", "Battery\n")
            .file("/sys/class/power_supply/BAT0/capacity", "80\n")
            .file("/sys/class/power_supply/BAT0/status", "Not charging\n");
        let p_pd = detect_power(&fs_usb_pd).unwrap();
        assert!(p_pd.on_ac);

        // Desktop sem bateria -> None.
        let fs_desk = FakeFs::default()
            .file("/sys/class/power_supply/AC/type", "Mains\n")
            .file("/sys/class/power_supply/AC/online", "1\n");
        assert!(detect_power(&fs_desk).is_none());

        // Distro imutável (ostree).
        let fs_imm = FakeFs::default().file("/run/ostree-booted", "");
        assert!(detect_immutable(&fs_imm));

        // Kernel em uso ausente de /usr/lib/modules enquanto outro existe -> reboot pendente.
        let fs_arch = FakeFs::default().file("/usr/lib/modules/6.12.1-arch1-1/modules.dep", "");
        assert_eq!(
            detect_reboot_required(&fs_arch, Some("6.11.9-arch1-1")),
            Some(true)
        );
        assert_eq!(
            detect_reboot_required(&fs_arch, Some("6.12.1-arch1-1")),
            Some(false)
        );
        // openSUSE /run/reboot-needed.
        let fs_suse = FakeFs::default().file("/run/reboot-needed", "soft\n");
        assert_eq!(detect_reboot_required(&fs_suse, None), Some(true));
    }
}
