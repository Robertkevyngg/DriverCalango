//! Newtypes validados ("parse, don't validate").
//!
//! Todo valor que entra num [`ExecutionPlan`](crate::plan::ExecutionPlan) — e portanto
//! atravessa a fronteira processo normal → worker elevado — usa um destes tipos. A
//! validação roda no `Deserialize` (`#[serde(try_from = ...)]`): um plano adulterado
//! **nem chega a ser desserializado**.
//!
//! Não haver shell elimina *command injection*, mas não *argument injection*: um
//! "pacote" chamado `-oDPkg::Pre-Invoke::=<cmd>` faria o `apt-get` executar `<cmd>`
//! como root. Por isso nomes de pacote, versões, IDs etc. precisam começar com
//! caractere alfanumérico e usam só um alfabeto restrito.

use std::fmt;
use std::path::Path;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Erro de validação. O valor recusado é truncado para não poluir logs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{kind} inválido: {reason} (valor: {value:?})")]
pub struct ValidationError {
    pub kind: &'static str,
    pub reason: &'static str,
    pub value: String,
}

impl ValidationError {
    fn new(kind: &'static str, reason: &'static str, value: &str) -> Self {
        const MAX: usize = 80;
        let value = match value.char_indices().nth(MAX) {
            Some((cut, _)) => format!("{}…", &value[..cut]),
            None => value.to_owned(),
        };
        Self {
            kind,
            reason,
            value,
        }
    }
}

type Check = fn(&str) -> Result<(), &'static str>;

macro_rules! validated_string {
    ($(#[$meta:meta])* $name:ident, $kind:literal, $check:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = ValidationError;
            fn try_from(value: String) -> Result<Self, Self::Error> {
                const CHECK: Check = $check;
                CHECK(&value).map_err(|reason| ValidationError::new($kind, reason, &value))?;
                Ok(Self(value))
            }
        }

        impl FromStr for $name {
            type Err = ValidationError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::try_from(s.to_owned())
            }
        }

        impl From<$name> for String {
            fn from(v: $name) -> String {
                v.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

validated_string!(
    /// Nome publicado de um pacote de driver de terceiro no Driver Store (`oem42.inf`).
    /// Drivers "inbox" (`machine.inf`, `netwtw10.inf`…) não são exportados: o Windows os restaura.
    OemInf,
    "nome publicado de INF",
    check_oem_inf
);

validated_string!(
    /// Nome de pacote (interseção segura das regras de Debian/multiarch, RPM, Arch, Scoop e Choco).
    PackageName,
    "nome de pacote",
    check_package_name
);

validated_string!(
    /// Nome de fórmula ou cask do Homebrew (`ripgrep`, `python@3.12`, `user/tap/pkg`).
    BrewName,
    "fórmula/cask do Homebrew",
    check_brew_name
);

validated_string!(
    /// Versão exata de pacote (`1:2.3-4ubuntu1`, `550.90.07-1.fc40`, `20241210.b00a7f7e-1`).
    PackageVersion,
    "versão de pacote",
    |s| check_token(s, 128, package_version_char)
);

validated_string!(
    /// `DeviceId` do fwupd: SHA-1 em hexadecimal minúsculo (40 caracteres).
    FwupdDeviceId,
    "DeviceId do fwupd",
    |s| {
        if s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            Ok(())
        } else {
            Err("esperados 40 caracteres hexadecimais minúsculos")
        }
    }
);

validated_string!(
    /// Versão de firmware anunciada pelo fwupd (`1.2.3`, `0x0000001a`, `2.11`).
    FirmwareVersion,
    "versão de firmware",
    |s| check_token(s, 64, firmware_version_char)
);

validated_string!(
    /// Driver do `ubuntu-drivers` (`nvidia:550`, `nvidia-driver-550-server`).
    UbuntuDriverName,
    "driver do ubuntu-drivers",
    |s| check_token(s, 64, ubuntu_driver_char)
);

validated_string!(
    /// Release do kernel (`6.8.0-45-generic`, `6.11.5-300.fc41.x86_64`).
    KernelRelease,
    "release do kernel",
    |s| check_token(s, 64, kernel_release_char)
);

validated_string!(
    /// Nome de diretório de backup — impede *path traversal* dentro da pasta de backups.
    BackupSlotName,
    "nome de backup",
    |s| check_token(s, 64, slot_name_char)
);

validated_string!(
    /// Descrição de Ponto de Restauração (o Windows limita a 64 caracteres).
    RestorePointLabel,
    "descrição de ponto de restauração",
    |s| {
        let n = s.chars().count();
        if n == 0 || n > 64 {
            Err("deve ter de 1 a 64 caracteres")
        } else if s.chars().any(char::is_control) {
            Err("caracteres de controle não são permitidos")
        } else {
            Ok(())
        }
    }
);

validated_string!(
    /// Caminho absoluto, sem `.`/`..`, sem caracteres de controle, em UTF-8.
    ///
    /// A sintaxe é verificada de forma independente do SO (aceita `C:\…` e `/…`) para que
    /// os testes da lógica do Windows rodem no Linux. O worker elevado ainda exige, em tempo
    /// de execução, que o caminho canonicalizado esteja dentro de uma raiz permitida.
    SafePath,
    "caminho",
    check_safe_path
);

impl SafePath {
    pub fn as_path(&self) -> &Path {
        Path::new(&self.0)
    }

    /// Diretório pai, se houver (`C:\x\y.inf` → `C:\x`), com o separador do próprio caminho.
    pub fn parent(&self) -> Option<Self> {
        let cut = self.0.rfind(['/', '\\'])?;
        let parent = &self.0[..cut];
        let parent = if parent.is_empty() || parent.ends_with(':') {
            &self.0[..=cut]
        } else {
            parent
        };
        Self::from_str(parent).ok()
    }

    /// Último componente (`C:\x\y.inf` → `y.inf`).
    pub fn file_name(&self) -> &str {
        self.0.rsplit(['/', '\\']).next().unwrap_or(&self.0)
    }
}

validated_string!(
    /// InstanceId PnP do Windows (`PCI\VEN_10DE&DEV_2504&…\4&1A2B3C&0&0008`). Só é gravado
    /// no manifesto do backup para ligar o pacote exportado ao dispositivo — nunca vira
    /// argumento de comando.
    DeviceInstanceId,
    "InstanceId de dispositivo",
    |s| {
        if s.is_empty() || s.len() > 512 {
            Err("comprimento fora do limite")
        } else if s.chars().any(char::is_control) {
            Err("caracteres de controle não são permitidos")
        } else {
            Ok(())
        }
    }
);

validated_string!(
    /// Id de pacote do winget (`Mozilla.Firefox`, `7zip.7zip`, `Microsoft.VisualStudioCode`).
    WingetId,
    "id do winget",
    |s| check_token(s, 128, winget_id_char)
);

validated_string!(
    /// Nome de snap (`firefox`, `core22`, `gnome-42-2204`).
    SnapName,
    "nome de snap",
    |s| check_token(s, 64, snap_name_char)
);

validated_string!(
    /// Revisão de snap (`4173`).
    SnapRevision,
    "revisão de snap",
    |s| {
        if !s.is_empty() && s.len() <= 12 && s.bytes().all(|b| b.is_ascii_digit()) {
            Ok(())
        } else {
            Err("esperado um número")
        }
    }
);

validated_string!(
    /// Ref do Flatpak (`app/org.mozilla.firefox/x86_64/stable`, `runtime/org.gnome.Platform/x86_64/46`).
    FlatpakRef,
    "ref do Flatpak",
    check_flatpak_ref
);

validated_string!(
    /// Nome de repositório remoto do Flatpak (ex.: `flathub`, `fedora`).
    FlatpakRemote,
    "remoto do Flatpak",
    |s| check_token(s, 64, |c| c.is_ascii_alphanumeric() || "-_.".contains(c))
);

validated_string!(
    /// Commit OSTree (SHA-256 em hexadecimal minúsculo, 64 caracteres).
    FlatpakCommit,
    "commit do Flatpak",
    |s| {
        if s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            Ok(())
        } else {
            Err("esperados 64 caracteres hexadecimais minúsculos")
        }
    }
);

validated_string!(
    /// Pacote no cache local do pacman (`/var/cache/pacman/pkg/<nome>-<versão>-<arch>.pkg.tar.zst`),
    /// usado no rollback do Arch. Só aceita arquivos diretamente dentro do cache.
    PacmanCacheFile,
    "pacote do cache do pacman",
    check_pacman_cache_file
);

/// Pasta do cache de pacotes do pacman.
pub const PACMAN_CACHE_DIR: &str = "/var/cache/pacman/pkg/";

/// SHA-256 (32 bytes), serializado como 64 caracteres hexadecimais.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn of(data: &[u8]) -> Self {
        use sha2::{Digest, Sha256};
        let mut bytes = [0_u8; 32];
        bytes.copy_from_slice(&Sha256::digest(data));
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl TryFrom<String> for Sha256Digest {
    type Error = ValidationError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl FromStr for Sha256Digest {
    type Err = ValidationError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut bytes = [0_u8; 32];
        hex::decode_to_slice(s, &mut bytes).map_err(|_| {
            ValidationError::new("SHA-256", "esperados 64 caracteres hexadecimais", s)
        })?;
        Ok(Self(bytes))
    }
}

impl From<Sha256Digest> for String {
    fn from(d: Sha256Digest) -> String {
        hex::encode(d.0)
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl fmt::Debug for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256Digest({self})")
    }
}

// Alfabetos permitidos (funções nomeadas: o rustfmt formata macros de forma diferente
// entre versões, e closures longas dentro de `validated_string!` quebravam o `--check`).
fn package_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "+-._@".contains(c)
}

fn arch_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-'
}

/// Nome de pacote com sufixo opcional `:arch` (multi-arch do Debian, ex.: `libgl1:i386`).
/// Rejeita `-` no final: em `apt-get install`, `pacote-` significa **remover** o pacote.
fn check_package_name(s: &str) -> Result<(), &'static str> {
    if s.len() > 128 {
        return Err("comprimento fora do limite");
    }
    match s.split_once(':') {
        Some((name, arch)) => {
            check_token(name, 112, package_name_char)?;
            if name.ends_with('-') {
                return Err("não pode terminar com '-'");
            }
            check_token(arch, 16, arch_char)?;
            if arch.ends_with('-') {
                return Err("arquitetura não pode terminar com '-'");
            }
            Ok(())
        }
        None => {
            check_token(s, 128, package_name_char)?;
            if s.ends_with('-') {
                return Err("não pode terminar com '-'");
            }
            Ok(())
        }
    }
}

/// Nome de fórmula/cask do Homebrew: `<pkg>` ou `<user>/<tap>/<pkg>`.
fn check_brew_name(s: &str) -> Result<(), &'static str> {
    if s.len() > 192 {
        return Err("comprimento fora do limite");
    }
    let parts: Vec<&str> = s.split('/').collect();
    match parts.as_slice() {
        [name] => check_token(name, 128, package_name_char),
        [user, tap, name] => {
            check_token(user, 64, package_name_char)?;
            check_token(tap, 64, package_name_char)?;
            check_token(name, 128, package_name_char)
        }
        _ => Err("esperado <nome> ou <user>/<tap>/<nome>"),
    }
}

fn package_version_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "+-._:~^".contains(c)
}

fn firmware_version_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || ".-_".contains(c)
}

fn ubuntu_driver_char(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || ":-._".contains(c)
}

fn kernel_release_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "+-._".contains(c)
}

fn slot_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "-_".contains(c)
}

fn winget_id_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "+-._".contains(c)
}

fn snap_name_char(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'
}

fn flatpak_ref_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "-._".contains(c)
}

/// `app|runtime/<id>/<arch>/<branch>`, cada parte um token seguro.
fn check_flatpak_ref(s: &str) -> Result<(), &'static str> {
    if s.len() > 255 {
        return Err("comprimento fora do limite");
    }
    let parts: Vec<&str> = s.split('/').collect();
    let [kind, id, arch, branch] = parts.as_slice() else {
        return Err("esperado app|runtime/<id>/<arch>/<branch>");
    };
    if !matches!(*kind, "app" | "runtime") {
        return Err("esperado app|runtime/<id>/<arch>/<branch>");
    }
    for part in [id, arch, branch] {
        check_token(part, 200, flatpak_ref_char)?;
    }
    Ok(())
}

fn check_pacman_cache_file(s: &str) -> Result<(), &'static str> {
    let name = s
        .strip_prefix(PACMAN_CACHE_DIR)
        .ok_or("deve estar em /var/cache/pacman/pkg/")?;
    if !(name.ends_with(".pkg.tar.zst") || name.ends_with(".pkg.tar.xz")) {
        return Err("esperado .pkg.tar.zst ou .pkg.tar.xz");
    }
    check_token(name, 255, |c| package_version_char(c) || c == '@')
}

/// Token de 1..=`max` bytes ASCII, iniciado por letra ou dígito (nunca `-`, que viraria opção).
fn check_token(s: &str, max: usize, allowed: fn(char) -> bool) -> Result<(), &'static str> {
    if s.is_empty() || s.len() > max {
        return Err("comprimento fora do limite");
    }
    if !s.starts_with(|c: char| c.is_ascii_alphanumeric()) {
        return Err("deve começar com letra ou dígito");
    }
    if !s.chars().all(allowed) {
        return Err("contém caractere não permitido");
    }
    Ok(())
}

fn check_oem_inf(s: &str) -> Result<(), &'static str> {
    const ERR: &str = "esperado oem<número>.inf";
    let lower = s.to_ascii_lowercase();
    let digits = lower
        .strip_prefix("oem")
        .and_then(|rest| rest.strip_suffix(".inf"))
        .ok_or(ERR)?;
    if (1..=6).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        Err(ERR)
    }
}

fn check_safe_path(s: &str) -> Result<(), &'static str> {
    if s.len() > 1024 {
        return Err("caminho longo demais");
    }
    if s.chars().any(char::is_control) {
        return Err("caracteres de controle não são permitidos");
    }
    let b = s.as_bytes();
    // Bloqueia UNC (`\\host`, `//host`, `/\host`, `\/host`) e namespaces de dispositivo (`\\?\`, `//?/`, `\\.\`).
    if b.len() >= 2 && matches!(b[0], b'/' | b'\\') && matches!(b[1], b'/' | b'\\') {
        return Err("caminhos UNC ou de dispositivo não são permitidos");
    }
    let posix_abs = b.first() == Some(&b'/');
    let windows_abs =
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/');
    if !(posix_abs || windows_abs) {
        // Caminhos UNC (`\\servidor\…`) e relativos ficam de fora na v1.
        return Err("deve ser absoluto e local (`/…` ou `C:\\…`)");
    }
    // Bloqueia NTFS Alternate Data Streams (`C:\dir\file.inf:stream`) ou `:` extra em caminhos Windows.
    let colon_check_start = if windows_abs { 2 } else { 0 };
    if windows_abs && s[colon_check_start..].contains(':') {
        return Err("caractere `:` inválido fora da letra de unidade");
    }
    if s.split(['/', '\\']).any(|part| part == "." || part == "..") {
        return Err("`.` e `..` não são permitidos");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_name_blocks_option_injection() {
        assert!(PackageName::from_str("nvidia-driver-550").is_ok());
        assert!(PackageName::from_str("lib32-nvidia-utils").is_ok());
        assert!(PackageName::from_str("linux-firmware").is_ok());
        assert!(PackageName::from_str("libgl1:i386").is_ok());
        assert!(PackageName::from_str("libgl1:i386:extra").is_err());
        assert!(PackageName::from_str("libgl1:-flag").is_err());
        assert!(PackageName::from_str("-oDPkg::Pre-Invoke::=id").is_err());
        assert!(PackageName::from_str("pkg;reboot").is_err());
        assert!(PackageName::from_str("").is_err());
    }

    #[test]
    fn oem_inf_accepts_only_published_names() {
        assert!(OemInf::from_str("oem42.inf").is_ok());
        assert!(OemInf::from_str("OEM7.INF").is_ok());
        assert!(OemInf::from_str("machine.inf").is_err());
        assert!(OemInf::from_str("oem.inf").is_err());
        assert!(OemInf::from_str("..\\oem1.inf").is_err());
    }

    #[test]
    fn safe_path_rules_are_os_independent() {
        assert!(SafePath::from_str("C:\\ProgramData\\DriverCalango\\pkg\\nv.inf").is_ok());
        assert!(SafePath::from_str("/var/lib/drivercalango/backups/x").is_ok());
        assert!(SafePath::from_str("relativo/arquivo.inf").is_err());
        assert!(SafePath::from_str("C:\\dados\\..\\Windows\\x.inf").is_err());
        assert!(SafePath::from_str("\\\\servidor\\share\\x.inf").is_err());
        assert!(SafePath::from_str("//servidor/share/x.inf").is_err());
        assert!(SafePath::from_str("/\\servidor\\share\\x.inf").is_err());
        assert!(SafePath::from_str("\\/servidor/share/x.inf").is_err());
        assert!(SafePath::from_str("//?/C:/Windows/x.inf").is_err());
        assert!(SafePath::from_str("C:\\dados\\x.inf:ads").is_err());
    }

    #[test]
    fn fwupd_device_id_is_lowercase_sha1() {
        assert!(FwupdDeviceId::from_str("362301da643102b9f38477387e2193e57abaa590").is_ok());
        assert!(FwupdDeviceId::from_str("362301DA643102B9F38477387E2193E57ABAA590").is_err());
        assert!(FwupdDeviceId::from_str("362301da").is_err());
    }

    #[test]
    fn sha256_roundtrips_through_json() {
        let hex = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        let digest = Sha256Digest::from_str(hex).expect("hex válido");
        let json = serde_json::to_string(&digest).expect("serializa");
        assert_eq!(json, format!("\"{hex}\""));
        let back: Sha256Digest = serde_json::from_str(&json).expect("desserializa");
        assert_eq!(back, digest);
    }

    #[test]
    fn app_identifiers_block_option_injection() {
        assert!(WingetId::from_str("Mozilla.Firefox").is_ok());
        assert!(WingetId::from_str("--override").is_err());
        assert!(SnapName::from_str("gnome-42-2204").is_ok());
        assert!(SnapName::from_str("Firefox").is_err());
        assert!(FlatpakRef::from_str("app/org.mozilla.firefox/x86_64/stable").is_ok());
        assert!(FlatpakRef::from_str("app/org.x/x86_64/--commit=abc").is_err());
        assert!(FlatpakRef::from_str("org.mozilla.firefox").is_err());
        assert!(
            PacmanCacheFile::from_str(
                "/var/cache/pacman/pkg/linux-6.11.5.arch1-1-x86_64.pkg.tar.zst"
            )
            .is_ok()
        );
        assert!(PacmanCacheFile::from_str("/tmp/linux-6.11.5-1-x86_64.pkg.tar.zst").is_err());
        assert!(
            PacmanCacheFile::from_str("/var/cache/pacman/pkg/../../../etc/x.pkg.tar.zst").is_err()
        );
    }

    #[test]
    fn safe_path_parent_and_file_name() {
        let inf = SafePath::from_str(r"C:\Drivers\Intel\Netwtw10.inf").unwrap();
        assert_eq!(inf.parent().unwrap().as_str(), r"C:\Drivers\Intel");
        assert_eq!(inf.file_name(), "Netwtw10.inf");
        let root = SafePath::from_str(r"C:\x.inf").unwrap();
        assert_eq!(root.parent().unwrap().as_str(), r"C:\");
        assert_eq!(
            SafePath::from_str("/srv/a.inf")
                .unwrap()
                .parent()
                .unwrap()
                .as_str(),
            "/srv"
        );
        assert_eq!(
            SafePath::from_str("/a.inf")
                .unwrap()
                .parent()
                .unwrap()
                .as_str(),
            "/"
        );
    }

    #[test]
    fn validation_runs_on_deserialize() {
        let err = serde_json::from_str::<PackageName>("\"--allow-unauthenticated\"");
        assert!(err.is_err());
    }

    #[test]
    fn package_name_rejects_trailing_hyphen_apt_removal_syntax() {
        assert!(PackageName::from_str("linux-firmware").is_ok());
        assert!(PackageName::from_str("libgl1:i386").is_ok());
        assert!(PackageName::from_str("g++").is_ok());
        assert!(PackageName::from_str("sudo-").is_err());
        assert!(PackageName::from_str("libgl1-:amd64").is_err());
        assert!(PackageName::from_str("libgl1:amd64-").is_err());
    }
}
