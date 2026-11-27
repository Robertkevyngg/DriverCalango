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
    /// Nome de pacote (interseção segura das regras de Debian, RPM e Arch).
    PackageName,
    "nome de pacote",
    |s| check_token(s, 128, package_name_char)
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
}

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
    let posix_abs = b.first() == Some(&b'/');
    let windows_abs =
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/');
    if !(posix_abs || windows_abs) {
        // Caminhos UNC (`\\servidor\…`) e relativos ficam de fora na v1.
        return Err("deve ser absoluto e local (`/…` ou `C:\\…`)");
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
    fn validation_runs_on_deserialize() {
        let err = serde_json::from_str::<PackageName>("\"--allow-unauthenticated\"");
        assert!(err.is_err());
    }
}
