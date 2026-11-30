//! Onde o DriverCalango guarda o que grava.
//!
//! | | Windows | Linux |
//! |---|---|---|
//! | dados (relatórios, planos) | `%APPDATA%\DriverCalango\data` | `~/.local/share/drivercalango` |
//! | logs e auditoria do usuário | `%LOCALAPPDATA%\DriverCalango\data\{logs,audit}` | `~/.local/state/drivercalango/{logs,audit}` |
//! | backups (só administrador) | `%ProgramData%\DriverCalango\backups` | `/var/lib/drivercalango/backups` |
//! | auditoria do worker | `%ProgramData%\DriverCalango\audit` | `/var/log/drivercalango` |

use std::path::PathBuf;

use crate::model::Platform;
use crate::validate::BackupSlotName;

/// Pastas do usuário (escritas sem privilégio).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserPaths {
    pub data: PathBuf,
    pub config: PathBuf,
    pub cache: PathBuf,
    pub logs: PathBuf,
    pub audit: PathBuf,
}

impl UserPaths {
    /// `None` se o SO não informar a pasta pessoal.
    pub fn discover() -> Option<Self> {
        let dirs = directories::ProjectDirs::from("", "", "DriverCalango")?;
        let state = dirs
            .state_dir()
            .unwrap_or_else(|| dirs.data_local_dir())
            .to_path_buf();
        Some(Self {
            data: dirs.data_dir().to_path_buf(),
            config: dirs.config_dir().to_path_buf(),
            cache: dirs.cache_dir().to_path_buf(),
            logs: state.join("logs"),
            audit: state.join("audit"),
        })
    }
}

/// Pastas protegidas (só administrador/root escreve), como texto no formato do SO-alvo.
/// São strings — não `PathBuf` — para que os testes da lógica do Windows gerem
/// `C:\ProgramData\…` com barras invertidas mesmo rodando no Linux.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemPaths {
    pub platform: Platform,
    pub root: String,
    pub backups: String,
    pub audit: String,
    pub runs: String,
}

impl SystemPaths {
    pub fn windows(program_data: &str) -> Self {
        let root = format!(
            r"{}\DriverCalango",
            program_data.trim_end_matches(['\\', '/'])
        );
        Self {
            platform: Platform::Windows,
            backups: format!(r"{root}\backups"),
            audit: format!(r"{root}\audit"),
            runs: format!(r"{root}\runs"),
            root,
        }
    }

    pub fn linux() -> Self {
        Self {
            platform: Platform::Linux,
            root: "/var/lib/drivercalango".into(),
            backups: "/var/lib/drivercalango/backups".into(),
            audit: "/var/log/drivercalango".into(),
            runs: "/var/lib/drivercalango/runs".into(),
        }
    }

    /// Valida um caminho raiz do Windows (`%ProgramData%`, `%SystemRoot%`), recusando
    /// UNC (`\\host\...`), caminhos relativos ou `..` (defesa contra HKCU\Environment adulterado).
    pub fn trusted_windows_dir(env_value: Option<String>, fallback: &str) -> String {
        let Some(raw) = env_value else {
            return fallback.to_owned();
        };
        let trimmed = raw.trim().trim_end_matches(['\\', '/']);
        let bytes = trimmed.as_bytes();
        let valid_drive = bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/');
        if !valid_drive
            || trimmed.starts_with(r"\\")
            || trimmed.contains('\0')
            || trimmed
                .split(['\\', '/'])
                .any(|seg| seg == ".." || seg == ".")
        {
            return fallback.to_owned();
        }
        trimmed.replace('/', "\\")
    }

    /// Pastas da plataforma deste binário (`%ProgramData%` lido do ambiente no Windows).
    pub fn native() -> Self {
        if Platform::current() == Some(Platform::Windows) {
            let program_data =
                Self::trusted_windows_dir(std::env::var("ProgramData").ok(), r"C:\ProgramData");
            Self::windows(&program_data)
        } else {
            Self::linux()
        }
    }

    const fn separator(&self) -> char {
        match self.platform {
            Platform::Windows => '\\',
            Platform::Linux => '/',
        }
    }

    /// Junta partes com o separador do SO-alvo.
    pub fn join(&self, base: &str, parts: &[&str]) -> String {
        let sep = self.separator();
        let mut out = base.trim_end_matches(sep).to_owned();
        for part in parts {
            out.push(sep);
            out.push_str(part);
        }
        out
    }

    /// Diretório temporário de um backup em construção (vira definitivo no commit).
    pub fn backup_staging(&self, slot: &BackupSlotName) -> String {
        self.join(&self.backups, &[".staging", slot.as_str()])
    }

    /// Diretório de um backup publicado.
    pub fn backup_dir(&self, slot: &BackupSlotName) -> String {
        self.join(&self.backups, &[slot.as_str()])
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::*;

    #[test]
    fn windows_paths_use_backslashes_on_any_host() {
        let paths = SystemPaths::windows(r"C:\ProgramData\");
        let slot = BackupSlotName::from_str("20261127T120000Z-0193a3f2").unwrap();
        assert_eq!(
            paths.backup_staging(&slot),
            r"C:\ProgramData\DriverCalango\backups\.staging\20261127T120000Z-0193a3f2"
        );
        assert_eq!(
            SystemPaths::linux().backup_dir(&slot),
            "/var/lib/drivercalango/backups/20261127T120000Z-0193a3f2"
        );
    }
}
