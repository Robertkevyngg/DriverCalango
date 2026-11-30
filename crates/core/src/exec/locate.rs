//! Resolução de [`Tool`] para caminho absoluto — nunca pelo `PATH` do usuário.

use std::fmt;
use std::path::{Path, PathBuf};

use super::Tool;

pub trait ToolLocator: Send + Sync + fmt::Debug {
    /// Caminho absoluto do programa, se ele existir nesta máquina.
    fn locate(&self, tool: Tool) -> Option<PathBuf>;
}

/// Localizador padrão:
/// - Windows: `%SystemRoot%\System32\…` (o `PATH` e a pasta atual nunca são consultados);
/// - Linux: só `/usr/sbin`, `/usr/bin`, `/sbin`, `/bin` — um `apt-get` falso em `~/bin` ou
///   no `PATH` do usuário é ignorado.
#[derive(Debug, Clone)]
pub struct SystemToolLocator {
    windows_root: PathBuf,
    /// `%ProgramData%`: para o `choco.exe` em `%ProgramData%\chocolatey\bin\choco.exe`.
    program_data: PathBuf,
    /// `%LOCALAPPDATA%`: só para o alias do `winget.exe` (executado sem elevação).
    local_app_data: Option<PathBuf>,
    /// `%USERPROFILE%`: só para `scoop.cmd` em `%USERPROFILE%\scoop\shims` (executado sem elevação).
    user_profile: Option<PathBuf>,
    /// `$HOME`: para Homebrew em `~/.linuxbrew/bin/brew` (executado sem elevação).
    home_dir: Option<PathBuf>,
    unix_dirs: Vec<PathBuf>,
}

impl SystemToolLocator {
    pub const UNIX_DIRS: [&'static str; 4] = ["/usr/sbin", "/usr/bin", "/sbin", "/bin"];

    pub fn new() -> Self {
        let windows_root = PathBuf::from(crate::paths::SystemPaths::trusted_windows_dir(
            std::env::var("SystemRoot")
                .ok()
                .or_else(|| std::env::var("windir").ok()),
            r"C:\Windows",
        ));
        let program_data = PathBuf::from(crate::paths::SystemPaths::trusted_windows_dir(
            std::env::var("ProgramData").ok(),
            r"C:\ProgramData",
        ));
        Self {
            windows_root,
            program_data,
            local_app_data: std::env::var_os("LOCALAPPDATA").map(PathBuf::from),
            user_profile: std::env::var_os("USERPROFILE").map(PathBuf::from),
            home_dir: std::env::var_os("HOME").map(PathBuf::from),
            unix_dirs: Self::UNIX_DIRS.iter().map(PathBuf::from).collect(),
        }
    }

    fn candidates(&self, tool: Tool) -> Vec<PathBuf> {
        if tool == Tool::Winget {
            return match &self.local_app_data {
                Some(dir) if cfg!(windows) => {
                    vec![dir.join(r"Microsoft\WindowsApps\winget.exe")]
                }
                _ => Vec::new(),
            };
        }
        if tool == Tool::Choco {
            return if cfg!(windows) {
                vec![self.program_data.join(r"chocolatey\bin\choco.exe")]
            } else {
                Vec::new()
            };
        }
        if tool == Tool::Scoop {
            return match &self.user_profile {
                Some(dir) if cfg!(windows) => {
                    vec![dir.join(r"scoop\shims\scoop.cmd")]
                }
                _ => Vec::new(),
            };
        }
        if tool == Tool::Brew {
            if !cfg!(unix) {
                return Vec::new();
            }
            let mut dirs = vec![
                PathBuf::from("/home/linuxbrew/.linuxbrew/bin/brew"),
                PathBuf::from("/opt/homebrew/bin/brew"),
            ];
            if let Some(home) = &self.home_dir {
                dirs.push(home.join(".linuxbrew/bin/brew"));
            }
            return dirs;
        }
        let windows_relative = match tool {
            Tool::WindowsPowerShell => Some(r"System32\WindowsPowerShell\v1.0\powershell.exe"),
            Tool::PnpUtil => Some(r"System32\pnputil.exe"),
            Tool::Icacls => Some(r"System32\icacls.exe"),
            Tool::Expand => Some(r"System32\expand.exe"),
            Tool::Schtasks => Some(r"System32\schtasks.exe"),
            _ => None,
        };
        match windows_relative {
            Some(relative) if cfg!(windows) => vec![self.windows_root.join(relative)],
            Some(_) => Vec::new(),
            None if cfg!(unix) => self
                .unix_dirs
                .iter()
                .map(|dir| dir.join(tool.executable()))
                .collect(),
            None => Vec::new(),
        }
    }
}

impl Default for SystemToolLocator {
    fn default() -> Self {
        Self::new()
    }
}

impl ToolLocator for SystemToolLocator {
    fn locate(&self, tool: Tool) -> Option<PathBuf> {
        self.candidates(tool).into_iter().find(|path| {
            // O alias do winget é um reparse point (AppExecLink): basta existir.
            if tool == Tool::Winget {
                std::fs::symlink_metadata(path).is_ok()
            } else {
                is_executable(path)
            }
        })
    }
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_tools_are_never_searched_on_unix_and_vice_versa() {
        let locator = SystemToolLocator::new();
        if cfg!(unix) {
            assert!(locator.candidates(Tool::PnpUtil).is_empty());
            assert_eq!(
                locator.candidates(Tool::AptGet)[0],
                PathBuf::from("/usr/sbin/apt-get")
            );
        } else {
            assert!(locator.candidates(Tool::AptGet).is_empty());
        }
    }
}
