//! Preferências da interface, em `<config>/gui.json`.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::theme::ThemeMode;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Mostrar e atualizar aplicativos (winget, Chocolatey, Snap, Flatpak, Homebrew, pacotes do sistema).
    pub include_apps: bool,
    /// Windows: pasta com pacotes `.inf` baixados do fabricante.
    pub inf_dir: String,
    /// Windows: oferecer a ferramenta oficial de drivers da GPU (winget).
    pub vendor_tools: bool,
    /// Windows: consultar o Windows Update da Microsoft mesmo com WSUS.
    pub windows_update_direct: bool,
    /// Windows: seguir sem ponto de restauração novo (limite de 1 a cada 24 h).
    pub allow_without_restore_point: bool,
    /// Windows: incluir aplicativos cuja versão instalada o winget não consegue identificar.
    pub winget_include_unknown: bool,
    /// Procurar versão nova do DriverCalango ao abrir.
    pub check_self_update: bool,
    /// Tema visual da interface.
    pub theme: ThemeMode,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            include_apps: true,
            inf_dir: String::new(),
            vendor_tools: false,
            windows_update_direct: false,
            allow_without_restore_point: false,
            winget_include_unknown: true,
            check_self_update: true,
            theme: ThemeMode::ViceSunset,
        }
    }
}

impl Settings {
    fn file(config_dir: &Path) -> PathBuf {
        config_dir.join("gui.json")
    }

    pub fn load(config_dir: Option<&Path>) -> Self {
        config_dir
            .and_then(|dir| std::fs::read(Self::file(dir)).ok())
            .and_then(|data| serde_json::from_slice(&data).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, config_dir: Option<&Path>) {
        let Some(dir) = config_dir else {
            return;
        };
        let result = std::fs::create_dir_all(dir).and_then(|()| {
            std::fs::write(
                Self::file(dir),
                serde_json::to_vec_pretty(self).unwrap_or_default(),
            )
        });
        if let Err(err) = result {
            tracing::warn!(error = %err, "não foi possível salvar as preferências");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_roundtrip_and_tolerate_missing_fields() {
        let tmp = tempfile::tempdir().unwrap();
        let settings = Settings {
            vendor_tools: true,
            ..Settings::default()
        };
        settings.save(Some(tmp.path()));
        assert_eq!(Settings::load(Some(tmp.path())), settings);
        std::fs::write(tmp.path().join("gui.json"), br#"{"include_apps": false}"#).unwrap();
        let partial = Settings::load(Some(tmp.path()));
        assert!(!partial.include_apps);
        assert!(partial.check_self_update);
    }
}
