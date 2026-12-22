//! Preferências da interface, em `<config>/gui.json`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use calango_core::backup::RetentionPolicy;
use calango_core::config::UserConfig;
use serde::{Deserialize, Serialize};

use crate::i18n::Language;
use crate::theme::{ThemeMode, UiScale};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Mostrar e atualizar aplicativos (winget, Chocolatey, Scoop, Snap, Flatpak, Homebrew, pacotes do sistema).
    pub include_apps: bool,
    /// Windows: pasta com pacotes `.inf`/`.zip`/`.cab` baixados do fabricante.
    pub inf_dir: String,
    /// Windows: oferecer a ferramenta oficial de drivers da GPU (winget).
    pub vendor_tools: bool,
    /// Windows: consultar o Windows Update da Microsoft mesmo com WSUS.
    pub windows_update_direct: bool,
    /// Windows: seguir sem ponto de restauração novo (limite de 1 a cada 24 h).
    pub allow_without_restore_point: bool,
    /// Windows: permitir atualização de firmware (UEFI/BIOS) mesmo fora da tomada.
    pub allow_firmware_on_battery: bool,
    /// Windows: incluir aplicativos cuja versão instalada o winget não consegue identificar.
    pub winget_include_unknown: bool,
    /// Procurar versão nova do DriverCalango ao abrir.
    pub check_self_update: bool,
    /// Tema visual da interface.
    pub theme: ThemeMode,
    /// Escala visual da interface (acessibilidade / HiDPI).
    pub ui_scale: UiScale,
    /// Idioma da interface.
    pub language: Language,
    /// IDs de candidatos ignorados pelo usuário na aba Atualizações.
    pub ignored_updates: BTreeSet<String>,
    /// Quantos backups recentes manter na limpeza automática (mínimo 1).
    pub backup_keep_last: usize,
    /// Limite aproximado de espaço total dos backups em GiB (0 = sem limite).
    pub backup_max_gib: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            include_apps: true,
            inf_dir: String::new(),
            vendor_tools: false,
            windows_update_direct: false,
            allow_without_restore_point: false,
            allow_firmware_on_battery: false,
            winget_include_unknown: true,
            check_self_update: true,
            theme: ThemeMode::ViceSunset,
            ui_scale: UiScale::Normal,
            language: Language::Auto,
            ignored_updates: BTreeSet::new(),
            backup_keep_last: 10,
            backup_max_gib: 20,
        }
    }
}

impl Settings {
    pub fn retention_policy(&self) -> RetentionPolicy {
        RetentionPolicy {
            keep_last: self.backup_keep_last.max(1),
            max_total_bytes: (self.backup_max_gib > 0)
                .then(|| self.backup_max_gib.saturating_mul(1024 * 1024 * 1024)),
        }
    }

    fn file(config_dir: &Path) -> PathBuf {
        config_dir.join("gui.json")
    }

    pub fn load(config_dir: Option<&Path>) -> Self {
        let mut settings: Self = config_dir
            .and_then(|dir| std::fs::read(Self::file(dir)).ok())
            .and_then(|data| serde_json::from_slice(&data).ok())
            .unwrap_or_default();
        let mut shared = UserConfig::load(config_dir);
        let shared_existed = config_dir.is_some_and(|dir| UserConfig::file(dir).is_file());
        if shared_existed {
            // `config.json` é a fonte de verdade compartilhada com a CLI.
            settings.ignored_updates = shared.ignored_updates;
        } else if !settings.ignored_updates.is_empty() {
            // Migração única da lista antiga de `gui.json` para `config.json`.
            shared.merge_ignored(settings.ignored_updates.iter().cloned());
            let _ = shared.save(config_dir);
        }
        settings
    }

    pub fn save_gui_only(&self, config_dir: Option<&Path>) {
        let Some(dir) = config_dir else {
            return;
        };
        let data = match serde_json::to_vec_pretty(self) {
            Ok(bytes) => bytes,
            Err(err) => {
                tracing::warn!(error = %err, "não foi possível serializar as preferências");
                return;
            }
        };
        let result = calango_core::fsutil::ensure_user_dir_nolink(dir)
            .and_then(|()| calango_core::fsutil::write_atomic(&Self::file(dir), &data));
        if let Err(err) = result {
            tracing::warn!(error = %err, "não foi possível salvar as preferências");
        }
    }

    /// Recarrega a lista de atualizações ignoradas do `config.json` compartilhado com a CLI.
    pub fn reload_ignored(&mut self, config_dir: Option<&Path>) {
        if config_dir.is_some_and(|dir| UserConfig::file(dir).is_file()) {
            self.ignored_updates = UserConfig::load(config_dir).ignored_updates;
        }
    }

    /// Aplica uma alteração incremental na lista de atualizações ignoradas recarregando
    /// `config.json` antes de salvar, para nunca sobrescrever alterações feitas pela CLI.
    pub fn toggle_ignored(&mut self, config_dir: Option<&Path>, id: &str) -> bool {
        let mut shared = UserConfig::load(config_dir);
        let now_ignored = if shared.is_ignored(id) || self.ignored_updates.contains(id) {
            shared.unignore(id);
            false
        } else {
            shared.ignore(id.to_owned());
            true
        };
        self.ignored_updates = shared.ignored_updates.clone();
        self.save_gui_only(config_dir);
        if let Err(err) = shared.save(config_dir) {
            tracing::warn!(error = %err, "não foi possível sincronizar config.json");
        }
        now_ignored
    }

    pub fn save(&self, config_dir: Option<&Path>) {
        self.save_gui_only(config_dir);
        let Some(dir) = config_dir else {
            return;
        };
        let mut shared = UserConfig::load(Some(dir));
        shared.ignored_updates = self.ignored_updates.clone();
        if let Err(err) = shared.save(Some(dir)) {
            tracing::warn!(error = %err, "não foi possível sincronizar config.json");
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

    #[test]
    fn ignored_updates_sync_with_shared_user_config() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = UserConfig::default();
        cfg.ignore("pkg:linux-firmware");
        cfg.save(Some(tmp.path())).unwrap();

        let mut loaded = Settings::load(Some(tmp.path()));
        assert!(loaded.ignored_updates.contains("pkg:linux-firmware"));

        loaded.ignored_updates.insert("winget:Git.Git".into());
        loaded.save(Some(tmp.path()));

        let reloaded_cfg = UserConfig::load(Some(tmp.path()));
        assert!(reloaded_cfg.is_ignored("pkg:linux-firmware"));
        assert!(reloaded_cfg.is_ignored("winget:Git.Git"));
    }

    #[test]
    fn save_gui_only_preserves_external_cli_ignored_updates() {
        let tmp = tempfile::tempdir().unwrap();
        let mut gui = Settings::default();
        gui.save(Some(tmp.path()));

        // CLI adiciona um item ignorado enquanto a GUI está aberta.
        let mut cli_cfg = UserConfig::load(Some(tmp.path()));
        cli_cfg.ignore("winget:Foo.Bar");
        cli_cfg.save(Some(tmp.path())).unwrap();

        // Usuário altera apenas o tema na GUI.
        gui.theme = ThemeMode::MiamiDaylight;
        gui.save_gui_only(Some(tmp.path()));

        let reloaded = Settings::load(Some(tmp.path()));
        assert_eq!(reloaded.theme, ThemeMode::MiamiDaylight);
        assert!(reloaded.ignored_updates.contains("winget:Foo.Bar"));
    }

    #[test]
    fn toggle_ignored_merges_with_external_cli_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let mut gui = Settings::default();
        gui.save(Some(tmp.path()));

        // CLI ignora um item enquanto a GUI está aberta.
        let mut cli_cfg = UserConfig::load(Some(tmp.path()));
        cli_cfg.ignore("pkg:mesa-vulkan-drivers");
        cli_cfg.save(Some(tmp.path())).unwrap();

        // GUI alterna outro item — o item da CLI deve ser preservado.
        assert!(gui.toggle_ignored(Some(tmp.path()), "winget:Git.Git"));
        let shared = UserConfig::load(Some(tmp.path()));
        assert!(shared.is_ignored("pkg:mesa-vulkan-drivers"));
        assert!(shared.is_ignored("winget:Git.Git"));

        // Desmarcar na GUI remove só aquele item.
        assert!(!gui.toggle_ignored(Some(tmp.path()), "winget:Git.Git"));
        let shared = UserConfig::load(Some(tmp.path()));
        assert!(shared.is_ignored("pkg:mesa-vulkan-drivers"));
        assert!(!shared.is_ignored("winget:Git.Git"));

        // reload_ignored sincroniza novas alterações externas da CLI sem sobrescrever preferências.
        let mut cli_cfg = UserConfig::load(Some(tmp.path()));
        cli_cfg.ignore("snap:firefox");
        cli_cfg.save(Some(tmp.path())).unwrap();
        gui.reload_ignored(Some(tmp.path()));
        assert!(gui.ignored_updates.contains("snap:firefox"));
    }
}
