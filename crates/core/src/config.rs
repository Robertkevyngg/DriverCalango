//! Preferências compartilhadas entre CLI e GUI, em `<config>/config.json`.
//!
//! Mantém a lista de atualizações ignoradas sincronizada: um item ignorado pela GUI também
//! fica de fora de `calango update --all` e `calango check --notify`, e vice-versa.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};
use crate::fsutil;

/// Configuração persistida do usuário (sem privilégios).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UserConfig {
    /// IDs de candidatos ignorados (`wu:<guid>`, `pkg:<nome>`, `winget:<id>`…).
    pub ignored_updates: BTreeSet<String>,
}

impl UserConfig {
    pub const FILE_NAME: &'static str = "config.json";

    pub fn file(config_dir: &Path) -> PathBuf {
        config_dir.join(Self::FILE_NAME)
    }

    /// Carrega `<config>/config.json`; retorna o padrão se não existir ou estiver ilegível.
    pub fn load(config_dir: Option<&Path>) -> Self {
        let Some(dir) = config_dir else {
            return Self::default();
        };
        let path = Self::file(dir);
        let data = match fsutil::read_limited(&path, 2 * 1024 * 1024) {
            Ok(data) => data,
            Err(_) => return Self::default(),
        };
        match serde_json::from_slice(&data) {
            Ok(cfg) => cfg,
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "config.json inválido; usando padrão"
                );
                Self::default()
            }
        }
    }

    /// Salva atomicamente em `<config>/config.json`.
    pub fn save(&self, config_dir: Option<&Path>) -> Result<()> {
        let Some(dir) = config_dir else {
            return Err(CoreError::Policy(
                "pasta de configuração do usuário indisponível".into(),
            ));
        };
        fsutil::ensure_user_dir_nolink(dir)?;
        let path = Self::file(dir);
        let json = serde_json::to_vec_pretty(self).map_err(|source| CoreError::Json {
            context: "configuração do usuário".into(),
            source,
        })?;
        fsutil::write_atomic(&path, &json)
    }

    pub fn is_ignored(&self, id: &str) -> bool {
        self.ignored_updates.contains(id)
    }

    /// Retorna `true` se o ID ainda não estava na lista.
    pub fn ignore(&mut self, id: impl Into<String>) -> bool {
        let id = id.into();
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return false;
        }
        self.ignored_updates.insert(trimmed.to_owned())
    }

    /// Retorna `true` se o ID estava na lista e foi removido.
    pub fn unignore(&mut self, id: &str) -> bool {
        self.ignored_updates.remove(id.trim())
    }

    /// Limpa todos os ignorados e devolve quantos havia.
    pub fn clear_ignored(&mut self) -> usize {
        let count = self.ignored_updates.len();
        self.ignored_updates.clear();
        count
    }

    /// Junta IDs vindos de outra fonte (ex.: migração da `gui.json`). Retorna `true` se mudou.
    pub fn merge_ignored<I>(&mut self, ids: I) -> bool
    where
        I: IntoIterator<Item = String>,
    {
        let mut changed = false;
        for id in ids {
            if self.ignore(id) {
                changed = true;
            }
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrip_and_ignore_operations() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = UserConfig::load(Some(tmp.path()));
        assert!(cfg.ignored_updates.is_empty());
        assert!(cfg.ignore("pkg:linux-firmware"));
        assert!(!cfg.ignore("pkg:linux-firmware"));
        assert!(!cfg.ignore("   "));
        assert!(cfg.is_ignored("pkg:linux-firmware"));
        cfg.save(Some(tmp.path())).unwrap();

        let loaded = UserConfig::load(Some(tmp.path()));
        assert_eq!(loaded, cfg);
        assert!(loaded.is_ignored("pkg:linux-firmware"));

        let mut edited = loaded;
        assert!(edited.unignore("pkg:linux-firmware"));
        assert!(!edited.unignore("pkg:linux-firmware"));
        assert!(edited.merge_ignored(["winget:Git.Git".into(), "wu:123".into()]));
        assert_eq!(edited.clear_ignored(), 2);
        assert!(edited.ignored_updates.is_empty());
    }

    #[test]
    fn tolerates_corrupt_or_partial_json() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(UserConfig::file(tmp.path()), b"{not valid json").unwrap();
        assert!(
            UserConfig::load(Some(tmp.path()))
                .ignored_updates
                .is_empty()
        );
        std::fs::write(UserConfig::file(tmp.path()), b"{}").unwrap();
        assert!(
            UserConfig::load(Some(tmp.path()))
                .ignored_updates
                .is_empty()
        );
    }
}
