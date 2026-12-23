//! Preferências compartilhadas entre CLI e GUI, em `<config>/config.json`.
//!
//! Mantém a lista de atualizações ignoradas sincronizada: um item ignorado pela GUI também
//! fica de fora de `calango update --all` e `calango check --notify`, e vice-versa.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};
use crate::fsutil;

/// Versão travada/congelada pelo usuário (ex.: após um rollback, para evitar reinstalar
/// uma versão defeituosa até sair uma versão ainda mais nova).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedTarget {
    /// ID do candidato/alvo (`pkg:nvidia-driver-560`, `wu:...`, `winget:...`, `snap:...`).
    pub id: String,
    /// Versão bloqueada (ou versão boa congelada), usada para detectar quando surgir versão mais nova.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_version: Option<String>,
    /// Motivo opcional registrado pelo usuário (ex.: "rollback do backup 2026...").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Data/hora UTC ISO-8601 do travamento.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_at: Option<String>,
    /// Se `true`, o DriverCalango destaca automaticamente quando surgir uma versão mais nova que `blocked_version`.
    #[serde(default = "default_true")]
    pub notify_when_newer: bool,
}

const fn default_true() -> bool {
    true
}

impl PinnedTarget {
    pub fn new(id: String, blocked_version: Option<String>, reason: Option<String>) -> Self {
        Self {
            id,
            blocked_version,
            reason,
            pinned_at: Some(
                jiff::Timestamp::now()
                    .strftime("%Y-%m-%d %H:%M UTC")
                    .to_string(),
            ),
            notify_when_newer: true,
        }
    }
}

/// Configuração persistida do usuário (sem privilégios).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UserConfig {
    /// IDs de candidatos ignorados (`wu:<guid>`, `pkg:<nome>`, `winget:<id>`…).
    pub ignored_updates: BTreeSet<String>,
    /// Alvos com versão travada/congelada (compartilhado entre CLI e GUI).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_targets: Vec<PinnedTarget>,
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

    pub fn pin_info(&self, id: &str) -> Option<&PinnedTarget> {
        let needle = id.trim();
        self.pinned_targets.iter().find(|p| p.id == needle)
    }

    pub fn is_pinned(&self, id: &str) -> bool {
        self.pin_info(id).is_some()
    }

    /// Trava (ou atualiza o travamento de) um alvo. Retorna `true` se houve alteração.
    pub fn pin(&mut self, mut target: PinnedTarget) -> bool {
        target.id = target.id.trim().to_owned();
        if target.id.is_empty() {
            return false;
        }
        if let Some(existing) = self.pinned_targets.iter_mut().find(|p| p.id == target.id) {
            if *existing == target {
                return false;
            }
            *existing = target;
            return true;
        }
        self.pinned_targets.push(target);
        self.pinned_targets.sort_by(|a, b| a.id.cmp(&b.id));
        true
    }

    /// Destrava um alvo. Retorna `true` se existia e foi removido.
    pub fn unpin(&mut self, id: &str) -> bool {
        let needle = id.trim();
        let before = self.pinned_targets.len();
        self.pinned_targets.retain(|p| p.id != needle);
        self.pinned_targets.len() != before
    }

    /// Verdadeiro quando o alvo está travado em uma versão específica (`blocked_version`) e já
    /// existe uma versão candidata **estritamente mais nova** disponível.
    pub fn has_newer_than_pin(&self, id: &str, available_version: Option<&str>) -> bool {
        let Some(pin) = self.pin_info(id) else {
            return false;
        };
        if !pin.notify_when_newer {
            return false;
        }
        let (Some(blocked), Some(avail)) = (pin.blocked_version.as_deref(), available_version)
        else {
            return false;
        };
        if blocked == avail {
            return false;
        }
        compare_version_strings(avail, blocked) == std::cmp::Ordering::Greater
    }
}

/// Comparação tolerante de versões (números separados por `.`/`-`/`+`/`_`, compatível com
/// drivers Windows, pacotes Linux e semver).
fn compare_version_strings(a: &str, b: &str) -> std::cmp::Ordering {
    if let Some(ord) = crate::inf::compare_driver_versions(a, b) {
        return ord;
    }
    let tokenize = |s: &str| -> Vec<Result<u64, String>> {
        s.split(['.', '-', '+', '_', ':'])
            .filter(|t| !t.is_empty())
            .map(|t| t.parse::<u64>().map_err(|_| t.to_ascii_lowercase()))
            .collect()
    };
    let ta = tokenize(a);
    let tb = tokenize(b);
    for i in 0..ta.len().max(tb.len()) {
        let ord = match (ta.get(i), tb.get(i)) {
            (Some(Ok(x)), Some(Ok(y))) => x.cmp(y),
            (Some(Ok(_)), Some(Err(_))) => std::cmp::Ordering::Greater,
            (Some(Err(_)), Some(Ok(_))) => std::cmp::Ordering::Less,
            (Some(Err(x)), Some(Err(y))) => x.cmp(y),
            (Some(Ok(0)), None) | (None, Some(Ok(0))) => std::cmp::Ordering::Equal,
            (Some(_), None) => std::cmp::Ordering::Greater,
            (None, Some(_)) => std::cmp::Ordering::Less,
            (None, None) => std::cmp::Ordering::Equal,
        };
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
    }
    std::cmp::Ordering::Equal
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

        // Pin / unpin e detecção de versão mais nova além da travada.
        assert!(edited.pin(PinnedTarget {
            id: "pkg:nvidia-driver-560".into(),
            blocked_version: Some("560.35.03".into()),
            reason: Some("rollback".into()),
            pinned_at: None,
            notify_when_newer: true,
        }));
        assert!(edited.is_pinned("pkg:nvidia-driver-560"));
        assert!(!edited.has_newer_than_pin("pkg:nvidia-driver-560", Some("560.35.03")));
        assert!(edited.has_newer_than_pin("pkg:nvidia-driver-560", Some("560.36.01")));
        assert!(!edited.has_newer_than_pin("pkg:nvidia-driver-560", Some("555.42.02")));
        assert!(edited.unpin("pkg:nvidia-driver-560"));
        assert!(!edited.is_pinned("pkg:nvidia-driver-560"));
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
