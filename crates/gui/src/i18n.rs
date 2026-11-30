//! Internacionalização simples (`pt-BR` e `en-US`) sem dependências extras.

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Language {
    /// Detecta pelo locale do sistema (`LC_ALL` / `LC_MESSAGES` / `LANGUAGE` / `LANG`), padrão `pt-BR`.
    #[default]
    Auto,
    PtBr,
    EnUs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedLang {
    PtBr,
    EnUs,
}

impl Language {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Auto => "Automático / Auto",
            Self::PtBr => "Português (BR)",
            Self::EnUs => "English (US)",
        }
    }

    pub fn resolve(self) -> ResolvedLang {
        match self {
            Self::PtBr => ResolvedLang::PtBr,
            Self::EnUs => ResolvedLang::EnUs,
            Self::Auto => detect_system_language(),
        }
    }
}

fn detect_system_language() -> ResolvedLang {
    static DETECTED: OnceLock<ResolvedLang> = OnceLock::new();
    *DETECTED.get_or_init(|| {
        // Detecção nativa multiplataforma (GetUserDefaultLocaleName no Windows, locale no Unix).
        if let Some(locale) = sys_locale::get_locale() {
            let lower = locale.trim().to_ascii_lowercase();
            if lower.starts_with("pt") {
                return ResolvedLang::PtBr;
            }
            if lower.starts_with("en") {
                return ResolvedLang::EnUs;
            }
        }
        for var in ["LC_ALL", "LC_MESSAGES", "LANGUAGE", "LANG"] {
            if let Ok(val) = std::env::var(var) {
                for entry in val.split(':') {
                    let lower = entry.trim().to_ascii_lowercase();
                    if lower.starts_with("pt") {
                        return ResolvedLang::PtBr;
                    }
                    if lower.starts_with("en") {
                        return ResolvedLang::EnUs;
                    }
                }
            }
        }
        ResolvedLang::PtBr
    })
}

pub const fn tr(lang: ResolvedLang, pt: &'static str, en: &'static str) -> &'static str {
    match lang {
        ResolvedLang::PtBr => pt,
        ResolvedLang::EnUs => en,
    }
}
