//! Internacionalização simples (`pt-BR` e `en-US`) sem dependências extras.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Language {
    /// Detecta pelo locale do sistema (`LANG` / `LC_ALL` / `LC_MESSAGES`), padrão `pt-BR`.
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
    for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(val) = std::env::var(var) {
            let lower = val.to_ascii_lowercase();
            if lower.starts_with("pt") {
                return ResolvedLang::PtBr;
            }
            if lower.starts_with("en") {
                return ResolvedLang::EnUs;
            }
        }
    }
    ResolvedLang::PtBr
}

pub const fn tr(lang: ResolvedLang, pt: &'static str, en: &'static str) -> &'static str {
    match lang {
        ResolvedLang::PtBr => pt,
        ResolvedLang::EnUs => en,
    }
}
