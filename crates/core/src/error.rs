//! Erros tipados do core. Os binários (cli/gui) convertem para `anyhow` na borda.

use std::path::PathBuf;

use crate::exec::{ExecError, Tool};
use crate::integrity::IntegrityError;
use crate::validate::ValidationError;

pub type Result<T, E = CoreError> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CoreError {
    /// Ferramenta ausente. O scan trata isso como aviso (degrada), não como falha.
    #[error("ferramenta `{tool}` não encontrada: {hint}")]
    ToolMissing { tool: Tool, hint: String },

    #[error(transparent)]
    Exec(#[from] ExecError),

    /// Saída de uma ferramenta externa em formato inesperado.
    #[error("saída inesperada de `{origin}`: {message}")]
    Parse {
        origin: &'static str,
        message: String,
    },

    /// A ferramenta rodou e relatou falha de forma estruturada (ex.: envelope do PowerShell).
    #[error("{origin} falhou: {message}")]
    Tool {
        origin: &'static str,
        message: String,
    },

    #[error("JSON inválido em {context}: {source}")]
    Json {
        context: String,
        #[source]
        source: serde_json::Error,
    },

    #[error(transparent)]
    Validation(#[from] ValidationError),

    #[error(transparent)]
    Integrity(#[from] IntegrityError),

    /// Regra de segurança violada (ex.: instalar sem backup, flag proibida, plano expirado).
    #[error("violação de política: {0}")]
    Policy(String),

    #[error("operação exige privilégios elevados: {0}")]
    PrivilegeRequired(String),

    #[error("elevação negada ou cancelada pelo usuário")]
    ElevationDenied,

    #[error("não suportado nesta plataforma: {0}")]
    Unsupported(String),

    #[error("operação cancelada")]
    Cancelled,

    #[error("E/S em {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}
