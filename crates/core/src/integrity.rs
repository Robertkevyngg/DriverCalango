//! Verificação de integridade e assinatura.

use std::fmt;
use std::path::PathBuf;

use async_trait::async_trait;
use serde::Serialize;

use crate::error::Result;
use crate::exec::Tool;
use crate::plan::SignaturePolicy;
use crate::progress::OpContext;
use crate::validate::SafePath;
pub use crate::validate::Sha256Digest;

/// Prova, no sistema de tipos, de que um valor passou por verificação.
///
/// Não há construtor público: só os verificadores deste crate criam um `Verified<T>`, e as
/// funções que instalam exigem `Verified<_>` — instalar algo não verificado **não compila**.
/// A verificação roda dentro do worker elevado, imediatamente antes do uso (sem TOCTOU entre
/// um processo sem privilégio que verificou e um elevado que instala).
#[derive(Debug, Clone)]
pub struct Verified<T> {
    value: T,
    evidence: Evidence,
}

impl<T> Verified<T> {
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "usado pelos verificadores na Etapa 3")
    )]
    pub(crate) const fn new(value: T, evidence: Evidence) -> Self {
        Self { value, evidence }
    }

    pub const fn get(&self) -> &T {
        &self.value
    }

    pub const fn evidence(&self) -> &Evidence {
        &self.evidence
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Evidence {
    Sha256 {
        digest: Sha256Digest,
    },
    Authenticode {
        signer: String,
        thumbprint: String,
        whql: bool,
    },
    /// A ferramenta oficial verificou (WUA, fwupd, apt/dnf/pacman).
    DelegatedToTool {
        tool: Tool,
    },
    BackupHashes {
        files: usize,
    },
}

/// Verificação de assinatura de arquivos que o próprio DriverCalango instala.
/// Windows: `Get-AuthenticodeSignature` no `.cat` — status `Valid`, cadeia confiável e
/// assinante aceito pela [`SignaturePolicy`].
#[async_trait]
pub trait SignatureVerifier: Send + Sync + fmt::Debug {
    async fn verify_signature(
        &self,
        path: &SafePath,
        policy: SignaturePolicy,
        ctx: &OpContext,
    ) -> Result<Verified<SafePath>>;
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum IntegrityError {
    #[error("SHA-256 divergente em {path}: esperado {expected}, obtido {actual}")]
    DigestMismatch {
        path: PathBuf,
        expected: Sha256Digest,
        actual: Sha256Digest,
    },
    #[error("assinatura inválida em {path}: {status}")]
    BadSignature { path: PathBuf, status: String },
    #[error("assinante não aceito pela política em {path}: {signer}")]
    UntrustedSigner { path: PathBuf, signer: String },
    #[error("arquivo ausente: {0}")]
    MissingFile(PathBuf),
}
