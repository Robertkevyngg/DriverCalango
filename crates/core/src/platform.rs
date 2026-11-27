//! Abstração do sistema operacional.
//!
//! Os backends concretos (Etapa 2) ficam em `platform/windows/` e `platform/linux/` e
//! **compilam em todas as plataformas**: são parsers de JSON/texto + montagem de
//! [`CommandSpec`](crate::exec::CommandSpec), sem nenhuma API nativa. Assim os testes com
//! saídas mockadas do PowerShell rodam no Linux e os de `lspci`/`fwupdmgr` rodam no Windows.
//! O `#[cfg(target_os = …)]` fica só na escolha do backend nativo:
//!
//! ```ignore
//! pub fn native_backend(env: BackendEnv) -> Result<Arc<dyn PlatformBackend>> {
//!     #[cfg(target_os = "windows")]
//!     return Ok(Arc::new(windows::WindowsBackend::new(env)));
//!     #[cfg(target_os = "linux")]
//!     return Ok(Arc::new(linux::LinuxBackend::new(env)));
//!     #[allow(unreachable_code)]
//!     Err(CoreError::Unsupported(std::env::consts::OS.into()))
//! }
//! ```

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use serde::Serialize;

use crate::backup::BackupManifest;
use crate::error::Result;
use crate::integrity::Verified;
use crate::model::{
    Capabilities, Inventory, Platform, ScanReport, ScanWarning, SourceKind, SystemInfo,
    UpdateCandidate,
};
use crate::plan::{PrivilegedAction, Step};
use crate::progress::OpContext;

/// O que coletar. O padrão é o scan completo sem privilégios.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanOptions {
    pub include_usb: bool,
    pub include_kernel_modules: bool,
    pub include_firmware: bool,
    /// Resolver nomes legíveis (`lspci -vmm -nn`, WMI) além dos IDs numéricos.
    pub resolve_names: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            include_usb: true,
            include_kernel_modules: true,
            include_firmware: true,
            resolve_names: true,
        }
    }
}

/// Resultado bruto do backend; o `Engine` acrescenta sistema, capacidades e horários
/// para formar o [`ScanReport`].
#[derive(Debug, Clone, Default)]
pub struct ScanOutcome {
    pub inventory: Inventory,
    pub warnings: Vec<ScanWarning>,
}

/// Tudo que muda entre Windows e Linux. Implementações: `WindowsBackend`, `LinuxBackend`
/// e, nos testes, backends construídos sobre um `FakeRunner`.
///
/// Os métodos `plan_*` e [`compile`](Self::compile) são **puros** (não executam nada): a
/// mesma função gera o que o `--dry-run` mostra e o que o worker elevado executa — o que
/// você vê é exatamente o que roda.
#[async_trait]
pub trait PlatformBackend: Send + Sync + fmt::Debug {
    fn platform(&self) -> Platform;

    /// Detecta ferramentas disponíveis. Nunca falha: ausência vira `ToolStatus::Missing`.
    async fn probe(&self, ctx: &OpContext) -> Capabilities;

    async fn system_info(&self, ctx: &OpContext) -> Result<SystemInfo>;

    /// Inventário somente-leitura, **sem privilégios**. Fontes independentes rodam em
    /// paralelo, cada uma com timeout próprio; falha de uma fonte vira [`ScanWarning`].
    async fn scan(&self, options: &ScanOptions, ctx: &OpContext) -> Result<ScanOutcome>;

    /// Fontes de atualização desta plataforma (Windows Update, fwupd, pacotes da distro…).
    fn update_sources(&self) -> Vec<Arc<dyn UpdateSource>>;

    /// Ações de backup **obrigatórias** antes de instalar `targets`
    /// (Windows: ponto de restauração + `pnputil /export-driver`; Linux: snapshot de versões).
    fn plan_backup(
        &self,
        report: &ScanReport,
        targets: &[UpdateCandidate],
    ) -> Result<Vec<PrivilegedAction>>;

    /// Ações para restaurar um backup. Exige `Verified<_>`: planejar rollback de um backup
    /// cujos hashes não foram conferidos não compila. (O worker confere de novo antes de usar.)
    fn plan_rollback(&self, manifest: &Verified<BackupManifest>) -> Result<Vec<PrivilegedAction>>;

    /// Compila uma ação tipada em passos concretos (comandos, verificações, registros).
    /// Ações de outra plataforma → `CoreError::Unsupported`.
    fn compile(&self, action: &PrivilegedAction) -> Result<Vec<Step>>;
}

/// Uma fonte de atualizações. Fontes oficiais apenas: nada de "bancos de drivers" de terceiros.
#[async_trait]
pub trait UpdateSource: Send + Sync + fmt::Debug {
    fn kind(&self) -> SourceKind;

    /// Como a autenticidade do que esta fonte instala é garantida (exibido na UI e no dry-run).
    fn trust(&self) -> TrustModel;

    async fn availability(&self, ctx: &OpContext) -> Availability;

    /// Busca somente-leitura. Pode ser lenta (Windows Update: minutos) → respeita `ctx.cancel`.
    async fn find_updates(
        &self,
        inventory: &Inventory,
        ctx: &OpContext,
    ) -> Result<Vec<UpdateCandidate>>;

    /// Ações de instalação do candidato. O planner insere backup e verificação **antes**
    /// delas e recusa montar um plano que instale algo sem backup do alvo.
    fn plan_install(&self, candidate: &UpdateCandidate) -> Result<Vec<PrivilegedAction>>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum Availability {
    Ready,
    /// Funciona com limitações (ex.: WSUS corporativo sem drivers, metadados do LVFS antigos).
    Degraded {
        reason: String,
    },
    Unavailable {
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "model", rename_all = "kebab-case")]
pub enum TrustModel {
    /// A ferramenta oficial verifica a assinatura (WUA, fwupd/LVFS, apt/dnf/pacman via GPG).
    /// O DriverCalango garante que essa verificação não foi desligada: flags como
    /// `--allow-unauthenticated`, `--nogpgcheck`, `fwupdmgr --force`/`--no-safety-check`
    /// nunca são geradas.
    DelegatedToTool { verifier: &'static str },
    /// O DriverCalango verifica antes de instalar (pasta local de `.inf`: Authenticode do
    /// catálogo `.cat` + SHA-256), dentro do worker elevado, imediatamente antes da instalação.
    VerifiedByCalango,
}
