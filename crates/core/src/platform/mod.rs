//! Abstração do sistema operacional.
//!
//! Os backends [`windows`] e [`linux`] **compilam em todas as plataformas**: são parsers de
//! JSON/texto + montagem de [`CommandSpec`](crate::exec::CommandSpec), sem nenhuma API
//! nativa. Assim os testes com saídas mockadas do PowerShell rodam no Linux e os de
//! `lspci`/`fwupdmgr` rodam no Windows. A escolha do backend nativo usa
//! [`Platform::current`] (que é `cfg!(target_os = …)`).

pub mod linux;
pub mod windows;

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use serde::Serialize;

use crate::backup::BackupManifest;
use crate::error::{CoreError, Result};
use crate::exec::{CommandRunner, Tool, ToolLocator};
use crate::integrity::Verified;
use crate::model::{
    Capabilities, Inventory, Platform, ScanReport, ScanWarning, SourceKind, SystemInfo,
    UpdateCandidate, UpdateTarget,
};
use crate::paths::SystemPaths;
use crate::plan::{CommonAction, PrivilegedAction, RecordOp, Step};
use crate::progress::OpContext;
use crate::validate::{BackupSlotName, SafePath};

/// Dependências comuns aos backends.
#[derive(Debug, Clone)]
pub struct BackendEnv {
    pub runner: Arc<dyn CommandRunner>,
    pub locator: Arc<dyn ToolLocator>,
    pub system_paths: SystemPaths,
    pub windows_update: windows::WindowsUpdateOptions,
}

/// Backend da plataforma deste binário.
pub fn native_backend(env: BackendEnv) -> Result<Arc<dyn PlatformBackend>> {
    match Platform::current() {
        Some(Platform::Windows) => Ok(Arc::new(windows::WindowsBackend::new(env))),
        Some(Platform::Linux) => Ok(Arc::new(linux::LinuxBackend::new(env))),
        None => Err(CoreError::Unsupported(std::env::consts::OS.into())),
    }
}

/// O que coletar. O padrão é o scan completo sem privilégios.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanOptions {
    pub include_usb: bool,
    pub include_kernel_modules: bool,
    pub include_firmware: bool,
    /// Resolver nomes legíveis (`lspci -vmm -nn`, WMI) além dos IDs numéricos.
    pub resolve_names: bool,
    /// Windows: incluir dispositivos de software (`SWD\…`, volumes, pontos de áudio) que
    /// não usam driver de terceiro. Desligado por padrão: é ruído para quem atualiza drivers.
    pub include_virtual: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            include_usb: true,
            include_kernel_modules: true,
            include_firmware: true,
            resolve_names: true,
            include_virtual: false,
        }
    }
}

/// Resultado do `doctor`: sistema e ferramentas, sem inventário.
#[derive(Debug, Clone)]
pub struct ProbeOutcome {
    pub system: SystemInfo,
    pub capabilities: Capabilities,
    pub warnings: Vec<ScanWarning>,
}

/// Resultado bruto do scan; o `Engine` acrescenta id e horários para formar o [`ScanReport`].
#[derive(Debug, Clone)]
pub struct ScanOutcome {
    pub system: SystemInfo,
    pub capabilities: Capabilities,
    pub inventory: Inventory,
    pub warnings: Vec<ScanWarning>,
}

/// Simulação nativa de uma ação (ex.: `apt-get -s`), executada sem privilégio no dry-run.
#[derive(Debug, Clone, Serialize)]
pub struct Simulation {
    pub tool: Tool,
    pub title: String,
    pub lines: Vec<String>,
}

/// Tudo que muda entre Windows e Linux. Implementações: [`windows::WindowsBackend`],
/// [`linux::LinuxBackend`] e, nos testes, os mesmos backends sobre um `FakeRunner`.
///
/// Os métodos `plan_*` e [`compile`](Self::compile) são **puros** (não executam nada): a
/// mesma função gera o que o `--dry-run` mostra e o que o worker elevado executa — o que
/// você vê é exatamente o que roda.
#[async_trait]
pub trait PlatformBackend: Send + Sync + fmt::Debug {
    fn platform(&self) -> Platform;

    /// Sistema e ferramentas disponíveis (rápido; usado pelo `doctor`).
    async fn probe(&self, ctx: &OpContext) -> Result<ProbeOutcome>;

    /// Inventário somente-leitura, **sem privilégios**. Falha de uma fonte vira
    /// [`ScanWarning`]; só erros que impedem qualquer resultado viram `Err`.
    async fn scan(&self, options: &ScanOptions, ctx: &OpContext) -> Result<ScanOutcome>;

    /// Fontes de atualização desta plataforma (Windows Update, fwupd, pacotes da distro…).
    fn update_sources(&self) -> Vec<Arc<dyn UpdateSource>>;

    /// Ações de backup **obrigatórias** antes de alterar `targets`, terminando em
    /// `CommonAction::CommitBackup { slot }`.
    fn plan_backup(
        &self,
        report: &ScanReport,
        targets: &[UpdateTarget],
        slot: &BackupSlotName,
    ) -> Result<Vec<PrivilegedAction>>;

    /// Ações para voltar ao estado de um backup. Exige `Verified<_>`: planejar rollback de
    /// um backup cujos hashes não foram conferidos não compila.
    fn plan_rollback(
        &self,
        report: &ScanReport,
        manifest: &Verified<BackupManifest>,
    ) -> Result<Vec<PrivilegedAction>>;

    /// Compila uma ação tipada em passos concretos (comandos, verificações, registros).
    /// Ações de outra plataforma → `CoreError::Unsupported`.
    fn compile(&self, action: &PrivilegedAction) -> Result<Vec<Step>>;

    /// Simulação nativa sem privilégio, se a ferramenta oferecer uma.
    async fn simulate(
        &self,
        _action: &PrivilegedAction,
        _ctx: &OpContext,
    ) -> Result<Option<Simulation>> {
        Ok(None)
    }
}

/// Instalação planejada por uma fonte, com os candidatos (índices) que ela atende.
#[derive(Debug, Clone)]
pub struct PlannedInstall {
    pub action: PrivilegedAction,
    pub candidates: Vec<usize>,
}

/// Candidatos encontrados por uma fonte, mais avisos (ex.: WSUS sem drivers).
#[derive(Debug, Clone, Default)]
pub struct SourceOutcome {
    pub candidates: Vec<UpdateCandidate>,
    pub warnings: Vec<ScanWarning>,
}

/// Uma fonte de atualizações. Fontes oficiais apenas: nada de "bancos de drivers" de terceiros.
#[async_trait]
pub trait UpdateSource: Send + Sync + fmt::Debug {
    fn kind(&self) -> SourceKind;

    /// Como a autenticidade do que esta fonte instala é garantida (exibido na UI e no dry-run).
    fn trust(&self) -> TrustModel;

    /// Decidido a partir do scan (ferramentas, distro), sem executar nada.
    fn availability(&self, report: &ScanReport) -> Availability;

    /// Busca somente-leitura. Pode ser lenta (Windows Update: minutos) → respeita `ctx.cancel`.
    async fn find_updates(&self, report: &ScanReport, ctx: &OpContext) -> Result<SourceOutcome>;

    /// Ações de instalação dos candidatos desta fonte. O planner insere backup e verificação
    /// **antes** delas e recusa montar um plano que instale algo sem backup.
    fn plan_install(&self, candidates: &[UpdateCandidate]) -> Result<Vec<PlannedInstall>>;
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

/// Compilação das ações comuns aos dois sistemas.
pub(crate) fn compile_common(action: &CommonAction) -> Vec<Step> {
    match action {
        CommonAction::CommitBackup { slot } => vec![Step::record(
            format!("Calcular SHA-256, gravar manifest.json e publicar o backup {slot}"),
            RecordOp::CommitBackup { slot: slot.clone() },
        )],
    }
}

/// Converte um caminho montado pelo próprio backend em [`SafePath`].
pub(crate) fn safe_path(path: String) -> Result<SafePath> {
    SafePath::try_from(path).map_err(CoreError::from)
}

/// Erro padrão para ação de outra plataforma.
pub(crate) fn wrong_platform(expected: Platform, action: &PrivilegedAction) -> CoreError {
    CoreError::Unsupported(format!(
        "o backend {expected} não executa: {}",
        action.describe()
    ))
}

/// Aviso de scan com origem.
pub(crate) fn warning(origin: impl Into<String>, message: impl Into<String>) -> ScanWarning {
    ScanWarning {
        origin: origin.into(),
        message: message.into(),
    }
}

/// Desserializa `"x"`, `["x", "y"]` ou `null` como lista (PowerShell 5.1 e fwupd variam).
pub(crate) fn one_or_many<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<Option<String>>),
    }
    use serde::Deserialize as _;
    Ok(match Option::<OneOrMany>::deserialize(deserializer)? {
        None => Vec::new(),
        Some(OneOrMany::One(value)) => vec![value],
        Some(OneOrMany::Many(values)) => values.into_iter().flatten().collect(),
    }
    .into_iter()
    .filter(|v| !v.trim().is_empty())
    .collect())
}

/// Ferramentas → status, a partir do localizador.
pub(crate) fn tool_statuses(locator: &dyn ToolLocator, tools: &[Tool]) -> Capabilities {
    let mut caps = Capabilities::default();
    for &tool in tools {
        let status = match locator.locate(tool) {
            Some(path) => crate::model::ToolStatus::Available {
                path,
                version: None,
            },
            None => crate::model::ToolStatus::Missing,
        };
        caps.tools.insert(tool, status);
    }
    caps
}
