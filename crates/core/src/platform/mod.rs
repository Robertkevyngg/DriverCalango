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

use crate::backup::{BackupDraft, BackupManifest};
use crate::error::{CoreError, Result};
use crate::exec::{CommandKey, CommandOutput, CommandRunner, Tool, ToolLocator};
use crate::integrity::{Evidence, Verified};
use crate::model::{
    Capabilities, DriverStorePackage, InstalledKernel, Inventory, OrphanReport, Platform,
    ScanReport, ScanWarning, SourceKind, SystemInfo, UpdateCandidate, UpdateTarget,
};
use crate::paths::SystemPaths;
use crate::plan::{
    CommonAction, PrivilegedAction, RecordOp, Step, UserAction, UserPlan, Verification,
};
use crate::progress::OpContext;
use crate::validate::{BackupSlotName, SafePath};

/// Dependências comuns aos backends.
#[derive(Debug, Clone)]
pub struct BackendEnv {
    pub runner: Arc<dyn CommandRunner>,
    pub locator: Arc<dyn ToolLocator>,
    pub system_paths: SystemPaths,
    pub windows_update: windows::WindowsUpdateOptions,
    pub sources: SourceOptions,
}

/// Fontes opcionais e ajustes de descoberta de aplicativos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceOptions {
    /// Windows: pasta com pacotes `.inf` baixados do site do fabricante.
    pub local_inf_dir: Option<std::path::PathBuf>,
    /// Windows: modo restauração de Kit de Formatação — oferece drivers OEM do kit
    /// mesmo quando o driver atual é `WindowsInbox` com número de versão maior (`10.0.x`),
    /// ou quando o dispositivo está em erro/sem driver.
    pub restore_mode: bool,
    /// Windows: oferecer a ferramenta oficial de drivers do fabricante da GPU (via winget).
    pub vendor_tools: bool,
    /// Windows: incluir aplicativos cuja versão instalada o winget não identifica
    /// (`winget upgrade --include-unknown`), para não ocultar atualizações pendentes.
    pub winget_include_unknown: bool,
}

impl Default for SourceOptions {
    fn default() -> Self {
        Self {
            local_inf_dir: None,
            restore_mode: false,
            vendor_tools: false,
            winget_include_unknown: true,
        }
    }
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

impl ProbeOutcome {
    /// Relatório mínimo (sem inventário de hardware) para planos que só precisam da
    /// identidade da máquina e das ferramentas, como apagar backups antigos.
    pub fn into_minimal_report(self) -> ScanReport {
        let now = jiff::Timestamp::now();
        ScanReport {
            schema_version: crate::model::SCHEMA_VERSION,
            id: uuid::Uuid::now_v7(),
            started_at: now,
            finished_at: now,
            system: self.system,
            capabilities: self.capabilities,
            inventory: Inventory::default(),
            warnings: self.warnings,
        }
    }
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

    /// Passos fixos que o worker executa **antes de qualquer plano**: cria a pasta protegida
    /// e corrige dono/permissões (não dependem do plano; o dry-run também os mostra).
    fn bootstrap(&self) -> Result<Vec<Step>>;

    /// Worker: interpreta as saídas de uma ação cujos passos rodaram sem erro (resultado do
    /// ponto de restauração, versões para o snapshot, arquivos exportados, reinício
    /// pendente). `Err` marca a ação como falha (e aplica o `OnFailure` dela).
    fn after_action(
        &self,
        _action: &PrivilegedAction,
        _outputs: &[StepOutput],
        _draft: &mut BackupDraft,
    ) -> Result<ActionNote> {
        Ok(ActionNote::default())
    }

    /// Worker: verificação de assinatura feita pelo sistema (Authenticode no Windows).
    async fn verify_signature(&self, check: &Verification, _ctx: &OpContext) -> Result<Evidence> {
        Err(CoreError::Unsupported(format!(
            "verificação {check:?} nesta plataforma"
        )))
    }

    /// Compila uma ação sem elevação (aplicativos por usuário).
    fn compile_user(&self, action: &UserAction) -> Result<Vec<Step>> {
        Err(CoreError::Unsupported(action.describe()))
    }

    /// Versões atuais dos alvos de um plano sem elevação, gravadas antes de aplicá-lo.
    async fn user_snapshot(&self, _plan: &UserPlan, _ctx: &OpContext) -> Result<serde_json::Value> {
        Ok(serde_json::Value::Null)
    }

    /// Windows: lista pacotes de terceiros (`oemNN.inf`) no Driver Store para limpeza segura.
    async fn list_driver_store(&self, _ctx: &OpContext) -> Result<Vec<DriverStorePackage>> {
        Err(CoreError::Unsupported(
            "limpeza do Driver Store só se aplica ao Windows".into(),
        ))
    }

    /// Linux: lista pacotes de kernel instalados, identificando atual, fallback e removíveis.
    async fn list_old_kernels(
        &self,
        _report: &ScanReport,
        _ctx: &OpContext,
    ) -> Result<Vec<InstalledKernel>> {
        Err(CoreError::Unsupported(
            "limpeza de kernels antigos só se aplica ao Linux".into(),
        ))
    }

    /// Linux: consulta dependências órfãs (`apt-get -s autoremove`) e revisões desabilitadas de Snaps.
    async fn check_orphans(&self, _report: &ScanReport, _ctx: &OpContext) -> Result<OrphanReport> {
        Ok(OrphanReport::default())
    }

    /// Linux: lista pacotes travados no gerenciador do SO (`apt-mark showhold` / `dnf versionlock` / `zypper locks`).
    async fn list_os_holds(&self, _report: &ScanReport, _ctx: &OpContext) -> Result<Vec<String>> {
        Ok(Vec::new())
    }
}

/// Saída de um passo `Run` executado pelo worker (entrada de [`PlatformBackend::after_action`]).
#[derive(Debug, Clone)]
pub struct StepOutput {
    pub key: CommandKey,
    pub output: CommandOutput,
}

impl StepOutput {
    /// Primeira saída com esta chave.
    pub fn find<'a>(outputs: &'a [Self], key: &str) -> Option<&'a CommandOutput> {
        outputs.iter().find(|o| o.key.0 == key).map(|o| &o.output)
    }
}

/// O que uma ação concluída acrescenta ao relatório.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActionNote {
    pub reboot_required: bool,
    pub warning: Option<String>,
}

/// Ação planejada por uma fonte: elevada (worker) ou sem elevação (processo do usuário).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanAction {
    Elevated(PrivilegedAction),
    User(UserAction),
}

/// Instalação planejada por uma fonte, com os candidatos (índices) que ela atende.
#[derive(Debug, Clone)]
pub struct PlannedInstall {
    pub action: PlanAction,
    pub candidates: Vec<usize>,
}

impl PlannedInstall {
    pub fn elevated(action: PrivilegedAction, candidates: Vec<usize>) -> Self {
        Self {
            action: PlanAction::Elevated(action),
            candidates,
        }
    }

    pub fn user(action: UserAction, candidates: Vec<usize>) -> Self {
        Self {
            action: PlanAction::User(action),
            candidates,
        }
    }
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
            format!(
                "Gravar manifest.json (com o SHA-256 de cada arquivo) e publicar o backup {slot}"
            ),
            RecordOp::CommitBackup { slot: slot.clone() },
        )],
        CommonAction::DeleteBackup { backup } => vec![Step::record(
            format!("Apagar o backup {backup} da pasta protegida"),
            RecordOp::DeleteBackup {
                backup: backup.clone(),
            },
        )],
        CommonAction::SetRetention {
            keep_last,
            max_total_bytes,
        } => vec![Step::record(
            format!("Aplicar política de retenção (manter últimos {keep_last} backup(s))"),
            RecordOp::SetRetention {
                keep_last: *keep_last,
                max_total_bytes: *max_total_bytes,
            },
        )],
    }
}

/// Passo de criação de diretório protegido.
pub(crate) fn create_dir_step(path: &str, private: bool) -> Result<Step> {
    let mode = if private {
        "só root/administradores"
    } else {
        "usuários só leem"
    };
    Ok(Step::record(
        format!("Criar {path} ({mode})"),
        RecordOp::CreateDir {
            path: safe_path(path.to_owned())?,
            private,
        },
    ))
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
