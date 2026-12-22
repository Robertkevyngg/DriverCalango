//! Execução segura de programas externos e elevação de privilégio.
//!
//! Regras garantidas por construção:
//! 1. **Sem shell** (`sh -c`, `cmd /c`): o programa recebe um vetor de argumentos.
//! 2. **Lista fechada de programas** ([`Tool`]), resolvidos para caminhos absolutos fixos
//!    ([`SystemToolLocator`]).
//! 3. [`CommandSpec`] é `Serialize` (auditoria, dry-run) mas **não** `Deserialize`: nenhum
//!    comando pode vir de fora do binário — nem de um arquivo de plano adulterado.
//! 4. Todo comando declara [`Effect`] e [`Privilege`]; o [`DryRunRunner`] executa apenas
//!    `ReadOnly` + `User` (defesa em profundidade: o bloqueio não depende de `if`s
//!    espalhados pelo código).

mod auditing;
mod dry_run;
mod elevate;
mod locate;
mod process;
mod recording;

pub use auditing::AuditingRunner;
pub use auditing::{command_line, display_args};
pub use dry_run::DryRunRunner;
pub use elevate::{ElevatorOptions, UnixElevator, WindowsElevator, native_elevator};
pub use locate::{SystemToolLocator, ToolLocator};
pub use process::{DEFAULT_MAX_OUTPUT, ProcessRunner};
pub use recording::{RecordingRunner, redacted_stdout};

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::model::Platform;
use crate::plan::{ExecutionPlan, ExecutionReport};
use crate::progress::OpContext;

/// Programas que o DriverCalango pode executar. Não existe `Tool::Custom(String)`:
/// um programa novo exige mudar este enum (e passar por revisão de código).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Tool {
    /// Windows PowerShell **5.1** (`%SystemRoot%\System32\WindowsPowerShell\v1.0\`).
    /// Presente em todo Windows 10/11; `Checkpoint-Computer` não existe no PowerShell 7.
    WindowsPowerShell,
    /// `%SystemRoot%\System32\pnputil.exe`
    PnpUtil,
    /// `%SystemRoot%\System32\icacls.exe` — ACL da pasta de backups, sempre por SID
    /// (`*S-1-5-32-544`), nunca por nome ("Administradores" é localizado).
    Icacls,
    /// `%SystemRoot%\System32\expand.exe` — extração de pacotes `.cab` oficiais (Microsoft Update Catalog).
    Expand,
    Lspci,
    Lsusb,
    Modinfo,
    Fwupdmgr,
    AptGet,
    DpkgQuery,
    Dnf,
    Zypper,
    Rpm,
    Pacman,
    /// `checkupdates` (pacman-contrib): consulta atualizações sem tocar no banco do sistema.
    Checkupdates,
    UbuntuDrivers,
    Dkms,
    Pkexec,
    Sudo,
    Snap,
    Flatpak,
    /// `notify-send` (Linux): notificações discretas em `calango check --notify`.
    NotifySend,
    /// `winget.exe` do App Installer. Fica na pasta do usuário (alias de execução do MSIX),
    /// por isso **só roda sem elevação**: o `ProcessRunner` do worker elevado recusa.
    Winget,
    /// `choco.exe` em `%ProgramData%\chocolatey\bin` (pasta controlada por administradores).
    Choco,
    /// `scoop.cmd` em `%USERPROFILE%\scoop\shims` (**só roda sem elevação**).
    Scoop,
    /// `brew` (Homebrew no Linux, em `/home/linuxbrew` ou `~/.linuxbrew`): **só roda sem
    /// elevação** (o próprio Homebrew recusa rodar como root).
    Brew,
    /// `%SystemRoot%\System32\schtasks.exe` — agendamento nativo do usuário no Windows.
    Schtasks,
    /// `systemctl` (Linux): timers `systemd --user` para verificação periódica.
    Systemctl,
    /// `rpm-ostree` (Fedora Silverblue/Kinoite/Bazzite): visibilidade somente-leitura em distros imutáveis.
    RpmOstree,
    /// `transactional-update` (openSUSE MicroOS/Aeon): detecção de ambiente transacional imutável.
    TransactionalUpdate,
    /// `df` (Linux): espaço livre em disco e `/boot` para o checklist de pré-voo.
    Df,
    /// `mokutil` (Linux): consulta chaves MOK registradas quando o Secure Boot está ativo.
    Mokutil,
    /// `apt-mark` (Debian/Ubuntu): congelar/descongelar (`hold`/`unhold`) versões de pacotes.
    AptMark,
}

impl Tool {
    pub const ALL: [Self; 33] = [
        Self::WindowsPowerShell,
        Self::PnpUtil,
        Self::Icacls,
        Self::Expand,
        Self::Schtasks,
        Self::Lspci,
        Self::Lsusb,
        Self::Modinfo,
        Self::Fwupdmgr,
        Self::AptGet,
        Self::AptMark,
        Self::DpkgQuery,
        Self::Dnf,
        Self::Zypper,
        Self::Rpm,
        Self::Pacman,
        Self::Checkupdates,
        Self::UbuntuDrivers,
        Self::Dkms,
        Self::Pkexec,
        Self::Sudo,
        Self::Snap,
        Self::Flatpak,
        Self::Brew,
        Self::NotifySend,
        Self::Systemctl,
        Self::RpmOstree,
        Self::TransactionalUpdate,
        Self::Df,
        Self::Mokutil,
        Self::Winget,
        Self::Choco,
        Self::Scoop,
    ];

    /// Nome do executável. A resolução para caminho absoluto é do [`ToolLocator`].
    pub const fn executable(self) -> &'static str {
        match self {
            Self::WindowsPowerShell => "powershell.exe",
            Self::PnpUtil => "pnputil.exe",
            Self::Icacls => "icacls.exe",
            Self::Expand => "expand.exe",
            Self::Schtasks => "schtasks.exe",
            Self::Lspci => "lspci",
            Self::Lsusb => "lsusb",
            Self::Modinfo => "modinfo",
            Self::Fwupdmgr => "fwupdmgr",
            Self::AptGet => "apt-get",
            Self::AptMark => "apt-mark",
            Self::DpkgQuery => "dpkg-query",
            Self::Dnf => "dnf",
            Self::Zypper => "zypper",
            Self::Rpm => "rpm",
            Self::Pacman => "pacman",
            Self::Checkupdates => "checkupdates",
            Self::UbuntuDrivers => "ubuntu-drivers",
            Self::Dkms => "dkms",
            Self::Pkexec => "pkexec",
            Self::Sudo => "sudo",
            Self::Snap => "snap",
            Self::Flatpak => "flatpak",
            Self::Brew => "brew",
            Self::NotifySend => "notify-send",
            Self::Systemctl => "systemctl",
            Self::RpmOstree => "rpm-ostree",
            Self::TransactionalUpdate => "transactional-update",
            Self::Df => "df",
            Self::Mokutil => "mokutil",
            Self::Winget => "winget.exe",
            Self::Choco => "choco.exe",
            Self::Scoop => "scoop.cmd",
        }
    }

    pub const fn platform(self) -> Platform {
        match self {
            Self::WindowsPowerShell
            | Self::PnpUtil
            | Self::Icacls
            | Self::Expand
            | Self::Schtasks
            | Self::Winget
            | Self::Choco
            | Self::Scoop => Platform::Windows,
            _ => Platform::Linux,
        }
    }

    /// Ferramentas que nunca rodam no worker elevado (caminho gravável pelo usuário).
    pub const fn user_only(self) -> bool {
        matches!(self, Self::Winget | Self::Brew | Self::Scoop)
    }
}

impl fmt::Display for Tool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.executable())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Effect {
    /// Só lê o estado do sistema; roda inclusive em `--dry-run`.
    ReadOnly,
    /// Altera o sistema; bloqueado em `--dry-run` pelo próprio runner.
    Mutating,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Privilege {
    User,
    /// Só executa dentro do worker elevado; fora dele o runner recusa.
    Elevated,
}

/// O que um código de saída significa para *este* comando.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExitMeaning {
    Success,
    /// Ex.: `pnputil` → 3010 (`ERROR_SUCCESS_REBOOT_REQUIRED`).
    SuccessRebootRequired,
    /// Ex.: `fwupdmgr get-updates` → 2 (`EXIT_NOTHING_TO_DO`).
    NothingToDo,
    Failure,
}

/// Identificador estável do "tipo" de comando (`"win.inventory"`, `"fwupd.get-updates"`).
/// Usado pelo `FakeRunner` dos testes para responder com fixtures, e para agrupar auditoria.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct CommandKey(pub &'static str);

/// Descrição completa e determinística de um comando. Montada só por código do core.
#[derive(Debug, Clone, Serialize)]
pub struct CommandSpec {
    pub key: CommandKey,
    pub tool: Tool,
    pub args: Vec<String>,
    /// Variáveis acrescentadas ao ambiente. Ex.: `LC_ALL=C` no Linux (saída estável para
    /// parsers) e `DRIVERCALANGO_PARAMS` (JSON) para scripts PowerShell — dados nunca são
    /// interpolados no texto do script.
    pub env: BTreeMap<String, String>,
    pub effect: Effect,
    pub privilege: Privilege,
    pub timeout: Duration,
    /// Códigos de saída conhecidos. Qualquer outro código significa [`ExitMeaning::Failure`].
    pub exit_codes: Vec<(i32, ExitMeaning)>,
    /// `false` = cancelamento adiado até o fim (ex.: gravação de firmware).
    pub cancellable: bool,
    /// Descrição humana para dry-run, GUI e auditoria.
    pub purpose: Cow<'static, str>,
    /// Script PowerShell embutido, quando há (`-EncodedCommand` é exibido pelo nome).
    pub script: Option<&'static str>,
}

impl CommandSpec {
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
    /// Prazo de instalações e gravações: longo, porque matar o processo no meio é pior.
    pub const INSTALL_TIMEOUT: Duration = Duration::from_secs(60 * 60);

    /// Consulta somente-leitura, sem privilégio, cancelável, timeout de 60 s.
    pub fn read_only(key: &'static str, tool: Tool, purpose: impl Into<Cow<'static, str>>) -> Self {
        Self {
            key: CommandKey(key),
            tool,
            args: Vec::new(),
            env: BTreeMap::new(),
            effect: Effect::ReadOnly,
            privilege: Privilege::User,
            timeout: Self::DEFAULT_TIMEOUT,
            exit_codes: vec![(0, ExitMeaning::Success)],
            cancellable: true,
            purpose: purpose.into(),
            script: None,
        }
    }

    /// Alteração do sistema: só no worker elevado, não cancelável, timeout de 1 h.
    pub fn privileged(
        key: &'static str,
        tool: Tool,
        purpose: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self {
            effect: Effect::Mutating,
            privilege: Privilege::Elevated,
            timeout: Self::INSTALL_TIMEOUT,
            cancellable: false,
            ..Self::read_only(key, tool, purpose)
        }
    }

    #[must_use]
    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    #[must_use]
    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    #[must_use]
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    /// Saída em inglês e sem traduções (`LC_ALL=C`; `LANGUAGE` vazio) para os parsers.
    #[must_use]
    pub fn c_locale(self) -> Self {
        self.env("LC_ALL", "C").env("LANGUAGE", "")
    }

    #[must_use]
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    #[must_use]
    pub fn exit_code(mut self, code: i32, meaning: ExitMeaning) -> Self {
        self.exit_codes.retain(|(c, _)| *c != code);
        self.exit_codes.push((code, meaning));
        self
    }

    #[must_use]
    pub const fn cancellable(mut self, cancellable: bool) -> Self {
        self.cancellable = cancellable;
        self
    }

    #[must_use]
    pub const fn script(mut self, name: &'static str) -> Self {
        self.script = Some(name);
        self
    }

    pub fn meaning_of(&self, code: Option<i32>) -> ExitMeaning {
        code.and_then(|code| {
            self.exit_codes
                .iter()
                .find(|(known, _)| *known == code)
                .map(|(_, meaning)| *meaning)
        })
        .unwrap_or(ExitMeaning::Failure)
    }
}

/// Saída bruta. Os parsers decidem a decodificação (o PowerShell é forçado a UTF-8).
#[derive(Debug, Clone)]
pub struct CommandOutput {
    pub exit_code: Option<i32>,
    pub meaning: ExitMeaning,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub duration: Duration,
}

impl CommandOutput {
    /// stdout como texto (UTF-8 com substituição; BOM removido).
    pub fn stdout_text(&self) -> Cow<'_, str> {
        decode(&self.stdout)
    }

    pub fn stderr_text(&self) -> Cow<'_, str> {
        decode(&self.stderr)
    }

    /// `Success` ou `SuccessRebootRequired`.
    pub const fn succeeded(&self) -> bool {
        matches!(
            self.meaning,
            ExitMeaning::Success | ExitMeaning::SuccessRebootRequired
        )
    }

    /// Primeira linha não vazia do stderr (para mensagens de erro curtas).
    pub fn stderr_summary(&self) -> String {
        self.stderr_text()
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .unwrap_or("")
            .chars()
            .take(300)
            .collect()
    }
}

fn decode(bytes: &[u8]) -> Cow<'_, str> {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    String::from_utf8_lossy(bytes)
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ExecError {
    #[error("não foi possível iniciar `{tool}`: {source}")]
    Spawn {
        tool: Tool,
        #[source]
        source: std::io::Error,
    },
    #[error("`{tool}` excedeu o tempo limite de {timeout:?}")]
    Timeout { tool: Tool, timeout: Duration },
    #[error("`{tool}` falhou (código {code:?}): {stderr_excerpt}")]
    Failed {
        tool: Tool,
        code: Option<i32>,
        stderr_excerpt: String,
    },
    #[error("saída de `{tool}` excedeu {limit} bytes")]
    OutputTooLarge { tool: Tool, limit: usize },
    #[error("bloqueado pelo dry-run: {0}")]
    BlockedByDryRun(String),
    #[error("comando exige o worker elevado: {0}")]
    NotElevated(String),
    #[error("comando cancelado")]
    Cancelled,
}

impl ExecError {
    /// A ferramenta não existe nesta máquina (vira aviso no scan, não erro fatal).
    pub fn is_missing_tool(&self) -> bool {
        matches!(self, Self::Spawn { source, .. } if source.kind() == std::io::ErrorKind::NotFound)
    }

    /// Converte uma saída com código de falha em erro, com o resumo do stderr.
    pub fn failed(spec: &CommandSpec, output: &CommandOutput) -> Self {
        Self::Failed {
            tool: spec.tool,
            code: output.exit_code,
            stderr_excerpt: output.stderr_summary(),
        }
    }
}

/// Executor de comandos. Implementações:
/// - [`ProcessRunner`] — real: `tokio::process`, `kill_on_drop`, timeout, limite de saída,
///   `CREATE_NO_WINDOW` no Windows (sem isso a GUI piscaria um console a cada PowerShell);
/// - [`DryRunRunner`] — envolve outro runner e só deixa passar `ReadOnly` + `User`;
/// - [`AuditingRunner`] — registra cada comando e sua saída na trilha de auditoria;
/// - `testing::FakeRunner` — responde por [`CommandKey`] com fixtures e grava as chamadas,
///   permitindo testar a lógica do Windows no Linux e vice-versa.
#[async_trait]
pub trait CommandRunner: Send + Sync + fmt::Debug {
    /// Retorna `Ok` para qualquer código de saída (interpretado via `exit_codes`);
    /// `Err` só quando o comando não pôde rodar até o fim.
    async fn run(
        &self,
        spec: &CommandSpec,
        ctx: &OpContext,
    ) -> std::result::Result<CommandOutput, ExecError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ElevationMethod {
    /// Já elevado (terminal de administrador / root): o worker é iniciado diretamente.
    AlreadyElevated,
    /// Windows: `Start-Process -Verb RunAs` (prompt do UAC).
    Uac,
    /// Linux com sessão gráfica: `pkexec` (agente polkit).
    Pkexec,
    /// Linux em terminal: `sudo`.
    Sudo,
}

impl fmt::Display for ElevationMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AlreadyElevated => "já elevado",
            Self::Uac => "UAC",
            Self::Pkexec => "pkexec (polkit)",
            Self::Sudo => "sudo",
        })
    }
}

/// Elevação sob demanda. O scan nunca pede privilégio; aplicar um plano (backup +
/// instalação) pede **uma vez**, iniciando o worker elevado (`calango __worker`), um processo
/// sem UI que revalida o plano, executa e devolve um [`ExecutionReport`].
///
/// A implementação escolhe o canal com o worker e repassa os eventos dele para `ctx.progress`:
/// - Linux (`pkexec`/`sudo` preservam pipes): plano pelo stdin; eventos e relatório em JSON
///   Lines pelo stdout.
/// - Windows (o UAC não repassa stdin/stdout nem variáveis de ambiente): plano num arquivo
///   da pasta do usuário (lido sem seguir links, com limite de tamanho, sem ecoar conteúdo em
///   erros); eventos e relatório em `%ProgramData%\DriverCalango\runs\<plano>\`, onde só
///   administradores escrevem.
///
/// Em nenhum caso o worker escreve num caminho controlado pelo usuário (evita ataques com
/// symlink/junction contra um processo privilegiado).
#[async_trait]
pub trait Elevator: Send + Sync + fmt::Debug {
    fn method(&self) -> ElevationMethod;

    /// Recusa no UAC (erro 1223) ou no polkit → [`CoreError::ElevationDenied`](crate::CoreError::ElevationDenied).
    async fn run_worker(&self, plan: &ExecutionPlan, ctx: &OpContext) -> Result<ExecutionReport>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_exit_codes_are_failures() {
        let spec = CommandSpec::read_only("t", Tool::Fwupdmgr, "teste")
            .exit_code(2, ExitMeaning::NothingToDo);
        assert_eq!(spec.meaning_of(Some(0)), ExitMeaning::Success);
        assert_eq!(spec.meaning_of(Some(2)), ExitMeaning::NothingToDo);
        assert_eq!(spec.meaning_of(Some(1)), ExitMeaning::Failure);
        assert_eq!(spec.meaning_of(None), ExitMeaning::Failure);
    }

    #[test]
    fn privileged_commands_are_mutating_and_not_cancellable() {
        let spec = CommandSpec::privileged("t", Tool::PnpUtil, "teste");
        assert_eq!(spec.effect, Effect::Mutating);
        assert_eq!(spec.privilege, Privilege::Elevated);
        assert!(!spec.cancellable);
    }

    #[test]
    fn stdout_text_strips_bom() {
        let out = CommandOutput {
            exit_code: Some(0),
            meaning: ExitMeaning::Success,
            stdout: b"\xEF\xBB\xBF{}".to_vec(),
            stderr: Vec::new(),
            duration: Duration::ZERO,
        };
        assert_eq!(out.stdout_text(), "{}");
    }
}
