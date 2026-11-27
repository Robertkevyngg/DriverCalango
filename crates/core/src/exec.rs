//! Execução segura de programas externos e elevação de privilégio.
//!
//! Regras garantidas por construção:
//! 1. **Sem shell** (`sh -c`, `cmd /c`): o programa recebe um vetor de argumentos.
//! 2. **Lista fechada de programas** ([`Tool`]), resolvidos para caminhos absolutos fixos.
//! 3. [`CommandSpec`] é `Serialize` (auditoria, dry-run) mas **não** `Deserialize`: nenhum
//!    comando pode vir de fora do binário — nem de um arquivo de plano adulterado.
//! 4. Todo comando declara [`Effect`] e [`Privilege`]; o runner de dry-run executa apenas
//!    `ReadOnly` + `User` (defesa em profundidade: o bloqueio não depende de `if`s
//!    espalhados pelo código).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::error::Result;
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
    Lspci,
    Lsusb,
    Modinfo,
    Fwupdmgr,
    AptGet,
    DpkgQuery,
    Dnf,
    Rpm,
    Pacman,
    UbuntuDrivers,
    Dkms,
    Pkexec,
    Sudo,
}

impl Tool {
    /// Nome do executável. A resolução para caminho absoluto é do runner: no Windows,
    /// `%SystemRoot%\System32\…` (nunca `PATH`); no Linux, `/usr/bin`, `/usr/sbin`, `/bin`,
    /// `/sbin` (nunca o `PATH` do usuário, que pode conter um `apt-get` falso em `~/bin`).
    pub const fn executable(self) -> &'static str {
        match self {
            Self::WindowsPowerShell => "powershell.exe",
            Self::PnpUtil => "pnputil.exe",
            Self::Icacls => "icacls.exe",
            Self::Lspci => "lspci",
            Self::Lsusb => "lsusb",
            Self::Modinfo => "modinfo",
            Self::Fwupdmgr => "fwupdmgr",
            Self::AptGet => "apt-get",
            Self::DpkgQuery => "dpkg-query",
            Self::Dnf => "dnf",
            Self::Rpm => "rpm",
            Self::Pacman => "pacman",
            Self::UbuntuDrivers => "ubuntu-drivers",
            Self::Dkms => "dkms",
            Self::Pkexec => "pkexec",
            Self::Sudo => "sudo",
        }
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

/// Executor de comandos. Implementações previstas:
/// - `ProcessRunner` — real: `tokio::process`, `kill_on_drop`, timeout, limite de saída,
///   `CREATE_NO_WINDOW` no Windows (sem isso a GUI piscaria um console a cada PowerShell);
/// - `DryRunRunner` — envolve outro runner e só deixa passar `ReadOnly` + `User`;
/// - `FakeRunner` (testes) — responde por [`CommandKey`] com fixtures e grava as chamadas,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
