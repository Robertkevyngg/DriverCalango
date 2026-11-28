//! Execução real de processos com `tokio::process`.

use std::io;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

use super::{CommandOutput, CommandRunner, CommandSpec, ExecError, Privilege, ToolLocator};
use crate::progress::OpContext;

/// Saída máxima aceita por fluxo (stdout/stderr). Acima disso o processo é encerrado.
pub const DEFAULT_MAX_OUTPUT: usize = 32 * 1024 * 1024;

/// Runner real:
/// - programa resolvido pelo [`ToolLocator`] (caminho absoluto), argumentos sem shell;
/// - stdin fechado (nenhuma ferramenta pode esperar resposta interativa);
/// - timeout e cancelamento matam o processo (`kill_on_drop`), exceto em passos não
///   canceláveis, que só param pelo timeout;
/// - limite de tamanho da saída;
/// - no Windows, `CREATE_NO_WINDOW` (sem console piscando atrás da GUI).
#[derive(Debug)]
pub struct ProcessRunner {
    locator: Arc<dyn ToolLocator>,
    max_output: usize,
    inside_worker: bool,
}

impl ProcessRunner {
    pub fn new(locator: Arc<dyn ToolLocator>) -> Self {
        Self {
            locator,
            max_output: DEFAULT_MAX_OUTPUT,
            inside_worker: false,
        }
    }

    #[must_use]
    pub const fn with_max_output(mut self, bytes: usize) -> Self {
        self.max_output = bytes;
        self
    }

    /// Só o worker elevado usa: libera comandos `Privilege::Elevated`.
    #[must_use]
    pub const fn inside_elevated_worker(mut self) -> Self {
        self.inside_worker = true;
        self
    }
}

#[async_trait]
impl CommandRunner for ProcessRunner {
    async fn run(&self, spec: &CommandSpec, ctx: &OpContext) -> Result<CommandOutput, ExecError> {
        let tool = spec.tool;
        if spec.privilege == Privilege::Elevated && !self.inside_worker {
            return Err(ExecError::NotElevated(spec.purpose.to_string()));
        }
        if tool.user_only() && self.inside_worker {
            return Err(ExecError::NotElevated(format!(
                "`{tool}` nunca roda elevado (fica numa pasta gravável pelo usuário)"
            )));
        }
        let program = self.locator.locate(tool).ok_or_else(|| ExecError::Spawn {
            tool,
            source: io::Error::new(
                io::ErrorKind::NotFound,
                "programa não encontrado nos diretórios do sistema",
            ),
        })?;

        let mut command = Command::new(&program);
        if self.inside_worker {
            // Ambiente sanitizado dentro do worker elevado: impede herança de variáveis
            // perigosas (PSModulePath, APT_CONFIG, DPKG_ADMINDIR, GNUPGHOME, PATH alterado…).
            command.env_clear();
            #[cfg(unix)]
            {
                command.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
                for key in ["LANG", "LC_ALL", "TZ", "TERM"] {
                    if let Ok(val) = std::env::var(key) {
                        command.env(key, val);
                    }
                }
                command.env("HOME", "/root");
                command.env("USER", "root");
            }
            #[cfg(windows)]
            {
                let sys_root = std::env::var_os("SystemRoot")
                    .or_else(|| std::env::var_os("WINDIR"))
                    .unwrap_or_else(|| std::ffi::OsString::from(r"C:\Windows"));
                let sys32 = std::path::PathBuf::from(&sys_root).join("System32");
                let mut safe_path = std::ffi::OsString::new();
                safe_path.push(&sys32);
                safe_path.push(";");
                safe_path.push(&sys_root);
                command.env("PATH", safe_path);
                for key in [
                    "SystemRoot",
                    "WINDIR",
                    "ProgramData",
                    "SystemDrive",
                    "COMSPEC",
                    "TEMP",
                    "TMP",
                    "PATHEXT",
                    "PROCESSOR_ARCHITECTURE",
                    "OS",
                    "ChocolateyInstall",
                ] {
                    if let Some(val) = std::env::var_os(key) {
                        command.env(key, val);
                    }
                }
            }
        }
        command
            .args(&spec.args)
            .envs(&spec.env)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }

        tracing::debug!(key = spec.key.0, program = %program.display(), args = ?spec.args, "executando");
        let started = Instant::now();
        let mut child = command
            .spawn()
            .map_err(|source| ExecError::Spawn { tool, source })?;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let limit = self.max_output;

        // O `child` vive dentro do future: se ele for descartado (timeout, cancelamento,
        // saída grande demais), `kill_on_drop` encerra o processo.
        let completion = async move {
            tokio::try_join!(
                read_capped(stdout, limit),
                read_capped(stderr, limit),
                child.wait()
            )
        };
        tokio::pin!(completion);

        let waited = if spec.cancellable {
            tokio::select! {
                result = tokio::time::timeout(spec.timeout, &mut completion) => result,
                () = ctx.cancel.cancelled() => return Err(ExecError::Cancelled),
            }
        } else {
            tokio::time::timeout(spec.timeout, &mut completion).await
        };

        let (stdout, stderr, status) = match waited {
            Err(_elapsed) => {
                return Err(ExecError::Timeout {
                    tool,
                    timeout: spec.timeout,
                });
            }
            Ok(Err(err)) if err.kind() == io::ErrorKind::FileTooLarge => {
                return Err(ExecError::OutputTooLarge { tool, limit });
            }
            Ok(Err(source)) => return Err(ExecError::Spawn { tool, source }),
            Ok(Ok(parts)) => parts,
        };

        let exit_code = status.code();
        let output = CommandOutput {
            exit_code,
            meaning: spec.meaning_of(exit_code),
            stdout,
            stderr,
            duration: started.elapsed(),
        };
        tracing::debug!(
            key = spec.key.0,
            ?exit_code,
            ms = output.duration.as_millis(),
            "terminou"
        );
        Ok(output)
    }
}

async fn read_capped<R: AsyncRead + Unpin>(reader: Option<R>, limit: usize) -> io::Result<Vec<u8>> {
    let Some(mut reader) = reader else {
        return Ok(Vec::new());
    };
    let mut buf = Vec::new();
    let cap = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    (&mut reader).take(cap).read_to_end(&mut buf).await?;
    if buf.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            "saída acima do limite",
        ));
    }
    Ok(buf)
}

#[cfg(all(test, unix))]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::time::Duration;

    use super::*;
    use crate::exec::{ExitMeaning, Tool};
    use crate::progress::OpContext;

    /// Mapeia ferramentas para programas inofensivos do sistema.
    #[derive(Debug)]
    struct MapLocator(BTreeMap<Tool, PathBuf>);

    impl ToolLocator for MapLocator {
        fn locate(&self, tool: Tool) -> Option<PathBuf> {
            self.0.get(&tool).cloned()
        }
    }

    fn runner(tool: Tool, program: &str) -> ProcessRunner {
        ProcessRunner::new(Arc::new(MapLocator(BTreeMap::from([(
            tool,
            PathBuf::from(program),
        )]))))
    }

    #[tokio::test]
    async fn captures_stdout_and_exit_code() {
        let spec = CommandSpec::read_only("t.echo", Tool::Lsusb, "eco").args(["olá", "mundo"]);
        let out = runner(Tool::Lsusb, "/bin/echo")
            .run(&spec, &OpContext::detached())
            .await
            .unwrap();
        assert_eq!(out.stdout_text(), "olá mundo\n");
        assert_eq!(out.meaning, ExitMeaning::Success);
    }

    #[tokio::test]
    async fn nonzero_exit_is_not_an_error_but_has_meaning() {
        let spec = CommandSpec::read_only("t.false", Tool::Lsusb, "falha");
        let out = runner(Tool::Lsusb, "/bin/false")
            .run(&spec, &OpContext::detached())
            .await
            .unwrap();
        assert_eq!(out.exit_code, Some(1));
        assert_eq!(out.meaning, ExitMeaning::Failure);
    }

    #[tokio::test]
    async fn timeout_kills_the_process() {
        let spec = CommandSpec::read_only("t.sleep", Tool::Lsusb, "dorme")
            .arg("5")
            .timeout(Duration::from_millis(100));
        let started = Instant::now();
        let err = runner(Tool::Lsusb, "/bin/sleep")
            .run(&spec, &OpContext::detached())
            .await
            .unwrap_err();
        assert!(matches!(err, ExecError::Timeout { .. }));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn cancellation_stops_cancellable_commands() {
        let spec = CommandSpec::read_only("t.sleep", Tool::Lsusb, "dorme").arg("5");
        let ctx = OpContext::detached();
        ctx.cancel.cancel();
        let err = runner(Tool::Lsusb, "/bin/sleep")
            .run(&spec, &ctx)
            .await
            .unwrap_err();
        assert!(matches!(err, ExecError::Cancelled));
    }

    #[tokio::test]
    async fn oversized_output_is_rejected() {
        let spec = CommandSpec::read_only("t.yes", Tool::Lsusb, "sem fim");
        let err = runner(Tool::Lsusb, "/usr/bin/yes")
            .with_max_output(1024)
            .run(&spec, &OpContext::detached())
            .await
            .unwrap_err();
        assert!(matches!(err, ExecError::OutputTooLarge { limit: 1024, .. }));
    }

    #[tokio::test]
    async fn missing_tool_is_reported_as_such() {
        let spec = CommandSpec::read_only("t.none", Tool::Fwupdmgr, "ausente");
        let err = runner(Tool::Lsusb, "/bin/echo")
            .run(&spec, &OpContext::detached())
            .await
            .unwrap_err();
        assert!(err.is_missing_tool());
    }

    #[tokio::test]
    async fn elevated_commands_need_the_worker() {
        let spec = CommandSpec::privileged("t.priv", Tool::Lsusb, "privilegiado");
        let err = runner(Tool::Lsusb, "/bin/echo")
            .run(&spec, &OpContext::detached())
            .await
            .unwrap_err();
        assert!(matches!(err, ExecError::NotElevated(_)));
    }
}
