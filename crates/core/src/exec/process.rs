//! Execução real de processos com `tokio::process`.

use std::io;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

use super::{CommandOutput, CommandRunner, CommandSpec, Effect, ExecError, Privilege, ToolLocator};
use crate::progress::{OpContext, ProgressEvent, Stream};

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
                use crate::paths::SystemPaths;
                let sys_root = SystemPaths::trusted_windows_dir(
                    std::env::var("SystemRoot")
                        .ok()
                        .or_else(|| std::env::var("WINDIR").ok()),
                    r"C:\Windows",
                );
                let prog_data = SystemPaths::trusted_windows_dir(
                    std::env::var("ProgramData").ok(),
                    r"C:\ProgramData",
                );
                let sys32 = std::path::PathBuf::from(&sys_root).join("System32");
                let wbem = sys32.join("Wbem");
                let ps_dir = sys32.join("WindowsPowerShell").join("v1.0");
                let mut safe_path = std::ffi::OsString::new();
                for (idx, part) in [
                    sys32.as_os_str(),
                    std::ffi::OsStr::new(&sys_root),
                    wbem.as_os_str(),
                    ps_dir.as_os_str(),
                ]
                .into_iter()
                .enumerate()
                {
                    if idx > 0 {
                        safe_path.push(";");
                    }
                    safe_path.push(part);
                }
                command.env("PATH", safe_path);
                // Isola TEMP/TMP: usa `runs\tmp` (criada e restrita a Administradores/SYSTEM
                // no bootstrap) quando já existe sem link; antes do bootstrap (ex.: `probe()`),
                // usa `%SystemRoot%\Temp` sem criar pastas sob ProgramData antes do `EnsureNoLinks`.
                let worker_tmp = std::path::PathBuf::from(&prog_data)
                    .join("DriverCalango")
                    .join("runs")
                    .join("tmp");
                let safe_tmp = if std::fs::symlink_metadata(&worker_tmp)
                    .is_ok_and(|m| !crate::fsutil::is_link(&m) && m.is_dir())
                {
                    worker_tmp
                } else {
                    std::path::PathBuf::from(&sys_root).join("Temp")
                };
                command.env("TEMP", &safe_tmp);
                command.env("TMP", &safe_tmp);
                command.env(
                    "ChocolateyInstall",
                    std::path::PathBuf::from(&prog_data).join("chocolatey"),
                );
                command.env("SystemRoot", &sys_root);
                command.env("WINDIR", &sys_root);
                command.env("ProgramData", &prog_data);
                command.env("ALLUSERSPROFILE", &prog_data);
                command.env("COMSPEC", sys32.join("cmd.exe"));
                // Preserva pastas padrão do Windows (validando formato de drive local) para
                // que instaladores de pacotes/Chocolatey não quebrem com `%ProgramFiles%` vazio.
                for (key, fallback) in [
                    ("ProgramFiles", r"C:\Program Files"),
                    ("ProgramFiles(x86)", r"C:\Program Files (x86)"),
                    ("CommonProgramFiles", r"C:\Program Files\Common Files"),
                    (
                        "CommonProgramFiles(x86)",
                        r"C:\Program Files (x86)\Common Files",
                    ),
                    ("PUBLIC", r"C:\Users\Public"),
                ] {
                    let val = SystemPaths::trusted_windows_dir(std::env::var(key).ok(), fallback);
                    command.env(key, val);
                }
                for key in ["USERPROFILE", "APPDATA", "LOCALAPPDATA"] {
                    if let Ok(raw) = std::env::var(key) {
                        let validated = SystemPaths::trusted_windows_dir(Some(raw), "");
                        if !validated.is_empty() {
                            command.env(key, validated);
                        }
                    }
                }
                for key in ["SystemDrive", "PATHEXT", "PROCESSOR_ARCHITECTURE", "OS"] {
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
        // Comandos mutantes nativos (apt, dnf, pacman, pnputil, dkms, fwupdmgr, winget…)
        // emitem progresso linha a linha em tempo real; scripts PowerShell usam JSON no stdout.
        let stream_stdout = spec.effect == Effect::Mutating && spec.script.is_none();
        let stream_stderr = spec.effect == Effect::Mutating;
        let out_ctx = stream_stdout.then(|| (ctx.clone(), Stream::Stdout));
        let err_ctx = stream_stderr.then(|| (ctx.clone(), Stream::Stderr));

        // O `child` vive dentro do future: se ele for descartado (timeout, cancelamento,
        // saída grande demais), `kill_on_drop` encerra o processo.
        let completion = async move {
            tokio::try_join!(
                read_capped(stdout, limit, out_ctx),
                read_capped(stderr, limit, err_ctx),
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

async fn read_capped<R: AsyncRead + Unpin>(
    reader: Option<R>,
    limit: usize,
    stream: Option<(OpContext, Stream)>,
) -> io::Result<Vec<u8>> {
    const MAX_LIVE_LINES: usize = 500;
    let Some(mut reader) = reader else {
        return Ok(Vec::new());
    };
    let mut buf = Vec::new();
    let Some((ctx, stream_kind)) = stream else {
        let cap = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
        (&mut reader).take(cap).read_to_end(&mut buf).await?;
        if buf.len() > limit {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "saída acima do limite",
            ));
        }
        return Ok(buf);
    };

    let mut chunk = [0u8; 4096];
    let mut pending = Vec::new();
    let mut emitted = 0usize;
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if buf.len().saturating_add(n) > limit {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "saída acima do limite",
            ));
        }
        let slice = &chunk[..n];
        buf.extend_from_slice(slice);
        if emitted < MAX_LIVE_LINES {
            pending.extend_from_slice(slice);
            while let Some(pos) = pending.iter().position(|&b| b == b'\n') {
                let raw: Vec<u8> = pending.drain(..=pos).collect();
                emit_live_line(&ctx, stream_kind, &raw, &mut emitted, MAX_LIVE_LINES);
            }
            if pending.len() > 8192 {
                // Preserva o trecho mais recente após o último `\r` (barras de progresso de
                // fwupdmgr/dnf/flatpak/winget que não emitem `\n` durante o download).
                if let Some(last_cr) = pending.iter().rposition(|&b| b == b'\r') {
                    let tail = pending.split_off(last_cr + 1);
                    emit_live_line(&ctx, stream_kind, &pending, &mut emitted, MAX_LIVE_LINES);
                    pending = tail;
                } else {
                    pending.clear();
                }
            }
        }
    }
    if !pending.is_empty() && emitted < MAX_LIVE_LINES {
        emit_live_line(&ctx, stream_kind, &pending, &mut emitted, MAX_LIVE_LINES);
    }
    Ok(buf)
}

fn emit_live_line(
    ctx: &OpContext,
    stream: Stream,
    raw: &[u8],
    emitted: &mut usize,
    max_lines: usize,
) {
    if *emitted >= max_lines {
        return;
    }
    let text = String::from_utf8_lossy(raw);
    let cleaned = text.rsplit('\r').next().unwrap_or(&text).trim();
    if cleaned.is_empty() {
        return;
    }
    *emitted += 1;
    ctx.emit(ProgressEvent::Output {
        action_id: None,
        stream,
        line: cleaned.chars().take(400).collect(),
    });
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

    #[tokio::test]
    async fn mutating_command_streams_live_output_events() {
        let mut spec =
            CommandSpec::read_only("t.stream", Tool::Lsusb, "stream").args(["linha-1\nlinha-2"]);
        spec.effect = Effect::Mutating;
        let progress = Arc::new(crate::testing::RecordingProgress::default());
        let ctx = OpContext::new(Default::default(), progress.clone());
        let out = runner(Tool::Lsusb, "/bin/echo")
            .run(&spec, &ctx)
            .await
            .unwrap();
        assert!(out.succeeded());
        let lines: Vec<String> = progress
            .events()
            .into_iter()
            .filter_map(|e| match e {
                ProgressEvent::Output { line, .. } => Some(line),
                _ => None,
            })
            .collect();
        assert_eq!(lines, ["linha-1", "linha-2"]);
    }
}
