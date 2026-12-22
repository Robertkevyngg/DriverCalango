//! [`Elevator`]s: iniciam o worker elevado (`<exe> __worker …`) e repassam os eventos dele.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufReader};

use super::{CommandRunner, ElevationMethod, Elevator, Tool, ToolLocator};
use crate::error::{CoreError, Result};
use crate::fsutil;
use crate::model::Platform;
use crate::paths::SystemPaths;
use crate::plan::{ExecutionPlan, ExecutionReport};
use crate::progress::OpContext;
use crate::validate::Sha256Digest;
use crate::worker::protocol::{EVENTS_FILE, MAX_REPORT_BYTES, REPORT_FILE, exit};
use crate::worker::{WorkerInput, WorkerMessage};

/// Como iniciar o worker nesta máquina.
#[derive(Debug, Clone)]
pub struct ElevatorOptions {
    /// Binário que contém o worker (o próprio executável: `calango` ou `calango-gui`).
    pub exe: PathBuf,
    /// GUI: prefere o `pkexec` (diálogo do polkit) ao `sudo` no Linux.
    pub prefer_graphical: bool,
    /// Windows: pasta do usuário onde o plano é gravado para o worker ler.
    pub plan_dir: PathBuf,
    /// Windows: runner **real** (sem dry-run) para o PowerShell que pede o UAC.
    pub runner: Arc<dyn CommandRunner>,
}

/// Elevador da plataforma deste binário.
pub fn native_elevator(
    options: ElevatorOptions,
    locator: &dyn ToolLocator,
    already_elevated: bool,
    paths: &SystemPaths,
) -> Result<Arc<dyn Elevator>> {
    match Platform::current() {
        Some(Platform::Windows) => Ok(Arc::new(WindowsElevator {
            exe: options.exe,
            elevate: !already_elevated,
            runner: options.runner,
            plan_dir: options.plan_dir,
            runs_dir: PathBuf::from(&paths.runs),
        })),
        Some(Platform::Linux) => {
            let (method, launcher) = if already_elevated {
                (ElevationMethod::AlreadyElevated, None)
            } else {
                let pkexec = locator.locate(Tool::Pkexec);
                let sudo = locator.locate(Tool::Sudo);
                // GUI: diálogo do polkit. Terminal e scripts: sudo (pede a senha no terminal;
                // em automação, funciona com regra NOPASSWD).
                match (options.prefer_graphical, pkexec, sudo) {
                    (true, Some(p), _) | (false, Some(p), None) => {
                        (ElevationMethod::Pkexec, Some(p))
                    }
                    (_, _, Some(s)) => (ElevationMethod::Sudo, Some(s)),
                    (_, None, None) => {
                        return Err(CoreError::PrivilegeRequired(
                            "instale o polkit (pkexec) ou o sudo, ou rode como root".into(),
                        ));
                    }
                }
            };
            let (exe, prefix_args) = if already_elevated {
                (options.exe, Vec::new())
            } else {
                resolve_unix_worker_exe(options.exe)?
            };
            Ok(Arc::new(UnixElevator {
                method,
                launcher,
                exe,
                prefix_args,
                plan_dir: Some(options.plan_dir),
            }))
        }
        None => Err(CoreError::Unsupported(std::env::consts::OS.into())),
    }
}

/// Mensagem para um worker que terminou sem relatório.
fn worker_exit_error(code: Option<i32>) -> CoreError {
    let detail = match code.and_then(|c| u8::try_from(c).ok()) {
        Some(exit::NOT_ELEVATED) => "o worker não recebeu privilégios de administrador",
        Some(exit::SECURE_STORE) => {
            "a pasta protegida não pôde ser preparada (detalhes na auditoria do sistema)"
        }
        Some(exit::BUSY) => "outro plano do DriverCalango já está em execução",
        Some(exit::NO_INPUT) => "o worker não conseguiu ler o plano",
        Some(exit::USAGE) => "argumentos inválidos para o worker",
        _ => "o worker terminou sem relatório",
    };
    CoreError::Tool {
        origin: "worker",
        message: match code {
            Some(code) => format!("{detail} (código {code})"),
            None => detail.to_owned(),
        },
    }
}

/// Em execução via AppImage no Linux, `/tmp/.mount_*` é um FUSE do usuário inacessível ao root
/// (`EACCES`). Quando `$APPIMAGE` está definido e corresponde ao binário atual, elevamos o
/// próprio `.AppImage` com `--appimage-extract-and-run --cli` (extrai como root em `/tmp` 0700).
fn resolve_unix_worker_exe(exe: PathBuf) -> Result<(PathBuf, Vec<String>)> {
    let under_fuse_mount = exe.to_string_lossy().starts_with("/tmp/.mount_");
    let appdir_matches = std::env::var_os("APPDIR")
        .filter(|v| !v.is_empty())
        .is_some_and(|dir| exe.starts_with(Path::new(&dir)));
    if under_fuse_mount || appdir_matches {
        if let Some(appimage) = std::env::var_os("APPIMAGE").filter(|v| !v.is_empty()) {
            let appimage_path = PathBuf::from(appimage);
            if appimage_path.is_absolute() && appimage_path.is_file() {
                return Ok((
                    appimage_path,
                    vec!["--appimage-extract-and-run".into(), "--cli".into()],
                ));
            }
        }
        return Err(CoreError::Policy(
            "executando de uma montagem FUSE de AppImage inacessível ao root; \
             reabra pelo arquivo `.AppImage` diretamente (com `$APPIMAGE` definido) ou instale o pacote `.deb`/`.rpm`/`.tar.gz`"
                .into(),
        ));
    }
    Ok((exe, Vec::new()))
}

/// Linux: `[pkexec|sudo --] <exe> [prefix_args…] __worker --stdin [--cancel-file <arq>]`,
/// plano pelo stdin, JSON Lines no stdout.
#[derive(Debug)]
pub struct UnixElevator {
    method: ElevationMethod,
    launcher: Option<PathBuf>,
    exe: PathBuf,
    prefix_args: Vec<String>,
    plan_dir: Option<PathBuf>,
}

#[async_trait]
impl Elevator for UnixElevator {
    fn method(&self) -> ElevationMethod {
        self.method
    }

    async fn run_worker(&self, plan: &ExecutionPlan, ctx: &OpContext) -> Result<ExecutionReport> {
        let json = serde_json::to_vec(plan).map_err(|source| CoreError::Json {
            context: "plano".into(),
            source,
        })?;
        let cancel_file = self
            .plan_dir
            .as_ref()
            .filter(|dir| fsutil::ensure_user_dir_nolink(dir).is_ok())
            .map(|dir| dir.join(format!("{}.cancel", plan.id)));
        if let Some(marker) = &cancel_file {
            let _ = std::fs::remove_file(marker);
        }
        let worker_input = WorkerInput::Stdin {
            cancel_file: cancel_file.clone(),
        };
        let mut command = match (&self.method, &self.launcher) {
            (ElevationMethod::AlreadyElevated, _) => tokio::process::Command::new(&self.exe),
            (ElevationMethod::Pkexec, Some(pkexec)) => {
                let mut command = tokio::process::Command::new(pkexec);
                command.arg(&self.exe);
                command
            }
            (ElevationMethod::Sudo, Some(sudo)) => {
                let mut command = tokio::process::Command::new(sudo);
                command.arg("--").arg(&self.exe);
                command
            }
            _ => {
                return Err(CoreError::Unsupported(
                    "método de elevação inválido nesta plataforma".into(),
                ));
            }
        };
        command
            .args(&self.prefix_args)
            .args(worker_input.to_args())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .kill_on_drop(true);
        let mut child = command.spawn().map_err(fsutil::io_error(&self.exe))?;
        if let Some(mut stdin) = child.stdin.take() {
            // Se o pkexec/sudo encerrar antes de ler o stdin (ex.: agente polkit ausente,
            // senha negada ou plano > 64 KiB), `BrokenPipe` é esperado: precisamos chamar
            // `child.wait()` para mapear o código 126/127/1 em `ElevationDenied`.
            let write_res = tokio::select! {
                res = stdin.write_all(&json) => Some(res),
                () = ctx.cancel.cancelled() => {
                    if let Some(marker) = &cancel_file {
                        let _ = fsutil::create_file_nofollow(marker);
                    }
                    None
                }
            };
            if let Some(Err(err)) = write_res
                && err.kind() != std::io::ErrorKind::BrokenPipe
            {
                if let Some(marker) = &cancel_file {
                    let _ = std::fs::remove_file(marker);
                }
                let _ = child.wait().await;
                return Err(fsutil::io_error(Path::new("<stdin do worker>"))(err));
            }
            // Fechar o stdin marca o fim do plano.
        }
        let mut report = None;
        if let Some(stdout) = child.stdout.take() {
            let mut lines = BufReader::new(stdout).lines();
            let mut cancel_sent = false;
            loop {
                tokio::select! {
                    line = lines.next_line() => {
                        let Ok(Some(line)) = line else { break; };
                        match serde_json::from_str::<WorkerMessage>(&line) {
                            Ok(WorkerMessage::Event { event }) => ctx.emit(event),
                            Ok(WorkerMessage::Report { report: r }) => report = Some(r),
                            Err(_) => tracing::debug!(%line, "linha ignorada do worker"),
                        }
                    }
                    () = ctx.cancel.cancelled(), if !cancel_sent => {
                        cancel_sent = true;
                        if let Some(marker) = &cancel_file {
                            let _ = fsutil::create_file_nofollow(marker);
                        }
                    }
                }
            }
        }
        let status = child.wait().await.map_err(fsutil::io_error(&self.exe))?;
        if let Some(marker) = &cancel_file {
            let _ = std::fs::remove_file(marker);
        }
        if let Some(report) = report {
            return Ok(report);
        }
        Err(match (self.method, status.code()) {
            (ElevationMethod::Pkexec, Some(126)) | (ElevationMethod::Sudo, Some(1)) => {
                CoreError::ElevationDenied
            }
            (ElevationMethod::Pkexec, Some(127)) => CoreError::PrivilegeRequired(
                "o pkexec não conseguiu autenticar (falta um agente do polkit na sessão?); no terminal, o sudo funciona".into(),
            ),
            (_, code) => worker_exit_error(code),
        })
    }
}

/// Windows: o UAC não repassa stdin/stdout. Plano num arquivo da pasta do usuário; eventos e
/// relatório lidos de `%ProgramData%\DriverCalango\runs\<plano>\` (só administradores escrevem).
#[derive(Debug)]
pub struct WindowsElevator {
    exe: PathBuf,
    elevate: bool,
    runner: Arc<dyn CommandRunner>,
    plan_dir: PathBuf,
    runs_dir: PathBuf,
}

/// Lê as linhas completas novas de `events.jsonl` a partir de `offset`.
async fn forward_events(path: &Path, offset: u64, ctx: &OpContext) -> u64 {
    let Ok(mut file) = tokio::fs::File::open(path).await else {
        return offset;
    };
    if file.seek(std::io::SeekFrom::Start(offset)).await.is_err() {
        return offset;
    }
    let mut data = Vec::new();
    if file.read_to_end(&mut data).await.is_err() {
        return offset;
    }
    let Some(last_newline) = data.iter().rposition(|b| *b == b'\n') else {
        return offset;
    };
    for line in data[..=last_newline].split(|b| *b == b'\n') {
        if let Ok(WorkerMessage::Event { event }) = serde_json::from_slice(line) {
            ctx.emit(event);
        }
    }
    offset + last_newline as u64 + 1
}

/// Linha de comando Win32 (`CommandLineToArgvW`): escapa aspas internas e barras invertidas
/// precedendo aspas ou o fim do argumento citado.
fn quote_win32_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '"')) {
        return arg.to_owned();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

fn command_line(args: &[String]) -> String {
    args.iter()
        .map(|a| quote_win32_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

#[async_trait]
impl Elevator for WindowsElevator {
    fn method(&self) -> ElevationMethod {
        if self.elevate {
            ElevationMethod::Uac
        } else {
            ElevationMethod::AlreadyElevated
        }
    }

    async fn run_worker(&self, plan: &ExecutionPlan, ctx: &OpContext) -> Result<ExecutionReport> {
        fsutil::ensure_user_dir_nolink(&self.plan_dir)?;
        let plan_file = self.plan_dir.join(format!("plan-{}.json", plan.id));
        let json = serde_json::to_vec(plan).map_err(|source| CoreError::Json {
            context: "plano".into(),
            source,
        })?;
        let plan_sha256 = Sha256Digest::of(&json);
        fsutil::write_nofollow(&plan_file, &json)?;
        let input = WorkerInput::PlanFile {
            path: plan_file.clone(),
            run_id: plan.id.0,
            plan_sha256,
        };
        let spec = crate::platform::windows::launch_worker_spec(
            &self.exe,
            &command_line(&input.to_args()),
            self.elevate,
        );
        let run_dir = self.runs_dir.join(plan.id.to_string());
        let events = run_dir.join(EVENTS_FILE);

        let launched = {
            let (runner, spec, ctx) = (Arc::clone(&self.runner), spec.clone(), ctx.clone());
            tokio::spawn(async move { runner.run(&spec, &ctx).await })
        };
        tokio::pin!(launched);
        let mut offset = 0;
        let mut cancel_sent = false;
        let joined = loop {
            tokio::select! {
                joined = &mut launched => break joined,
                () = tokio::time::sleep(Duration::from_millis(300)) => {
                    offset = forward_events(&events, offset, ctx).await;
                    if ctx.cancel.is_cancelled() && !cancel_sent
                        && let Some(marker) = input.cancel_marker()
                    {
                        let _ = std::fs::write(marker, b"cancel");
                        cancel_sent = true;
                    }
                }
            }
        };
        forward_events(&events, offset, ctx).await;
        let _ = std::fs::remove_file(&plan_file);
        if let Some(marker) = input.cancel_marker() {
            let _ = std::fs::remove_file(marker);
        }

        let output = joined
            .map_err(|e| CoreError::Unsupported(format!("o processo de elevação falhou: {e}")))??;
        match crate::platform::windows::parse_launch(&spec, &output)? {
            crate::platform::windows::LaunchResult::Cancelled => Err(CoreError::ElevationDenied),
            crate::platform::windows::LaunchResult::Finished { exit_code } => {
                let report_path = run_dir.join(REPORT_FILE);
                match fsutil::read_limited(&report_path, MAX_REPORT_BYTES) {
                    Ok(data) => serde_json::from_slice(&data).map_err(|source| CoreError::Json {
                        context: report_path.display().to_string(),
                        source,
                    }),
                    Err(_) => Err(worker_exit_error(exit_code)),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_command_line_quotes_paths_with_spaces() {
        let line = command_line(&[
            "__worker".into(),
            "--plan-file".into(),
            r"C:\Users\João Silva\plan.json".into(),
        ]);
        assert_eq!(
            line,
            r#"__worker --plan-file "C:\Users\João Silva\plan.json""#
        );
        let tricky = command_line(&[r#"C:\Dir With Space\"#.into(), r#"arg"quote"#.into()]);
        assert_eq!(tricky, r#""C:\Dir With Space\\" "arg\"quote""#);
    }

    /// Um "worker" de mentira (script) fala o protocolo: o elevador repassa o evento e devolve
    /// o relatório; sem relatório, o código de saída vira erro.
    #[cfg(unix)]
    #[tokio::test]
    async fn unix_elevator_speaks_the_worker_protocol() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let plan = crate::plan::ExecutionPlan {
            schema_version: crate::model::SCHEMA_VERSION,
            id: crate::plan::PlanId(uuid::Uuid::nil()),
            created_at: jiff::Timestamp::UNIX_EPOCH,
            expires_at: jiff::Timestamp::UNIX_EPOCH,
            platform: Platform::Linux,
            host: crate::model::HostFingerprint::from_raw("m", "b"),
            actions: Vec::new(),
        };
        let report = serde_json::json!({"type": "report", "report": {
            "schema_version": 1, "plan_id": uuid::Uuid::nil(),
            "started_at": "2026-11-27T12:00:00Z", "finished_at": "2026-11-27T12:00:01Z",
            "outcome": {"result": "completed"}, "actions": [], "backup": null, "reboot_required": false}});
        let event = r#"{"type":"event","event":{"type":"warning","message":"oi"}}"#;
        let script = tmp.path().join("worker.sh");
        std::fs::write(
            &script,
            format!("#!/bin/sh\n[ \"$1 $2\" = \"__worker --stdin\" ] || exit 64\ncat > /dev/null\necho '{event}'\necho '{report}'\n"),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let elevator = UnixElevator {
            method: ElevationMethod::AlreadyElevated,
            launcher: None,
            exe: script.clone(),
            prefix_args: Vec::new(),
            plan_dir: None,
        };
        let progress = Arc::new(crate::testing::RecordingProgress::default());
        let ctx = OpContext::new(Default::default(), progress.clone());
        let got = elevator.run_worker(&plan, &ctx).await.unwrap();
        assert_eq!(got.outcome, crate::plan::PlanOutcome::Completed);
        assert_eq!(progress.events().len(), 1);

        let script_fail = tmp.path().join("worker_fail.sh");
        std::fs::write(&script_fail, "#!/bin/sh\ncat > /dev/null\nexit 77\n").unwrap();
        std::fs::set_permissions(&script_fail, std::fs::Permissions::from_mode(0o755)).unwrap();
        let elevator_fail = UnixElevator {
            method: ElevationMethod::AlreadyElevated,
            launcher: None,
            exe: script_fail,
            prefix_args: Vec::new(),
            plan_dir: None,
        };
        let err = elevator_fail.run_worker(&plan, &ctx).await.unwrap_err();
        assert!(err.to_string().contains("privilégios"), "{err}");

        // Launcher (pkexec) saindo com 126 imediatamente antes de ler o stdin -> ElevationDenied (não BrokenPipe).
        let fake_pkexec = tmp.path().join("fake_pkexec.sh");
        std::fs::write(&fake_pkexec, "#!/bin/sh\nexit 126\n").unwrap();
        std::fs::set_permissions(&fake_pkexec, std::fs::Permissions::from_mode(0o755)).unwrap();
        let denied = UnixElevator {
            method: ElevationMethod::Pkexec,
            launcher: Some(fake_pkexec),
            exe: script,
            prefix_args: Vec::new(),
            plan_dir: None,
        };
        let err_denied = denied.run_worker(&plan, &ctx).await.unwrap_err();
        assert!(
            matches!(err_denied, CoreError::ElevationDenied),
            "esperado ElevationDenied, veio {err_denied:?}"
        );
    }

    #[tokio::test]
    async fn events_are_forwarded_line_by_line_without_partial_lines() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(EVENTS_FILE);
        let event = serde_json::to_string(&WorkerMessage::Event {
            event: crate::progress::ProgressEvent::Warning {
                message: "a".into(),
            },
        })
        .unwrap();
        std::fs::write(&path, format!("{event}\n{{\"type\":\"ev")).unwrap();
        let progress = Arc::new(crate::testing::RecordingProgress::default());
        let ctx = OpContext::new(Default::default(), progress.clone());
        let offset = forward_events(&path, 0, &ctx).await;
        assert_eq!(offset as usize, event.len() + 1);
        assert_eq!(progress.events().len(), 1);
        // A linha incompleta fica para a próxima leitura.
        assert_eq!(forward_events(&path, offset, &ctx).await, offset);
    }
}
