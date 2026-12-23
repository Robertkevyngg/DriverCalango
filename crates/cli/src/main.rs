//! `calango` — CLI do DriverCalango.
//!
//! Exit codes: 0 sucesso · 1 erro · 2 uso inválido · 3 sucesso parcial (alguma ação falhou)
//! · 4 cancelado · 5 elevação negada.
//!
//! `calango __worker …` (oculto) é o worker elevado, iniciado pelo próprio DriverCalango via
//! UAC/pkexec/sudo; ele não aceita nenhum outro argumento.

mod args;
mod commands;
mod render;

use std::ffi::OsString;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;

use calango_core::CoreError;
use calango_core::exec::ExecError;
use calango_core::logging::{self, LoggingConfig};
use calango_core::paths::UserPaths;
use calango_core::plan::ActionStatus;
use calango_core::progress::{OpContext, ProgressEvent, ProgressSink, Stream};
use calango_core::worker;

use args::{Cli, Command};
use commands::{Outcome, Session, UsageError};

/// Progresso no stderr (o stdout fica limpo para `--json`).
#[derive(Debug)]
struct StderrProgress {
    verbose: bool,
}

impl ProgressSink for StderrProgress {
    fn emit(&self, event: ProgressEvent) {
        match event {
            ProgressEvent::ScanPhase { name } => eprintln!("· {name}…"),
            ProgressEvent::Warning { message } => eprintln!("aviso: {message}"),
            ProgressEvent::ActionStarted {
                action_id,
                description,
            } => eprintln!("▶ {:>3}  {description}", action_id + 1),
            ProgressEvent::Output { stream, line, .. } => {
                if self.verbose || stream == Stream::Stderr {
                    eprintln!("       │ {line}");
                }
            }
            ProgressEvent::ActionFinished { action_id, status } => {
                let mark = match status {
                    ActionStatus::Succeeded | ActionStatus::SucceededRebootRequired => "✔",
                    ActionStatus::SucceededWithWarning => "⚠",
                    ActionStatus::Failed => "✖",
                    _ => "·",
                };
                eprintln!("{mark} {:>3}", action_id + 1);
            }
        }
    }
}

/// Ctrl+C cancela as operações em andamento (comandos canceláveis são encerrados; o worker
/// termina a ação atual e para).
fn cancel_on_ctrl_c(ctx: &OpContext, quiet: bool) {
    let token = ctx.cancel.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            if !quiet {
                eprintln!("cancelando…");
            }
            token.cancel();
        }
    });
}

fn exit_code(err: &anyhow::Error) -> ExitCode {
    if err.downcast_ref::<UsageError>().is_some() {
        return ExitCode::from(2);
    }
    fn core<'a>(cause: &'a (dyn std::error::Error + 'static)) -> Option<&'a CoreError> {
        cause.downcast_ref::<CoreError>()
    }
    if err
        .chain()
        .any(|c| matches!(core(c), Some(CoreError::ElevationDenied)))
    {
        return ExitCode::from(5);
    }
    let cancelled = err.chain().any(|cause| {
        matches!(
            core(cause),
            Some(CoreError::Cancelled | CoreError::Exec(ExecError::Cancelled))
        ) || matches!(
            cause.downcast_ref::<ExecError>(),
            Some(ExecError::Cancelled)
        )
    });
    if cancelled {
        ExitCode::from(4)
    } else {
        ExitCode::FAILURE
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    if args.get(1).is_some_and(|a| a == worker::WORKER_ARG) {
        return worker::main(&args[2..]);
    }
    let cli = Cli::parse();
    // `completions` é puro e não precisa de runtime Tokio nem pastas de log/usuário.
    if let Command::Completions(args) = &cli.command {
        use clap::CommandFactory;
        let mut cmd = Cli::command();
        clap_complete::generate(args.shell, &mut cmd, "calango", &mut std::io::stdout());
        return ExitCode::SUCCESS;
    }
    match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime.block_on(run(cli)),
        Err(err) => {
            eprintln!("erro: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> ExitCode {
    let user_paths = UserPaths::discover();
    let stderr_filter = match (cli.quiet, cli.verbose) {
        (true, _) => "error",
        (false, 0) => "warn",
        (false, 1) => "info",
        (false, _) => "debug",
    };
    let _logging = logging::init(&LoggingConfig {
        stderr_filter: stderr_filter.into(),
        log_dir: user_paths.as_ref().map(|p| p.logs.clone()),
    });

    let ctx = if cli.quiet {
        OpContext::detached()
    } else {
        OpContext::new(
            Default::default(),
            Arc::new(StderrProgress {
                verbose: cli.verbose > 0,
            }),
        )
    };
    cancel_on_ctrl_c(&ctx, cli.quiet);

    let session = Session {
        json: cli.json,
        quiet: cli.quiet,
        ctx,
        user_paths,
    };
    let result = match &cli.command {
        Command::Scan(args) => session.scan(args).await,
        Command::Updates(args) => session.updates(args).await,
        Command::Update(args) => session.update(args).await,
        Command::Backup(args) => session.backup(args).await,
        Command::Backups(args) => session.backups(args).await,
        Command::Rollback(args) => session.rollback(args).await,
        Command::FindDriver(args) => session.find_driver(args).await,
        Command::Refresh(args) => session.refresh(args).await,
        Command::Check(args) => session.check(args).await,
        Command::History(args) => session.history(args),
        Command::Diff(args) => session.diff(args).await,
        Command::Ignore(args) => session.ignore(args),
        Command::Pin(args) => session.pin(args).await,
        Command::Schedule(args) => session.schedule(args).await,
        Command::Cleanup(args) => session.cleanup(args).await,
        Command::Profile(args) => session.profile(args).await,
        Command::RestoreKit(args) => session.restore_kit(args).await,
        Command::RepairDkms(args) => session.repair_dkms(args).await,
        Command::Completions(_) => Ok(Outcome::Success),
        Command::Doctor(args) if args.collect_fixtures.is_some() => {
            session.collect_fixtures(args).await
        }
        Command::Doctor(args) if args.support_bundle.is_some() => {
            session.support_bundle(args).await
        }
        Command::Doctor(_) => session.doctor().await,
        Command::SelfUpdate(args) => session.self_update(args).await,
    };
    match result {
        Ok(Outcome::Success) => ExitCode::SUCCESS,
        Ok(Outcome::Failed) => ExitCode::FAILURE,
        Ok(Outcome::Partial) => ExitCode::from(3),
        Ok(Outcome::Cancelled) => ExitCode::from(4),
        Err(err) => {
            eprintln!("erro: {err:#}");
            exit_code(&err)
        }
    }
}
