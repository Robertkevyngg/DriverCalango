//! `calango` — CLI do DriverCalango.
//!
//! Exit codes: 0 sucesso · 1 erro · 2 uso inválido · 4 cancelado (Ctrl+C).
//! (3 = sucesso parcial e elevação negada entram com a aplicação real, na Etapa 3.)

mod args;
mod commands;
mod render;

use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;

use calango_core::CoreError;
use calango_core::exec::ExecError;
use calango_core::logging::{self, LoggingConfig};
use calango_core::paths::UserPaths;
use calango_core::progress::{OpContext, ProgressEvent, ProgressSink};

use args::{Cli, Command};
use commands::{Session, UsageError};

/// Progresso no stderr (o stdout fica limpo para `--json`).
#[derive(Debug)]
struct StderrProgress;

impl ProgressSink for StderrProgress {
    fn emit(&self, event: ProgressEvent) {
        match event {
            ProgressEvent::ScanPhase { name } => eprintln!("· {name}…"),
            ProgressEvent::Warning { message } => eprintln!("aviso: {message}"),
            _ => {}
        }
    }
}

/// Ctrl+C cancela as operações em andamento (comandos canceláveis são encerrados).
fn cancel_on_ctrl_c(ctx: &OpContext) {
    let token = ctx.cancel.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            eprintln!("cancelando…");
            token.cancel();
        }
    });
}

fn exit_code(err: &anyhow::Error) -> ExitCode {
    if err.downcast_ref::<UsageError>().is_some() {
        return ExitCode::from(2);
    }
    let cancelled = err.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<CoreError>(),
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

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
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
        OpContext::new(Default::default(), Arc::new(StderrProgress))
    };
    cancel_on_ctrl_c(&ctx);

    let session = Session {
        json: cli.json,
        ctx,
        user_paths,
    };
    let result = match &cli.command {
        Command::Scan(args) => session.scan(args).await,
        Command::Updates(args) => session.updates(args).await,
        Command::Update(args) => session.update(args).await,
        Command::Backup(args) => session.backup(args).await,
        Command::Doctor => session.doctor().await,
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("erro: {err:#}");
            exit_code(&err)
        }
    }
}
