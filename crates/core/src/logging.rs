//! Logs de diagnóstico (`tracing`): legíveis no stderr e JSON em arquivo rotativo diário.

use std::path::PathBuf;

use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::Layer;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

#[derive(Debug, Clone)]
pub struct LoggingConfig {
    /// Filtro do stderr (sobrescrito por `RUST_LOG`), ex.: `"warn"`, `"calango_core=debug"`.
    pub stderr_filter: String,
    /// Pasta dos arquivos JSON; `None` desliga o log em arquivo.
    pub log_dir: Option<PathBuf>,
}

/// Mantém o escritor em background vivo; ao ser descartado, grava o que falta.
#[derive(Debug)]
pub struct LoggingGuard {
    _file: Option<WorkerGuard>,
    /// Pasta efetivamente usada (pode ser `None` se não deu para criá-la).
    pub log_dir: Option<PathBuf>,
}

/// Inicializa o `tracing` global. Chamadas repetidas são ignoradas.
pub fn init(config: &LoggingConfig) -> LoggingGuard {
    let stderr_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&config.stderr_filter));
    let stderr_layer = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_target(false)
        .without_time()
        .with_filter(stderr_filter);

    let log_dir = config
        .log_dir
        .clone()
        .filter(|dir| std::fs::create_dir_all(dir).is_ok());
    let (file_layer, guard) = match &log_dir {
        Some(dir) => {
            let appender = tracing_appender::rolling::daily(dir, "calango.log");
            let (writer, guard) = tracing_appender::non_blocking(appender);
            let layer = tracing_subscriber::fmt::layer()
                .json()
                .with_writer(writer)
                .with_filter(EnvFilter::new("info,calango_core=debug"));
            (Some(layer), Some(guard))
        }
        None => (None, None),
    };

    let _already_set = tracing_subscriber::registry()
        .with(stderr_layer)
        .with(file_layer)
        .try_init();
    LoggingGuard {
        _file: guard,
        log_dir,
    }
}
