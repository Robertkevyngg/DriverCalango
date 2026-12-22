//! Worker elevado: o único processo do DriverCalango que roda como administrador/root.
//!
//! Iniciado sob demanda (`calango __worker …`, um pedido de elevação por plano), sem UI:
//! 1. prepara a pasta protegida (passos fixos, iguais aos mostrados no dry-run);
//! 2. lê o plano com limite de tamanho, sem seguir links e sem ecoar conteúdo em erros;
//! 3. revalida tudo: formato (desserialização com newtypes), máquina/boot (calculados aqui,
//!    nunca lidos do plano), validade, ordem das fases, backup antes de instalar;
//! 4. recompila cada ação com o mesmo `compile()` do dry-run e executa;
//! 5. devolve um [`ExecutionReport`] e grava a auditoria em pasta protegida, com `fsync`.

mod executor;
pub mod protocol;

pub use executor::Executor;
pub use protocol::{WORKER_ARG, WorkerMessage};

use std::ffi::OsString;
use std::fs::File;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::Timestamp;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::audit::{AuditEvent, AuditRecord, AuditSink, JsonlAuditSink};
use crate::backup::FsBackupStore;
use crate::error::{CoreError, Result};
use crate::exec::{AuditingRunner, ProcessRunner, SystemToolLocator};
use crate::fsutil;
use crate::model::{Platform, SCHEMA_VERSION};
use crate::paths::SystemPaths;
use crate::plan::{ExecutionPlan, ExecutionReport, PlanId, PlanOutcome};
use crate::platform::{BackendEnv, native_backend};
use crate::progress::{OpContext, ProgressEvent, ProgressSink};
use crate::validate::Sha256Digest;
use protocol::{EVENTS_FILE, MAX_PLAN_BYTES, REPORT_FILE, exit};

/// De onde vem o plano.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerInput {
    /// Linux: stdin; eventos e relatório no stdout. `cancel_file` opcional permite cancelamento
    /// cooperativo fora de TTY (ex.: botão Cancelar na GUI sob `pkexec`).
    Stdin { cancel_file: Option<PathBuf> },
    /// Windows: arquivo do plano (pasta do usuário), id da execução (que nomeia `runs\<id>\`)
    /// e SHA-256 esperado do JSON (impede troca do arquivo enquanto o UAC aguarda aprovação).
    PlanFile {
        path: PathBuf,
        run_id: Uuid,
        plan_sha256: Sha256Digest,
    },
}

impl WorkerInput {
    /// Argumentos depois de `__worker`.
    pub fn parse(args: &[OsString]) -> std::result::Result<Self, String> {
        let args: Vec<&str> = args.iter().map(|a| a.to_str().unwrap_or("")).collect();
        match args.as_slice() {
            ["--stdin"] => Ok(Self::Stdin { cancel_file: None }),
            ["--stdin", "--cancel-file", cancel] if !cancel.is_empty() => Ok(Self::Stdin {
                cancel_file: Some(PathBuf::from(cancel)),
            }),
            ["--plan-file", path, "--run-id", id, "--plan-sha256", digest] => Ok(Self::PlanFile {
                path: PathBuf::from(path),
                run_id: Uuid::parse_str(id).map_err(|_| "--run-id inválido".to_owned())?,
                plan_sha256: digest
                    .parse::<Sha256Digest>()
                    .map_err(|_| "--plan-sha256 inválido".to_owned())?,
            }),
            _ => Err(
                "uso: __worker --stdin [--cancel-file <arquivo>] | __worker --plan-file <arquivo> --run-id <uuid> --plan-sha256 <hex>"
                    .into(),
            ),
        }
    }

    /// Argumentos para iniciar o worker com esta entrada.
    pub fn to_args(&self) -> Vec<String> {
        match self {
            Self::Stdin { cancel_file: None } => vec![WORKER_ARG.into(), "--stdin".into()],
            Self::Stdin {
                cancel_file: Some(path),
            } => vec![
                WORKER_ARG.into(),
                "--stdin".into(),
                "--cancel-file".into(),
                path.to_string_lossy().into_owned(),
            ],
            Self::PlanFile {
                path,
                run_id,
                plan_sha256,
            } => vec![
                WORKER_ARG.into(),
                "--plan-file".into(),
                path.to_string_lossy().into_owned(),
                "--run-id".into(),
                run_id.to_string(),
                "--plan-sha256".into(),
                plan_sha256.to_string(),
            ],
        }
    }

    /// Arquivo cuja existência pede cancelamento (o usuário não escreve na pasta protegida,
    /// então o sinal fica em um arquivo na pasta do usuário inspecionado só via `symlink_metadata`).
    pub fn cancel_marker(&self) -> Option<PathBuf> {
        match self {
            Self::Stdin { cancel_file } => cancel_file.clone(),
            Self::PlanFile { path, .. } => Some(path.with_extension("cancel")),
        }
    }
}

/// Para onde vão eventos e relatório.
#[derive(Debug)]
struct Channel {
    run_dir: Option<PathBuf>,
    state: Mutex<ChannelState>,
}

#[derive(Debug, Default)]
struct ChannelState {
    file: Option<File>,
    /// Eventos anteriores à preparação da pasta protegida (Windows).
    pending: Vec<String>,
}

impl Channel {
    fn new(input: &WorkerInput, paths: &SystemPaths) -> Self {
        let run_dir = match input {
            WorkerInput::Stdin { .. } => None,
            WorkerInput::PlanFile { run_id, .. } => Some(PathBuf::from(
                paths.join(&paths.runs, &[&run_id.to_string()]),
            )),
        };
        Self {
            run_dir,
            state: Mutex::new(ChannelState::default()),
        }
    }

    fn line(message: &WorkerMessage) -> String {
        let mut line = serde_json::to_string(message).unwrap_or_default();
        line.push('\n');
        line
    }

    fn send(&self, message: &WorkerMessage) {
        let line = Self::line(message);
        if self.run_dir.is_none() {
            let mut out = std::io::stdout().lock();
            // Pai encerrado (pipe fechado): o worker termina o plano mesmo assim.
            let _ = out.write_all(line.as_bytes()).and_then(|()| out.flush());
            return;
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        match state.file.as_mut() {
            Some(file) => {
                let _ = file.write_all(line.as_bytes()).and_then(|()| file.flush());
            }
            None => state.pending.push(line),
        }
    }

    /// Windows: cria `runs\<id>\events.jsonl` (depois da pasta protegida pronta).
    fn open(&self) -> Result<()> {
        let Some(dir) = &self.run_dir else {
            return Ok(());
        };
        fsutil::create_dir_checked(dir, false)?;
        let path = dir.join(EVENTS_FILE);
        fsutil::remove_tree(&path)?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(fsutil::io_error(&path))?;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        for line in state.pending.drain(..) {
            let _ = file.write_all(line.as_bytes());
        }
        let _ = file.flush();
        state.file = Some(file);
        Ok(())
    }

    fn finish(&self, report: &ExecutionReport) -> Result<()> {
        match &self.run_dir {
            None => {
                self.send(&WorkerMessage::Report {
                    report: report.clone(),
                });
                Ok(())
            }
            Some(dir) => {
                let json = serde_json::to_vec_pretty(report).map_err(|source| CoreError::Json {
                    context: "relatório".into(),
                    source,
                })?;
                fsutil::write_atomic(&dir.join(REPORT_FILE), &json)
            }
        }
    }
}

impl ProgressSink for Channel {
    fn emit(&self, event: ProgressEvent) {
        self.send(&WorkerMessage::Event { event });
    }
}

/// Auditoria guardada em memória até a pasta protegida existir com as permissões certas.
#[derive(Debug)]
struct DeferredAudit {
    inner: JsonlAuditSink,
    open: AtomicBool,
    pending: Mutex<Vec<AuditRecord>>,
}

impl DeferredAudit {
    fn new(inner: JsonlAuditSink) -> Self {
        Self {
            inner,
            open: AtomicBool::new(false),
            pending: Mutex::new(Vec::new()),
        }
    }

    fn open(&self) {
        let pending =
            std::mem::take(&mut *self.pending.lock().unwrap_or_else(PoisonError::into_inner));
        self.open.store(true, Ordering::SeqCst);
        for record in pending {
            if let Err(err) = self.inner.record(&record) {
                tracing::warn!(error = %err, "falha ao gravar auditoria");
            }
        }
    }
}

impl AuditSink for DeferredAudit {
    fn record(&self, record: &AuditRecord) -> Result<()> {
        if self.open.load(Ordering::SeqCst) {
            self.inner.record(record)
        } else {
            self.pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(record.clone());
            Ok(())
        }
    }
}

/// Um plano por vez, usando lock exclusivo gerenciado pelo kernel (`File::try_lock`):
/// se o worker cair (SIGKILL/BSOD/queda de energia), o SO libera o lock na hora sem travar 6 h.
#[derive(Debug)]
struct RunLock {
    _file: std::fs::File,
}

enum RunLockError {
    Busy(CoreError),
    Other(CoreError),
}

impl RunLock {
    fn acquire(root: &str) -> std::result::Result<Self, RunLockError> {
        let root_path = PathBuf::from(root);
        fsutil::ensure_no_links(&root_path).map_err(RunLockError::Other)?;
        fsutil::create_dir_checked(&root_path, false).map_err(RunLockError::Other)?;
        let path = root_path.join("worker.lock");
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && fsutil::is_link(&meta)
        {
            return Err(RunLockError::Other(CoreError::Policy(
                "worker.lock é um link simbólico; recusado".into(),
            )));
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let mut file = opts
            .open(&path)
            .map_err(fsutil::io_error(&path))
            .map_err(RunLockError::Other)?;
        let meta = file
            .metadata()
            .map_err(fsutil::io_error(&path))
            .map_err(RunLockError::Other)?;
        if fsutil::is_link(&meta) {
            return Err(RunLockError::Other(CoreError::Policy(
                "worker.lock é um link simbólico ou junção; recusado".into(),
            )));
        }
        match file.try_lock() {
            Ok(()) => {
                let _ = file.set_len(0);
                let _ = writeln!(file, "{}", std::process::id());
                Ok(Self { _file: file })
            }
            Err(std::fs::TryLockError::WouldBlock) => Err(RunLockError::Busy(CoreError::Policy(
                "outro plano do DriverCalango está em execução".into(),
            ))),
            Err(std::fs::TryLockError::Error(err)) => {
                Err(RunLockError::Other(fsutil::io_error(&path)(err)))
            }
        }
    }
}

fn read_plan(input: &WorkerInput) -> Result<Vec<u8>> {
    match input {
        WorkerInput::Stdin { .. } => {
            let mut data = Vec::new();
            std::io::stdin()
                .lock()
                .take(MAX_PLAN_BYTES + 1)
                .read_to_end(&mut data)
                .map_err(fsutil::io_error(std::path::Path::new("<stdin>")))?;
            if data.len() as u64 > MAX_PLAN_BYTES {
                return Err(CoreError::Policy("plano grande demais".into()));
            }
            Ok(data)
        }
        WorkerInput::PlanFile { path, .. } => fsutil::read_limited(path, MAX_PLAN_BYTES),
    }
}

fn rejected(plan_id: PlanId, reason: String) -> ExecutionReport {
    let now = Timestamp::now();
    ExecutionReport {
        schema_version: SCHEMA_VERSION,
        plan_id,
        started_at: now,
        finished_at: now,
        outcome: PlanOutcome::Rejected { reason },
        actions: Vec::new(),
        backup: None,
        reboot_required: false,
    }
}

/// Cancelamento cooperativo: sinais (Linux) ou o arquivo `<plano>.cancel` (Windows).
fn watch_cancel(input: &WorkerInput, token: &CancellationToken) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        for kind in [
            SignalKind::interrupt(),
            SignalKind::terminate(),
            SignalKind::hangup(),
        ] {
            if let Ok(mut stream) = signal(kind) {
                let token = token.clone();
                tokio::spawn(async move {
                    if stream.recv().await.is_some() {
                        token.cancel();
                    }
                });
            }
        }
    }
    if let Some(marker) = input.cancel_marker() {
        let token = token.clone();
        tokio::spawn(async move {
            loop {
                if std::fs::symlink_metadata(&marker).is_ok() {
                    token.cancel();
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        });
    }
}

/// Recusa executar o worker se o próprio binário puder ser sobrescrito por qualquer usuário.
#[cfg(unix)]
fn check_executable_permissions() -> std::result::Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let exe = std::env::current_exe().map_err(|e| format!("executável inacessível: {e}"))?;
    let meta = std::fs::metadata(&exe).map_err(|e| format!("executável inacessível: {e}"))?;
    if meta.permissions().mode() & 0o002 != 0 {
        return Err(format!(
            "o executável {} tem permissão de escrita para outros usuários (recusado por segurança)",
            exe.display()
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_executable_permissions() -> std::result::Result<(), String> {
    Ok(())
}

/// Ponto de entrada do processo worker. `args` = argumentos depois de `__worker`.
pub fn main(args: &[OsString]) -> ExitCode {
    if let Err(message) = check_executable_permissions() {
        eprintln!("{message}");
        return ExitCode::from(exit::SECURE_STORE);
    }
    let input = match WorkerInput::parse(args) {
        Ok(input) => input,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(exit::USAGE);
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("erro interno: {err}");
            return ExitCode::from(exit::INTERNAL);
        }
    };
    runtime.block_on(run(input))
}

async fn run(input: WorkerInput) -> ExitCode {
    let paths = SystemPaths::native();
    let channel = Arc::new(Channel::new(&input, &paths));
    let token = CancellationToken::new();
    watch_cancel(&input, &token);
    let ctx = OpContext::new(token, Arc::clone(&channel) as Arc<dyn ProgressSink>);
    let fallback_id = match &input {
        WorkerInput::PlanFile { run_id, .. } => PlanId(*run_id),
        WorkerInput::Stdin { .. } => PlanId(Uuid::nil()),
    };

    let bytes = match read_plan(&input) {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!("não foi possível ler o plano: {err}");
            return ExitCode::from(exit::NO_INPUT);
        }
    };

    let locator = Arc::new(SystemToolLocator::new());
    let audit = Arc::new(DeferredAudit::new(
        JsonlAuditSink::new(&paths.audit).with_fsync(),
    ));
    let runner = Arc::new(
        AuditingRunner::new(
            Arc::new(ProcessRunner::new(locator.clone()).inside_elevated_worker()),
            Arc::clone(&audit) as Arc<dyn AuditSink>,
        )
        .elevated(),
    );
    let backend = match native_backend(BackendEnv {
        runner: runner.clone(),
        locator,
        system_paths: paths.clone(),
        windows_update: Default::default(),
        sources: Default::default(),
    }) {
        Ok(backend) => backend,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(exit::INTERNAL);
        }
    };
    let probe = match backend.probe(&ctx).await {
        Ok(probe) => probe,
        Err(err) => {
            eprintln!("não foi possível identificar o sistema: {err}");
            return ExitCode::from(exit::INTERNAL);
        }
    };
    if !probe.system.elevated {
        eprintln!("o worker precisa rodar como administrador/root");
        return ExitCode::from(exit::NOT_ELEVATED);
    }

    let store = FsBackupStore::new(&paths.backups);
    let executor = Executor {
        backend: &*backend,
        runner: &*runner,
        store: &store,
        paths: &paths,
        system: &probe.system,
        audit: Some(&*audit),
    };
    let _lock = match RunLock::acquire(&paths.root) {
        Ok(lock) => lock,
        Err(lock_err) => {
            let (code, err) = match lock_err {
                RunLockError::Busy(e) => (exit::BUSY, e),
                RunLockError::Other(e) => (exit::SECURE_STORE, e),
            };
            eprintln!("não foi possível obter exclusividade de execução: {err}");
            if channel.run_dir.is_none() {
                let _ = channel.finish(&rejected(fallback_id, err.to_string()));
                return ExitCode::SUCCESS;
            }
            return ExitCode::from(code);
        }
    };
    if let Err(err) = executor.bootstrap(&ctx).await {
        eprintln!("a pasta protegida não pôde ser preparada: {err}");
        // Linux: o relatório vai pelo stdout, que não depende da pasta.
        if channel.run_dir.is_none() {
            let _ = channel.finish(&rejected(
                fallback_id,
                format!("a pasta protegida não pôde ser preparada: {err}"),
            ));
            return ExitCode::SUCCESS;
        }
        return ExitCode::from(exit::SECURE_STORE);
    }
    audit.open();
    if let Err(err) = channel.open() {
        eprintln!("não foi possível criar a pasta da execução: {err}");
        return ExitCode::from(exit::SECURE_STORE);
    }

    let report = match prepare(&input, &bytes, &executor, &*backend, &probe.system.host) {
        Err(reason) => {
            let record = AuditRecord {
                plan_id: (fallback_id.0 != Uuid::nil()).then_some(fallback_id),
                elevated: true,
                ..AuditRecord::now(AuditEvent::PlanRejected {
                    reason: reason.clone(),
                })
            };
            let _ = audit.record(&record);
            rejected(fallback_id, reason)
        }
        Ok(plan) => {
            runner.set_plan_id(Some(plan.id));
            let out = executor.run(&plan, &ctx).await;
            runner.set_plan_id(None);
            out
        }
    };
    match channel.finish(&report) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("não foi possível gravar o relatório: {err}");
            ExitCode::from(exit::INTERNAL)
        }
    }
}

/// Desserializa e revalida o plano. As mensagens nunca citam o conteúdo recebido.
fn prepare(
    input: &WorkerInput,
    bytes: &[u8],
    executor: &Executor<'_>,
    backend: &dyn crate::platform::PlatformBackend,
    host: &crate::model::HostFingerprint,
) -> std::result::Result<ExecutionPlan, String> {
    if let WorkerInput::PlanFile { plan_sha256, .. } = input
        && Sha256Digest::of(bytes) != *plan_sha256
    {
        return Err("o arquivo do plano foi alterado depois da aprovação".into());
    }
    let plan: ExecutionPlan = serde_json::from_slice(bytes).map_err(|err| {
        format!(
            "plano inválido (formato ou valor recusado na linha {}, coluna {})",
            err.line(),
            err.column()
        )
    })?;
    if let WorkerInput::PlanFile { run_id, .. } = input
        && plan.id.0 != *run_id
    {
        return Err("o plano não corresponde a esta execução".into());
    }
    let platform = backend.platform();
    debug_assert!(Platform::current().is_none_or(|p| p == platform));
    plan.validate(platform, host, Timestamp::now())
        .map_err(|e| e.to_string())?;
    executor.precompile(&plan).map_err(|e| e.to_string())?;
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_arguments_roundtrip() {
        let input = WorkerInput::PlanFile {
            path: PathBuf::from(r"C:\Users\João Silva\AppData\Roaming\plan.json"),
            run_id: Uuid::nil(),
            plan_sha256: Sha256Digest::of(b"{}"),
        };
        let args: Vec<OsString> = input.to_args()[1..].iter().map(OsString::from).collect();
        assert_eq!(WorkerInput::parse(&args).unwrap(), input);
        assert_eq!(
            WorkerInput::parse(&[OsString::from("--stdin")]).unwrap(),
            WorkerInput::Stdin { cancel_file: None }
        );
        let with_cancel = WorkerInput::Stdin {
            cancel_file: Some(PathBuf::from("/tmp/calango-cancel")),
        };
        let cancel_args: Vec<OsString> = with_cancel.to_args()[1..]
            .iter()
            .map(OsString::from)
            .collect();
        assert_eq!(WorkerInput::parse(&cancel_args).unwrap(), with_cancel);
        assert!(WorkerInput::parse(&[OsString::from("--plan-file")]).is_err());
    }

    #[test]
    fn invalid_plans_are_rejected_without_echoing_content() {
        let secret = br#"{"segredo":"conteudo-de-um-arquivo-protegido"}"#;
        let err = serde_json::from_slice::<ExecutionPlan>(secret).unwrap_err();
        let message = format!(
            "plano inválido (formato ou valor recusado na linha {}, coluna {})",
            err.line(),
            err.column()
        );
        assert!(!message.contains("segredo"));
        assert!(!message.contains("conteudo"));
    }

    #[tokio::test]
    async fn tampered_plan_file_hash_is_rejected_before_parsing() {
        let fake = Arc::new(crate::testing::FakeRunner::new());
        let backend = crate::platform::linux::tests::laptop_backend(
            fake.clone(),
            crate::testing::FixedToolLocator::all(),
        );
        let tmp = tempfile::tempdir().unwrap();
        let store = FsBackupStore::new(tmp.path());
        let paths = SystemPaths::linux();
        let system = crate::platform::linux::tests::laptop_report(&backend)
            .await
            .system;
        let executor = Executor {
            backend: &backend,
            runner: &*fake,
            store: &store,
            paths: &paths,
            system: &system,
            audit: None,
        };
        let input = WorkerInput::PlanFile {
            path: tmp.path().join("plan.json"),
            run_id: Uuid::nil(),
            plan_sha256: Sha256Digest::of(b"original"),
        };
        let err = prepare(&input, b"adulterado", &executor, &backend, &system.host).unwrap_err();
        assert!(err.contains("alterado"), "{err}");
    }
}
