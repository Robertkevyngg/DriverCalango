//! Dublês para testes: runner com respostas de fixtures, auditoria e progresso em memória.
//! Disponível nos testes do próprio crate e, para outros crates, com a feature `testing`.

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;

use crate::audit::{AuditRecord, AuditSink};
use crate::error::Result;
use crate::exec::{CommandOutput, CommandRunner, CommandSpec, ExecError, Tool, ToolLocator};
use crate::progress::{OpContext, ProgressEvent, ProgressSink};

/// Resposta programada para um comando.
#[derive(Debug, Clone)]
pub enum FakeResponse {
    Output {
        code: i32,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    },
    /// Simula a ferramenta ausente (`NotFound`).
    Missing,
    Timeout,
}

impl FakeResponse {
    pub fn ok(stdout: impl Into<Vec<u8>>) -> Self {
        Self::exit(0, stdout)
    }

    pub fn exit(code: i32, stdout: impl Into<Vec<u8>>) -> Self {
        Self::Output {
            code,
            stdout: stdout.into(),
            stderr: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_stderr(self, text: &str) -> Self {
        match self {
            Self::Output { code, stdout, .. } => Self::Output {
                code,
                stdout,
                stderr: text.as_bytes().to_vec(),
            },
            other => other,
        }
    }
}

/// Runner que responde por [`CommandKey`](crate::exec::CommandKey) (e, opcionalmente, pelos
/// argumentos exatos) e grava todas as chamadas. Comando sem resposta = ferramenta ausente.
#[derive(Debug, Default)]
pub struct FakeRunner {
    by_key: HashMap<&'static str, FakeResponse>,
    by_args: HashMap<(&'static str, Vec<String>), FakeResponse>,
    calls: Mutex<Vec<CommandSpec>>,
}

impl FakeRunner {
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn on(mut self, key: &'static str, response: FakeResponse) -> Self {
        self.by_key.insert(key, response);
        self
    }

    /// Resposta só quando os argumentos são exatamente estes (tem prioridade sobre `on`).
    #[must_use]
    pub fn on_args(mut self, key: &'static str, args: &[&str], response: FakeResponse) -> Self {
        let args = args.iter().map(|a| (*a).to_owned()).collect();
        self.by_args.insert((key, args), response);
        self
    }

    pub fn calls(&self) -> Vec<CommandSpec> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

#[async_trait]
impl CommandRunner for FakeRunner {
    async fn run(
        &self,
        spec: &CommandSpec,
        _ctx: &OpContext,
    ) -> std::result::Result<CommandOutput, ExecError> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(spec.clone());
        let response = self
            .by_args
            .get(&(spec.key.0, spec.args.clone()))
            .or_else(|| self.by_key.get(spec.key.0));
        match response {
            Some(FakeResponse::Output {
                code,
                stdout,
                stderr,
            }) => Ok(CommandOutput {
                exit_code: Some(*code),
                meaning: spec.meaning_of(Some(*code)),
                stdout: stdout.clone(),
                stderr: stderr.clone(),
                duration: Duration::from_millis(1),
            }),
            Some(FakeResponse::Timeout) => Err(ExecError::Timeout {
                tool: spec.tool,
                timeout: spec.timeout,
            }),
            Some(FakeResponse::Missing) | None => Err(ExecError::Spawn {
                tool: spec.tool,
                source: io::Error::new(io::ErrorKind::NotFound, "sem resposta no FakeRunner"),
            }),
        }
    }
}

/// Localizador com um conjunto fixo de ferramentas "instaladas".
#[derive(Debug, Clone)]
pub struct FixedToolLocator {
    present: BTreeSet<Tool>,
}

impl FixedToolLocator {
    pub fn all() -> Self {
        Self {
            present: Tool::ALL.into_iter().collect(),
        }
    }

    pub fn only(tools: &[Tool]) -> Self {
        Self {
            present: tools.iter().copied().collect(),
        }
    }
}

impl ToolLocator for FixedToolLocator {
    fn locate(&self, tool: Tool) -> Option<PathBuf> {
        self.present
            .contains(&tool)
            .then(|| PathBuf::from(format!("/fake/bin/{}", tool.executable())))
    }
}

#[derive(Debug, Default)]
pub struct MemoryAuditSink {
    records: Mutex<Vec<AuditRecord>>,
}

impl MemoryAuditSink {
    pub fn records(&self) -> Vec<AuditRecord> {
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl AuditSink for MemoryAuditSink {
    fn record(&self, record: &AuditRecord) -> Result<()> {
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(record.clone());
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct RecordingProgress {
    events: Mutex<Vec<ProgressEvent>>,
}

impl RecordingProgress {
    pub fn events(&self) -> Vec<ProgressEvent> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl ProgressSink for RecordingProgress {
    fn emit(&self, event: ProgressEvent) {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(event);
    }
}
