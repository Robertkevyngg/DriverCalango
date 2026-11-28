//! Registro de cada comando executado na trilha de auditoria.

use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;

use super::{CommandOutput, CommandRunner, CommandSpec, ExecError};
use crate::audit::{AuditEvent, AuditRecord, AuditSink};
use crate::plan::PlanId;
use crate::progress::OpContext;
use crate::validate::Sha256Digest;

/// Trechos de stdout/stderr guardados na auditoria (a saída completa fica no hash).
const EXCERPT_BYTES: usize = 16 * 1024;

/// Envolve outro runner e grava `CommandStarted` / `CommandFinished` / `CommandFailed`.
/// Falha ao gravar a auditoria vira aviso no log — nunca derruba o comando.
#[derive(Debug)]
pub struct AuditingRunner {
    inner: Arc<dyn CommandRunner>,
    sink: Arc<dyn AuditSink>,
    elevated: bool,
    plan_id: Mutex<Option<PlanId>>,
}

impl AuditingRunner {
    pub fn new(inner: Arc<dyn CommandRunner>, sink: Arc<dyn AuditSink>) -> Self {
        Self {
            inner,
            sink,
            elevated: false,
            plan_id: Mutex::new(None),
        }
    }

    #[must_use]
    pub const fn elevated(mut self) -> Self {
        self.elevated = true;
        self
    }

    /// Vincula os próximos comandos registrados a um plano em execução (usado no histórico).
    pub fn set_plan_id(&self, plan_id: Option<PlanId>) {
        *self.plan_id.lock().unwrap_or_else(PoisonError::into_inner) = plan_id;
    }

    fn emit(&self, event: AuditEvent) {
        let mut record = AuditRecord::now(event);
        record.elevated = self.elevated;
        record.plan_id = *self.plan_id.lock().unwrap_or_else(PoisonError::into_inner);
        if let Err(err) = self.sink.record(&record) {
            tracing::warn!(error = %err, "não foi possível gravar a auditoria");
        }
    }
}

#[async_trait]
impl CommandRunner for AuditingRunner {
    async fn run(&self, spec: &CommandSpec, ctx: &OpContext) -> Result<CommandOutput, ExecError> {
        let key = spec.key.0.to_owned();
        self.emit(AuditEvent::CommandStarted {
            key: key.clone(),
            tool: spec.tool,
            args: display_args(spec),
        });
        let result = self.inner.run(spec, ctx).await;
        match &result {
            Ok(out) => self.emit(AuditEvent::CommandFinished {
                key,
                exit_code: out.exit_code,
                meaning: out.meaning,
                duration_ms: u64::try_from(out.duration.as_millis()).unwrap_or(u64::MAX),
                stdout_excerpt: excerpt(&out.stdout),
                stderr_excerpt: excerpt(&out.stderr),
                stdout_sha256: Sha256Digest::of(&out.stdout),
            }),
            Err(err) => self.emit(AuditEvent::CommandFailed {
                key,
                error: err.to_string(),
            }),
        }
        result
    }
}

/// Argumentos como vão para a auditoria e para a tela: o script do `-EncodedCommand`
/// aparece pelo nome (o conteúdo é fixo no binário), não como 30 KB de base64.
pub fn display_args(spec: &CommandSpec) -> Vec<String> {
    let mut args = spec.args.clone();
    if let Some(i) = args
        .iter()
        .position(|a| a.eq_ignore_ascii_case("-EncodedCommand"))
        && let Some(value) = args.get_mut(i + 1)
    {
        *value = format!("<{}>", spec.script.unwrap_or("script"));
    }
    args
}

/// Aspas só para exibição (a execução real nunca passa por shell).
fn quote(platform: crate::model::Platform, arg: &str) -> String {
    use crate::model::Platform;
    match platform {
        Platform::Linux => {
            let plain = !arg.is_empty()
                && arg
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c));
            if plain {
                arg.to_owned()
            } else {
                format!("'{}'", arg.replace('\'', r"'\''"))
            }
        }
        Platform::Windows => {
            if arg.is_empty() || arg.contains([' ', '\t', '"']) {
                format!("\"{}\"", arg.replace('"', "\\\""))
            } else {
                arg.to_owned()
            }
        }
    }
}

/// Linha de comando legível (dry-run, GUI, relatórios), com o script PowerShell pelo nome.
pub fn command_line(platform: crate::model::Platform, spec: &CommandSpec) -> String {
    let mut line = spec.tool.executable().to_owned();
    for arg in display_args(spec) {
        line.push(' ');
        line.push_str(&quote(platform, &arg));
    }
    line
}

fn excerpt(bytes: &[u8]) -> String {
    String::from_utf8_lossy(&bytes[..bytes.len().min(EXCERPT_BYTES)]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::Tool;
    use crate::testing::{FakeResponse, FakeRunner, MemoryAuditSink};

    #[test]
    fn display_quoting_is_shell_safe_on_both_systems() {
        use crate::model::Platform;
        assert_eq!(
            quote(Platform::Linux, "linux-firmware=1.0"),
            "linux-firmware=1.0"
        );
        assert_eq!(
            quote(Platform::Linux, r"-f=${Package}\t"),
            r"'-f=${Package}\t'"
        );
        assert_eq!(quote(Platform::Linux, "it's"), r"'it'\''s'");
        assert_eq!(
            quote(Platform::Windows, r"C:\Program Files\x"),
            r#""C:\Program Files\x""#
        );
        assert_eq!(quote(Platform::Windows, "oem42.inf"), "oem42.inf");
    }

    #[tokio::test]
    async fn records_start_and_finish_with_hash() {
        let sink = Arc::new(MemoryAuditSink::default());
        let fake = Arc::new(FakeRunner::new().on("k", FakeResponse::ok("saída")));
        let runner = AuditingRunner::new(fake, sink.clone());
        let spec = CommandSpec::read_only("k", Tool::Lspci, "teste").arg("-vmm");
        runner.run(&spec, &OpContext::detached()).await.unwrap();

        let records = sink.records();
        assert_eq!(records.len(), 2);
        assert!(matches!(
            records[0].event,
            AuditEvent::CommandStarted { .. }
        ));
        match &records[1].event {
            AuditEvent::CommandFinished {
                stdout_excerpt,
                stdout_sha256,
                ..
            } => {
                assert_eq!(stdout_excerpt, "saída");
                assert_eq!(*stdout_sha256, Sha256Digest::of("saída".as_bytes()));
            }
            other => panic!("evento inesperado: {other:?}"),
        }
    }

    #[test]
    fn encoded_command_is_shown_by_script_name() {
        let spec = CommandSpec::read_only("k", Tool::WindowsPowerShell, "teste")
            .args(["-NoProfile", "-EncodedCommand", "QQBCAEMA"])
            .script("inventory.ps1");
        assert_eq!(
            display_args(&spec),
            ["-NoProfile", "-EncodedCommand", "<inventory.ps1>"]
        );
    }
}
