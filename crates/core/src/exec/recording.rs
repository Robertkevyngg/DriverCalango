//! [`RecordingRunner`]: grava a saída de cada comando numa pasta (`calango doctor
//! --collect-fixtures`), para quem reporta um problema anexar saídas reais da própria máquina
//! — elas viram fixtures de teste. Identificadores (`MachineGuid`, números de série) são
//! removidos de saídas JSON antes de gravar.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;

use super::{CommandOutput, CommandRunner, CommandSpec, ExecError, display_args};
use crate::progress::OpContext;

/// Chaves JSON cujo valor nunca é gravado (comparação sem diferenciar maiúsculas).
const REDACTED_KEYS: [&str; 5] = ["machineguid", "serial", "serialnumber", "uuid", "hostname"];

fn redact(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, inner) in map.iter_mut() {
                if REDACTED_KEYS.contains(&key.to_ascii_lowercase().as_str()) {
                    *inner = serde_json::Value::String("<removido>".into());
                } else {
                    redact(inner);
                }
            }
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(redact),
        _ => {}
    }
}

/// Saída JSON com identificadores removidos; texto comum fica como está.
pub fn redacted_stdout(stdout: &str) -> String {
    match serde_json::from_str::<serde_json::Value>(stdout.trim()) {
        Ok(mut value) => {
            redact(&mut value);
            serde_json::to_string_pretty(&value).unwrap_or_default()
        }
        Err(_) => stdout.to_owned(),
    }
}

pub struct RecordingRunner {
    inner: Arc<dyn CommandRunner>,
    dir: PathBuf,
    counter: AtomicUsize,
}

impl fmt::Debug for RecordingRunner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordingRunner")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

impl RecordingRunner {
    pub fn new(inner: Arc<dyn CommandRunner>, dir: impl Into<PathBuf>) -> Self {
        Self {
            inner,
            dir: dir.into(),
            counter: AtomicUsize::new(0),
        }
    }

    fn save(&self, spec: &CommandSpec, result: &Result<CommandOutput, ExecError>) {
        let index = self.counter.fetch_add(1, Ordering::SeqCst) + 1;
        let stem = format!("{index:03}-{}", spec.key.0);
        let file = |suffix: &str| self.dir.join(format!("{stem}.{suffix}"));
        let meta = serde_json::json!({
            "key": spec.key.0,
            "tool": spec.tool,
            "args": display_args(spec),
            "exit_code": result.as_ref().ok().and_then(|o| o.exit_code),
            "meaning": result.as_ref().ok().map(|o| o.meaning),
            "error": result.as_ref().err().map(ToString::to_string),
        });
        let mut files = vec![(
            file("json"),
            serde_json::to_string_pretty(&meta).unwrap_or_default(),
        )];
        if let Ok(output) = result {
            files.push((file("stdout.txt"), redacted_stdout(&output.stdout_text())));
            if !output.stderr.is_empty() {
                files.push((file("stderr.txt"), output.stderr_text().into_owned()));
            }
        }
        for (path, content) in files {
            if let Err(err) = std::fs::write(&path, content) {
                tracing::warn!(path = %path.display(), error = %err, "não foi possível gravar a saída");
            }
        }
    }
}

#[async_trait]
impl CommandRunner for RecordingRunner {
    async fn run(&self, spec: &CommandSpec, ctx: &OpContext) -> Result<CommandOutput, ExecError> {
        let result = self.inner.run(spec, ctx).await;
        self.save(spec, &result);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::Tool;
    use crate::testing::{FakeResponse, FakeRunner};

    #[test]
    fn identifiers_are_removed_from_json_outputs() {
        let out = redacted_stdout(
            r#"{"data":{"machineGuid":"6f0c-segredo","system":{"caption":"Windows"},"Devices":[{"Serial":"S3X9NX0M"}]}}"#,
        );
        assert!(!out.contains("segredo"));
        assert!(!out.contains("S3X9NX0M"));
        assert!(out.contains("Windows"));
        assert_eq!(redacted_stdout("texto comum\n"), "texto comum\n");
    }

    #[tokio::test]
    async fn every_command_output_is_saved() {
        let tmp = tempfile::tempdir().unwrap();
        let inner = Arc::new(FakeRunner::new().on("linux.lspci", FakeResponse::ok("00:02.0 VGA")));
        let runner = RecordingRunner::new(inner, tmp.path());
        let spec = CommandSpec::read_only("linux.lspci", Tool::Lspci, "teste");
        runner.run(&spec, &OpContext::detached()).await.unwrap();
        let missing = CommandSpec::read_only("ausente", Tool::Dkms, "teste");
        assert!(runner.run(&missing, &OpContext::detached()).await.is_err());
        let mut names: Vec<String> = std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "001-linux.lspci.json",
                "001-linux.lspci.stdout.txt",
                "002-ausente.json"
            ]
        );
    }
}
