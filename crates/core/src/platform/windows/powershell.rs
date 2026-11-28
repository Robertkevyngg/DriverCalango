//! Execução dos scripts PowerShell embutidos.
//!
//! `powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand <b64>`:
//! - sempre o Windows PowerShell 5.1, por caminho absoluto (via `ToolLocator`);
//! - script constante, embutido no binário; dados só em `DRIVERCALANGO_PARAMS` (JSON);
//! - sem arquivo `.ps1` em disco: a política de execução não se aplica a `-EncodedCommand`;
//! - saída: um envelope JSON `{schema, ok, data, errors}` em UTF-8.

use std::borrow::Cow;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::error::{CoreError, Result};
use crate::exec::{CommandOutput, CommandSpec, ExecError, Tool};
use crate::model::ScanWarning;
use crate::platform::warning;

/// Script embutido (prelúdio + seções + epílogo, concatenados em tempo de compilação).
#[derive(Debug, Clone, Copy)]
pub(super) struct PsScript {
    pub name: &'static str,
    pub source: &'static str,
}

macro_rules! script {
    ($name:literal, $($section:literal),+) => {
        PsScript {
            name: $name,
            source: concat!(
                include_str!("scripts/prelude.ps1"),
                $(include_str!(concat!("scripts/", $section)),)+
                include_str!("scripts/epilogue.ps1")
            ),
        }
    };
}

pub(super) const SYSTEM: PsScript = script!("system.ps1", "system.ps1");
pub(super) const INVENTORY: PsScript = script!("inventory.ps1", "system.ps1", "inventory.ps1");
pub(super) const WU_SEARCH: PsScript = script!("wu_search.ps1", "wu_search.ps1");
pub(super) const WU_INSTALL: PsScript = script!("wu_install.ps1", "wu_install.ps1");
pub(super) const RESTORE_POINT: PsScript = script!("restore_point.ps1", "restore_point.ps1");
pub(super) const VERIFY_SIGNATURE: PsScript =
    script!("verify_signature.ps1", "verify_signature.ps1");
pub(super) const ELEVATE: PsScript = script!("elevate.ps1", "elevate.ps1");
pub(super) const DRIVER_STORE: PsScript = script!("driver_store.ps1", "driver_store.ps1");

#[cfg(test)]
pub(super) const ALL: [PsScript; 8] = [
    SYSTEM,
    INVENTORY,
    WU_SEARCH,
    WU_INSTALL,
    RESTORE_POINT,
    VERIFY_SIGNATURE,
    ELEVATE,
    DRIVER_STORE,
];

/// Limite da linha de comando do Windows (32.767), com folga para os demais argumentos.
#[cfg(test)]
pub(super) const MAX_ENCODED_LEN: usize = 30_000;

/// Base64 do texto em UTF-16LE, como o `-EncodedCommand` exige.
pub(super) fn encode_command(source: &str) -> String {
    let bytes: Vec<u8> = source.encode_utf16().flat_map(u16::to_le_bytes).collect();
    STANDARD.encode(bytes)
}

/// Completa um `CommandSpec` (leitura ou privilegiado) com a chamada do script.
pub(super) fn command(
    base: CommandSpec,
    script: &PsScript,
    params: &serde_json::Value,
) -> CommandSpec {
    base.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-EncodedCommand",
    ])
    .arg(encode_command(script.source))
    .env("DRIVERCALANGO_PARAMS", params.to_string())
    .script(script.name)
}

pub(super) fn read_only(
    key: &'static str,
    script: &PsScript,
    purpose: impl Into<Cow<'static, str>>,
    params: &serde_json::Value,
) -> CommandSpec {
    command(
        CommandSpec::read_only(key, Tool::WindowsPowerShell, purpose),
        script,
        params,
    )
}

#[derive(Debug, Deserialize)]
pub(super) struct Envelope<T> {
    pub schema: u32,
    #[serde(default)]
    pub ok: bool,
    pub data: Option<T>,
    #[serde(default)]
    pub errors: Vec<EnvelopeError>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct EnvelopeError {
    pub origin: String,
    pub message: String,
}

impl<T> Envelope<T> {
    /// Erros de seção viram avisos (o resto do envelope continua valendo).
    pub fn warnings(&self) -> Vec<ScanWarning> {
        self.errors
            .iter()
            .map(|e| warning(format!("PowerShell: {}", e.origin), e.message.clone()))
            .collect()
    }
}

pub(super) fn parse_envelope<T: DeserializeOwned>(
    spec: &CommandSpec,
    output: &CommandOutput,
) -> Result<Envelope<T>> {
    if !output.succeeded() {
        return Err(ExecError::failed(spec, output).into());
    }
    let text = output.stdout_text();
    let text = text.trim();
    if text.is_empty() {
        return Err(CoreError::Parse {
            origin: spec.script.unwrap_or("powershell"),
            message: format!("saída vazia; stderr: {}", output.stderr_summary()),
        });
    }
    let envelope: Envelope<T> = serde_json::from_str(text).map_err(|source| CoreError::Json {
        context: format!("envelope de {}", spec.script.unwrap_or("powershell")),
        source,
    })?;
    if envelope.schema != 1 {
        return Err(CoreError::Parse {
            origin: spec.script.unwrap_or("powershell"),
            message: format!("versão de envelope desconhecida: {}", envelope.schema),
        });
    }
    Ok(envelope)
}

/// Desserializa uma lista que o PowerShell pode ter "desembrulhado" (1 item) ou anulado.
pub(super) fn list<'de, D, T>(deserializer: D) -> std::result::Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany<T> {
        Many(Vec<T>),
        One(T),
    }
    Ok(match Option::<OneOrMany<T>>::deserialize(deserializer)? {
        None => Vec::new(),
        Some(OneOrMany::Many(items)) => items,
        Some(OneOrMany::One(item)) => vec![item],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_embedded_script_fits_the_command_line() {
        for script in ALL {
            let encoded = encode_command(script.source);
            assert!(
                encoded.len() < MAX_ENCODED_LEN,
                "{} codificado tem {} caracteres",
                script.name,
                encoded.len()
            );
            assert!(script.source.contains("$ErrorActionPreference = 'Stop'"));
            assert!(script.source.trim_end().ends_with("-Compress))"));
        }
    }

    #[test]
    fn encoding_is_base64_of_utf16le() {
        // "A" = 0x41 0x00 → "QQA="
        assert_eq!(encode_command("A"), "QQA=");
        assert_eq!(encode_command("ção").len() % 4, 0);
    }

    #[test]
    fn params_go_through_the_environment_never_the_script() {
        let spec = read_only(
            "t",
            &WU_SEARCH,
            "teste",
            &serde_json::json!({"direct": "'; Remove-Item C:\\ -Recurse #"}),
        );
        assert!(!spec.args.iter().any(|a| a.contains("Remove-Item")));
        assert!(spec.env["DRIVERCALANGO_PARAMS"].contains("Remove-Item"));
    }
}
