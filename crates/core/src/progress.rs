//! Progresso e cancelamento de operações longas (scan, busca no Windows Update, instalação).

use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::plan::ActionStatus;

/// Contexto passado a toda operação longa.
#[derive(Debug, Clone)]
pub struct OpContext {
    /// Cancelamento cooperativo. Passos com `cancellable = false` (gravação de firmware,
    /// `pnputil /install`) só observam o token depois de terminar.
    pub cancel: CancellationToken,
    pub progress: Arc<dyn ProgressSink>,
}

/// Destino dos eventos. **Não pode bloquear**: a GUI usa um canal sem limite + `request_repaint`;
/// o worker elevado grava JSON Lines; a CLI desenha na tela.
pub trait ProgressSink: Send + Sync + fmt::Debug {
    fn emit(&self, event: ProgressEvent);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Stream {
    Stdout,
    Stderr,
}

/// Também é o formato do arquivo de eventos do worker elevado (por isso `Deserialize`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum ProgressEvent {
    /// Ex.: "PCI", "USB", "módulos", "fwupd", "Windows Update".
    ScanPhase {
        name: String,
    },
    ActionStarted {
        action_id: u32,
        description: String,
    },
    Output {
        action_id: Option<u32>,
        stream: Stream,
        line: String,
    },
    ActionFinished {
        action_id: u32,
        status: ActionStatus,
    },
    Warning {
        message: String,
    },
}
