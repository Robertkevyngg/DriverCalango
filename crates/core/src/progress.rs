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

impl OpContext {
    pub fn new(cancel: CancellationToken, progress: Arc<dyn ProgressSink>) -> Self {
        Self { cancel, progress }
    }

    /// Sem progresso e com um token de cancelamento próprio (testes, chamadas internas).
    pub fn detached() -> Self {
        Self::new(CancellationToken::new(), Arc::new(NullProgress))
    }

    pub fn emit(&self, event: ProgressEvent) {
        self.progress.emit(event);
    }

    /// Retorna um contexto que anexa `action_id` a eventos [`ProgressEvent::Output`]
    /// sem `action_id` (preservando o contexto da ação durante streaming ao vivo).
    pub fn with_action_id(&self, action_id: Option<u32>) -> Self {
        match action_id {
            Some(id) => Self {
                cancel: self.cancel.clone(),
                progress: Arc::new(ScopedActionProgress {
                    inner: Arc::clone(&self.progress),
                    action_id: id,
                }),
            },
            None => self.clone(),
        }
    }
}

#[derive(Debug)]
struct ScopedActionProgress {
    inner: Arc<dyn ProgressSink>,
    action_id: u32,
}

impl ProgressSink for ScopedActionProgress {
    fn emit(&self, mut event: ProgressEvent) {
        if let ProgressEvent::Output {
            action_id: slot @ None,
            ..
        } = &mut event
        {
            *slot = Some(self.action_id);
        }
        self.inner.emit(event);
    }
}

/// Destino dos eventos. **Não pode bloquear**: a GUI usa um canal sem limite + `request_repaint`;
/// o worker elevado grava JSON Lines; a CLI desenha na tela.
pub trait ProgressSink: Send + Sync + fmt::Debug {
    fn emit(&self, event: ProgressEvent);
}

/// Descarta os eventos.
#[derive(Debug, Default, Clone, Copy)]
pub struct NullProgress;

impl ProgressSink for NullProgress {
    fn emit(&self, _event: ProgressEvent) {}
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
