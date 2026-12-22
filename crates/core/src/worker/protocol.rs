//! Formato da conversa processo normal ↔ worker elevado.
//!
//! - Linux: plano pelo stdin; eventos e relatório pelo stdout, um [`WorkerMessage`] por linha.
//! - Windows: o UAC não repassa stdin/stdout. O plano vai num arquivo da pasta do usuário;
//!   eventos (`events.jsonl`) e relatório (`report.json`) ficam em
//!   `%ProgramData%\DriverCalango\runs\<plano>\`, onde só administradores escrevem.

use serde::{Deserialize, Serialize};

use crate::plan::ExecutionReport;
use crate::progress::ProgressEvent;

/// Primeiro argumento do processo worker (`calango __worker …`, `calango-gui __worker …`).
pub const WORKER_ARG: &str = "__worker";
pub const MAX_PLAN_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_REPORT_BYTES: u64 = 32 * 1024 * 1024;
pub const EVENTS_FILE: &str = "events.jsonl";
pub const REPORT_FILE: &str = "report.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum WorkerMessage {
    Event { event: ProgressEvent },
    Report { report: ExecutionReport },
}

/// Códigos de saída do worker. Com relatório, é sempre 0 — o resultado está nele.
pub mod exit {
    pub const USAGE: u8 = 64;
    pub const NO_INPUT: u8 = 66;
    pub const NOT_ELEVATED: u8 = 77;
    pub const SECURE_STORE: u8 = 73;
    pub const BUSY: u8 = 75;
    pub const INTERNAL: u8 = 70;
}
