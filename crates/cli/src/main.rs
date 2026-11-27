//! `calango` — CLI do DriverCalango.
//!
//! Etapa 1: só o esqueleto do workspace. Os subcomandos (`scan`, `updates`, `backup`,
//! `update`, `rollback`, `backups`, `doctor` e o `__worker` elevado) estão descritos em
//! `docs/ARCHITECTURE.md` e serão implementados na Etapa 2.

use std::process::ExitCode;

fn main() -> ExitCode {
    eprintln!("calango: CLI ainda não implementada (Etapa 2) — veja docs/ARCHITECTURE.md");
    ExitCode::FAILURE
}
