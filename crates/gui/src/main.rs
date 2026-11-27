//! `calango-gui` — interface gráfica do DriverCalango (egui/eframe).
//!
//! Etapa 1: só o esqueleto do workspace. A GUI (Etapa 4) roda sempre sem privilégios,
//! com o `core` num runtime tokio em background e comunicação por canais — a UI nunca
//! espera por varreduras ou downloads. Veja `docs/ARCHITECTURE.md`.

use std::process::ExitCode;

fn main() -> ExitCode {
    eprintln!("calango-gui: GUI ainda não implementada (Etapa 4) — veja docs/ARCHITECTURE.md");
    ExitCode::FAILURE
}
