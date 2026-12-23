//! # calango-core
//!
//! Núcleo do DriverCalango. Este crate **não** reimplementa Win32/COM nem formatos
//! binários: ele orquestra, de forma tipada, as ferramentas oficiais de cada sistema
//! (PowerShell/CIM, `pnputil`, Windows Update, `fwupdmgr`, `apt`/`dnf`/`pacman`).
//! Visão geral em `docs/ARCHITECTURE.md`.
//!
//! | Módulo         | Responsabilidade                                                     |
//! |----------------|-----------------------------------------------------------------------|
//! | [`engine`]     | Fachada usada por CLI e GUI: scan, busca, planos, preview do dry-run  |
//! | [`model`]      | Inventário, drivers, firmware e candidatos a atualização (serde)      |
//! | [`platform`]   | [`PlatformBackend`] e [`UpdateSource`]; backends Windows e Linux      |
//! | [`exec`]       | [`CommandSpec`] tipado, runners (real, dry-run, auditoria), elevação  |
//! | [`plan`]       | Plano de execução: ações privilegiadas tipadas → passos concretos     |
//! | [`validate`]   | Newtypes validados que atravessam a fronteira de privilégio           |
//! | [`integrity`]  | `Verified<T>`: prova, no sistema de tipos, de que algo foi verificado  |
//! | [`backup`]     | Manifesto versionado e [`BackupStore`] em disco                       |
//! | [`worker`]     | Worker elevado: valida e executa o plano, grava o backup              |
//! | [`inf`]        | Leitura de arquivos `.inf` (UTF-16/UTF-8) sem executar nada           |
//! | [`fsutil`]     | Arquivos sem seguir links, com limites (uso no worker elevado)        |
//! | [`audit`]      | Trilha de auditoria (JSON Lines)                                      |
//! | [`progress`]   | Eventos de progresso e cancelamento ([`OpContext`])                   |
//! | [`paths`]      | Pastas do usuário e pastas protegidas                                 |
//! | [`logging`]    | Inicialização do `tracing`                                            |
//!
//! [`PlatformBackend`]: platform::PlatformBackend
//! [`UpdateSource`]: platform::UpdateSource
//! [`CommandSpec`]: exec::CommandSpec
//! [`BackupStore`]: backup::BackupStore
//! [`OpContext`]: progress::OpContext
#![forbid(unsafe_code)]

pub mod audit;
pub mod backup;
pub mod config;
pub mod diagnostics;
pub mod diff;
pub mod driver_lookup;
pub mod engine;
pub mod error;
pub mod exec;
pub mod fsutil;
pub mod history;
pub mod inf;
pub mod integrity;
pub mod logging;
pub mod model;
pub mod notify;
pub mod paths;
pub mod plan;
pub mod platform;
pub mod preflight;
pub mod profile;
pub mod progress;
pub mod schedule;
pub mod support_bundle;
pub mod validate;
pub mod worker;

#[cfg(any(test, feature = "testing"))]
pub mod testing;

pub use error::{CoreError, Result};
