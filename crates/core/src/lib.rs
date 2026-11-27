//! # calango-core
//!
//! Núcleo do DriverCalango. Este crate **não** reimplementa Win32/COM nem formatos
//! binários: ele orquestra, de forma tipada, as ferramentas oficiais de cada sistema
//! (PowerShell/CIM, `pnputil`, Windows Update, `fwupdmgr`, `apt`/`dnf`/`pacman`).
//!
//! Etapa 1: só contratos (tipos e traits). Implementações chegam nas Etapas 2 e 3.
//! Visão geral em `docs/ARCHITECTURE.md`.
//!
//! | Módulo         | Responsabilidade                                                    |
//! |----------------|----------------------------------------------------------------------|
//! | [`model`]      | Inventário, drivers, firmware e candidatos a atualização (serde)     |
//! | [`platform`]   | [`PlatformBackend`] e [`UpdateSource`] — o que muda entre SOs        |
//! | [`exec`]       | [`CommandSpec`] tipado, [`CommandRunner`] e [`Elevator`]             |
//! | [`plan`]       | Plano de execução: ações privilegiadas tipadas → passos concretos    |
//! | [`validate`]   | Newtypes validados que atravessam a fronteira de privilégio          |
//! | [`integrity`]  | `Verified<T>`: prova, no sistema de tipos, de que algo foi verificado |
//! | [`backup`]     | Manifesto versionado e [`BackupStore`]                               |
//! | [`audit`]      | Trilha de auditoria (JSON Lines)                                     |
//! | [`progress`]   | Eventos de progresso e cancelamento ([`OpContext`])                  |
//!
//! [`PlatformBackend`]: platform::PlatformBackend
//! [`UpdateSource`]: platform::UpdateSource
//! [`CommandSpec`]: exec::CommandSpec
//! [`CommandRunner`]: exec::CommandRunner
//! [`Elevator`]: exec::Elevator
//! [`BackupStore`]: backup::BackupStore
//! [`OpContext`]: progress::OpContext
#![forbid(unsafe_code)]

pub mod audit;
pub mod backup;
pub mod error;
pub mod exec;
pub mod integrity;
pub mod model;
pub mod plan;
pub mod platform;
pub mod progress;
pub mod validate;

pub use error::{CoreError, Result};
