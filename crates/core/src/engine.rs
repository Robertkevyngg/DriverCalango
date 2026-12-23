//! Fachada usada por CLI e GUI: scan, busca de atualizações, montagem de planos com backup
//! obrigatório, preview do `--dry-run` e aplicação (worker elevado + ações sem elevação).

use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde::Serialize;
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::audit::{AuditEvent, AuditRecord, AuditSink};
use crate::backup::{BackupId, BackupManifest, RetentionPolicy};
use crate::error::{CoreError, Result};
use crate::exec::{CommandRunner, Elevator, ExecError, ExitMeaning, Privilege, Tool};
use crate::integrity::Verified;
use crate::model::{
    DriverStorePackage, InstalledKernel, OrphanReport, PackageManagerKind, Platform, RiskLevel,
    SCHEMA_VERSION, ScanReport, ScanWarning, SourceKind, UpdateCandidate, UpdateKind, UpdateTarget,
};
use crate::plan::{
    ActionResult, ActionStatus, CommonAction, ExecutionPlan, ExecutionReport, LinuxAction,
    OnFailure, Phase, PlanId, PlanOutcome, PlannedAction, PrivilegedAction, SnapRemoval, Step,
    StepKind, UserPlan, UserPlannedAction, WindowsAction,
};
use crate::platform::{
    Availability, PlanAction, PlatformBackend, ProbeOutcome, ScanOptions, Simulation, TrustModel,
};
use crate::progress::{OpContext, ProgressEvent};
use crate::validate::{
    BackupSlotName, DeviceInstanceId, KernelRelease, OemInf, PackageName, RestorePointLabel,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineConfig {
    pub plan_ttl: SignedDuration,
    /// Seguir sem ponto de restauração novo (o Windows cria no máximo 1 a cada 24 h).
    /// Desligado por padrão: sem ponto novo, o plano para e o usuário decide.
    pub allow_without_restore_point: bool,
    /// Windows: permitir atualização de firmware (UEFI/BIOS) mesmo rodando na bateria.
    /// Desligado por padrão: gravar firmware sem carregador pode corromper o equipamento.
    pub allow_firmware_on_battery: bool,
    /// Política de retenção de backups aplicada após cada `CommitBackup`.
    pub retention: RetentionPolicy,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            plan_ttl: ExecutionPlan::DEFAULT_TTL,
            allow_without_restore_point: false,
            allow_firmware_on_battery: false,
            retention: RetentionPolicy::default(),
        }
    }
}

#[derive(Debug)]
pub struct Engine {
    backend: Arc<dyn PlatformBackend>,
    audit: Option<Arc<dyn AuditSink>>,
    config: EngineConfig,
}

/// Resultado da busca em todas as fontes. Nunca falha por inteiro: o erro de uma fonte fica
/// no [`SourceReport`] dela.
#[derive(Debug, Clone, Serialize)]
pub struct UpdateSearch {
    pub candidates: Vec<UpdateCandidate>,
    pub sources: Vec<SourceReport>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceReport {
    pub kind: SourceKind,
    pub trust: TrustModel,
    pub availability: Availability,
    pub found: usize,
    pub error: Option<String>,
    pub warnings: Vec<ScanWarning>,
}

/// O que o usuário escolheu instalar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selection {
    /// Tudo, **exceto** risco alto (firmware de sistema), que exige seleção explícita.
    AllSafe,
    /// Candidatos pelo id (`pkg:linux-firmware`, `fwupd:<id>`, `wu:<guid>`, `winget:<id>`…).
    Candidates(Vec<String>),
    /// Candidatos de dispositivos/pacotes/apps específicos.
    Targets(Vec<String>),
}

#[derive(Debug, Clone, Default)]
pub struct SelectionOutcome {
    pub selected: Vec<UpdateCandidate>,
    /// Ficaram de fora de `AllSafe` por risco alto.
    pub excluded_high_risk: Vec<UpdateCandidate>,
    /// Ids/alvos pedidos que não correspondem a nenhum candidato.
    pub unknown: Vec<String>,
}

/// Plano de uma atualização: parte elevada (worker, um pedido de elevação) e parte sem
/// elevação (apps por usuário). Qualquer uma pode faltar.
#[derive(Debug, Clone, Serialize)]
pub struct UpdatePlan {
    pub elevated: Option<ExecutionPlan>,
    pub user: Option<UserPlan>,
}

/// Exatamente o que seria executado, ação por ação.
#[derive(Debug, Clone, Serialize)]
pub struct PlanPreview {
    pub plan: ExecutionPlan,
    /// Passos fixos que o worker executa antes de qualquer plano (pasta protegida).
    pub bootstrap: Vec<Step>,
    pub actions: Vec<ActionPreview>,
    /// Um único pedido de elevação cobre o plano inteiro.
    pub elevation_required: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserPreview {
    pub plan: UserPlan,
    pub actions: Vec<ActionPreview>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdatePreview {
    pub elevated: Option<PlanPreview>,
    pub user: Option<UserPreview>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ActionPreview {
    pub id: u32,
    pub phase: Phase,
    pub target: Option<u32>,
    pub summary: String,
    pub trust: Option<&'static str>,
    pub on_failure: OnFailure,
    pub steps: Vec<Step>,
    pub simulation: Option<Simulation>,
    pub simulation_error: Option<String>,
}

/// Resultado de aplicar um [`UpdatePlan`].
#[derive(Debug, Clone, Serialize)]
pub struct UpdateOutcome {
    pub elevated: Option<ExecutionReport>,
    pub user: Option<ExecutionReport>,
}

impl UpdateOutcome {
    pub fn reboot_required(&self) -> bool {
        [&self.elevated, &self.user]
            .into_iter()
            .flatten()
            .any(|r| r.reboot_required)
    }

    /// Pior resultado entre as duas partes.
    pub fn succeeded(&self) -> bool {
        [&self.elevated, &self.user]
            .into_iter()
            .flatten()
            .all(|r| r.outcome == PlanOutcome::Completed)
    }
}

impl Engine {
    pub fn new(backend: Arc<dyn PlatformBackend>, config: EngineConfig) -> Self {
        Self {
            backend,
            audit: None,
            config,
        }
    }

    #[must_use]
    pub fn with_audit(mut self, sink: Arc<dyn AuditSink>) -> Self {
        self.audit = Some(sink);
        self
    }

    pub fn backend(&self) -> &dyn PlatformBackend {
        &*self.backend
    }

    fn audit(&self, record: AuditRecord) {
        if let Some(sink) = &self.audit
            && let Err(err) = sink.record(&record)
        {
            tracing::warn!(error = %err, "não foi possível gravar a auditoria");
        }
    }

    pub async fn probe(&self, ctx: &OpContext) -> Result<ProbeOutcome> {
        self.backend.probe(ctx).await
    }

    pub async fn scan(&self, options: &ScanOptions, ctx: &OpContext) -> Result<ScanReport> {
        let started_at = Timestamp::now();
        let outcome = self.backend.scan(options, ctx).await?;
        let report = ScanReport {
            schema_version: SCHEMA_VERSION,
            id: Uuid::now_v7(),
            started_at,
            finished_at: Timestamp::now(),
            system: outcome.system,
            capabilities: outcome.capabilities,
            inventory: outcome.inventory,
            warnings: outcome.warnings,
        };
        self.audit(AuditRecord::now(AuditEvent::ScanCompleted {
            scan_id: report.id,
            devices: report.inventory.devices.len(),
            warnings: report.warnings.len(),
        }));
        Ok(report)
    }

    /// Consulta as fontes disponíveis em paralelo (`only` restringe a algumas).
    pub async fn find_updates(
        &self,
        report: &ScanReport,
        only: &[SourceKind],
        ctx: &OpContext,
    ) -> UpdateSearch {
        let report = Arc::new(report.clone());
        let mut tasks = JoinSet::new();
        let mut sources = Vec::new();
        for (index, source) in self.backend.update_sources().into_iter().enumerate() {
            if !only.is_empty() && !only.contains(&source.kind()) {
                continue;
            }
            let availability = source.availability(&report);
            sources.push(SourceReport {
                kind: source.kind(),
                trust: source.trust(),
                availability: availability.clone(),
                found: 0,
                error: None,
                warnings: Vec::new(),
            });
            if matches!(availability, Availability::Unavailable { .. }) {
                continue;
            }
            let (report, ctx, slot) = (Arc::clone(&report), ctx.clone(), sources.len() - 1);
            tasks.spawn(async move { (index, slot, source.find_updates(&report, &ctx).await) });
        }

        let mut found: Vec<(usize, Vec<UpdateCandidate>)> = Vec::new();
        let mut completed = vec![false; sources.len()];
        while let Some(joined) = tasks.join_next().await {
            let Ok((index, slot, result)) = joined else {
                tracing::error!("tarefa de consulta de atualizações terminou com pânico");
                continue;
            };
            completed[slot] = true;
            match result {
                Ok(outcome) => {
                    sources[slot].found = outcome.candidates.len();
                    sources[slot].warnings = outcome.warnings;
                    found.push((index, outcome.candidates));
                }
                Err(err) => sources[slot].error = Some(err.to_string()),
            }
        }
        for (slot, report_item) in sources.iter_mut().enumerate() {
            if !completed[slot]
                && !matches!(report_item.availability, Availability::Unavailable { .. })
                && report_item.error.is_none()
            {
                report_item.error = Some("consulta da fonte interrompida inesperadamente".into());
            }
        }
        found.sort_by_key(|(index, _)| *index);
        UpdateSearch {
            candidates: found.into_iter().flat_map(|(_, c)| c).collect(),
            sources,
        }
    }

    pub fn select(candidates: &[UpdateCandidate], selection: &Selection) -> SelectionOutcome {
        let mut outcome = SelectionOutcome::default();
        match selection {
            Selection::AllSafe => {
                for candidate in candidates {
                    if candidate.risk == RiskLevel::High {
                        outcome.excluded_high_risk.push(candidate.clone());
                    } else {
                        outcome.selected.push(candidate.clone());
                    }
                }
            }
            Selection::Candidates(ids) => {
                for id in ids {
                    match candidates.iter().find(|c| &c.id == id) {
                        Some(candidate) => outcome.selected.push(candidate.clone()),
                        None => outcome.unknown.push(id.clone()),
                    }
                }
            }
            Selection::Targets(targets) => {
                for wanted in targets {
                    let matching: Vec<_> = candidates
                        .iter()
                        .filter(|c| target_matches(&c.target, wanted))
                        .cloned()
                        .collect();
                    if matching.is_empty() {
                        outcome.unknown.push(wanted.clone());
                    }
                    outcome.selected.extend(matching);
                }
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        outcome.selected.retain(|c| seen.insert(c.id.clone()));
        outcome
    }

    /// Plano de atualização: backup obrigatório (fases Prepare/Backup) + instalações (Apply)
    /// no worker; apps sem elevação num [`UserPlan`] à parte.
    pub fn plan_update(
        &self,
        report: &ScanReport,
        selected: &[UpdateCandidate],
    ) -> Result<UpdatePlan> {
        if selected.is_empty() {
            return Err(CoreError::Policy("nenhuma atualização selecionada".into()));
        }
        // Trava de segurança de bateria: bloqueia gravação real de firmware UEFI/BIOS/LVFS
        // fora da tomada (Windows e Linux), mas não bloqueia pacotes comuns como `linux-firmware`
        // da distro (que apenas copiam arquivos em `/lib/firmware`).
        let flashes_firmware = selected.iter().any(|c| {
            c.kind == UpdateKind::Firmware
                && (matches!(
                    c.locator.kind(),
                    SourceKind::Fwupd | SourceKind::WindowsUpdate
                ) || c.risk == RiskLevel::High)
        });
        if flashes_firmware {
            self.check_firmware_power(report, "atualização de firmware (UEFI/BIOS)")?;
        }
        let id = PlanId(Uuid::now_v7());
        let slot = slot_name(Timestamp::now(), id)?;

        let mut elevated: Vec<(PrivilegedAction, Option<u32>)> = Vec::new();
        let mut elevated_targets: Vec<UpdateTarget> = Vec::new();
        let mut user: Vec<UserPlannedAction> = Vec::new();
        let sources = self.backend.update_sources();
        let mut kinds: Vec<SourceKind> = selected.iter().map(|c| c.locator.kind()).collect();
        kinds.sort();
        kinds.dedup();
        for kind in kinds {
            let indices: Vec<usize> = (0..selected.len())
                .filter(|&i| selected[i].locator.kind() == kind)
                .collect();
            let group: Vec<UpdateCandidate> =
                indices.iter().map(|&i| selected[i].clone()).collect();
            let source = sources.iter().find(|s| s.kind() == kind).ok_or_else(|| {
                CoreError::Unsupported(format!("fonte {kind:?} indisponível nesta plataforma"))
            })?;
            for planned in source.plan_install(&group)? {
                let target = match planned.candidates.as_slice() {
                    [only] => u32::try_from(indices[*only]).ok(),
                    _ => None,
                };
                match planned.action {
                    PlanAction::Elevated(action) => {
                        for &i in &planned.candidates {
                            elevated_targets.push(group[i].target.clone());
                        }
                        elevated.push((action, target));
                    }
                    PlanAction::User(action) => user.push(UserPlannedAction {
                        id: u32::try_from(user.len()).unwrap_or(u32::MAX),
                        target,
                        action,
                    }),
                }
            }
        }

        let elevated = if elevated.is_empty() {
            None
        } else {
            let installs = merge_package_upgrades(elevated);
            let backup = self.backend.plan_backup(report, &elevated_targets, &slot)?;
            let actions = self
                .retention_action()
                .into_iter()
                .chain(backup)
                .map(|a| (a, None))
                .chain(installs);
            Some(self.build_plan(report, id, actions)?)
        };
        let user = (!user.is_empty()).then(|| UserPlan {
            schema_version: SCHEMA_VERSION,
            id: PlanId(Uuid::now_v7()),
            created_at: Timestamp::now(),
            actions: user,
        });
        Ok(UpdatePlan { elevated, user })
    }

    /// Plano só de backup (para `calango backup`).
    pub fn plan_backup(
        &self,
        report: &ScanReport,
        targets: &[UpdateTarget],
    ) -> Result<ExecutionPlan> {
        let id = PlanId(Uuid::now_v7());
        let slot = slot_name(Timestamp::now(), id)?;
        let actions = self.backend.plan_backup(report, targets, &slot)?;
        self.build_plan(
            report,
            id,
            self.retention_action()
                .into_iter()
                .chain(actions)
                .map(|a| (a, None)),
        )
    }

    /// Plano exclusivo de atualização de índices/metadados locais no Linux (`apt-get update`,
    /// `dnf makecache`, `zypper refresh` e `fwupdmgr refresh`). No Arch, retorna erro porque
    /// `pacman -Sy` sem `-u` gera atualização parcial insegura.
    pub fn plan_refresh_index(&self, report: &ScanReport) -> Result<ExecutionPlan> {
        if self.backend.platform() != Platform::Linux {
            return Err(CoreError::Unsupported(
                "atualização de índice local só se aplica ao Linux (no Windows o Windows Update e winget consultam online)".into(),
            ));
        }
        let mut actions: Vec<PrivilegedAction> = Vec::new();
        if let Some(manager) = report
            .system
            .distro
            .as_ref()
            .and_then(|d| d.package_manager)
        {
            match manager {
                PackageManagerKind::Apt | PackageManagerKind::Dnf | PackageManagerKind::Zypper => {
                    actions.push(PrivilegedAction::Linux(LinuxAction::RefreshPackageIndex {
                        manager,
                    }));
                }
                PackageManagerKind::Pacman => {
                    // Arch: não fazemos `pacman -Sy` sozinho; só refresh do fwupd se disponível.
                }
            }
        }
        if report.capabilities.has(Tool::Fwupdmgr) {
            actions.push(PrivilegedAction::Linux(LinuxAction::FwupdRefresh));
        }
        if actions.is_empty() {
            return Err(CoreError::Policy(
                "nenhum índice atualizável disponível (no Arch use `pacman -Syu` ao aplicar)"
                    .into(),
            ));
        }
        let id = PlanId(Uuid::now_v7());
        self.build_plan(report, id, actions.into_iter().map(|a| (a, None)))
    }

    fn retention_action(&self) -> Option<PrivilegedAction> {
        (self.config.retention != RetentionPolicy::default()).then_some(PrivilegedAction::Common(
            CommonAction::SetRetention {
                keep_last: self.config.retention.keep_last.max(1),
                max_total_bytes: self.config.retention.max_total_bytes,
            },
        ))
    }

    /// Plano exclusivo de remoção de backup(s) antigo(s) da pasta protegida.
    pub fn plan_delete_backups(
        &self,
        report: &ScanReport,
        backups: &[BackupId],
    ) -> Result<ExecutionPlan> {
        let mut seen = std::collections::BTreeSet::new();
        let unique: Vec<BackupId> = backups
            .iter()
            .filter(|id| seen.insert((*id).clone()))
            .cloned()
            .collect();
        if unique.is_empty() {
            return Err(CoreError::Policy(
                "nenhum backup selecionado para apagar".into(),
            ));
        }
        let id = PlanId(Uuid::now_v7());
        let actions = unique.into_iter().map(|backup| {
            (
                PrivilegedAction::Common(CommonAction::DeleteBackup { backup }),
                None,
            )
        });
        self.build_plan(report, id, actions)
    }

    /// Windows: lista pacotes de terceiros (`oemNN.inf`) publicados no Driver Store.
    pub async fn list_driver_store(&self, ctx: &OpContext) -> Result<Vec<DriverStorePackage>> {
        self.backend.list_driver_store(ctx).await
    }

    /// Windows: monta um plano de limpeza segura de pacotes antigos do Driver Store.
    /// Sempre exporta cada `oemNN.inf` para um backup verificado antes de removê-lo
    /// (e `pnputil /delete-driver` nunca recebe `/force`).
    pub fn plan_cleanup(&self, report: &ScanReport, packages: &[OemInf]) -> Result<ExecutionPlan> {
        if self.backend.platform() != Platform::Windows {
            return Err(CoreError::Unsupported(
                "limpeza do Driver Store só se aplica ao Windows".into(),
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        let unique: Vec<OemInf> = packages
            .iter()
            .filter(|p| seen.insert(p.as_str().to_ascii_lowercase()))
            .cloned()
            .collect();
        if unique.is_empty() {
            return Err(CoreError::Policy(
                "nenhum pacote de driver selecionado para limpeza".into(),
            ));
        }
        let id = PlanId(Uuid::now_v7());
        let slot = slot_name(Timestamp::now(), id)?;
        let label = RestorePointLabel::from_str(&format!(
            "DriverCalango: limpeza de {} pacote(s)",
            unique.len()
        ))?;
        let mut actions: Vec<(PrivilegedAction, Option<u32>)> = Vec::new();
        if let Some(retention) = self.retention_action() {
            actions.push((retention, None));
        }
        actions.push((
            PrivilegedAction::Windows(WindowsAction::CreateRestorePoint { label }),
            None,
        ));
        for inf in &unique {
            let device = DeviceInstanceId::from_str(&format!("DRIVERSTORE\\{inf}"))?;
            actions.push((
                PrivilegedAction::Windows(WindowsAction::ExportDriver {
                    published_name: inf.clone(),
                    slot: slot.clone(),
                    device,
                }),
                None,
            ));
        }
        actions.push((
            PrivilegedAction::Common(CommonAction::CommitBackup { slot }),
            None,
        ));
        for (idx, inf) in unique.into_iter().enumerate() {
            actions.push((
                PrivilegedAction::Windows(WindowsAction::DeleteDriverPackage {
                    published_name: inf,
                }),
                u32::try_from(idx).ok(),
            ));
        }
        self.build_plan(report, id, actions.into_iter())
    }

    fn check_firmware_power(&self, report: &ScanReport, op_label: &str) -> Result<()> {
        if !self.config.allow_firmware_on_battery
            && let Some(power) = report.capabilities.power
            && !power.on_ac
        {
            let pct = power
                .battery_percent
                .map_or_else(String::new, |p| format!(" ({p}%)"));
            return Err(CoreError::Policy(format!(
                "{op_label} bloqueada na bateria{pct}; \
                 conecte o carregador ou use --allow-firmware-on-battery"
            )));
        }
        Ok(())
    }

    /// Rollback para um backup **verificado**. Antes de restaurar, faz backup do estado atual
    /// dos mesmos itens (um rollback também é uma instalação — e pode ser desfeito).
    pub fn plan_rollback(
        &self,
        report: &ScanReport,
        manifest: &Verified<BackupManifest>,
    ) -> Result<ExecutionPlan> {
        self.plan_rollback_selected(report, manifest, None, false)
    }

    /// Rollback seletivo de um backup **verificado**: se `selected_targets` for `Some(...)`,
    /// restaura somente as entradas escolhidas; quando `pin_after` for `true` no Linux, trava
    /// os pacotes restaurados no gerenciador do SO (`apt-mark hold` / `dnf versionlock` / `zypper addlock`)
    /// no mesmo plano elevado.
    pub fn plan_rollback_selected(
        &self,
        report: &ScanReport,
        manifest: &Verified<BackupManifest>,
        selected_targets: Option<&[UpdateTarget]>,
        pin_after: bool,
    ) -> Result<ExecutionPlan> {
        let filtered_holder: Option<Verified<BackupManifest>> =
            if let Some(wanted) = selected_targets {
                if wanted.is_empty() {
                    return Err(CoreError::Policy(
                        "nenhum item selecionado para rollback".into(),
                    ));
                }
                let mut filtered = manifest.get().clone();
                filtered
                    .entries
                    .retain(|entry| entry.is_restorable() && wanted.contains(&entry.target));
                if filtered.entries.is_empty() {
                    return Err(CoreError::Policy(
                        "nenhum dos itens escolhidos existe ou é restaurável neste backup".into(),
                    ));
                }
                Some(Verified::new(filtered, manifest.evidence().clone()))
            } else {
                None
            };
        let effective = filtered_holder.as_ref().unwrap_or(manifest);
        let mut restore = self.backend.plan_rollback(report, effective)?;
        if restore.is_empty() {
            return Err(CoreError::Policy(
                "nada a restaurar: os itens já estão como no backup".into(),
            ));
        }
        let downgrades_firmware = restore.iter().any(|a| {
            matches!(
                a,
                PrivilegedAction::Linux(LinuxAction::FwupdDowngrade { .. })
            )
        }) || effective.get().entries.iter().any(|entry| {
            matches!(
                entry.content,
                crate::backup::BackupContent::ExportedDriver { .. }
            ) && matches!(&entry.target, UpdateTarget::Device(id) if report
                    .inventory
                    .device(id)
                    .is_some_and(|d| d.class == crate::model::DeviceClass::Firmware))
        });
        if downgrades_firmware {
            self.check_firmware_power(report, "restauração/downgrade de firmware (UEFI/BIOS)")?;
        }
        if pin_after && self.backend.platform() == Platform::Linux {
            let mut pins_by_mgr: std::collections::BTreeMap<PackageManagerKind, Vec<PackageName>> =
                std::collections::BTreeMap::new();
            for action in &restore {
                if let PrivilegedAction::Linux(LinuxAction::RestorePackages { manager, packages }) =
                    action
                    && *manager != PackageManagerKind::Pacman
                {
                    let list = pins_by_mgr.entry(*manager).or_default();
                    for spec in packages {
                        if !list.contains(&spec.name) {
                            list.push(spec.name.clone());
                        }
                    }
                }
            }
            for (manager, packages) in pins_by_mgr {
                if !packages.is_empty() {
                    restore.push(PrivilegedAction::Linux(LinuxAction::PinPackages {
                        manager,
                        packages,
                        pin: true,
                    }));
                }
            }
        }
        let mut targets: Vec<UpdateTarget> = Vec::new();
        for entry in &effective.get().entries {
            if !targets.contains(&entry.target) {
                targets.push(entry.target.clone());
            }
        }
        let id = PlanId(Uuid::now_v7());
        let slot = slot_name(Timestamp::now(), id)?;
        let backup = self.backend.plan_backup(report, &targets, &slot)?;
        let actions = self
            .retention_action()
            .into_iter()
            .chain(backup)
            .map(|a| (a, None))
            .chain(restore.into_iter().map(|a| (a, None)));
        self.build_plan(report, id, actions)
    }

    /// Linux: trava (`pin = true`) ou destrava (`pin = false`) pacotes no gerenciador do SO.
    pub fn plan_pin_packages(
        &self,
        report: &ScanReport,
        packages: &[PackageName],
        pin: bool,
    ) -> Result<ExecutionPlan> {
        if self.backend.platform() != Platform::Linux {
            return Err(CoreError::Unsupported(
                "travamento nativo de pacotes (hold/versionlock) só se aplica ao Linux".into(),
            ));
        }
        let manager = report
            .system
            .distro
            .as_ref()
            .and_then(|d| d.package_manager)
            .ok_or_else(|| {
                CoreError::Policy("gerenciador de pacotes da distro não identificado".into())
            })?;
        if manager == PackageManagerKind::Pacman {
            return Err(CoreError::Unsupported(
                "no Arch/pacman o travamento nativo usa IgnorePkg em /etc/pacman.conf; use a trava do DriverCalango"
                    .into(),
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        let unique: Vec<PackageName> = packages
            .iter()
            .filter(|p| seen.insert((*p).clone()))
            .cloned()
            .collect();
        if unique.is_empty() {
            return Err(CoreError::Policy(
                "nenhum pacote informado para travar/destravar".into(),
            ));
        }
        let id = PlanId(Uuid::now_v7());
        let action = PrivilegedAction::Linux(LinuxAction::PinPackages {
            manager,
            packages: unique,
            pin,
        });
        self.build_plan(report, id, std::iter::once((action, None)))
    }

    /// Linux: lista pacotes travados no gerenciador do SO.
    pub async fn list_os_holds(&self, report: &ScanReport, ctx: &OpContext) -> Result<Vec<String>> {
        self.backend.list_os_holds(report, ctx).await
    }

    /// Linux: lista pacotes de kernel instalados, marcando em execução, fallback e removíveis.
    pub async fn list_old_kernels(
        &self,
        report: &ScanReport,
        ctx: &OpContext,
    ) -> Result<Vec<InstalledKernel>> {
        self.backend.list_old_kernels(report, ctx).await
    }

    /// Linux: monta um plano seguro de remoção de kernels antigos (sempre preserva o kernel em
    /// execução e o fallback mais recente, e realiza backup obrigatório antes de remover).
    pub fn plan_kernel_cleanup(
        &self,
        report: &ScanReport,
        installed: &[InstalledKernel],
        packages: &[PackageName],
    ) -> Result<ExecutionPlan> {
        if self.backend.platform() != Platform::Linux {
            return Err(CoreError::Unsupported(
                "limpeza de kernels antigos só se aplica ao Linux".into(),
            ));
        }
        let manager = report
            .system
            .distro
            .as_ref()
            .and_then(|d| d.package_manager)
            .ok_or_else(|| {
                CoreError::Policy("gerenciador de pacotes da distro não identificado".into())
            })?;
        if manager == PackageManagerKind::Pacman {
            return Err(CoreError::Unsupported(
                "limpeza automática de kernels antigos não se aplica ao Arch/pacman".into(),
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        let unique: Vec<PackageName> = packages
            .iter()
            .filter(|p| seen.insert((*p).clone()))
            .cloned()
            .collect();
        if unique.is_empty() {
            return Err(CoreError::Policy(
                "nenhum pacote de kernel antigo selecionado para limpeza".into(),
            ));
        }
        for pkg in &unique {
            let Some(found) = installed.iter().find(|k| k.package == pkg.as_str()) else {
                return Err(CoreError::Policy(format!(
                    "pacote {pkg} não foi encontrado na lista de kernels instalados"
                )));
            };
            if found.running {
                return Err(CoreError::Policy(format!(
                    "recusado: {pkg} é o kernel atualmente em execução"
                )));
            }
            if found.fallback {
                return Err(CoreError::Policy(format!(
                    "recusado: {pkg} é o kernel de reserva (fallback) obrigatório"
                )));
            }
            if !found.removable {
                return Err(CoreError::Policy(format!(
                    "recusado: {pkg} não está marcado como removível com segurança"
                )));
            }
        }
        let targets: Vec<UpdateTarget> = unique
            .iter()
            .map(|p| UpdateTarget::Package {
                name: p.to_string(),
            })
            .collect();
        let id = PlanId(Uuid::now_v7());
        let slot = slot_name(Timestamp::now(), id)?;
        let backup = self.backend.plan_backup(report, &targets, &slot)?;
        let actions = self
            .retention_action()
            .into_iter()
            .chain(backup)
            .map(|a| (a, None))
            .chain(std::iter::once((
                PrivilegedAction::Linux(LinuxAction::RemoveOldKernels {
                    manager,
                    packages: unique,
                }),
                None,
            )));
        self.build_plan(report, id, actions)
    }

    /// Linux: consulta dependências órfãs (`apt-get -s autoremove`) e revisões desabilitadas de Snaps.
    pub async fn check_orphans(
        &self,
        report: &ScanReport,
        ctx: &OpContext,
    ) -> Result<OrphanReport> {
        self.backend.check_orphans(report, ctx).await
    }

    /// Linux: monta um plano de limpeza segura de órfãos (com backup obrigatório antes).
    pub fn plan_orphan_cleanup(
        &self,
        report: &ScanReport,
        autoremove: bool,
        snaps: &[SnapRemoval],
    ) -> Result<ExecutionPlan> {
        if self.backend.platform() != Platform::Linux {
            return Err(CoreError::Unsupported(
                "limpeza de órfãos/Snaps desabilitados só se aplica ao Linux".into(),
            ));
        }
        if !autoremove && snaps.is_empty() {
            return Err(CoreError::Policy(
                "nenhuma limpeza de órfãos selecionada".into(),
            ));
        }
        let mut apply_actions: Vec<PrivilegedAction> = Vec::new();
        let mut targets: Vec<UpdateTarget> = Vec::new();
        if autoremove {
            let manager = report
                .system
                .distro
                .as_ref()
                .and_then(|d| d.package_manager)
                .ok_or_else(|| {
                    CoreError::Policy("gerenciador de pacotes da distro não identificado".into())
                })?;
            if !matches!(manager, PackageManagerKind::Apt | PackageManagerKind::Dnf) {
                return Err(CoreError::Unsupported(format!(
                    "autoremove automático não é suportado para {manager}"
                )));
            }
            apply_actions.push(PrivilegedAction::Linux(LinuxAction::AutoremovePackages {
                manager,
            }));
        }
        if !snaps.is_empty() {
            let mut deduped = Vec::new();
            for entry in snaps {
                if !deduped.contains(entry) {
                    deduped.push(entry.clone());
                    let target = UpdateTarget::App {
                        id: format!("snap:{}", entry.snap),
                    };
                    if !targets.contains(&target) {
                        targets.push(target);
                    }
                }
            }
            apply_actions.push(PrivilegedAction::Linux(LinuxAction::RemoveDisabledSnaps {
                snaps: deduped,
            }));
        }
        let id = PlanId(Uuid::now_v7());
        let slot = slot_name(Timestamp::now(), id)?;
        let backup = self.backend.plan_backup(report, &targets, &slot)?;
        let actions = self
            .retention_action()
            .into_iter()
            .chain(backup)
            .map(|a| (a, None))
            .chain(apply_actions.into_iter().map(|a| (a, None)));
        self.build_plan(report, id, actions)
    }

    /// Linux: monta um plano elevado para reinstalar pacotes da distro, Snaps e Flatpaks de
    /// sistema registrados num Kit de Formatação **verificado** (`manifest.json`) que ainda
    /// não estejam instalados nesta máquina (com backup obrigatório do estado atual antes).
    /// Retorna `Ok(None)` quando todos os itens compatíveis do kit já estão instalados.
    pub fn plan_restore_kit_linux(
        &self,
        report: &ScanReport,
        kit: &crate::backup::VerifiedKit,
    ) -> Result<Option<ExecutionPlan>> {
        use std::collections::BTreeSet;

        use crate::backup::BackupContent;
        use crate::plan::PackageSpec;
        use crate::validate::{FlatpakRef, FlatpakRemote, PackageName, SnapName};

        if self.backend.platform() != Platform::Linux {
            return Err(CoreError::Unsupported(
                "restauração de pacotes/apps de kit Linux só se aplica ao Linux".into(),
            ));
        }
        if kit.manifest.system.platform != Platform::Linux {
            return Err(CoreError::Policy(format!(
                "este kit foi exportado no {} e não pode ser restaurado automaticamente no Linux",
                kit.manifest.system.platform
            )));
        }
        let current_manager = report
            .system
            .distro
            .as_ref()
            .filter(|d| !d.immutable)
            .and_then(|d| d.package_manager);

        let installed_pkgs: BTreeSet<&str> = report
            .inventory
            .driver_packages
            .iter()
            .chain(&report.inventory.system_packages)
            .map(|p| p.name.as_str())
            .collect();
        let installed_apps: BTreeSet<&str> = report
            .inventory
            .applications
            .iter()
            .map(|a| a.id.as_str())
            .collect();

        let mut missing_pkgs: Vec<PackageSpec> = Vec::new();
        let mut seen_pkgs: BTreeSet<PackageName> = BTreeSet::new();
        let mut missing_snaps: Vec<SnapName> = Vec::new();
        let mut seen_snaps: BTreeSet<SnapName> = BTreeSet::new();
        let mut missing_flatpaks: Vec<(FlatpakRef, Option<FlatpakRemote>)> = Vec::new();
        let mut seen_flatpaks: BTreeSet<FlatpakRef> = BTreeSet::new();
        let mut targets: Vec<UpdateTarget> = Vec::new();

        for entry in &kit.manifest.entries {
            match &entry.content {
                BackupContent::PackageVersions { manager, packages } => {
                    if current_manager != Some(*manager) {
                        continue;
                    }
                    for spec in packages {
                        if !installed_pkgs.contains(spec.name.as_str())
                            && seen_pkgs.insert(spec.name.clone())
                        {
                            // Em PC recém-formatado, a versão antiga pode não existir mais no
                            // repositório: instala o pacote pelo nome pelos canais assinados.
                            missing_pkgs.push(PackageSpec {
                                name: spec.name.clone(),
                                version: None,
                            });
                            targets.push(UpdateTarget::Package {
                                name: spec.name.to_string(),
                            });
                        }
                    }
                }
                BackupContent::SnapRevision { snap, .. }
                    if report.capabilities.has(Tool::Snap)
                        && !installed_apps.contains(format!("snap:{snap}").as_str())
                        && seen_snaps.insert(snap.clone()) =>
                {
                    missing_snaps.push(snap.clone());
                    targets.push(UpdateTarget::App {
                        id: format!("snap:{snap}"),
                    });
                }
                BackupContent::FlatpakCommit {
                    flatpak_ref,
                    remote,
                    ..
                } if report.capabilities.has(Tool::Flatpak)
                    && !installed_apps
                        .contains(format!("flatpak:system:{flatpak_ref}").as_str())
                    && seen_flatpaks.insert(flatpak_ref.clone()) =>
                {
                    missing_flatpaks.push((flatpak_ref.clone(), remote.clone()));
                    targets.push(UpdateTarget::App {
                        id: format!("flatpak:system:{flatpak_ref}"),
                    });
                }
                _ => {}
            }
        }

        let mut install_actions: Vec<PrivilegedAction> = Vec::new();
        if let Some(manager) = current_manager
            && !missing_pkgs.is_empty()
        {
            install_actions.push(PrivilegedAction::Linux(LinuxAction::InstallPackages {
                manager,
                packages: missing_pkgs,
            }));
        }
        // Um SnapInstall por snap isola eventuais falhas (ex.: snap que exige --classic).
        for snap in missing_snaps {
            install_actions.push(PrivilegedAction::Linux(LinuxAction::SnapInstall {
                snaps: vec![snap],
            }));
        }
        for (flatpak_ref, remote) in missing_flatpaks {
            install_actions.push(PrivilegedAction::Linux(LinuxAction::FlatpakInstall {
                flatpak_ref,
                remote,
            }));
        }
        if install_actions.is_empty() {
            return Ok(None);
        }

        let id = PlanId(Uuid::now_v7());
        let slot = slot_name(Timestamp::now(), id)?;
        let backup = self.backend.plan_backup(report, &targets, &slot)?;
        let actions = self
            .retention_action()
            .into_iter()
            .chain(backup)
            .map(|a| (a, None))
            .chain(install_actions.into_iter().map(|a| (a, None)));
        self.build_plan(report, id, actions).map(Some)
    }

    /// Monta um plano para instalar os pacotes/aplicativos ausentes em relação a um
    /// [`crate::profile::MachineProfile`] (sempre via canais oficiais e com backup obrigatório
    /// antes de qualquer ação elevada). Retorna `Ok(None)` quando nada compatível está ausente.
    pub fn plan_profile_sync(
        &self,
        report: &ScanReport,
        profile: &crate::profile::MachineProfile,
    ) -> Result<Option<UpdatePlan>> {
        use std::collections::BTreeSet;

        use crate::plan::{PackageSpec, UserAction};
        use crate::validate::{FlatpakRef, SnapName, WingetId};

        if profile.platform != self.backend.platform() {
            return Err(CoreError::Policy(format!(
                "este perfil foi exportado no {} e não pode ser aplicado no {}",
                profile.platform,
                self.backend.platform()
            )));
        }

        let diff = crate::profile::compare_profile(profile, report);
        let mut elevated_actions: Vec<PrivilegedAction> = Vec::new();
        let mut elevated_targets: Vec<UpdateTarget> = Vec::new();
        let mut user_actions: Vec<UserPlannedAction> = Vec::new();

        match self.backend.platform() {
            Platform::Linux => {
                let current_manager = report
                    .system
                    .distro
                    .as_ref()
                    .filter(|d| !d.immutable)
                    .and_then(|d| d.package_manager);
                if let Some(manager) = current_manager
                    && profile.package_manager.is_none_or(|pm| pm == manager)
                {
                    let mut seen = BTreeSet::new();
                    let mut pkgs = Vec::new();
                    for pkg in &diff.missing_packages {
                        if let Ok(name) = PackageName::from_str(&pkg.name)
                            && seen.insert(name.clone())
                        {
                            pkgs.push(PackageSpec {
                                name,
                                version: None,
                            });
                            elevated_targets.push(UpdateTarget::Package {
                                name: pkg.name.clone(),
                            });
                        }
                    }
                    if !pkgs.is_empty() {
                        elevated_actions.push(PrivilegedAction::Linux(
                            LinuxAction::InstallPackages {
                                manager,
                                packages: pkgs,
                            },
                        ));
                    }
                }
                for app in &diff.missing_apps {
                    if let Some(snap_raw) = app.id.strip_prefix("snap:")
                        && report.capabilities.has(Tool::Snap)
                        && let Ok(snap) = SnapName::from_str(snap_raw)
                    {
                        elevated_actions.push(PrivilegedAction::Linux(LinuxAction::SnapInstall {
                            snaps: vec![snap],
                        }));
                        elevated_targets.push(UpdateTarget::App { id: app.id.clone() });
                    } else if let Some(fp_raw) = app.id.strip_prefix("flatpak:system:")
                        && report.capabilities.has(Tool::Flatpak)
                        && let Ok(flatpak_ref) = FlatpakRef::from_str(fp_raw)
                    {
                        elevated_actions.push(PrivilegedAction::Linux(
                            LinuxAction::FlatpakInstall {
                                flatpak_ref,
                                remote: None,
                            },
                        ));
                        elevated_targets.push(UpdateTarget::App { id: app.id.clone() });
                    }
                }
            }
            Platform::Windows => {
                if report.capabilities.has(Tool::Winget) {
                    let mut seen = BTreeSet::new();
                    for app in &diff.missing_apps {
                        if let Some(raw_id) = app.id.strip_prefix("winget:")
                            && let Ok(id) = WingetId::from_str(raw_id)
                            && seen.insert(id.clone())
                        {
                            user_actions.push(UserPlannedAction {
                                id: u32::try_from(user_actions.len()).unwrap_or(u32::MAX),
                                target: None,
                                action: UserAction::WingetInstall { id },
                            });
                        }
                    }
                }
            }
        }

        if elevated_actions.is_empty() && user_actions.is_empty() {
            return Ok(None);
        }

        let elevated = if elevated_actions.is_empty() {
            None
        } else {
            let id = PlanId(Uuid::now_v7());
            let slot = slot_name(Timestamp::now(), id)?;
            let backup = self.backend.plan_backup(report, &elevated_targets, &slot)?;
            let actions = self
                .retention_action()
                .into_iter()
                .chain(backup)
                .map(|a| (a, None))
                .chain(elevated_actions.into_iter().map(|a| (a, None)));
            Some(self.build_plan(report, id, actions)?)
        };
        let user = (!user_actions.is_empty()).then(|| UserPlan {
            schema_version: SCHEMA_VERSION,
            id: PlanId(Uuid::now_v7()),
            created_at: Timestamp::now(),
            actions: user_actions,
        });
        Ok(Some(UpdatePlan { elevated, user }))
    }

    /// Linux: módulos DKMS que não estão compilados/instalados para o kernel atual.
    pub fn broken_dkms_modules(report: &ScanReport) -> &[String] {
        &report.inventory.broken_dkms_modules
    }

    /// Linux: monta um plano de auto-reparo DKMS (`dkms autoinstall -k <kernel>`) com backup
    /// obrigatório prévio do estado dos pacotes de driver/kernel.
    pub fn plan_dkms_repair(&self, report: &ScanReport) -> Result<ExecutionPlan> {
        if self.backend.platform() != Platform::Linux {
            return Err(CoreError::Unsupported(
                "reparo de módulos DKMS só se aplica ao Linux".into(),
            ));
        }
        if !report.capabilities.has(Tool::Dkms) {
            return Err(CoreError::Policy(
                "ferramenta `dkms` não encontrada neste sistema".into(),
            ));
        }
        let kernel_str =
            report.system.kernel.as_deref().ok_or_else(|| {
                CoreError::Policy("versão do kernel atual não identificada".into())
            })?;
        let kernel = KernelRelease::from_str(kernel_str)?;
        let id = PlanId(Uuid::now_v7());
        let slot = slot_name(Timestamp::now(), id)?;
        let backup = self.backend.plan_backup(report, &[], &slot)?;
        let actions = self
            .retention_action()
            .into_iter()
            .chain(backup)
            .map(|a| (a, None))
            .chain(std::iter::once((
                PrivilegedAction::Linux(LinuxAction::DkmsAutoinstall { kernel }),
                None,
            )));
        self.build_plan(report, id, actions)
    }

    fn build_plan(
        &self,
        report: &ScanReport,
        id: PlanId,
        actions: impl Iterator<Item = (PrivilegedAction, Option<u32>)>,
    ) -> Result<ExecutionPlan> {
        let mut actions: Vec<(PrivilegedAction, Option<u32>)> = actions.collect();
        actions.sort_by_key(|(action, _)| action.phase()); // estável: mantém a ordem dentro da fase
        let created_at = Timestamp::now();
        let plan = ExecutionPlan {
            schema_version: SCHEMA_VERSION,
            id,
            created_at,
            expires_at: created_at
                .checked_add(self.config.plan_ttl)
                .map_err(|e| CoreError::Policy(format!("validade inválida: {e}")))?,
            platform: self.backend.platform(),
            host: report.system.host.clone(),
            actions: actions
                .into_iter()
                .enumerate()
                .map(|(index, (action, target))| PlannedAction {
                    id: u32::try_from(index).unwrap_or(u32::MAX),
                    target,
                    on_failure: self.on_failure(&action),
                    action,
                })
                .collect(),
        };
        plan.validate(
            self.backend.platform(),
            &report.system.host,
            Timestamp::now(),
        )?;
        self.audit(
            AuditRecord::now(AuditEvent::PlanCreated {
                actions: plan.actions.len(),
                dry_run: true,
            })
            .for_plan(plan.id),
        );
        Ok(plan)
    }

    fn on_failure(&self, action: &PrivilegedAction) -> OnFailure {
        match action {
            PrivilegedAction::Windows(WindowsAction::CreateRestorePoint { .. })
                if self.config.allow_without_restore_point =>
            {
                OnFailure::Continue
            }
            _ if action.phase() == Phase::Apply => OnFailure::SkipTarget,
            _ => OnFailure::AbortPlan,
        }
    }

    /// Compila cada ação (a mesma função que o worker usará) e roda as simulações nativas
    /// sem privilégio. Nada que altere o sistema é executado.
    pub async fn preview(&self, plan: &ExecutionPlan, ctx: &OpContext) -> Result<PlanPreview> {
        let mut actions = Vec::with_capacity(plan.actions.len());
        for planned in &plan.actions {
            if ctx.cancel.is_cancelled() {
                return Err(CoreError::Cancelled);
            }
            let steps = self.backend.compile(&planned.action)?;
            let (simulation, simulation_error) =
                match self.backend.simulate(&planned.action, ctx).await {
                    Ok(simulation) => (simulation, None),
                    Err(CoreError::Cancelled)
                    | Err(CoreError::Exec(crate::exec::ExecError::Cancelled)) => {
                        return Err(CoreError::Cancelled);
                    }
                    Err(err) => (None, Some(err.to_string())),
                };
            actions.push(ActionPreview {
                id: planned.id,
                phase: planned.phase(),
                target: planned.target,
                summary: planned.action.describe(),
                trust: planned.action.trust_note(),
                on_failure: planned.on_failure,
                steps,
                simulation,
                simulation_error,
            });
        }
        let elevation_required =
            actions
                .iter()
                .flat_map(|a| &a.steps)
                .any(|step| match &step.kind {
                    StepKind::Run(spec) => spec.privilege == Privilege::Elevated,
                    StepKind::Verify(_) | StepKind::Record(_) => true,
                });
        Ok(PlanPreview {
            plan: plan.clone(),
            bootstrap: self.backend.bootstrap()?,
            actions,
            elevation_required,
        })
    }

    pub fn preview_user(&self, plan: &UserPlan) -> Result<UserPreview> {
        let actions = plan
            .actions
            .iter()
            .map(|planned| {
                Ok(ActionPreview {
                    id: planned.id,
                    phase: Phase::Apply,
                    target: planned.target,
                    summary: planned.action.describe(),
                    trust: Some(planned.action.trust_note()),
                    on_failure: OnFailure::SkipTarget,
                    steps: self.backend.compile_user(&planned.action)?,
                    simulation: None,
                    simulation_error: None,
                })
            })
            .collect::<Result<_>>()?;
        Ok(UserPreview {
            plan: plan.clone(),
            actions,
        })
    }

    pub async fn preview_update(
        &self,
        plan: &UpdatePlan,
        ctx: &OpContext,
    ) -> Result<UpdatePreview> {
        let elevated = match &plan.elevated {
            Some(plan) => Some(self.preview(plan, ctx).await?),
            None => None,
        };
        let user = plan
            .user
            .as_ref()
            .map(|p| self.preview_user(p))
            .transpose()?;
        Ok(UpdatePreview { elevated, user })
    }

    /// Aplica o plano elevado: **um** pedido de elevação inicia o worker, que revalida e
    /// executa tudo.
    pub async fn apply(
        &self,
        plan: &ExecutionPlan,
        elevator: &dyn Elevator,
        ctx: &OpContext,
    ) -> Result<ExecutionReport> {
        self.audit(
            AuditRecord::now(AuditEvent::ElevationRequested {
                method: elevator.method(),
            })
            .for_plan(plan.id),
        );
        let result = elevator.run_worker(plan, ctx).await;
        match &result {
            Ok(report) => {
                self.audit(
                    AuditRecord::now(AuditEvent::ElevationResult { granted: true })
                        .for_plan(plan.id),
                );
                self.audit(
                    AuditRecord::now(AuditEvent::PlanFinished {
                        outcome: report.outcome.clone(),
                    })
                    .for_plan(plan.id),
                );
            }
            Err(CoreError::ElevationDenied) => self.audit(
                AuditRecord::now(AuditEvent::ElevationResult { granted: false }).for_plan(plan.id),
            ),
            Err(_) => {}
        }
        result
    }

    /// Aplica um plano sem elevação no próprio processo. Antes, grava as versões atuais em
    /// `<snapshot_dir>/app-snapshots/<plano>.json` (registro para desfazer à mão, se preciso).
    /// `runner` precisa ser um runner real (o do processo normal fica atrás do dry-run).
    pub async fn apply_user(
        &self,
        plan: &UserPlan,
        runner: &dyn CommandRunner,
        snapshot_dir: Option<&Path>,
        ctx: &OpContext,
    ) -> Result<ExecutionReport> {
        let started_at = Timestamp::now();
        self.audit(
            AuditRecord::now(AuditEvent::PlanCreated {
                actions: plan.actions.len(),
                dry_run: false,
            })
            .for_plan(plan.id),
        );
        let snapshot = self.backend.user_snapshot(plan, ctx).await?;
        if let Some(dir) = snapshot_dir {
            let dir = dir.join("app-snapshots");
            let record = serde_json::json!({
                "schema_version": SCHEMA_VERSION,
                "plan": plan,
                "created_at": started_at,
                "installed": snapshot,
            });
            crate::fsutil::ensure_user_dir_nolink(&dir)?;
            let payload = serde_json::to_vec_pretty(&record).map_err(|source| CoreError::Json {
                context: "snapshot de aplicativos".into(),
                source,
            })?;
            crate::fsutil::write_atomic(&dir.join(format!("{}.json", plan.id)), &payload)?;
        }

        let mut results = Vec::new();
        let (mut any_failed, mut cancelled, mut reboot_required) = (false, false, false);
        for planned in &plan.actions {
            if cancelled || ctx.cancel.is_cancelled() {
                cancelled = true;
                results.push(ActionResult {
                    action_id: planned.id,
                    status: ActionStatus::NotRun,
                    message: Some("cancelado pelo usuário".into()),
                });
                continue;
            }
            ctx.emit(ProgressEvent::ActionStarted {
                action_id: planned.id,
                description: planned.action.describe(),
            });
            let outcome = self.run_user_action(planned, runner, ctx).await;
            let (status, message) = match outcome {
                Ok(true) => {
                    reboot_required = true;
                    (ActionStatus::SucceededRebootRequired, None)
                }
                Ok(false) => (ActionStatus::Succeeded, None),
                Err(CoreError::Exec(ExecError::Cancelled)) => {
                    cancelled = true;
                    (ActionStatus::Failed, Some("cancelado".into()))
                }
                Err(err) => {
                    any_failed = true;
                    (ActionStatus::Failed, Some(err.to_string()))
                }
            };
            ctx.emit(ProgressEvent::ActionFinished {
                action_id: planned.id,
                status,
            });
            results.push(ActionResult {
                action_id: planned.id,
                status,
                message,
            });
        }
        let outcome = if cancelled {
            PlanOutcome::Cancelled
        } else if any_failed {
            PlanOutcome::PartiallyCompleted
        } else {
            PlanOutcome::Completed
        };
        self.audit(
            AuditRecord::now(AuditEvent::PlanFinished {
                outcome: outcome.clone(),
            })
            .for_plan(plan.id),
        );
        Ok(ExecutionReport {
            schema_version: SCHEMA_VERSION,
            plan_id: plan.id,
            started_at,
            finished_at: Timestamp::now(),
            outcome,
            actions: results,
            backup: None,
            reboot_required,
        })
    }

    /// `Ok(true)` = concluída com reinício pendente.
    async fn run_user_action(
        &self,
        planned: &UserPlannedAction,
        runner: &dyn CommandRunner,
        ctx: &OpContext,
    ) -> Result<bool> {
        let mut reboot = false;
        for step in self.backend.compile_user(&planned.action)? {
            let StepKind::Run(spec) = step.kind else {
                return Err(CoreError::Policy(
                    "ação sem elevação só pode executar comandos".into(),
                ));
            };
            if spec.privilege != Privilege::User {
                return Err(CoreError::Policy(format!(
                    "{} exige elevação e não pode rodar no processo do usuário",
                    spec.purpose
                )));
            }
            let output = runner.run(&spec, ctx).await?;
            match output.meaning {
                ExitMeaning::Success | ExitMeaning::NothingToDo => {}
                ExitMeaning::SuccessRebootRequired => reboot = true,
                ExitMeaning::Failure => return Err(ExecError::failed(&spec, &output).into()),
            }
        }
        Ok(reboot)
    }
}

/// Junta as atualizações de pacotes do mesmo gerenciador (drivers + sistema) numa transação.
fn merge_package_upgrades(
    installs: Vec<(PrivilegedAction, Option<u32>)>,
) -> Vec<(PrivilegedAction, Option<u32>)> {
    let mut merged: Vec<(PrivilegedAction, Option<u32>)> = Vec::new();
    for (action, target) in installs {
        if let PrivilegedAction::Linux(LinuxAction::UpgradePackages { manager, packages }) = &action
            && let Some((
                PrivilegedAction::Linux(LinuxAction::UpgradePackages {
                    packages: existing, ..
                }),
                existing_target,
            )) = merged.iter_mut().find(|(a, _)| {
                matches!(a, PrivilegedAction::Linux(LinuxAction::UpgradePackages { manager: m, .. }) if m == manager)
            })
        {
            for package in packages {
                if !existing.iter().any(|p| p.name == package.name) {
                    existing.push(package.clone());
                }
            }
            *existing_target = None;
            continue;
        }
        merged.push((action, target));
    }
    merged
}

fn target_matches(target: &UpdateTarget, wanted: &str) -> bool {
    match target {
        UpdateTarget::Device(id) => id.0.eq_ignore_ascii_case(wanted),
        UpdateTarget::Firmware { device_id } => device_id == wanted,
        UpdateTarget::Package { name } => name == wanted,
        UpdateTarget::App { id } => {
            id == wanted || id.rsplit(':').next().is_some_and(|tail| tail == wanted)
        }
    }
}

/// `AAAAMMDDTHHMMSSZ-<8 hex>`: ordenável e válido como nome de diretório.
fn slot_name(now: Timestamp, id: PlanId) -> Result<BackupSlotName> {
    let simple = id.0.simple().to_string();
    let suffix = &simple[simple.len() - 8..];
    Ok(BackupSlotName::from_str(&format!(
        "{}-{suffix}",
        now.strftime("%Y%m%dT%H%M%SZ")
    ))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::{DryRunRunner, Effect};
    use crate::model::PackageManagerKind;
    use crate::plan::{CommonAction, LinuxAction};
    use crate::platform::linux::tests::{laptop_backend, laptop_runner};
    use crate::testing::FixedToolLocator;

    async fn engine_with_dry_run() -> (Engine, Arc<DryRunRunner>, Arc<crate::testing::FakeRunner>) {
        let fake = Arc::new(laptop_runner());
        let dry = Arc::new(DryRunRunner::new(fake.clone()));
        let backend = laptop_backend(dry.clone(), FixedToolLocator::all());
        (
            Engine::new(Arc::new(backend), EngineConfig::default()),
            dry,
            fake,
        )
    }

    #[tokio::test]
    async fn dry_run_end_to_end_never_reaches_a_mutating_command() {
        let (engine, dry, fake) = engine_with_dry_run().await;
        let ctx = OpContext::detached();
        let report = engine.scan(&ScanOptions::default(), &ctx).await.unwrap();
        let search = engine.find_updates(&report, &[], &ctx).await;
        assert!(
            search.sources.iter().all(|s| s.error.is_none()),
            "{:?}",
            search.sources
        );

        let selection = Engine::select(&search.candidates, &Selection::AllSafe);
        assert_eq!(
            selection.excluded_high_risk.len(),
            1,
            "firmware UEFI fica de fora"
        );
        let plan = engine.plan_update(&report, &selection.selected).unwrap();
        let preview = engine.preview_update(&plan, &ctx).await.unwrap();
        let preview = preview.elevated.expect("parte elevada");

        assert!(preview.elevation_required);
        assert!(
            !preview.bootstrap.is_empty(),
            "o dry-run mostra a preparação da pasta"
        );
        assert!(
            dry.blocked().is_empty(),
            "o preview nem tenta comandos com efeito"
        );
        for call in fake.calls() {
            assert_eq!(call.effect, Effect::ReadOnly, "{}", call.key.0);
            assert_eq!(call.privilege, Privilege::User, "{}", call.key.0);
        }
        // A simulação do apt aparece junto da ação de pacotes.
        assert!(preview.actions.iter().any(|a| a.simulation.is_some()));
    }

    #[tokio::test]
    async fn update_plan_puts_backup_before_every_install() {
        let (engine, _, _) = engine_with_dry_run().await;
        let ctx = OpContext::detached();
        let report = engine.scan(&ScanOptions::default(), &ctx).await.unwrap();
        let search = engine.find_updates(&report, &[], &ctx).await;
        let plan = engine
            .plan_update(&report, &search.candidates)
            .unwrap()
            .elevated
            .unwrap();

        let phases: Vec<Phase> = plan.actions.iter().map(PlannedAction::phase).collect();
        let mut sorted = phases.clone();
        sorted.sort();
        assert_eq!(phases, sorted);
        let commit = plan
            .actions
            .iter()
            .position(|a| {
                matches!(
                    a.action,
                    PrivilegedAction::Common(CommonAction::CommitBackup { .. })
                )
            })
            .unwrap();
        let first_apply = plan
            .actions
            .iter()
            .position(|a| a.phase() == Phase::Apply)
            .unwrap();
        assert!(commit < first_apply);

        // Pacotes (drivers + sistema): uma transação; fwupd e ubuntu-drivers: uma ação por
        // candidato, com alvo.
        let upgrades: Vec<_> = plan
            .actions
            .iter()
            .filter(|a| {
                matches!(
                    a.action,
                    PrivilegedAction::Linux(LinuxAction::UpgradePackages {
                        manager: PackageManagerKind::Apt,
                        ..
                    })
                )
            })
            .collect();
        assert_eq!(upgrades.len(), 1);
        assert_eq!(upgrades[0].target, None);
        assert!(
            plan.actions
                .iter()
                .filter(|a| matches!(
                    a.action,
                    PrivilegedAction::Linux(LinuxAction::FwupdUpdate { .. })
                ))
                .all(|a| a.target.is_some())
        );
        plan.validate(
            crate::model::Platform::Linux,
            &report.system.host,
            Timestamp::now(),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn explicit_selection_allows_high_risk_and_reports_unknown_ids() {
        let (engine, _, _) = engine_with_dry_run().await;
        let ctx = OpContext::detached();
        let report = engine.scan(&ScanOptions::default(), &ctx).await.unwrap();
        let search = engine.find_updates(&report, &[], &ctx).await;
        let uefi = "fwupd:a45df35ac0e948ee180fe216a5f703f32dda163f".to_owned();
        let outcome = Engine::select(
            &search.candidates,
            &Selection::Candidates(vec![uefi.clone(), "pkg:nao-existe".into()]),
        );
        assert_eq!(outcome.selected.len(), 1);
        assert_eq!(outcome.selected[0].id, uefi);
        assert_eq!(outcome.unknown, ["pkg:nao-existe"]);
    }

    #[test]
    fn slot_names_are_valid_and_sortable() {
        let ts: Timestamp = "2026-11-27T15:30:12Z".parse().unwrap();
        let slot = slot_name(ts, PlanId(Uuid::nil())).unwrap();
        assert_eq!(slot.as_str(), "20261127T153012Z-00000000");
    }

    #[tokio::test]
    async fn firmware_update_is_blocked_on_battery_unless_explicitly_allowed() {
        let (engine, _, _) = engine_with_dry_run().await;
        let ctx = OpContext::detached();
        let mut report = engine.scan(&ScanOptions::default(), &ctx).await.unwrap();
        report.capabilities.power = Some(crate::model::PowerStatus {
            on_ac: false,
            battery_percent: Some(42),
        });
        let search = engine.find_updates(&report, &[], &ctx).await;
        let fw: Vec<_> = search
            .candidates
            .into_iter()
            .filter(|c| c.kind == UpdateKind::Firmware)
            .collect();
        assert!(!fw.is_empty());
        let err = engine.plan_update(&report, &fw).unwrap_err();
        assert!(err.to_string().contains("bateria"), "{err}");

        let permissive = Engine::new(
            Arc::new(laptop_backend(
                Arc::new(DryRunRunner::new(Arc::new(laptop_runner()))),
                FixedToolLocator::all(),
            )),
            EngineConfig {
                allow_firmware_on_battery: true,
                ..EngineConfig::default()
            },
        );
        assert!(permissive.plan_update(&report, &fw).is_ok());
    }

    #[test]
    fn windows_cleanup_plan_always_backs_up_before_deleting_driver_packages() {
        use crate::paths::SystemPaths;
        use crate::platform::BackendEnv;
        use crate::platform::windows::WindowsBackend;

        let backend = WindowsBackend::new(BackendEnv {
            runner: Arc::new(crate::testing::FakeRunner::new()),
            locator: Arc::new(FixedToolLocator::all()),
            system_paths: SystemPaths::windows(r"C:\ProgramData"),
            windows_update: Default::default(),
            sources: Default::default(),
        });
        let engine = Engine::new(Arc::new(backend), EngineConfig::default());
        let report = crate::platform::windows::tests::empty_report();
        let pkgs = vec![
            OemInf::from_str("oem12.inf").unwrap(),
            OemInf::from_str("OEM12.INF").unwrap(),
            OemInf::from_str("oem20.inf").unwrap(),
        ];
        let plan = engine.plan_cleanup(&report, &pkgs).unwrap();
        let commit_pos = plan
            .actions
            .iter()
            .position(|a| {
                matches!(
                    a.action,
                    PrivilegedAction::Common(CommonAction::CommitBackup { .. })
                )
            })
            .unwrap();
        let delete_positions: Vec<usize> = plan
            .actions
            .iter()
            .enumerate()
            .filter_map(|(i, a)| {
                matches!(
                    a.action,
                    PrivilegedAction::Windows(WindowsAction::DeleteDriverPackage { .. })
                )
                .then_some(i)
            })
            .collect();
        assert_eq!(delete_positions.len(), 2, "duplicados removidos");
        assert!(delete_positions.iter().all(|&pos| pos > commit_pos));
    }

    #[tokio::test]
    async fn linux_restore_kit_plans_missing_packages_snaps_and_flatpaks_with_backup() {
        use crate::backup::{
            BackupContent, BackupEntry, BackupId, BackupManifest, RestorePointStatus, VerifiedKit,
        };
        use crate::plan::PackageSpec;
        use crate::validate::{
            BackupSlotName, FlatpakCommit, FlatpakRef, PackageName, SnapName, SnapRevision,
        };

        let engine = Engine::new(
            Arc::new(laptop_backend(
                Arc::new(DryRunRunner::new(Arc::new(laptop_runner()))),
                FixedToolLocator::all(),
            )),
            EngineConfig::default(),
        );
        let ctx = OpContext::detached();
        let report = engine.scan(&ScanOptions::default(), &ctx).await.unwrap();

        let kit = VerifiedKit {
            root: std::path::PathBuf::from("/tmp/fake-kit"),
            manifest: BackupManifest {
                schema_version: SCHEMA_VERSION,
                id: BackupId(BackupSlotName::from_str("20261127T120000Z-01").unwrap()),
                plan_id: PlanId(Uuid::nil()),
                created_at: Timestamp::UNIX_EPOCH,
                system: report.system.clone(),
                restore_point: RestorePointStatus::NotApplicable,
                entries: vec![
                    BackupEntry {
                        target: UpdateTarget::Package {
                            name: "nvidia-driver-560".into(),
                        },
                        content: BackupContent::PackageVersions {
                            manager: PackageManagerKind::Apt,
                            packages: vec![PackageSpec {
                                name: PackageName::from_str("nvidia-driver-560").unwrap(),
                                version: None,
                            }],
                        },
                        files: Vec::new(),
                    },
                    BackupEntry {
                        target: UpdateTarget::App {
                            id: "snap:vlc".into(),
                        },
                        content: BackupContent::SnapRevision {
                            snap: SnapName::from_str("vlc").unwrap(),
                            revision: SnapRevision::from_str("3777").unwrap(),
                            version: Some("3.0.20".into()),
                        },
                        files: Vec::new(),
                    },
                    BackupEntry {
                        target: UpdateTarget::App {
                            id: "flatpak:system:app/org.videolan.VLC/x86_64/stable".into(),
                        },
                        content: BackupContent::FlatpakCommit {
                            flatpak_ref: FlatpakRef::from_str("app/org.videolan.VLC/x86_64/stable")
                                .unwrap(),
                            commit: FlatpakCommit::from_str(&"a".repeat(64)).unwrap(),
                            remote: Some(
                                crate::validate::FlatpakRemote::from_str("flathub").unwrap(),
                            ),
                        },
                        files: Vec::new(),
                    },
                ],
            },
            drivers_dir: None,
            verified_files: 0,
            total_bytes: 0,
            exported_drivers: 0,
        };
        let plan = engine
            .plan_restore_kit_linux(&report, &kit)
            .unwrap()
            .expect("deve planejar restauração dos itens ausentes");
        assert!(plan.actions.iter().any(|a| matches!(
            a.action,
            PrivilegedAction::Common(CommonAction::CommitBackup { .. })
        )));
        assert!(plan.actions.iter().any(|a| matches!(
            a.action,
            PrivilegedAction::Linux(LinuxAction::InstallPackages { .. })
        )));
        assert!(plan.actions.iter().any(|a| matches!(
            a.action,
            PrivilegedAction::Linux(LinuxAction::SnapInstall { .. })
        )));
        assert!(plan.actions.iter().any(|a| matches!(
            a.action,
            PrivilegedAction::Linux(LinuxAction::FlatpakInstall {
                remote: Some(_),
                ..
            })
        )));
    }

    #[tokio::test]
    async fn firmware_rollback_is_blocked_on_battery_unless_allowed() {
        use crate::backup::{
            BackupContent, BackupEntry, BackupId, BackupManifest, RestorePointStatus,
        };
        use crate::validate::{BackupSlotName, FirmwareVersion, FwupdDeviceId};

        let engine = Engine::new(
            Arc::new(laptop_backend(
                Arc::new(DryRunRunner::new(Arc::new(laptop_runner()))),
                FixedToolLocator::all(),
            )),
            EngineConfig::default(),
        );
        let ctx = OpContext::detached();
        let mut report = engine.scan(&ScanOptions::default(), &ctx).await.unwrap();
        report.capabilities.power = Some(crate::model::PowerStatus {
            on_ac: false,
            battery_percent: Some(30),
        });
        let fw = report
            .inventory
            .firmware
            .first()
            .expect("firmware no fixture");
        let manifest = BackupManifest {
            schema_version: SCHEMA_VERSION,
            id: BackupId(BackupSlotName::from_str("20261127T120000Z-01").unwrap()),
            plan_id: PlanId(Uuid::nil()),
            created_at: Timestamp::UNIX_EPOCH,
            system: report.system.clone(),
            restore_point: RestorePointStatus::NotApplicable,
            entries: vec![BackupEntry {
                target: UpdateTarget::Firmware {
                    device_id: fw.id.clone(),
                },
                content: BackupContent::FirmwareVersion {
                    device_id: FwupdDeviceId::from_str(&fw.id).unwrap(),
                    version: FirmwareVersion::from_str("RQR12.01_B0001").unwrap(),
                },
                files: Vec::new(),
            }],
        };
        let verified = Verified::new(
            manifest,
            crate::integrity::Evidence::BackupHashes { files: 0 },
        );
        let err = engine.plan_rollback(&report, &verified).unwrap_err();
        assert!(err.to_string().contains("bateria"), "{err}");
    }

    #[tokio::test]
    async fn selective_rollback_filters_entries_and_pins_when_requested() {
        use crate::backup::{
            BackupContent, BackupEntry, BackupId, BackupManifest, RestorePointStatus,
        };
        use crate::plan::PackageSpec;
        use crate::validate::{BackupSlotName, PackageVersion};

        let engine = Engine::new(
            Arc::new(laptop_backend(
                Arc::new(DryRunRunner::new(Arc::new(laptop_runner()))),
                FixedToolLocator::all(),
            )),
            EngineConfig::default(),
        );
        let ctx = OpContext::detached();
        let report = engine.scan(&ScanOptions::default(), &ctx).await.unwrap();
        let manifest = BackupManifest {
            schema_version: SCHEMA_VERSION,
            id: BackupId(BackupSlotName::from_str("20261127T120000Z-02").unwrap()),
            plan_id: PlanId(Uuid::nil()),
            created_at: Timestamp::UNIX_EPOCH,
            system: report.system.clone(),
            restore_point: RestorePointStatus::NotApplicable,
            entries: vec![
                BackupEntry {
                    target: UpdateTarget::Package {
                        name: "linux-firmware".into(),
                    },
                    content: BackupContent::PackageVersions {
                        manager: PackageManagerKind::Apt,
                        packages: vec![PackageSpec {
                            name: PackageName::from_str("linux-firmware").unwrap(),
                            version: Some(PackageVersion::from_str("20240101-1").unwrap()),
                        }],
                    },
                    files: Vec::new(),
                },
                BackupEntry {
                    target: UpdateTarget::Package {
                        name: "mesa-vulkan-drivers".into(),
                    },
                    content: BackupContent::PackageVersions {
                        manager: PackageManagerKind::Apt,
                        packages: vec![PackageSpec {
                            name: PackageName::from_str("mesa-vulkan-drivers").unwrap(),
                            version: Some(PackageVersion::from_str("23.0.0-1").unwrap()),
                        }],
                    },
                    files: Vec::new(),
                },
            ],
        };
        let verified = Verified::new(
            manifest,
            crate::integrity::Evidence::BackupHashes { files: 0 },
        );
        let chosen = vec![UpdateTarget::Package {
            name: "linux-firmware".into(),
        }];
        let plan = engine
            .plan_rollback_selected(&report, &verified, Some(&chosen), true)
            .unwrap();
        let restored: Vec<&str> = plan
            .actions
            .iter()
            .filter_map(|a| match &a.action {
                PrivilegedAction::Linux(LinuxAction::RestorePackages { packages, .. }) => {
                    Some(packages.iter().map(|p| p.name.as_str()).collect::<Vec<_>>())
                }
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(restored, ["linux-firmware"]);
        let pinned: Vec<&str> = plan
            .actions
            .iter()
            .filter_map(|a| match &a.action {
                PrivilegedAction::Linux(LinuxAction::PinPackages {
                    packages,
                    pin: true,
                    ..
                }) => Some(packages.iter().map(PackageName::as_str).collect::<Vec<_>>()),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(pinned, ["linux-firmware"]);
    }

    #[tokio::test]
    async fn kernel_cleanup_refuses_running_and_fallback_and_backs_up_removable() {
        let engine = Engine::new(
            Arc::new(laptop_backend(
                Arc::new(DryRunRunner::new(Arc::new(laptop_runner()))),
                FixedToolLocator::all(),
            )),
            EngineConfig::default(),
        );
        let ctx = OpContext::detached();
        let report = engine.scan(&ScanOptions::default(), &ctx).await.unwrap();
        let installed = vec![
            InstalledKernel {
                package: "linux-image-6.8.0-48-generic".into(),
                version: "6.8.0-48-generic".into(),
                size_bytes: 15_000_000,
                running: true,
                fallback: false,
                removable: false,
            },
            InstalledKernel {
                package: "linux-image-6.8.0-47-generic".into(),
                version: "6.8.0-47-generic".into(),
                size_bytes: 15_000_000,
                running: false,
                fallback: true,
                removable: false,
            },
            InstalledKernel {
                package: "linux-image-6.8.0-44-generic".into(),
                version: "6.8.0-44-generic".into(),
                size_bytes: 14_000_000,
                running: false,
                fallback: false,
                removable: true,
            },
        ];
        // Recusa kernel atual.
        assert!(
            engine
                .plan_kernel_cleanup(
                    &report,
                    &installed,
                    &[PackageName::from_str("linux-image-6.8.0-48-generic").unwrap()],
                )
                .is_err()
        );
        // Recusa fallback.
        assert!(
            engine
                .plan_kernel_cleanup(
                    &report,
                    &installed,
                    &[PackageName::from_str("linux-image-6.8.0-47-generic").unwrap()],
                )
                .is_err()
        );
        // Aceita removível com backup obrigatório antes.
        let plan = engine
            .plan_kernel_cleanup(
                &report,
                &installed,
                &[PackageName::from_str("linux-image-6.8.0-44-generic").unwrap()],
            )
            .unwrap();
        assert!(plan.actions.iter().any(|a| matches!(
            a.action,
            PrivilegedAction::Common(CommonAction::CommitBackup { .. })
        )));
        assert!(plan.actions.iter().any(|a| matches!(
            a.action,
            PrivilegedAction::Linux(LinuxAction::RemoveOldKernels { .. })
        )));
    }

    #[tokio::test]
    async fn profile_sync_plans_missing_packages_and_apps_with_backup() {
        let engine = Engine::new(
            Arc::new(laptop_backend(
                Arc::new(DryRunRunner::new(Arc::new(laptop_runner()))),
                FixedToolLocator::all(),
            )),
            EngineConfig::default(),
        );
        let ctx = OpContext::detached();
        let report = engine.scan(&ScanOptions::default(), &ctx).await.unwrap();
        let mut profile = crate::profile::MachineProfile::from_report(&report, Some("Base".into()));
        profile
            .driver_packages
            .push(crate::profile::ProfilePackage {
                name: "nvidia-driver-560".into(),
                version: "560.35-1".into(),
            });
        profile.applications.push(crate::profile::ProfileApp {
            id: "snap:vlc".into(),
            name: "vlc".into(),
            version: Some("3.0.20".into()),
        });
        let plan = engine
            .plan_profile_sync(&report, &profile)
            .unwrap()
            .expect("deve planejar itens ausentes do perfil");
        let elevated = plan.elevated.expect("plano elevado no Linux");
        assert!(elevated.actions.iter().any(|a| matches!(
            a.action,
            PrivilegedAction::Common(CommonAction::CommitBackup { .. })
        )));
        assert!(elevated.actions.iter().any(|a| matches!(
            a.action,
            PrivilegedAction::Linux(LinuxAction::InstallPackages { .. })
        )));
        assert!(elevated.actions.iter().any(|a| matches!(
            a.action,
            PrivilegedAction::Linux(LinuxAction::SnapInstall { .. })
        )));
    }
}
