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
    DriverStorePackage, PackageManagerKind, Platform, RiskLevel, SCHEMA_VERSION, ScanReport,
    ScanWarning, SourceKind, UpdateCandidate, UpdateKind, UpdateTarget,
};
use crate::plan::{
    ActionResult, ActionStatus, CommonAction, ExecutionPlan, ExecutionReport, LinuxAction,
    OnFailure, Phase, PlanId, PlanOutcome, PlannedAction, PrivilegedAction, Step, StepKind,
    UserPlan, UserPlannedAction, WindowsAction,
};
use crate::platform::{
    Availability, PlanAction, PlatformBackend, ProbeOutcome, ScanOptions, Simulation, TrustModel,
};
use crate::progress::{OpContext, ProgressEvent};
use crate::validate::{BackupSlotName, DeviceInstanceId, KernelRelease, OemInf, RestorePointLabel};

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
        while let Some(joined) = tasks.join_next().await {
            let Ok((index, slot, result)) = joined else {
                continue;
            };
            match result {
                Ok(outcome) => {
                    sources[slot].found = outcome.candidates.len();
                    sources[slot].warnings = outcome.warnings;
                    found.push((index, outcome.candidates));
                }
                Err(err) => sources[slot].error = Some(err.to_string()),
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
        if !self.config.allow_firmware_on_battery
            && flashes_firmware
            && let Some(power) = report.capabilities.power
            && !power.on_ac
        {
            let pct = power
                .battery_percent
                .map_or_else(String::new, |p| format!(" ({p}%)"));
            return Err(CoreError::Policy(format!(
                "atualização de firmware (UEFI/BIOS) bloqueada na bateria{pct}; \
                 conecte o carregador ou use --allow-firmware-on-battery"
            )));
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

    /// Rollback para um backup **verificado**. Antes de restaurar, faz backup do estado atual
    /// dos mesmos itens (um rollback também é uma instalação — e pode ser desfeito).
    pub fn plan_rollback(
        &self,
        report: &ScanReport,
        manifest: &Verified<BackupManifest>,
    ) -> Result<ExecutionPlan> {
        let restore = self.backend.plan_rollback(report, manifest)?;
        if restore.is_empty() {
            return Err(CoreError::Policy(
                "nada a restaurar: os itens já estão como no backup".into(),
            ));
        }
        let mut targets: Vec<UpdateTarget> = Vec::new();
        for entry in &manifest.get().entries {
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
            let steps = self.backend.compile(&planned.action)?;
            let (simulation, simulation_error) =
                match self.backend.simulate(&planned.action, ctx).await {
                    Ok(simulation) => (simulation, None),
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
        let snapshot = self.backend.user_snapshot(plan, ctx).await?;
        if let Some(dir) = snapshot_dir {
            let dir = dir.join("app-snapshots");
            let record = serde_json::json!({
                "schema_version": SCHEMA_VERSION,
                "plan": plan,
                "created_at": started_at,
                "installed": snapshot,
            });
            let written = std::fs::create_dir_all(&dir).and_then(|()| {
                std::fs::write(
                    dir.join(format!("{}.json", plan.id)),
                    serde_json::to_vec_pretty(&record).unwrap_or_default(),
                )
            });
            if let Err(err) = written {
                return Err(CoreError::Io {
                    path: dir,
                    source: err,
                });
            }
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
}
