//! Fachada usada por CLI e GUI: scan, busca de atualizações, montagem de planos com backup
//! obrigatório e preview do `--dry-run`. A aplicação real (worker elevado) entra na Etapa 3.

use std::str::FromStr;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde::Serialize;
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::audit::{AuditEvent, AuditRecord, AuditSink};
use crate::error::{CoreError, Result};
use crate::exec::Privilege;
use crate::model::{
    RiskLevel, SCHEMA_VERSION, ScanReport, ScanWarning, SourceKind, UpdateCandidate, UpdateTarget,
};
use crate::plan::{
    ExecutionPlan, OnFailure, Phase, PlanId, PlannedAction, PrivilegedAction, Step, StepKind,
    WindowsAction,
};
use crate::platform::{
    Availability, PlatformBackend, ProbeOutcome, ScanOptions, Simulation, TrustModel,
};
use crate::progress::OpContext;
use crate::validate::BackupSlotName;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineConfig {
    pub plan_ttl: SignedDuration,
    /// Seguir sem ponto de restauração novo (o Windows cria no máximo 1 a cada 24 h).
    /// Desligado por padrão: sem ponto novo, o plano para e o usuário decide.
    pub allow_without_restore_point: bool,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            plan_ttl: ExecutionPlan::DEFAULT_TTL,
            allow_without_restore_point: false,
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
    /// Candidatos pelo id (`pkg:linux-firmware`, `fwupd:<id>`, `wu:<guid>`…).
    Candidates(Vec<String>),
    /// Candidatos de dispositivos/pacotes específicos.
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

/// Exatamente o que seria executado, ação por ação.
#[derive(Debug, Clone, Serialize)]
pub struct PlanPreview {
    pub plan: ExecutionPlan,
    pub actions: Vec<ActionPreview>,
    /// Um único pedido de elevação cobre o plano inteiro.
    pub elevation_required: bool,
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
        outcome.selected.dedup_by(|a, b| a.id == b.id);
        outcome
    }

    /// Plano de atualização: backup obrigatório (fases Prepare/Backup) + instalações (Apply).
    pub fn plan_update(
        &self,
        report: &ScanReport,
        selected: &[UpdateCandidate],
    ) -> Result<ExecutionPlan> {
        if selected.is_empty() {
            return Err(CoreError::Policy("nenhuma atualização selecionada".into()));
        }
        let id = PlanId(Uuid::now_v7());
        let slot = slot_name(Timestamp::now(), id)?;

        let mut installs = Vec::new();
        let sources = self.backend.update_sources();
        let mut kinds: Vec<SourceKind> = selected.iter().map(|c| c.locator.kind()).collect();
        kinds.dedup();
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
                installs.push((planned.action, target));
            }
        }

        let targets: Vec<UpdateTarget> = selected.iter().map(|c| c.target.clone()).collect();
        let backup = self.backend.plan_backup(report, &targets, &slot)?;
        let actions = backup.into_iter().map(|a| (a, None)).chain(installs);
        self.build_plan(report, id, actions)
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
        self.build_plan(report, id, actions.into_iter().map(|a| (a, None)))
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
            actions,
            elevation_required,
        })
    }
}

fn target_matches(target: &UpdateTarget, wanted: &str) -> bool {
    match target {
        UpdateTarget::Device(id) => id.0.eq_ignore_ascii_case(wanted),
        UpdateTarget::Firmware { device_id } => device_id == wanted,
        UpdateTarget::Package { name } => name == wanted,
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
        let preview = engine.preview(&plan, &ctx).await.unwrap();

        assert!(preview.elevation_required);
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
        let plan = engine.plan_update(&report, &search.candidates).unwrap();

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

        // Pacotes: uma transação; fwupd e ubuntu-drivers: uma ação por candidato, com alvo.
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
}
