//! Garantia do `--dry-run` no nível do executor.

use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;

use super::{CommandOutput, CommandRunner, CommandSpec, Effect, ExecError, Privilege};
use crate::progress::OpContext;

/// Deixa passar só comandos `ReadOnly` + `User`; qualquer outro é recusado e registrado.
/// Assim, mesmo um bug no planner não consegue alterar o sistema durante uma simulação.
#[derive(Debug)]
pub struct DryRunRunner {
    inner: Arc<dyn CommandRunner>,
    blocked: Mutex<Vec<CommandSpec>>,
}

impl DryRunRunner {
    pub fn new(inner: Arc<dyn CommandRunner>) -> Self {
        Self {
            inner,
            blocked: Mutex::new(Vec::new()),
        }
    }

    /// Comandos recusados até agora.
    pub fn blocked(&self) -> Vec<CommandSpec> {
        self.blocked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

#[async_trait]
impl CommandRunner for DryRunRunner {
    async fn run(&self, spec: &CommandSpec, ctx: &OpContext) -> Result<CommandOutput, ExecError> {
        if spec.effect == Effect::ReadOnly && spec.privilege == Privilege::User {
            return self.inner.run(spec, ctx).await;
        }
        tracing::warn!(
            key = spec.key.0,
            "dry-run recusou um comando com efeito colateral"
        );
        self.blocked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(spec.clone());
        Err(ExecError::BlockedByDryRun(spec.purpose.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::Tool;
    use crate::testing::{FakeResponse, FakeRunner};

    #[tokio::test]
    async fn blocks_mutating_and_elevated_commands() {
        let fake = Arc::new(FakeRunner::new().on("ok", FakeResponse::ok("x")));
        let dry = DryRunRunner::new(fake.clone());
        let ctx = OpContext::detached();

        let read = CommandSpec::read_only("ok", Tool::Lspci, "leitura");
        assert!(dry.run(&read, &ctx).await.is_ok());

        let install = CommandSpec::privileged("ok", Tool::AptGet, "instalação");
        assert!(matches!(
            dry.run(&install, &ctx).await,
            Err(ExecError::BlockedByDryRun(_))
        ));

        let mut sneaky = CommandSpec::read_only("ok", Tool::AptGet, "leitura elevada");
        sneaky.privilege = Privilege::Elevated;
        assert!(dry.run(&sneaky, &ctx).await.is_err());

        assert_eq!(
            fake.calls().len(),
            1,
            "só a leitura chegou ao runner interno"
        );
        assert_eq!(dry.blocked().len(), 2);
    }
}
