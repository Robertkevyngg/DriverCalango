//! Definição da linha de comando.

use clap::{ArgAction, ArgGroup, Args, Parser, Subcommand, ValueEnum};

use calango_core::model::SourceKind;

#[derive(Debug, Parser)]
#[command(
    name = "calango",
    version,
    about = "DriverCalango: detecção, backup e atualização de drivers e firmware",
    long_about = "DriverCalango: detecção, backup e atualização de drivers e firmware por canais \
                  oficiais (Windows Update, LVFS/fwupd, repositórios da distro).\n\n\
                  O scan roda sem privilégios. Nesta versão (Etapa 2) as alterações só podem ser \
                  simuladas com --dry-run, que mostra exatamente os comandos que seriam executados."
)]
pub struct Cli {
    /// Saída em JSON no stdout (para scripts).
    #[arg(long, global = true)]
    pub json: bool,

    /// Mais detalhes no stderr (-v, -vv).
    #[arg(short, long, action = ArgAction::Count, global = true)]
    pub verbose: u8,

    /// Sem mensagens de progresso.
    #[arg(short, long, global = true)]
    pub quiet: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Inventário de dispositivos, drivers, módulos e firmware (sem privilégios).
    Scan(ScanArgs),
    /// Lista as atualizações disponíveis nas fontes oficiais.
    Updates(UpdatesArgs),
    /// Planeja backup + atualização e mostra exatamente o que seria feito (--dry-run).
    Update(UpdateArgs),
    /// Planeja só o backup e mostra exatamente o que seria feito (--dry-run).
    Backup(BackupArgs),
    /// Ferramentas disponíveis, privilégios e pastas usadas.
    Doctor,
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Não ler dispositivos USB.
    #[arg(long)]
    pub no_usb: bool,
    /// Não consultar o fwupd.
    #[arg(long)]
    pub no_firmware: bool,
    /// Não ler módulos do kernel.
    #[arg(long)]
    pub no_modules: bool,
    /// Windows: incluir dispositivos de software (volumes, pontos de áudio…).
    #[arg(long)]
    pub all_devices: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SourceArg {
    WindowsUpdate,
    Fwupd,
    Packages,
    UbuntuDrivers,
}

impl From<SourceArg> for SourceKind {
    fn from(value: SourceArg) -> Self {
        match value {
            SourceArg::WindowsUpdate => Self::WindowsUpdate,
            SourceArg::Fwupd => Self::Fwupd,
            SourceArg::Packages => Self::DistroPackages,
            SourceArg::UbuntuDrivers => Self::UbuntuDrivers,
        }
    }
}

#[derive(Debug, Args)]
pub struct SourceArgs {
    /// Consultar só estas fontes (pode repetir).
    #[arg(long = "source", value_enum, value_name = "FONTE")]
    pub sources: Vec<SourceArg>,

    /// Windows: consultar o Windows Update da Microsoft mesmo com WSUS/política corporativa.
    #[arg(long)]
    pub windows_update_direct: bool,
}

#[derive(Debug, Args)]
pub struct UpdatesArgs {
    #[command(flatten)]
    pub sources: SourceArgs,
}

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("selection").required(true).multiple(true).args(["all", "candidate", "target"])))]
pub struct UpdateArgs {
    /// Todas as atualizações, exceto as de risco alto (firmware de sistema).
    #[arg(long)]
    pub all: bool,

    /// Id de `calango updates` (pode repetir), ex.: `pkg:linux-firmware`.
    #[arg(long = "candidate", value_name = "ID")]
    pub candidate: Vec<String>,

    /// Dispositivo (id do scan), id de firmware ou nome de pacote (pode repetir).
    #[arg(long = "target", value_name = "ALVO")]
    pub target: Vec<String>,

    /// Mostra exatamente o que seria feito, sem alterar nada.
    #[arg(long)]
    pub dry_run: bool,

    /// Windows: seguir mesmo se o Windows não criar um ponto de restauração novo.
    #[arg(long)]
    pub allow_without_restore_point: bool,

    #[command(flatten)]
    pub sources: SourceArgs,
}

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("selection").required(true).multiple(true).args(["all", "target"])))]
pub struct BackupArgs {
    /// Windows: todos os drivers de terceiros. Linux: todos os pacotes de driver/firmware.
    #[arg(long)]
    pub all: bool,

    /// Dispositivo (id do scan), id de firmware ou nome de pacote (pode repetir).
    #[arg(long = "target", value_name = "ALVO")]
    pub target: Vec<String>,

    /// Mostra exatamente o que seria feito, sem alterar nada.
    #[arg(long)]
    pub dry_run: bool,
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn cli_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn update_requires_a_selection() {
        assert!(Cli::try_parse_from(["calango", "update", "--dry-run"]).is_err());
        let cli =
            Cli::try_parse_from(["calango", "update", "--all", "--dry-run", "--json"]).unwrap();
        assert!(cli.json);
    }
}
