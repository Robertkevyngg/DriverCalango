//! Definição da linha de comando.

use std::path::PathBuf;

use clap::{ArgAction, ArgGroup, Args, Parser, Subcommand, ValueEnum};

use calango_core::model::SourceKind;

#[derive(Debug, Parser)]
#[command(
    name = "calango",
    version,
    about = "DriverCalango: detecção, backup e atualização de drivers, firmware e aplicativos",
    long_about = "DriverCalango: detecção, backup e atualização de drivers, firmware e aplicativos \
                  por canais oficiais (Windows Update, LVFS/fwupd, repositórios da distro, winget, \
                  Snap, Flatpak).\n\n\
                  O scan roda sem privilégios. Toda alteração faz backup antes, pede elevação uma \
                  única vez (UAC, pkexec ou sudo) e pode ser simulada com --dry-run, que mostra \
                  exatamente os comandos que seriam executados."
)]
pub struct Cli {
    /// Saída em JSON no stdout (para scripts).
    #[arg(long, global = true)]
    pub json: bool,

    /// Mais detalhes no stderr (-v, -vv).
    #[arg(short, long, action = ArgAction::Count, global = true, conflicts_with = "quiet")]
    pub verbose: u8,

    /// Sem mensagens de progresso.
    #[arg(short, long, global = true, conflicts_with = "verbose")]
    pub quiet: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Inventário de dispositivos, drivers, módulos e firmware (sem privilégios).
    Scan(ScanArgs),
    /// Lista as atualizações disponíveis: drivers, firmware e aplicativos.
    Updates(UpdatesArgs),
    /// Backup + atualização (simule antes com --dry-run).
    Update(UpdateArgs),
    /// Backup dos drivers/pacotes atuais, sem atualizar nada.
    Backup(BackupArgs),
    /// Lista os backups (ou confere os SHA-256 de um deles).
    Backups(BackupsArgs),
    /// Volta ao estado de um backup (fazendo antes um backup do estado atual).
    Rollback(RollbackArgs),
    /// Encontra links oficiais de download e diagnóstico para dispositivos sem driver (ou um ID específico).
    FindDriver(FindDriverArgs),
    /// Atualiza o índice de pacotes da distro e os metadados de firmware (Linux, via worker elevado).
    Refresh(RefreshArgs),
    /// Checagem rápida de atualizações (ideal para agendamento; aceita `--notify`).
    Check(CheckArgs),
    /// Linha do tempo das execuções gravadas na trilha de auditoria (com IDs de backup).
    History(HistoryArgs),
    /// Compara o hardware e os drivers atuais com o scan anterior (`last-scan.json` ou arquivo).
    Diff(DiffArgs),
    /// Gerencia a lista de atualizações ignoradas (compartilhada entre CLI e GUI).
    Ignore(IgnoreArgs),
    /// Configura a verificação periódica nativa (Agendador de Tarefas / systemd --user).
    Schedule(ScheduleArgs),
    /// Windows: limpa pacotes de driver antigos/órfãos do Driver Store (com backup obrigatório).
    Cleanup(CleanupArgs),
    /// Valida (SHA-256) e restaura um Kit de Formatação exportado para pasta/pendrive.
    RestoreKit(RestoreKitArgs),
    /// Linux: recompila módulos DKMS ausentes para o kernel em uso (`dkms autoinstall`, com backup).
    RepairDkms(RepairDkmsArgs),
    /// Gera script de autocompletar para bash, zsh, fish, powershell ou elvish.
    Completions(CompletionsArgs),
    /// Ferramentas disponíveis, privilégios e pastas usadas.
    Doctor(DoctorArgs),
    /// Procura uma versão nova do DriverCalango e a instala (assinatura conferida).
    SelfUpdate(SelfUpdateArgs),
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
    /// Exporta também um relatório HTML autocontido neste caminho.
    #[arg(long, value_name = "ARQUIVO")]
    pub html: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SourceArg {
    WindowsUpdate,
    /// Pasta local de pacotes .inf (exige --inf-dir).
    LocalInf,
    Fwupd,
    /// Pacotes de driver/firmware/kernel da distro.
    Packages,
    UbuntuDrivers,
    /// Demais pacotes da distro (aplicativos e bibliotecas).
    System,
    Snap,
    Flatpak,
    /// Aplicativos instalados via Homebrew (Linux).
    Brew,
    Winget,
    /// Aplicativos instalados via Chocolatey (Windows).
    Choco,
    /// Aplicativos instalados via Scoop (Windows).
    Scoop,
    /// Ferramenta oficial de drivers da GPU (NVIDIA/Intel/AMD) e OEM (Dell/Lenovo/HP), instalada pelo winget.
    Vendor,
}

impl From<SourceArg> for SourceKind {
    fn from(value: SourceArg) -> Self {
        match value {
            SourceArg::WindowsUpdate => Self::WindowsUpdate,
            SourceArg::LocalInf => Self::LocalInfRepository,
            SourceArg::Fwupd => Self::Fwupd,
            SourceArg::Packages => Self::DistroPackages,
            SourceArg::UbuntuDrivers => Self::UbuntuDrivers,
            SourceArg::System => Self::SystemPackages,
            SourceArg::Snap => Self::Snap,
            SourceArg::Flatpak => Self::Flatpak,
            SourceArg::Brew => Self::Brew,
            SourceArg::Winget => Self::Winget,
            SourceArg::Choco => Self::Chocolatey,
            SourceArg::Scoop => Self::Scoop,
            SourceArg::Vendor => Self::VendorTools,
        }
    }
}

#[derive(Debug, Args)]
pub struct SourceArgs {
    /// Consultar só estas fontes (pode repetir).
    #[arg(
        long = "source",
        value_enum,
        value_name = "FONTE",
        conflicts_with_all = ["drivers_only", "apps_only"]
    )]
    pub sources: Vec<SourceArg>,

    /// Só drivers e firmware (deixa os aplicativos de fora).
    #[arg(long, conflicts_with_all = ["apps_only", "sources", "vendor_tools"])]
    pub drivers_only: bool,

    /// Só aplicativos (deixa drivers e firmware de fora).
    #[arg(long, conflicts_with_all = ["drivers_only", "sources", "inf_dir"])]
    pub apps_only: bool,

    /// Windows: consultar o Windows Update da Microsoft mesmo com WSUS/política corporativa.
    #[arg(long)]
    pub windows_update_direct: bool,

    /// Windows: ocultar aplicativos cuja versão instalada o winget não consegue identificar.
    #[arg(long)]
    pub no_unknown_apps: bool,

    /// Windows: pasta com pacotes de driver (.inf) baixados do site do fabricante. Só pacotes
    /// com assinatura WHQL/atestação da Microsoft são instalados.
    #[arg(long, value_name = "PASTA")]
    pub inf_dir: Option<PathBuf>,

    /// Windows: oferecer a ferramenta oficial de drivers da GPU (NVIDIA/Intel/AMD) e OEM (Dell/Lenovo/HP),
    /// instalada pelo winget depois de conferir o pacote no repositório.
    #[arg(long)]
    pub vendor_tools: bool,
}

#[derive(Debug, Args)]
pub struct UpdatesArgs {
    /// Exibir também atualizações marcadas como ignoradas (`calango ignore`).
    #[arg(long)]
    pub include_ignored: bool,

    #[command(flatten)]
    pub sources: SourceArgs,
}

#[derive(Debug, Args)]
pub struct ApplyArgs {
    /// Mostra exatamente o que seria feito, sem alterar nada.
    #[arg(long)]
    pub dry_run: bool,

    /// Aplica sem perguntar (obrigatório fora de um terminal).
    #[arg(short = 'y', long)]
    pub yes: bool,
}

fn parse_min_one(raw: &str) -> Result<usize, String> {
    let n: usize = raw
        .parse()
        .map_err(|_| format!("valor inteiro inválido: `{raw}`"))?;
    if n == 0 {
        return Err("o valor mínimo é 1".into());
    }
    Ok(n)
}

#[derive(Debug, Args, Clone, Copy, Default)]
pub struct RetentionArgs {
    /// Quantos backups recentes manter na limpeza automática (mínimo 1; padrão: 10).
    #[arg(long, value_name = "N", value_parser = parse_min_one)]
    pub keep_backups: Option<usize>,

    /// Limite aproximado de espaço total dos backups em GiB (0 = sem limite; padrão: 20).
    #[arg(long, value_name = "GIB")]
    pub max_backup_gib: Option<u64>,
}

impl RetentionArgs {
    pub fn policy(self) -> calango_core::backup::RetentionPolicy {
        let mut policy = calango_core::backup::RetentionPolicy::default();
        if let Some(keep) = self.keep_backups {
            policy.keep_last = keep.max(1);
        }
        if let Some(gib) = self.max_backup_gib {
            policy.max_total_bytes = (gib > 0).then(|| gib.saturating_mul(1024 * 1024 * 1024));
        }
        policy
    }
}

#[derive(Debug, Args)]
pub struct RefreshArgs {
    #[command(flatten)]
    pub apply: ApplyArgs,
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// Envia uma notificação na área de trabalho se houver atualizações disponíveis.
    #[arg(long)]
    pub notify: bool,

    /// Contar também atualizações marcadas como ignoradas (`calango ignore`).
    #[arg(long)]
    pub include_ignored: bool,

    #[command(flatten)]
    pub sources: SourceArgs,
}

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("selection").required(true).multiple(true).args(["all", "candidate", "target"])))]
pub struct UpdateArgs {
    /// Todas as atualizações, exceto as de risco alto (firmware de sistema).
    #[arg(long)]
    pub all: bool,

    /// Id de `calango updates` (pode repetir), ex.: `pkg:linux-firmware`, `winget:Git.Git`.
    #[arg(long = "candidate", value_name = "ID")]
    pub candidate: Vec<String>,

    /// Dispositivo (id do scan), id de firmware, nome de pacote ou app (pode repetir).
    #[arg(long = "target", value_name = "ALVO")]
    pub target: Vec<String>,

    /// Incluir também atualizações ignoradas ao usar `--all`.
    #[arg(long)]
    pub include_ignored: bool,

    #[command(flatten)]
    pub apply: ApplyArgs,

    /// Windows: seguir mesmo se o Windows não criar um ponto de restauração novo.
    #[arg(long)]
    pub allow_without_restore_point: bool,

    /// Permitir atualização de firmware (UEFI/BIOS/LVFS) mesmo rodando na bateria.
    #[arg(long)]
    pub allow_firmware_on_battery: bool,

    #[command(flatten)]
    pub retention: RetentionArgs,

    #[command(flatten)]
    pub sources: SourceArgs,
}

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("selection").required(true).multiple(false).args(["all", "target"])))]
pub struct BackupArgs {
    /// Windows: todos os drivers de terceiros. Linux: todos os pacotes de driver/firmware.
    #[arg(long)]
    pub all: bool,

    /// Dispositivo (id do scan), id de firmware ou nome de pacote (pode repetir).
    #[arg(long = "target", value_name = "ALVO")]
    pub target: Vec<String>,

    /// Exportar o backup criado como Kit de Formatação para esta pasta/pendrive.
    #[arg(long, value_name = "PASTA")]
    pub export: Option<PathBuf>,

    #[command(flatten)]
    pub apply: ApplyArgs,

    /// Windows: seguir mesmo se o Windows não criar um ponto de restauração novo.
    #[arg(long)]
    pub allow_without_restore_point: bool,

    #[command(flatten)]
    pub retention: RetentionArgs,
}

#[derive(Debug, Args)]
pub struct FindDriverArgs {
    /// ID de um dispositivo do `calango scan` (opcional: sem informar, mostra todos sem driver ou com erro).
    #[arg(value_name = "DISPOSITIVO")]
    pub device: Option<String>,
}

#[derive(Debug, Args)]
pub struct BackupsArgs {
    /// Recalcula o SHA-256 de todos os arquivos deste backup.
    #[arg(long, value_name = "ID", conflicts_with_all = ["delete", "delete_old", "export"])]
    pub verify: Option<String>,

    /// Exporta este backup verificado como Kit de Formatação (exige `--to`).
    #[arg(long, value_name = "ID", requires = "to", conflicts_with_all = ["verify", "delete", "delete_old"])]
    pub export: Option<String>,

    /// Pasta/pendrive de destino para `--export`.
    #[arg(long, value_name = "PASTA", requires = "export")]
    pub to: Option<PathBuf>,

    /// Apaga um ou mais backups específicos (pode repetir; roda no worker elevado).
    #[arg(long, value_name = "ID", conflicts_with_all = ["delete_old", "export"])]
    pub delete: Vec<String>,

    /// Apaga todos os backups antigos, mantendo os N mais recentes (padrão: 1).
    #[arg(long, conflicts_with = "export")]
    pub delete_old: bool,

    /// Quantos backups mais recentes manter com `--delete-old` (mínimo 1).
    #[arg(long, default_value_t = 1, value_parser = parse_min_one, requires = "delete_old")]
    pub keep: usize,

    #[command(flatten)]
    pub apply: ApplyArgs,
}

#[derive(Debug, Args)]
pub struct HistoryArgs {
    /// Quantidade máxima de execuções a exibir (0 = todas; padrão: 20).
    #[arg(long, default_value_t = 20)]
    pub limit: usize,

    /// Incluir planos que foram apenas simulados (`--dry-run`) e não executados.
    #[arg(long)]
    pub include_dry_run: bool,
}

#[derive(Debug, Args)]
pub struct DiffArgs {
    /// Arquivo JSON de scan anterior para comparar (padrão: `last-scan.json` salvo).
    #[arg(long, value_name = "ARQUIVO", conflicts_with = "saved")]
    pub against: Option<PathBuf>,

    /// Comparar os dois últimos scans salvos (`previous-scan.json` vs `last-scan.json`), sem rodar novo scan.
    #[arg(long, conflicts_with = "against")]
    pub saved: bool,

    /// Retornar código de saída 3 se alguma regressão de dispositivo/driver for detectada.
    #[arg(long)]
    pub fail_on_regression: bool,
}

#[derive(Debug, Args)]
pub struct IgnoreArgs {
    /// IDs de atualizações para ignorar (ou remover com `--remove`). Sem IDs, lista os ignorados.
    #[arg(value_name = "ID")]
    pub ids: Vec<String>,

    /// Remove os IDs informados da lista de ignorados.
    #[arg(long, requires = "ids", conflicts_with = "clear")]
    pub remove: bool,

    /// Limpa toda a lista de atualizações ignoradas.
    #[arg(long, conflicts_with_all = ["remove", "ids"])]
    pub clear: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum IntervalArg {
    Daily,
    Weekly,
}

impl From<IntervalArg> for calango_core::schedule::ScheduleInterval {
    fn from(value: IntervalArg) -> Self {
        match value {
            IntervalArg::Daily => Self::Daily,
            IntervalArg::Weekly => Self::Weekly,
        }
    }
}

#[derive(Debug, Args)]
pub struct ScheduleArgs {
    #[command(subcommand)]
    pub action: ScheduleCommand,
}

#[derive(Debug, Subcommand)]
pub enum ScheduleCommand {
    /// Mostra se a verificação periódica nativa está ativa.
    Status,
    /// Ativa a verificação periódica (`calango check --notify`).
    Enable {
        /// Periodicidade (padrão: daily).
        #[arg(long, value_enum, default_value_t = IntervalArg::Daily)]
        interval: IntervalArg,
    },
    /// Remove a tarefa/timer de verificação periódica.
    Disable,
}

#[derive(Debug, Args)]
pub struct CleanupArgs {
    /// Incluir qualquer pacote `oemNN.inf` sem dispositivo ativo (além das versões substituídas).
    #[arg(long, conflicts_with = "packages")]
    pub all_unused: bool,

    /// Pacotes específicos (`oem12.inf`) para limpar (pode repetir).
    #[arg(
        long = "package",
        value_name = "OEM.INF",
        conflicts_with = "all_unused"
    )]
    pub packages: Vec<String>,

    #[command(flatten)]
    pub apply: ApplyArgs,

    /// Windows: seguir mesmo se o Windows não criar um ponto de restauração novo.
    #[arg(long)]
    pub allow_without_restore_point: bool,

    #[command(flatten)]
    pub retention: RetentionArgs,
}

#[derive(Debug, Args)]
pub struct RollbackArgs {
    /// Id do backup (veja `calango backups`).
    pub backup: String,

    #[command(flatten)]
    pub apply: ApplyArgs,

    /// Windows: seguir mesmo se o Windows não criar um ponto de restauração novo (útil ao
    /// desfazer uma atualização nas últimas 24 h).
    #[arg(long)]
    pub allow_without_restore_point: bool,

    /// Permitir downgrade de firmware (UEFI/BIOS/LVFS) mesmo rodando na bateria.
    #[arg(long)]
    pub allow_firmware_on_battery: bool,

    #[command(flatten)]
    pub retention: RetentionArgs,
}

#[derive(Debug, Args)]
pub struct RestoreKitArgs {
    /// Pasta do Kit de Formatação exportado (`manifest.json` + `drivers/`).
    #[arg(value_name = "PASTA")]
    pub kit_dir: PathBuf,

    #[command(flatten)]
    pub apply: ApplyArgs,

    /// Windows: seguir mesmo sem ponto de restauração novo.
    #[arg(long)]
    pub allow_without_restore_point: bool,

    #[command(flatten)]
    pub retention: RetentionArgs,
}

#[derive(Debug, Args)]
pub struct RepairDkmsArgs {
    /// Executar `dkms autoinstall` mesmo que nenhum módulo quebrado tenha sido detectado.
    #[arg(long)]
    pub force: bool,

    #[command(flatten)]
    pub apply: ApplyArgs,

    #[command(flatten)]
    pub retention: RetentionArgs,
}

#[derive(Debug, Args)]
pub struct CompletionsArgs {
    /// Shell alvo para gerar o script de autocompletar.
    #[arg(value_enum)]
    pub shell: clap_complete::Shell,
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Grava nesta pasta (nova) a saída de cada comando de leitura — scan e busca de
    /// atualizações — para anexar a um relato de problema. MachineGuid e números de série
    /// são removidos; revise antes de compartilhar.
    #[arg(long, value_name = "PASTA")]
    pub collect_fixtures: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct SelfUpdateArgs {
    /// Só verifica se há versão nova.
    #[arg(long)]
    pub check: bool,

    /// Instala sem perguntar.
    #[arg(short = 'y', long, conflicts_with = "check")]
    pub yes: bool,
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
        let cli = Cli::try_parse_from([
            "calango",
            "rollback",
            "20261127T120000Z-0193a3f2",
            "-y",
            "--allow-without-restore-point",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Rollback(RollbackArgs {
                apply: ApplyArgs { yes: true, .. },
                allow_without_restore_point: true,
                ..
            })
        ));
        let cli = Cli::try_parse_from(["calango", "updates", "--apps-only"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Updates(UpdatesArgs {
                sources: SourceArgs {
                    apps_only: true,
                    drivers_only: false,
                    ..
                },
                include_ignored: false,
            })
        ));
        assert!(
            Cli::try_parse_from(["calango", "updates", "--apps-only", "--drivers-only"]).is_err()
        );
        assert!(Cli::try_parse_from(["calango", "history", "--limit", "10"]).is_ok());
        assert!(Cli::try_parse_from(["calango", "diff"]).is_ok());
        assert!(Cli::try_parse_from(["calango", "ignore", "pkg:linux-firmware"]).is_ok());
        assert!(
            Cli::try_parse_from(["calango", "schedule", "enable", "--interval", "weekly"]).is_ok()
        );
        assert!(Cli::try_parse_from(["calango", "cleanup", "--dry-run"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "calango",
                "backups",
                "--export",
                "20261127T120000Z-0193a3f2",
                "--to",
                "/tmp/kit",
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "calango",
                "update",
                "--all",
                "--allow-firmware-on-battery",
                "--dry-run",
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["calango", "restore-kit", "/tmp/kit", "--dry-run"]).is_ok());
        assert!(Cli::try_parse_from(["calango", "repair-dkms", "--dry-run"]).is_ok());
        assert!(Cli::try_parse_from(["calango", "completions", "bash"]).is_ok());
        assert!(Cli::try_parse_from(["calango", "scan", "--html", "/tmp/report.html"]).is_ok());
        assert!(
            Cli::try_parse_from(["calango", "updates", "--source", "winget", "--drivers-only"])
                .is_err()
        );
        assert!(Cli::try_parse_from(["calango", "ignore", "--remove"]).is_err());
        assert!(Cli::try_parse_from(["calango", "ignore", "--clear", "pkg:a"]).is_err());
        // Novos conflitos e validações v0.5.0:
        assert!(Cli::try_parse_from(["calango", "-q", "-v", "scan"]).is_err());
        assert!(Cli::try_parse_from(["calango", "backup", "--all", "--target", "linux"]).is_err());
        assert!(
            Cli::try_parse_from([
                "calango",
                "cleanup",
                "--all-unused",
                "--package",
                "oem1.inf"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from(["calango", "updates", "--drivers-only", "--vendor-tools"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from(["calango", "updates", "--apps-only", "--inf-dir", "/tmp"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from(["calango", "backups", "--delete-old", "--keep", "0"]).is_err()
        );
        assert!(
            Cli::try_parse_from(["calango", "update", "--all", "--keep-backups", "0"]).is_err()
        );
        assert!(
            Cli::try_parse_from(["calango", "diff", "--saved", "--fail-on-regression"]).is_ok()
        );
        assert!(
            Cli::try_parse_from(["calango", "diff", "--saved", "--against", "a.json"]).is_err()
        );
        assert!(
            Cli::try_parse_from([
                "calango",
                "rollback",
                "20261127T120000Z-0193a3f2",
                "--allow-firmware-on-battery",
                "--dry-run"
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["calango", "self-update", "--check", "--yes"]).is_err());
    }
}
