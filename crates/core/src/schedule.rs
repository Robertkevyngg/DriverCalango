//! Agendamento nativo de verificação periódica (`calango check --notify`), sem serviço
//! residente nem privilégios elevados:
//! - **Windows:** tarefa de usuário no Agendador de Tarefas (`schtasks.exe`, nome `DriverCalangoCheck`).
//! - **Linux:** timer `systemd --user` (`~/.config/systemd/user/drivercalango-check.{service,timer}`).

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};
use crate::exec::{CommandRunner, CommandSpec, Effect, ExecError, ExitMeaning, Tool};
use crate::fsutil;
use crate::model::Platform;
use crate::progress::OpContext;

pub const WINDOWS_TASK_NAME: &str = "DriverCalangoCheck";
pub const LINUX_SERVICE_UNIT: &str = "drivercalango-check.service";
pub const LINUX_TIMER_UNIT: &str = "drivercalango-check.timer";

/// Periodicidade da verificação automática.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScheduleInterval {
    Daily,
    Weekly,
}

impl ScheduleInterval {
    pub const fn label_pt(self) -> &'static str {
        match self {
            Self::Daily => "diária",
            Self::Weekly => "semanal",
        }
    }

    pub const fn label_en(self) -> &'static str {
        match self {
            Self::Daily => "daily",
            Self::Weekly => "weekly",
        }
    }

    const fn systemd_calendar(self) -> &'static str {
        match self {
            Self::Daily => "daily",
            Self::Weekly => "weekly",
        }
    }

    const fn schtasks_sc(self) -> &'static str {
        match self {
            Self::Daily => "DAILY",
            Self::Weekly => "WEEKLY",
        }
    }
}

impl fmt::Display for ScheduleInterval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label_pt())
    }
}

/// Estado atual do agendamento nativo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleStatus {
    pub platform: Platform,
    pub enabled: bool,
    pub interval: Option<ScheduleInterval>,
    pub backend: String,
    pub detail: Option<String>,
}

/// Resolve o binário `calango` (CLI) a partir do executável atual (que pode ser `calango-gui`).
/// No Linux em execução via `.AppImage`, retorna o caminho persistente em `$APPIMAGE` em vez
/// do ponto de montagem temporário `/tmp/.mount_*` (que desaparece ao encerrar).
pub fn resolve_cli_binary(current_exe: &Path) -> Result<PathBuf> {
    #[cfg(unix)]
    if let Some(appimage) = std::env::var_os("APPIMAGE").filter(|v| !v.is_empty()) {
        let appimage_path = PathBuf::from(&appimage);
        let inside_mount = std::env::var_os("APPDIR")
            .filter(|v| !v.is_empty())
            .is_some_and(|dir| current_exe.starts_with(Path::new(&dir)))
            || current_exe.to_string_lossy().starts_with("/tmp/.mount_");
        if inside_mount && appimage_path.is_absolute() && appimage_path.is_file() {
            return Ok(appimage_path);
        }
    }
    let expected = if cfg!(windows) {
        "calango.exe"
    } else {
        "calango"
    };
    if current_exe
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case(expected))
    {
        return Ok(current_exe.to_path_buf());
    }
    if let Some(dir) = current_exe.parent() {
        let sibling = dir.join(expected);
        if sibling.is_file() {
            return Ok(sibling);
        }
    }
    Err(CoreError::Policy(format!(
        "binário `{expected}` não encontrado ao lado de {}; instale pelo pacote completo (.msi/.zip/.deb/.rpm/.tar.gz) para usar o agendamento automático",
        current_exe.display()
    )))
}

/// Pasta padrão dos units `systemd --user` (`$XDG_CONFIG_HOME/systemd/user` ou `~/.config/systemd/user`).
pub fn linux_systemd_user_dir() -> Result<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        let path = PathBuf::from(xdg);
        if path.is_absolute() {
            return Ok(path.join("systemd/user"));
        }
    }
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| CoreError::Policy("variável HOME não definida".into()))?;
    Ok(home.join(".config/systemd/user"))
}

// ---------------------------------------------------------------------------------------
// Windows (Agendador de Tarefas via schtasks.exe)
// ---------------------------------------------------------------------------------------

fn win_query_spec() -> CommandSpec {
    CommandSpec::read_only(
        "schedule.win-query",
        Tool::Schtasks,
        "Consultar tarefa agendada DriverCalangoCheck (schtasks)",
    )
    .args(["/Query", "/TN", WINDOWS_TASK_NAME, "/XML"])
    .exit_code(1, ExitMeaning::NothingToDo)
}

fn validate_cli_exe(cli_exe: &Path, forbid_quotes: bool) -> Result<String> {
    let text = cli_exe.to_string_lossy();
    if text.is_empty()
        || text
            .chars()
            .any(|c| c == '\0' || c == '\r' || c == '\n' || c.is_control())
    {
        return Err(CoreError::Policy(
            "caminho do executável contém caracteres de controle inválidos".into(),
        ));
    }
    let looks_windows_abs = {
        let b = text.as_bytes();
        b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b[2] == b'\\' || b[2] == b'/')
    };
    // Sintaxe dos dois SOs (os testes do agendamento Linux também rodam no Windows).
    if !cli_exe.is_absolute() && !looks_windows_abs && !text.starts_with('/') {
        return Err(CoreError::Policy(
            "caminho do executável precisa ser absoluto para o agendamento".into(),
        ));
    }
    if forbid_quotes && text.contains('"') {
        return Err(CoreError::Policy(
            "caminho do executável contém aspas inválidas para o Agendador de Tarefas".into(),
        ));
    }
    Ok(text.into_owned())
}

fn win_create_spec(cli_exe: &Path, interval: ScheduleInterval) -> Result<CommandSpec> {
    let exe = validate_cli_exe(cli_exe, true)?;
    let command = format!("\"{exe}\" check --notify");
    let mut spec = CommandSpec {
        effect: Effect::Mutating,
        ..CommandSpec::read_only(
            "schedule.win-create",
            Tool::Schtasks,
            format!("Criar tarefa agendada ({interval}) no Agendador de Tarefas"),
        )
    }
    .args([
        "/Create",
        "/F",
        "/TN",
        WINDOWS_TASK_NAME,
        "/SC",
        interval.schtasks_sc(),
    ]);
    if interval == ScheduleInterval::Weekly {
        spec = spec.args(["/D", "MON"]);
    }
    Ok(spec.args(["/ST", "10:00", "/TR", &command]))
}

fn win_delete_spec() -> CommandSpec {
    CommandSpec {
        effect: Effect::Mutating,
        ..CommandSpec::read_only(
            "schedule.win-delete",
            Tool::Schtasks,
            "Remover tarefa agendada DriverCalangoCheck (schtasks)",
        )
    }
    .args(["/Delete", "/F", "/TN", WINDOWS_TASK_NAME])
    .exit_code(1, ExitMeaning::NothingToDo)
}

fn parse_win_interval(output: &str) -> Option<ScheduleInterval> {
    let lower = output.to_ascii_lowercase();
    // Prioriza as tags estruturais do XML do Task Scheduler antes de qualquer fallback textual
    // (evita que caminhos contendo "daily"/"weekly" classifiquem a tarefa errado).
    if lower.contains("<schedulebyweek") {
        return Some(ScheduleInterval::Weekly);
    }
    if lower.contains("<schedulebyday") {
        return Some(ScheduleInterval::Daily);
    }
    if lower.contains("weekly") || lower.contains("semanal") {
        Some(ScheduleInterval::Weekly)
    } else if lower.contains("daily") || lower.contains("diari") || lower.contains("diári") {
        Some(ScheduleInterval::Daily)
    } else {
        None
    }
}

pub async fn status_windows(runner: &dyn CommandRunner, ctx: &OpContext) -> Result<ScheduleStatus> {
    let spec = win_query_spec();
    let output = runner.run(&spec, ctx).await?;
    match output.meaning {
        ExitMeaning::Success => {
            let text = output.stdout_text();
            Ok(ScheduleStatus {
                platform: Platform::Windows,
                enabled: true,
                interval: parse_win_interval(&text),
                backend: "Windows Task Scheduler (schtasks)".into(),
                detail: Some(format!("Tarefa `{WINDOWS_TASK_NAME}` ativa")),
            })
        }
        ExitMeaning::NothingToDo => Ok(ScheduleStatus {
            platform: Platform::Windows,
            enabled: false,
            interval: None,
            backend: "Windows Task Scheduler (schtasks)".into(),
            detail: None,
        }),
        _ => Err(ExecError::failed(&spec, &output).into()),
    }
}

pub async fn enable_windows(
    runner: &dyn CommandRunner,
    cli_exe: &Path,
    interval: ScheduleInterval,
    ctx: &OpContext,
) -> Result<ScheduleStatus> {
    let spec = win_create_spec(cli_exe, interval)?;
    let output = runner.run(&spec, ctx).await?;
    if !output.succeeded() {
        return Err(ExecError::failed(&spec, &output).into());
    }
    Ok(ScheduleStatus {
        platform: Platform::Windows,
        enabled: true,
        interval: Some(interval),
        backend: "Windows Task Scheduler (schtasks)".into(),
        detail: Some(format!(
            "Tarefa `{WINDOWS_TASK_NAME}` configurada ({interval}, 10:00)"
        )),
    })
}

pub async fn disable_windows(
    runner: &dyn CommandRunner,
    ctx: &OpContext,
) -> Result<ScheduleStatus> {
    let spec = win_delete_spec();
    let output = runner.run(&spec, ctx).await?;
    if !output.succeeded() && output.meaning != ExitMeaning::NothingToDo {
        return Err(ExecError::failed(&spec, &output).into());
    }
    Ok(ScheduleStatus {
        platform: Platform::Windows,
        enabled: false,
        interval: None,
        backend: "Windows Task Scheduler (schtasks)".into(),
        detail: None,
    })
}

// ---------------------------------------------------------------------------------------
// Linux (systemd --user timer)
// ---------------------------------------------------------------------------------------

fn escape_systemd_exec(path: &Path) -> String {
    let mut out = String::new();
    for ch in path.to_string_lossy().chars() {
        match ch {
            '\\' | '"' => {
                out.push('\\');
                out.push(ch);
            }
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            _ => out.push(ch),
        }
    }
    out
}

fn render_service_unit(cli_exe: &Path) -> Result<String> {
    validate_cli_exe(cli_exe, false)?;
    let exec = escape_systemd_exec(cli_exe);
    let is_appimage = cli_exe
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("appimage"));
    let args = if is_appimage {
        "--cli check --notify"
    } else {
        "check --notify"
    };
    Ok(format!(
        "[Unit]\n\
Description=DriverCalango — verificação periódica de atualizações\n\
After=network-online.target\n\
\n\
[Service]\n\
Type=oneshot\n\
ExecStart=\"{exec}\" {args}\n"
    ))
}

fn render_timer_unit(interval: ScheduleInterval) -> String {
    format!(
        "[Unit]\n\
Description=DriverCalango — agendamento de verificação de atualizações\n\
\n\
[Timer]\n\
OnCalendar={}\n\
Persistent=true\n\
RandomizedDelaySec=15m\n\
\n\
[Install]\n\
WantedBy=timers.target\n",
        interval.systemd_calendar()
    )
}

fn parse_timer_interval(content: &str) -> Option<ScheduleInterval> {
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("OnCalendar=") {
            match val.trim().to_ascii_lowercase().as_str() {
                "daily" => return Some(ScheduleInterval::Daily),
                "weekly" => return Some(ScheduleInterval::Weekly),
                _ => {}
            }
        }
    }
    None
}

fn systemctl_is_enabled_spec() -> CommandSpec {
    CommandSpec::read_only(
        "schedule.systemd-is-enabled",
        Tool::Systemctl,
        "Verificar se o timer systemd --user está ativo",
    )
    .args(["--user", "is-enabled", LINUX_TIMER_UNIT])
    .exit_code(1, ExitMeaning::NothingToDo)
    .exit_code(4, ExitMeaning::NothingToDo)
    .c_locale()
}

fn systemctl_daemon_reload_spec() -> CommandSpec {
    CommandSpec {
        effect: Effect::Mutating,
        ..CommandSpec::read_only(
            "schedule.systemd-reload",
            Tool::Systemctl,
            "Recarregar units systemd --user",
        )
    }
    .args(["--user", "daemon-reload"])
    .c_locale()
}

fn systemctl_enable_spec() -> CommandSpec {
    CommandSpec {
        effect: Effect::Mutating,
        ..CommandSpec::read_only(
            "schedule.systemd-enable",
            Tool::Systemctl,
            "Ativar timer systemd --user do DriverCalango",
        )
    }
    .args(["--user", "enable", "--now", LINUX_TIMER_UNIT])
    .c_locale()
}

fn systemctl_disable_spec() -> CommandSpec {
    CommandSpec {
        effect: Effect::Mutating,
        ..CommandSpec::read_only(
            "schedule.systemd-disable",
            Tool::Systemctl,
            "Desativar timer systemd --user do DriverCalango",
        )
    }
    .args(["--user", "disable", "--now", LINUX_TIMER_UNIT])
    .exit_code(1, ExitMeaning::NothingToDo)
    .exit_code(5, ExitMeaning::NothingToDo)
    .c_locale()
}

pub async fn status_linux(
    runner: &dyn CommandRunner,
    unit_dir: &Path,
    ctx: &OpContext,
) -> Result<ScheduleStatus> {
    let timer_path = unit_dir.join(LINUX_TIMER_UNIT);
    let interval = fs::read_to_string(&timer_path)
        .ok()
        .as_deref()
        .and_then(parse_timer_interval);
    let spec = systemctl_is_enabled_spec();
    let enabled = match runner.run(&spec, ctx).await {
        Ok(out) => out.meaning == ExitMeaning::Success,
        Err(err) if err.is_missing_tool() => false,
        Err(err) => return Err(err.into()),
    };
    Ok(ScheduleStatus {
        platform: Platform::Linux,
        enabled,
        interval: enabled.then_some(interval).flatten(),
        backend: "systemd --user".into(),
        detail: enabled.then(|| format!("Timer `{LINUX_TIMER_UNIT}` ativo")),
    })
}

pub async fn enable_linux(
    runner: &dyn CommandRunner,
    unit_dir: &Path,
    cli_exe: &Path,
    interval: ScheduleInterval,
    ctx: &OpContext,
) -> Result<ScheduleStatus> {
    let service_body = render_service_unit(cli_exe)?;
    fsutil::ensure_user_dir_nolink(unit_dir)?;
    let service_path = unit_dir.join(LINUX_SERVICE_UNIT);
    let timer_path = unit_dir.join(LINUX_TIMER_UNIT);
    fsutil::write_nofollow(&service_path, service_body.as_bytes())?;
    fsutil::write_nofollow(&timer_path, render_timer_unit(interval).as_bytes())?;

    let reload = systemctl_daemon_reload_spec();
    let out = runner.run(&reload, ctx).await?;
    if !out.succeeded() {
        return Err(ExecError::failed(&reload, &out).into());
    }
    let enable = systemctl_enable_spec();
    let out = runner.run(&enable, ctx).await?;
    if !out.succeeded() {
        return Err(ExecError::failed(&enable, &out).into());
    }
    Ok(ScheduleStatus {
        platform: Platform::Linux,
        enabled: true,
        interval: Some(interval),
        backend: "systemd --user".into(),
        detail: Some(format!(
            "Timer `{LINUX_TIMER_UNIT}` ativado ({interval}) em {}",
            unit_dir.display()
        )),
    })
}

pub async fn disable_linux(
    runner: &dyn CommandRunner,
    unit_dir: &Path,
    ctx: &OpContext,
) -> Result<ScheduleStatus> {
    let disable = systemctl_disable_spec();
    let out = runner.run(&disable, ctx).await?;
    if !out.succeeded() && out.meaning != ExitMeaning::NothingToDo {
        return Err(ExecError::failed(&disable, &out).into());
    }
    for file in [LINUX_TIMER_UNIT, LINUX_SERVICE_UNIT] {
        let path = unit_dir.join(file);
        if fs::symlink_metadata(&path).is_ok() {
            let _ = fs::remove_file(&path);
        }
    }
    let reload = systemctl_daemon_reload_spec();
    let _ = runner.run(&reload, ctx).await;
    Ok(ScheduleStatus {
        platform: Platform::Linux,
        enabled: false,
        interval: None,
        backend: "systemd --user".into(),
        detail: None,
    })
}

/// Consulta o status do agendamento na plataforma atual.
pub async fn status(runner: &dyn CommandRunner, ctx: &OpContext) -> Result<ScheduleStatus> {
    match Platform::current() {
        Some(Platform::Windows) => status_windows(runner, ctx).await,
        Some(Platform::Linux) => {
            let dir = linux_systemd_user_dir()?;
            status_linux(runner, &dir, ctx).await
        }
        None => Err(CoreError::Unsupported(std::env::consts::OS.into())),
    }
}

/// Ativa o agendamento periódico na plataforma atual.
pub async fn enable(
    runner: &dyn CommandRunner,
    cli_exe: &Path,
    interval: ScheduleInterval,
    ctx: &OpContext,
) -> Result<ScheduleStatus> {
    match Platform::current() {
        Some(Platform::Windows) => enable_windows(runner, cli_exe, interval, ctx).await,
        Some(Platform::Linux) => {
            let dir = linux_systemd_user_dir()?;
            enable_linux(runner, &dir, cli_exe, interval, ctx).await
        }
        None => Err(CoreError::Unsupported(std::env::consts::OS.into())),
    }
}

/// Desativa o agendamento periódico na plataforma atual.
pub async fn disable(runner: &dyn CommandRunner, ctx: &OpContext) -> Result<ScheduleStatus> {
    match Platform::current() {
        Some(Platform::Windows) => disable_windows(runner, ctx).await,
        Some(Platform::Linux) => {
            let dir = linux_systemd_user_dir()?;
            disable_linux(runner, &dir, ctx).await
        }
        None => Err(CoreError::Unsupported(std::env::consts::OS.into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{FakeResponse, FakeRunner};

    #[tokio::test]
    async fn windows_schedule_enable_query_disable() {
        let runner = FakeRunner::new()
            .on("schedule.win-create", FakeResponse::ok("SUCCESS"))
            .on(
                "schedule.win-query",
                FakeResponse::ok("TaskName: \\DriverCalangoCheck\nSchedule Type: Weekly\n"),
            )
            .on("schedule.win-delete", FakeResponse::ok("SUCCESS"));
        let ctx = OpContext::detached();
        let exe = Path::new(r"C:\Program Files\DriverCalango\calango.exe");

        let enabled = enable_windows(&runner, exe, ScheduleInterval::Weekly, &ctx)
            .await
            .unwrap();
        assert!(enabled.enabled);
        assert_eq!(enabled.interval, Some(ScheduleInterval::Weekly));

        let queried = status_windows(&runner, &ctx).await.unwrap();
        assert!(queried.enabled);
        assert_eq!(queried.interval, Some(ScheduleInterval::Weekly));

        let disabled = disable_windows(&runner, &ctx).await.unwrap();
        assert!(!disabled.enabled);

        let calls = runner.calls();
        assert_eq!(calls[0].tool, Tool::Schtasks);
        assert!(calls[0].args.contains(&"WEEKLY".to_owned()));
        assert!(calls[0].args.iter().any(|a| a.contains("check --notify")));
    }

    #[tokio::test]
    async fn linux_schedule_writes_systemd_units_and_cleans_up() {
        let tmp = tempfile::tempdir().unwrap();
        let runner = FakeRunner::new()
            .on("schedule.systemd-reload", FakeResponse::ok(""))
            .on("schedule.systemd-enable", FakeResponse::ok(""))
            .on("schedule.systemd-is-enabled", FakeResponse::ok("enabled\n"))
            .on("schedule.systemd-disable", FakeResponse::ok(""));
        let ctx = OpContext::detached();
        let exe = Path::new("/usr/bin/calango");

        let st = enable_linux(&runner, tmp.path(), exe, ScheduleInterval::Daily, &ctx)
            .await
            .unwrap();
        assert!(st.enabled);
        assert!(tmp.path().join(LINUX_SERVICE_UNIT).is_file());
        assert!(tmp.path().join(LINUX_TIMER_UNIT).is_file());
        let timer = fs::read_to_string(tmp.path().join(LINUX_TIMER_UNIT)).unwrap();
        assert!(timer.contains("OnCalendar=daily"));

        let checked = status_linux(&runner, tmp.path(), &ctx).await.unwrap();
        assert!(checked.enabled);
        assert_eq!(checked.interval, Some(ScheduleInterval::Daily));

        let off = disable_linux(&runner, tmp.path(), &ctx).await.unwrap();
        assert!(!off.enabled);
        assert!(!tmp.path().join(LINUX_SERVICE_UNIT).exists());
        assert!(!tmp.path().join(LINUX_TIMER_UNIT).exists());
    }

    #[test]
    fn rejects_control_chars_and_quotes_in_scheduled_binary_path() {
        assert!(
            win_create_spec(
                Path::new("C:\\bad\"path\\calango.exe"),
                ScheduleInterval::Daily
            )
            .is_err()
        );
        assert!(
            win_create_spec(
                Path::new("C:\\bad\npath\\calango.exe"),
                ScheduleInterval::Daily
            )
            .is_err()
        );
        assert!(render_service_unit(Path::new("/tmp/calango\nExecStartPre=/bin/evil")).is_err());
    }
}
