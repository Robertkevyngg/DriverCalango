//! Notificações nativas de área de trabalho (compartilhadas entre CLI e GUI).
//!
//! Sem dependências nativas C/GTK extras (mantém o AppImage e builds ARM64 100% portáveis):
//! - Linux: `notify-send` (`libnotify`)
//! - Windows: balão WinForms (`System.Windows.Forms.NotifyIcon`) via PowerShell com variáveis
//!   de ambiente (nunca interpolando texto do usuário no script).

use crate::exec::{CommandRunner, CommandSpec, Tool, ToolLocator};
use crate::progress::OpContext;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyUrgency {
    Normal,
    Critical,
}

/// Envia uma notificação de área de trabalho quando a ferramenta do SO está disponível.
/// Retorna `true` se o comando foi executado e saiu com sucesso.
pub async fn send_desktop_notification(
    runner: &dyn CommandRunner,
    locator: &dyn ToolLocator,
    title: &str,
    body: &str,
    urgency: NotifyUrgency,
    ctx: &OpContext,
) -> bool {
    if locator.locate(Tool::NotifySend).is_some() {
        let level = match urgency {
            NotifyUrgency::Normal => "normal",
            NotifyUrgency::Critical => "critical",
        };
        let spec = CommandSpec::read_only(
            "desktop.notify",
            Tool::NotifySend,
            "Enviar notificação na área de trabalho",
        )
        .args(["-u", level, "-a", "DriverCalango", "--", title, body]);
        return runner
            .run(&spec, ctx)
            .await
            .is_ok_and(|out| out.succeeded());
    }

    if locator.locate(Tool::WindowsPowerShell).is_some() {
        let icon = match urgency {
            NotifyUrgency::Normal => "Information",
            NotifyUrgency::Critical => "Warning",
        };
        let ps_script = format!(
            "Add-Type -AssemblyName System.Windows.Forms; \
             $n = New-Object System.Windows.Forms.NotifyIcon; \
             $n.Icon = [System.Drawing.SystemIcons]::{icon}; \
             $n.BalloonTipTitle = $env:DRIVERCALANGO_NOTIFY_TITLE; \
             $n.BalloonTipText = $env:DRIVERCALANGO_NOTIFY_BODY; \
             $n.Visible = $true; $n.ShowBalloonTip(5000); \
             Start-Sleep -Seconds 5; $n.Dispose()"
        );
        let spec = CommandSpec::read_only(
            "desktop.notify",
            Tool::WindowsPowerShell,
            "Enviar notificação na área de trabalho (Windows)",
        )
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &ps_script,
        ])
        .env("DRIVERCALANGO_NOTIFY_TITLE", title)
        .env("DRIVERCALANGO_NOTIFY_BODY", body);
        return runner
            .run(&spec, ctx)
            .await
            .is_ok_and(|out| out.succeeded());
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{FakeResponse, FakeRunner, FixedToolLocator};

    #[tokio::test]
    async fn linux_notify_passes_urgency_and_separator() {
        let runner = FakeRunner::new().on("desktop.notify", FakeResponse::ok(""));
        let locator = FixedToolLocator::only(&[Tool::NotifySend]);
        let ok = send_desktop_notification(
            &runner,
            &locator,
            "DriverCalango",
            "2 atualizações críticas",
            NotifyUrgency::Critical,
            &OpContext::detached(),
        )
        .await;
        assert!(ok);
        let calls = runner.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].tool, Tool::NotifySend);
        assert_eq!(
            calls[0].args,
            [
                "-u",
                "critical",
                "-a",
                "DriverCalango",
                "--",
                "DriverCalango",
                "2 atualizações críticas"
            ]
        );
    }

    #[tokio::test]
    async fn windows_notify_passes_strings_only_via_env() {
        let runner = FakeRunner::new().on("desktop.notify", FakeResponse::ok(""));
        let locator = FixedToolLocator::only(&[Tool::WindowsPowerShell]);
        let ok = send_desktop_notification(
            &runner,
            &locator,
            "Título; $(evil)",
            "Corpo \"seguro\"",
            NotifyUrgency::Normal,
            &OpContext::detached(),
        )
        .await;
        assert!(ok);
        let calls = runner.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].tool, Tool::WindowsPowerShell);
        assert!(!calls[0].args.iter().any(|a| a.contains("evil")));
        assert!(
            calls[0]
                .env
                .iter()
                .any(|(k, v)| k == "DRIVERCALANGO_NOTIFY_TITLE" && v == "Título; $(evil)")
        );
    }
}
