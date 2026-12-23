//! `calango-gui` — interface gráfica do DriverCalango.
//!
//! Roda sempre **sem privilégios**. Scan, buscas e planos rodam em background (a janela nunca
//! congela); para aplicar, o próprio executável é reiniciado como worker elevado
//! (`calango-gui __worker …`), com um único pedido de elevação (UAC ou polkit).
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod i18n;
mod settings;
mod tasks;
mod theme;

use std::ffi::OsString;
use std::process::ExitCode;
use std::sync::Arc;

use eframe::egui_wgpu::{self, wgpu};

use calango_core::logging::{self, LoggingConfig};
use calango_core::paths::UserPaths;
use calango_core::worker;

/// Placa de vídeo de verdade primeiro; sem nenhuma (VM, servidor, driver de vídeo quebrado —
/// justamente quem mais precisa do DriverCalango), o rasterizador por software do sistema:
/// WARP no Windows, llvmpipe/lavapipe no Linux.
fn select_adapter(
    adapters: &[wgpu::Adapter],
    surface: Option<&wgpu::Surface<'_>>,
) -> Result<wgpu::Adapter, String> {
    let rank = |adapter: &wgpu::Adapter| match adapter.get_info().device_type {
        wgpu::DeviceType::DiscreteGpu => 0,
        wgpu::DeviceType::IntegratedGpu => 1,
        wgpu::DeviceType::VirtualGpu => 2,
        wgpu::DeviceType::Other => 3,
        wgpu::DeviceType::Cpu => 4,
    };
    adapters
        .iter()
        .filter(|adapter| surface.is_none_or(|s| adapter.is_surface_supported(s)))
        .min_by_key(|adapter| rank(adapter))
        .cloned()
        .ok_or_else(|| {
            "nenhum adaptador gráfico disponível (nem por software); use a CLI `calango`".into()
        })
}

fn parse_launch_options(args: &[OsString]) -> app::LaunchOptions {
    let mut opts = app::LaunchOptions::default();
    let mut i = 1;
    while i < args.len() {
        let arg = args[i].to_string_lossy();
        if arg == "--start-minimized" {
            opts.start_minimized = true;
        } else if let Some(val) = arg.strip_prefix("--tab=") {
            opts.initial_tab = Some(val.to_owned());
        } else if arg == "--tab"
            && let Some(next) = args.get(i + 1)
        {
            opts.initial_tab = Some(next.to_string_lossy().into_owned());
            i += 1;
        }
        i += 1;
    }
    opts
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    if args.get(1).is_some_and(|a| a == worker::WORKER_ARG) {
        return worker::main(&args[2..]);
    }
    let launch = parse_launch_options(&args);
    let user_paths = UserPaths::discover();
    let _logging = logging::init(&LoggingConfig {
        stderr_filter: "warn".into(),
        log_dir: user_paths.as_ref().map(|p| p.logs.clone()),
    });

    let icon = Arc::new(eframe::egui::IconData {
        rgba: include_bytes!("../assets/icon-64.rgba").to_vec(),
        width: 64,
        height: 64,
    });
    let mut setup = egui_wgpu::WgpuSetupCreateNew::without_display_handle();
    setup.native_adapter_selector = Some(Arc::new(select_adapter));
    let viewport = eframe::egui::ViewportBuilder::default()
        .with_title("DriverCalango")
        .with_app_id("drivercalango")
        .with_icon(icon)
        .with_drag_and_drop(true)
        .with_inner_size([1180.0, 760.0])
        .with_min_inner_size([820.0, 520.0]);
    let mut options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    options.wgpu_options.wgpu_setup = egui_wgpu::WgpuSetup::CreateNew(setup);

    let result = eframe::run_native(
        "DriverCalango",
        options,
        Box::new(move |cc| {
            app::App::new(cc, launch)
                .map(|app| Box::new(app) as Box<dyn eframe::App>)
                .map_err(Into::into)
        }),
    );
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("DriverCalango: não foi possível abrir a janela: {err}");
            tracing::error!(error = %err, "falha ao abrir a janela");
            ExitCode::FAILURE
        }
    }
}
