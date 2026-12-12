//! Native preview supports the same desktop targets as the existing app.
//! Linux continues to test the core and CLI without pulling in the GPUI stack.

#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) mod browser;
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) mod collection;
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) mod dashboard;
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) mod gate;
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) mod input;
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) mod instance;
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) mod maintenance;
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) mod model;
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) mod monitor_host;
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) mod native;
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) mod native_host;
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) mod network;
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) mod os;
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) mod panels;
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) mod resident;
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) mod review;
pub(crate) mod startup;
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) mod text;
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) mod tray;

pub(crate) fn run_app() {
    #[cfg(any(target_os = "macos", windows))]
    tune_agent::run_local_sample_mode();
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    #[cfg(target_os = "windows")]
    match os::windows_activation::mode(&args) {
        Ok(os::windows_activation::Mode::Ordinary) => {}
        Ok(os::windows_activation::Mode::Server) => {
            if let Err(error) = os::windows_activation::native::run() {
                eprintln!("{}", error.label());
                std::process::exit(1);
            }
            return;
        }
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    }
    #[cfg(target_os = "windows")]
    let parsed = os::windows_startup::launch(&args).and_then(|installed| match installed {
        Some(options) => Ok(Some(options)),
        None => startup::parse(args),
    });
    #[cfg(not(target_os = "windows"))]
    let parsed = startup::parse(args);
    let options = match parsed {
        Ok(Some(options)) => options,
        Ok(None) => {
            println!(
                "katala-tune-gpui [--config <ledger.json>] [--data <directory>] [--open <view|node-id>] [--review <file.json>] [--resident [--hidden]] [--selftest [--live <node-id>] [--gpu-reading <node-id>] [--link-hello <peer-fingerprint>] [--link-network <identity-sha256>] [--maintenance-plan <node-id>] [--logs] [--confirm-demo] [--shutdown-check close|quit|native-quit]]\nmacOS / Windows preview; data defaults to a separate gpui-preview directory. --selftest requires both paths; without explicit diagnostics it checks startup and saved-data routes only. --shutdown-check starts a Probe job and expects an injected synthetic transport plus parent markers under <data>/shutdown-check."
            );
            return;
        }
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };
    // Argument/help handling is portable; filesystem preparation is desktop-only.
    if !cfg!(any(target_os = "macos", target_os = "windows")) {
        eprintln!("GPUI preview currently supports macOS and Windows; use tune for the CLI");
        std::process::exit(2);
    }
    let options = match startup::prepare(options) {
        Ok(options) => options,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    native::run(options);
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        drop((
            options.config,
            options.data,
            options.selftest,
            options.resident,
            options.hidden,
            options.open,
            options.live_id,
            options.gpu_reading,
            options.hello_peer,
            options.maintenance_id,
            options.network_peer,
            options.logs,
            options.confirm_demo,
            options.review,
            options.shutdown_check,
        ));
    }
}

fn main() {
    run_app();
}
