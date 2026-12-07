//! The read-only sampler embedded by the desktop applications and the standalone agent.
#[cfg(target_os = "macos")]
pub mod probe;
mod sample;
#[cfg(target_os = "macos")]
mod sample_mac;
#[cfg(windows)]
mod sample_win;

pub use sample::main as sample;

#[cfg(target_os = "macos")]
pub fn run_local_sample_mode() {
    let mut args = std::env::args_os().skip(1);
    let mode = args.next();
    match mode.as_deref().and_then(std::ffi::OsStr::to_str) {
        Some(mode @ ("--local-mac-snapshot" | "--mac-snapshot-worker")) => {
            let Some(rest) = args.map(|s| s.into_string().ok()).collect::<Option<Vec<_>>>() else { std::process::exit(2) };
            let code = if mode == "--local-mac-snapshot" { probe::snapshot_mac::main(&rest) } else { probe::snapshot_mac::worker_mode(&rest) };
            std::process::exit(i32::from(code));
        }
        Some("--local-live-sample") => {}
        _ => return,
    }
    let Some(sensors) = args.next() else { std::process::exit(2) };
    if !sensors.is_empty() {
        let _ = sample_mac::EMBEDDED_SENSOR_DIR.set(sensors.into());
    }
    let Some(options) = args.map(|s| s.into_string().ok()).collect::<Option<Vec<_>>>() else {
        std::process::exit(2);
    };
    std::process::exit(i32::from(sample(&options)));
}
