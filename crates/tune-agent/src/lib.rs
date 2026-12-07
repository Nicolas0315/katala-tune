//! The read-only sampler embedded by the desktop applications and the standalone agent.
mod sample;
#[cfg(target_os = "macos")]
mod sample_mac;
#[cfg(target_os = "macos")]
pub use sample_mac::{memory, py_int, py_round, snapshot_cpu_busy, sysctl_i32, sysctl_u64};
#[cfg(windows)]
mod sample_win;

pub use sample::main as sample;

#[cfg(target_os = "macos")]
pub fn run_local_sample_mode() {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--local-live-sample")) {
        return;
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
