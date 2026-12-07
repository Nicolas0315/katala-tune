//! Test-only executable. The parent drives four native windows; a child starts
//! the normal application on the macOS main thread with a synthetic transport.
#![allow(dead_code, unused_imports)]
#[cfg(target_os = "macos")]
include!("app.rs");
#[cfg(target_os = "macos")]
#[path = "../tests/support/native_shutdown.rs"]
mod shutdown_cases;

fn main() {
    #[cfg(target_os = "macos")]
    {
        let args: Vec<_> = std::env::args().skip(1).collect();
        if args.first().is_some_and(|s| s == "--selftest") && args.iter().any(|s| s == "--shutdown-check") {
            run_app();
        } else {
            shutdown_cases::run_from_cargo(&args);
        }
    }
}
