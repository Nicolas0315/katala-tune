//! Test-only executable. The parent drives four native windows; a child starts
//! the normal application on the macOS main thread with a synthetic transport.
#![allow(dead_code, unused_imports)]
#[cfg(target_os = "macos")]
#[path = "main.rs"]
mod desktop;
#[cfg(target_os = "macos")]
use desktop::*;
#[cfg(target_os = "macos")]
#[path = "../tests/support/native_shutdown.rs"]
mod shutdown_cases;

fn main() {
    #[cfg(target_os = "macos")]
    {
        let args: Vec<_> = std::env::args().skip(1).collect();
        if let [flag, mode, dir] = args.as_slice()
            && flag == "--fixture-child"
        {
            shutdown_cases::run_child(mode, std::path::Path::new(dir));
        } else {
            shutdown_cases::run_from_cargo(&args);
        }
    }
}
