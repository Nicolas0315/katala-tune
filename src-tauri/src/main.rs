// リリースの Windows ではコンソール窓を出さない
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    #[cfg(any(target_os = "macos", windows))]
    tune_agent::run_local_sample_mode();
    katala_tune::run();
}
