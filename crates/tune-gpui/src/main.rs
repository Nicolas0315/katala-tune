//! Native preview supports the same desktop targets as the existing app.
//! Linux continues to test the core and CLI without pulling in the GPUI stack.

#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

include!("app.rs");

fn main() {
    run_app();
}
