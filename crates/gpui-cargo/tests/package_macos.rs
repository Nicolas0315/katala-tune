#![cfg(target_os = "macos")]

use std::{fs, path::Path, process::Command};

fn succeeds(command: &mut Command) -> Vec<u8> {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    output.stdout
}

#[test]
fn package_uses_cargo_config_and_environment_then_signs_the_selected_executable() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().join("source with spaces");
    for dir in [".cargo", "build", "src", "gpui/src"] {
        fs::create_dir_all(root.join(dir)).unwrap();
    }
    fs::write(root.join("Cargo.toml"), "[package]\nname='tune-gpui'\nversion='0.1.0'\nedition='2024'\n[[bin]]\nname='katala-tune-gpui'\npath='src/main.rs'\n[dependencies]\ngpui={path='gpui'}\n").unwrap();
    fs::write(root.join("src/main.rs"), "fn main() { println!(\"packaged\"); }").unwrap();
    fs::write(root.join("gpui/Cargo.toml"), "[package]\nname='gpui'\nversion='0.1.0'\nedition='2024'\n[features]\nruntime_shaders=[]\n").unwrap();
    fs::write(root.join("gpui/src/lib.rs"), "").unwrap();
    fs::write(root.join(".cargo/config.toml"), "[build]\ntarget-dir='../configured target'\n").unwrap();
    let icon = fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../build/icon.icns")).unwrap();
    fs::write(root.join("build/icon.icns"), &icon).unwrap();
    let git = |args: &[&str]| succeeds(Command::new("git").current_dir(&root).args(args));
    git(&["init", "-q"]);
    git(&[
        "-c",
        "user.name=Package Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "-c",
        "core.hooksPath=/dev/null",
        "commit",
        "--allow-empty",
        "-qm",
        "fixture",
    ]);
    let revision = String::from_utf8(git(&["rev-parse", "HEAD"])).unwrap();
    succeeds(Command::new(env!("CARGO")).current_dir(&root).args(["generate-lockfile", "--offline"]));
    let packaging = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_gpui-package-macos"));
        command.current_dir(&root).env("CARGO", env!("CARGO")).env_remove("CARGO_TARGET_DIR");
        command
    };
    let configured = fixture.path().join("configured target");
    let overridden = fixture.path().join("external volume target");
    let app = root.join("dist/Katala Tune GPUI Preview.app");
    for target in [&configured, &overridden] {
        let mut cmd = packaging();
        if target == &overridden {
            cmd.env("CARGO_TARGET_DIR", target);
        }
        succeeds(&mut cmd);
        assert!(target.join("release/katala-tune-gpui").is_file());
        assert!(!root.join("target").exists());
        assert_eq!(succeeds(&mut Command::new(app.join("Contents/MacOS/katala-tune-gpui"))), b"packaged\n");
        succeeds(Command::new("codesign").args(["--verify", "--deep", "--strict"]).arg(&app));
        assert_eq!(fs::read(app.join("Contents/Resources/icon.icns")).unwrap(), icon);
        let field =
            |name| String::from_utf8(succeeds(Command::new("plutil").args(["-extract", name, "raw", "-o", "-"]).arg(app.join("Contents/Info.plist")))).unwrap();
        assert_eq!(field("CFBundleIdentifier").trim(), "org.katala.tune.gpui.preview");
        assert_eq!(field("KatalaTuneRevision").trim(), revision.trim());
        assert_eq!(field("CFBundleVersion").trim(), env!("CARGO_PKG_VERSION").split('-').next().unwrap());
    }
    // A later resource failure must leave the previous signed result usable.
    fs::remove_file(root.join("build/icon.icns")).unwrap();
    assert!(!packaging().env("CARGO_TARGET_DIR", &overridden).output().unwrap().status.success());
    succeeds(Command::new("codesign").args(["--verify", "--deep", "--strict"]).arg(&app));
}
