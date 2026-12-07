use serde_json::{Value, json};
use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

fn git(dir: &Path, args: &[&str]) {
    let result = Command::new("git")
        .current_dir(dir)
        .args(["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false"])
        .args(args)
        .output()
        .unwrap();
    assert!(result.status.success(), "fixture git subcommand failed");
}
fn report(options: &Value) -> Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tune")).arg("hygiene-local").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(options.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    serde_json::from_slice(&out.stdout).unwrap()
}
#[test]
fn observes_fixtures_without_disclosing_files_or_fetching_and_prioritizes_main_clones() {
    let base = tempfile::tempdir().unwrap();
    let repo = base.path().join("z-main");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "--quiet"]);
    std::fs::write(repo.join("initial"), "private body").unwrap();
    git(&repo, &["add", "initial"]);
    git(&repo, &["commit", "-qm", "initial"]);
    git(&repo, &["remote", "add", "origin", "https://user:masked@example.invalid/o/r.git?private-query"]);
    let linked = base.path().join("a-linked");
    git(&repo, &["worktree", "add", "--quiet", "--detach", linked.to_str().unwrap()]);
    std::fs::write(repo.join("private-filename"), "private body").unwrap();
    let oracle = include_str!("../../../test/fixtures/reference/repo_hygiene.py");
    let index = repo.join(".git/index");
    let before = std::fs::read(&index).unwrap();
    let mut opts = json!({"ghq_root":base.path(),"roots":[base.path()],"max_repos":1,"budget_s":5,"cmd_s":2});
    let capped = report(&opts);
    assert_eq!(capped["enumerated"], 2);
    assert_eq!(capped["skipped"], 1);
    assert_eq!(capped["repos"][0]["rel"], "z-main");
    opts["max_repos"] = 3.into();
    let observed = report(&opts);
    let main = &observed["repos"][0];
    let wt = &observed["repos"][1];
    assert_eq!(main["state"], "ok");
    assert_eq!(main["untracked"], 1);
    assert_eq!(main["local_only"], 1);
    assert_eq!(main["origin"], "https://example.invalid/o/r.git");
    assert_eq!(wt["linked"], true);
    assert_eq!(wt["detached"], true);
    let python = if cfg!(windows) { "python" } else { "python3" };
    let script = oracle.replacen("KT_OPTS = {}", &format!("KT_OPTS = {opts}"), 1);
    let mut child = Command::new(python).args(["-X", "utf8", "-"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(script.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let legacy: Value = serde_json::from_slice(&out.stdout).unwrap();
    for key in ["roots", "enumerated", "skipped", "truncated", "version", "os"] {
        assert_eq!(legacy[key], observed[key], "{key}");
    }
    for (a, b) in legacy["repos"].as_array().unwrap().iter().zip(observed["repos"].as_array().unwrap()) {
        for (key, x) in a.as_object().unwrap() {
            if let Some((x, y)) = x.as_i64().zip(b[key].as_i64()).filter(|_| key.ends_with("_age_s")) {
                assert!((x - y).abs() <= 3, "{key}");
            } else {
                assert_eq!(x, &b[key], "{key}");
            }
        }
    }
    let wire = observed.to_string();
    for private in ["private-filename", "private body", "masked", "private-query"] {
        assert!(!wire.contains(private));
    }
    assert_eq!(std::fs::read(index).unwrap(), before);
    assert!(!repo.join(".git/FETCH_HEAD").exists());
}
