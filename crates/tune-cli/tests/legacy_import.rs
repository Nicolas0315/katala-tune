use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::{Value, json};
use tune_core::db::{DB_FILE, Store};

fn import(source: &Path, destination: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tune")).arg("import-legacy-db").arg("--source").arg(source).arg("--destination").arg(destination).output().unwrap()
}

#[test]
fn imports_committed_wal_and_leaves_the_old_profile_intact() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path().canonicalize().unwrap();
    let source = root.join("old profile");
    let destination = root.join("new profile");
    let store = Store::open(&source).unwrap();
    store.conn().execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint = 0;").unwrap();
    store.set_meta("fixture", &json!("committed in WAL")).unwrap();
    store.conn().execute_batch("BEGIN;").unwrap();
    store.set_meta("fixture", &json!("uncommitted")).unwrap();

    fs::write(source.join("nodes.json"), b"synthetic config").unwrap();
    fs::create_dir(source.join("link")).unwrap();
    let before = fs::read(source.join(DB_FILE)).unwrap();
    let wal = source.join(format!("{DB_FILE}-wal"));
    let wal_before = fs::read(&wal).unwrap();
    assert!(!wal_before.is_empty());

    let output = import(&source, &destination);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let receipt = serde_json::from_slice::<Value>(&output.stdout).unwrap();
    assert_eq!(receipt["integrity"], "quick-check-ok");
    assert_eq!(receipt["gpui_compatibility"], "not-verified");
    let entries = fs::read_dir(&destination).unwrap().map(|entry| entry.unwrap().file_name()).collect::<Vec<_>>();
    assert_eq!(entries, [DB_FILE]);

    let copied = Store::open_read_only(&destination).unwrap();
    assert_eq!(copied.get_meta("fixture").unwrap(), Some(json!("committed in WAL")));
    assert_eq!(fs::read(source.join(DB_FILE)).unwrap(), before);
    assert_eq!(fs::read(wal).unwrap(), wal_before);
    assert_eq!(store.get_meta("fixture").unwrap(), Some(json!("uncommitted")));
}

#[test]
fn rejects_existing_or_nested_destinations_and_an_invalid_source() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path().canonicalize().unwrap();
    let source = root.join("old");
    let destination = root.join("existing");
    fs::create_dir(&destination).unwrap();
    fs::write(destination.join(DB_FILE), b"existing data").unwrap();
    let _store = Store::open(&source).unwrap();
    assert!(!import(&source, &destination).status.success());
    assert_eq!(fs::read(destination.join(DB_FILE)).unwrap(), b"existing data");
    assert!(!import(&source, &source).status.success());
    let nested = source.join("nested");
    assert!(!import(&source, &nested).status.success());
    assert!(!nested.exists());

    let invalid = root.join("invalid");
    fs::create_dir(&invalid).unwrap();
    fs::write(invalid.join(DB_FILE), b"invalid database").unwrap();
    let unused = root.join("unused");
    assert!(!import(&invalid, &unused).status.success());
    assert!(!unused.exists());
}

#[test]
fn a_valid_sqlite_file_with_lookalike_tables_but_missing_columns_is_rejected() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path().canonicalize().unwrap();
    let source = root.join("old");
    let store = Store::open(&source).unwrap();
    store.conn().execute_batch("ALTER TABLE tune_snapshots RENAME COLUMN data TO incompatible_payload;").unwrap();
    let destination = root.join("new");
    let output = import(&source, &destination);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("必要な列"));
    assert!(!destination.exists());
}
