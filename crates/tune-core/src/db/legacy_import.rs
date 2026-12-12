//! Offline cutover uses SQLite's backup API so the copy includes committed WAL pages.
use std::path::Path;
use std::time::Duration;

use rusqlite::backup::{Backup, StepResult};
use rusqlite::{Connection, OpenFlags};

use super::DB_FILE;

pub struct LegacyDbSnapshot(Connection);

impl LegacyDbSnapshot {
    pub fn open(data: &Path) -> Result<Self, String> {
        let path = data.join(DB_FILE);
        if !path.symlink_metadata().map_err(|error| format!("旧 DB の確認: {error}"))?.is_file() {
            return Err("旧 DB は通常ファイルを指定してください".into());
        }
        let source = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW)
            .map_err(|error| format!("旧 DB を開く: {error}"))?;
        source.busy_timeout(Duration::from_secs(3)).map_err(|error| error.to_string())?;
        // Pin the same transaction for the schema check and backup, including WAL-backed pages.
        source.execute_batch("PRAGMA trusted_schema = OFF; BEGIN;").map_err(|error| error.to_string())?;
        let tables: i64 = source
            .query_row(
                "SELECT count(*) FROM main.sqlite_schema WHERE type = 'table' AND name IN ('tune_snapshots', 'tune_actions', 'logs', 'meta')",
                [],
                |row| row.get(0),
            )
            .map_err(|error| format!("旧 DB の形式を確認: {error}"))?;
        if tables != 4 {
            return Err("Katala Tune の旧 DB に必要な表がありません".into());
        }
        // These columns are present in the legacy format. Leave optional columns
        // that Store adds on startup to the existing schema migration.
        for sql in [
            "SELECT node_id, at, wall_s, score, bench_ms, cpu, mem_avail, swap_gb, critical, warn, findings, data FROM main.tune_snapshots LIMIT 0",
            "SELECT id, at, node_id, type, params, label, ok, output, undo, undo_of FROM main.tune_actions LIMIT 0",
            "SELECT id, node_id, source, uid, ts, level, provider, event_id, message, fingerprint, ingested_at FROM main.logs LIMIT 0",
            "SELECT k, v, updated_at FROM main.meta LIMIT 0",
        ] {
            source.prepare(sql).map_err(|error| format!("旧 DB に必要な列がありません: {error}"))?;
        }
        Ok(Self(source))
    }

    /// The caller reserves this empty staging file and publishes it only after verification.
    pub fn copy_into(self, staging: &Path) -> Result<(), String> {
        let meta = staging.symlink_metadata().map_err(|error| error.to_string())?;
        if !meta.is_file() || meta.len() != 0 {
            return Err("DB の一時ファイルは空の通常ファイルである必要があります".into());
        }
        let mut destination = Connection::open_with_flags(staging, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW)
            .map_err(|error| format!("複製先を開く: {error}"))?;
        destination.execute_batch("PRAGMA trusted_schema = OFF;").map_err(|error| error.to_string())?;
        let step = Backup::new(&self.0, &mut destination).and_then(|backup| backup.step(-1)).map_err(|error| format!("DB の複製: {error}"))?;
        if step != StepResult::Done {
            return Err("DB の複製を完了できませんでした。旧版を終了し、新しい保存先を指定して再試行してください".into());
        }
        drop(self);
        // Publish a standalone file. SQLite needs no WAL or journal beside the copy.
        let journal: String = destination.query_row("PRAGMA journal_mode = DELETE", [], |row| row.get(0)).map_err(|error| error.to_string())?;
        if !journal.eq_ignore_ascii_case("delete") {
            return Err("複製した DB のジャーナルを閉じられませんでした".into());
        }
        let check: String = destination.query_row("PRAGMA quick_check(1)", [], |row| row.get(0)).map_err(|error| format!("複製の整合性検査: {error}"))?;
        if check != "ok" {
            return Err("複製した DB が SQLite の整合性検査に失敗しました".into());
        }
        destination.close().map_err(|(_, error)| format!("複製した DB を閉じる: {error}"))
    }
}
