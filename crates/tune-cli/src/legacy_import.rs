use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use same_file::Handle;
use serde_json::json;
use tune_core::db::{DB_FILE, LegacyDbSnapshot};

const USAGE: &str = "使い方: tune import-legacy-db --source <旧データディレクトリ> --destination <新規データディレクトリ>";

pub fn main(args: &[OsString]) -> ExitCode {
    let (source, destination) = match args {
        [first, a, second, b] if first == "--source" && second == "--destination" => (Path::new(a), Path::new(b)),
        [first, a, second, b] if first == "--destination" && second == "--source" => (Path::new(b), Path::new(a)),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    if [source, destination].iter().any(|path| !path.is_absolute()) {
        eprintln!("旧データディレクトリと新規保存先には絶対パスを指定してください");
        return ExitCode::from(2);
    }
    match import(source, destination) {
        Ok(()) => {
            super::print(&json!({
                "ok":true,"database":DB_FILE,"integrity":"quick-check-ok","gpui_compatibility":"not-verified"
            }));
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(1)
        }
    }
}

fn import(source: &Path, destination: &Path) -> Result<(), String> {
    let source = source.canonicalize().map_err(|error| format!("旧データディレクトリの確認: {error}"))?;
    let name = destination.file_name().ok_or("新規ディレクトリの名前を指定してください")?;
    let parent = destination.parent().ok_or("保存先の親ディレクトリを指定してください")?;
    let destination = parent.canonicalize().map_err(|error| format!("保存先の親ディレクトリを確認: {error}"))?.join(name);
    if destination.starts_with(&source) {
        return Err("旧データディレクトリとは別の保存先を指定してください".into());
    }
    match destination.symlink_metadata() {
        Ok(_) => return Err("保存先はすでに存在します。新規ディレクトリを指定してください".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("保存先の確認: {error}")),
    }
    let snapshot = LegacyDbSnapshot::open(&source)?;

    // Never accept an existing directory (even if empty), and never create its parents.
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = builder;
        builder.mode(0o700);
        builder
    };
    builder.create(&destination).map_err(|error| format!("新規保存先を作る: {error}"))?;
    let directory_identity = Handle::from_path(&destination).map_err(|error| format!("新規保存先の同一性を確認: {error}"))?;
    let mut staging =
        tempfile::Builder::new().prefix(".legacy-import-").tempfile_in(&destination).map_err(|error| format!("複製の一時ファイルを作る: {error}"))?;
    let staged_identity = Handle::from_file(staging.as_file().try_clone().map_err(|error| error.to_string())?).map_err(|error| error.to_string())?;
    let copied = snapshot.copy_into(staging.path()).and_then(|()| staging.as_file().sync_all().map_err(|error| format!("複製を書き出す: {error}")));
    if !destination.symlink_metadata().is_ok_and(|meta| meta.is_dir())
        || !Handle::from_path(&destination).is_ok_and(|handle| handle == directory_identity)
        || !staging.path().symlink_metadata().is_ok_and(|meta| meta.is_file())
        || !Handle::from_path(staging.path()).is_ok_and(|handle| handle == staged_identity)
    {
        // The name may now point to a different file. Disarm temporary-file removal.
        staging.disable_cleanup(true);
        return Err("新規保存先または複製の一時ファイルが入れ替わりました".into());
    }
    copied?;
    staging.persist_noclobber(destination.join(DB_FILE)).map_err(|error| format!("複製を保存する: {}", error.error))?;
    Ok(())
}
