//! Finite, allowlisted source reads on an already selected POSIX SSH surface.
use super::{GitCommand, GitOperation, GitRunner, NativeReaderError as Error, SourceIo, collect_with};
use crate::topology::{
    TopologyLimits,
    adapters::remote::{self, RemotePlatform, RemoteRequest, RemoteRuntimeKind, RemoteSourceCheckout},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    ffi::CString,
    fs::File,
    io::{self, Read},
    os::fd::{AsRawFd, FromRawFd},
    path::{Component, Path},
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    scope_id: String,
    observed_at_ms: i64,
    roots: Vec<String>,
    configs: Vec<Value>,
    source_allowlist: Vec<RemoteSourceCheckout>,
    git_program: Option<String>,
    limits: TopologyLimits,
    work_timeout_ms: u64,
    cursor: Option<Value>,
    expected_runtime: RemoteRuntimeKind,
    expected_distro: Option<String>,
    expected_identity_hash: Option<String>,
}

// Each component is opened relative to its held parent. A symlink, device,
// socket, or FIFO never becomes a source buffer.
fn open_path(path: &Path, directory: bool) -> Result<File, Error> {
    let mut parts = path.components().peekable();
    if parts.next() != Some(Component::RootDir) {
        return Err(Error::Policy);
    }
    let mut parent = File::open("/").map_err(|_| Error::Source)?;
    while let Some(part) = parts.next() {
        let Component::Normal(part) = part else { return Err(Error::Policy) };
        let name = CString::new(part.as_encoded_bytes()).map_err(|_| Error::Policy)?;
        let mut flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
        if directory || parts.peek().is_some() {
            flags |= libc::O_DIRECTORY
        }
        // SAFETY: parent and the single NUL-terminated component live across openat.
        #[allow(unsafe_code)]
        let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(Error::Source);
        }
        // SAFETY: successful openat returns a new owned descriptor.
        #[allow(unsafe_code)]
        {
            parent = unsafe { File::from_raw_fd(fd) };
        }
    }
    Ok(parent)
}

/// Serializes standalone reader termination with Git spawn, kill and wait.
#[derive(Clone, Default)]
pub struct GitLifecycle(Arc<Mutex<bool>>);
impl GitLifecycle {
    pub fn close(&self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = true;
    }
}
struct Posix {
    git: GitLifecycle,
    runtime: tokio::runtime::Runtime,
}
impl SourceIo for Posix {
    fn identity_hash(&self) -> Result<String, Error> {
        Ok(super::remote::identity_hash(&crate::nodes::local_host()))
    }
    fn system_directories(&self) -> Result<(String, String), Error> {
        Err(Error::Unsupported)
    }
    fn verify_checkout(&self, root: &str, checkout: &str, _: Instant) -> Result<(), Error> {
        let dot_git = open_path(&Path::new(root).join(checkout).join(".git"), false)?;
        let typ = dot_git.metadata().map_err(|_| Error::Source)?.file_type();
        if typ.is_dir() || typ.is_file() { Ok(()) } else { Err(Error::Source) }
    }
    fn read_approved(&self, root: &str, path: &str, maximum: usize, _: Instant) -> Result<Vec<u8>, Error> {
        let f = open_path(&Path::new(root).join(path), false)?;
        let meta = f.metadata().map_err(|_| Error::Source)?;
        if !meta.is_file() || meta.len() != maximum as u64 {
            return Err(Error::Source);
        }
        let mut data = Vec::new();
        f.take(maximum as u64 + 1).read_to_end(&mut data).map_err(|_| Error::Source)?;
        Ok(data)
    }
}
impl GitRunner for Posix {
    fn run(&self, q: &GitCommand) -> Result<Vec<u8>, Error> {
        let directory = open_path(Path::new(q.directory()), true)?;
        let mut cmd = tokio::process::Command::new(q.program());
        cmd.args(q.arguments())
            .env_clear()
            .envs(q.environment().iter().cloned())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if let Some(parent) = Path::new(q.directory()).parent() {
            cmd.env("GIT_CEILING_DIRECTORIES", parent);
        }
        // SAFETY: fchdir is async-signal-safe and the child inherits this descriptor before exec.
        #[allow(unsafe_code)]
        unsafe {
            cmd.pre_exec(move || if libc::fchdir(directory.as_raw_fd()) == 0 { Ok(()) } else { Err(io::Error::last_os_error()) });
        }
        // Hold the gate until the bounded runner has killed and reaped Git.
        // The watchdog can still interrupt unrelated filesystem or pipe I/O.
        let closed = self.git.0.lock().unwrap_or_else(|e| e.into_inner());
        if *closed {
            return Err(Error::Timeout);
        }
        let budget = q.deadline().checked_duration_since(Instant::now()).ok_or(Error::Timeout)?.min(Duration::from_secs(3));
        let result = self.runtime.block_on(crate::collect::run_bounded_portable(cmd, &[], budget, q.stdout_limit(), q.stderr_limit()));
        if result.timed_out {
            return Err(Error::Timeout);
        }
        if result.output_limited {
            return Err(Error::Limit);
        }
        if result.code == Some(0) || (q.operation() == GitOperation::Origin && result.code == Some(1) && result.stdout.is_empty() && result.stderr.is_empty()) {
            Ok(result.stdout)
        } else {
            Err(Error::Git)
        }
    }
}

fn runtime() -> Result<(RemoteRuntimeKind, Option<String>), Error> {
    #[cfg(target_os = "linux")]
    {
        fn small(path: &str) -> Result<String, Error> {
            let mut text = String::new();
            File::open(path).and_then(|f| f.take(65537).read_to_string(&mut text)).map_err(|_| Error::Identity)?;
            if text.len() > 65536 {
                return Err(Error::Identity);
            }
            Ok(text)
        }
        if small("/proc/sys/kernel/osrelease")?.to_ascii_lowercase().contains("microsoft") {
            let release = small("/etc/os-release")?;
            let distro = release
                .lines()
                .find_map(|l| l.strip_prefix("ID="))
                .map(|id| id.trim().trim_matches(['\'', '"']))
                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))
                .ok_or(Error::Identity)?;
            return Ok((RemoteRuntimeKind::Wsl, Some(distro.to_owned())));
        }
    }
    Ok((RemoteRuntimeKind::Native, None))
}

/// Read a private request and emit only the completed, validated capture.
pub fn read(input: &[u8], started: Instant, outer: Duration, git: GitLifecycle) -> Result<Vec<u8>, Error> {
    let r: Request = super::super::windows_reader::strict_json(input).map_err(|_| Error::Policy)?;
    if r.work_timeout_ms == 0 || r.work_timeout_ms > r.limits.remote_timeout_seconds.saturating_mul(1000) || input.len() > r.limits.file_bytes {
        return Err(Error::Limit);
    }
    let end =
        started.checked_add(Duration::from_millis(r.work_timeout_ms).min(outer.saturating_sub((outer / 5).min(Duration::from_secs(3))))).ok_or(Error::Limit)?;
    let (kind, distro) = runtime()?;
    if r.expected_runtime != kind || r.expected_distro != distro {
        return Err(Error::Identity);
    }
    let mut request = RemoteRequest {
        scope_id: r.scope_id,
        alias: String::new(),
        expected_identity_hash: r.expected_identity_hash,
        platform: RemotePlatform::Posix,
        expected_runtime: kind,
        expected_distro: distro.clone(),
        cursor: r.cursor,
        roots: r.roots,
        configs: r.configs,
        source_allowlist: Some(r.source_allowlist),
        python_program: String::new(),
        windows_reader_program: None,
        windows_native_artifacts: None,
        git_program: Some(r.git_program.unwrap_or_else(|| "/usr/bin/git".into())),
        observed_at_ms: r.observed_at_ms,
        limits: r.limits,
    };
    remote::validate_collection(&request).map_err(|_| Error::Policy)?;
    let fingerprint = remote::selection_fingerprint(&request);
    let approved = request.source_allowlist.as_ref().ok_or(Error::Policy)?;
    let total = approved.iter().map(|repo| repo.manifests.len().max(1)).sum::<usize>();
    let (start, width) = match &request.cursor {
        None => (0, total),
        Some(cursor) => remote::native_cursor(&request, cursor).ok_or(Error::Policy)?,
    };
    let mut position = 0;
    let mut page = Vec::new();
    let mut fragment = Vec::new();
    let mut end_index = start;
    for repo in approved {
        let count = repo.manifests.len().max(1);
        if start < position + count && end_index < start + width && page.len() < request.limits.repositories_per_environment {
            let first = start.saturating_sub(position);
            let length = (count - first).min(start + width - end_index);
            let manifests = if repo.manifests.is_empty() { vec![] } else { repo.manifests[first..first + length].to_vec() };
            fragment.push(first > 0 || length < count);
            page.push(RemoteSourceCheckout {
                root_index: repo.root_index,
                relative_path: repo.relative_path.clone(),
                expected_head: repo.expected_head.clone(),
                manifests,
            });
            end_index += length;
        }
        position += count;
        if end_index >= start + width || page.len() >= request.limits.repositories_per_environment {
            break;
        }
    }
    request.source_allowlist = Some(page);
    request.cursor = None;
    let posix = Posix { git, runtime: tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|_| Error::Source)? };
    let cursor = |index, width| json!({"version":2,"fingerprint":fingerprint,"index":index,"width":width});
    let encode = |capture| {
        let mut out = serde_json::to_value(capture).map_err(|_| Error::Source)?;
        out["runtime"] = json!({"kind":kind,"platform":"posix","kernel_wsl":kind==RemoteRuntimeKind::Wsl,"distro":distro});
        out["schema"] = json!("katala_topology_capture.v1");
        let bytes = serde_json::to_vec(&out).map_err(|_| Error::Source)?;
        if bytes.len() > request.limits.stdout_bytes {
            return Err(Error::Limit);
        }
        Ok(bytes)
    };
    let result = collect_with(&request, end, &posix, &posix).and_then(|mut capture| {
        if Instant::now() >= end {
            return Err(Error::Timeout);
        }
        for (repo, is_fragment) in capture.repositories.iter_mut().zip(fragment) {
            if is_fragment {
                repo.failures.push(crate::topology::Failure::new(crate::topology::FailureCode::LimitReached, "continued-fragment"));
            }
        }
        if end_index < total {
            capture.progress = Some(cursor(end_index, width));
            capture.failures.push(crate::topology::Failure::new(crate::topology::FailureCode::LimitReached, "continued-fragment"));
        }
        encode(capture)
    });
    match result {
        Err(Error::Timeout | Error::Limit) if end_index - start > 1 => {
            // No bytes from the failed attempt leave this process. The next run
            // retries the same first item with a strictly smaller finite page.
            let mut capture = remote::empty_capture(&request);
            let identity = posix.identity_hash()?;
            if request.expected_identity_hash.as_ref().is_some_and(|h| *h != identity) {
                return Err(Error::Identity);
            }
            capture.target_identity = Some(identity);
            capture.progress = Some(cursor(start, (end_index - start).div_ceil(2)));
            capture.failures.push(crate::topology::Failure::new(crate::topology::FailureCode::LimitReached, "continued-fragment"));
            encode(capture)
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn watchdog_waits_for_active_child_and_prevents_another_spawn() {
        let dir = std::env::temp_dir().canonicalize().unwrap().join(format!("git-watchdog-{}-{}", std::process::id(), crate::db::now_ms()));
        fs::create_dir(&dir).unwrap();
        let script = dir.join("fixture");
        fs::write(&script, "#!/bin/sh\necho $$ > pid\nexec /bin/sleep 10\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
        let q = GitCommand {
            program: script.to_str().unwrap().into(),
            directory: dir.to_str().unwrap().into(),
            operation: GitOperation::Head,
            environment: vec![],
            platform: RemotePlatform::Posix,
            deadline: Instant::now() + Duration::from_secs(2),
            stdout_limit: 32,
            stderr_limit: 32,
        };
        let gate = GitLifecycle::default();
        let posix = Posix { git: gate.clone(), runtime: tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap() };
        std::thread::scope(|scope| {
            let active = scope.spawn(|| posix.run(&q));
            while !dir.join("pid").exists() && Instant::now() < q.deadline() {
                std::thread::sleep(Duration::from_millis(10));
            }
            gate.close();
            assert!(matches!(active.join().unwrap(), Err(Error::Timeout)));
        });
        let pid = fs::read_to_string(dir.join("pid")).unwrap().trim().parse::<i32>().unwrap();
        // SAFETY: signal zero only checks whether the fixture PID still exists.
        #[allow(unsafe_code)]
        let status = unsafe { libc::kill(pid, 0) };
        assert_eq!(status, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
        fs::remove_file(dir.join("pid")).unwrap();
        assert!(matches!(posix.run(&q), Err(Error::Timeout)));
        assert!(!dir.join("pid").exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
