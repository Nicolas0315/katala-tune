//! Finite, allowlisted source reads on an already selected POSIX SSH surface.
use super::{GitCommand, GitOperation, GitRunner, NativeReaderError as Error, SourceIo, collect_with};
use crate::topology::{
    TopologyLimits,
    adapters::remote::{RemotePlatform, RemoteRequest, RemoteRuntimeKind, RemoteSourceCheckout},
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

struct Posix {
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
pub fn read(input: &[u8], started: Instant) -> Result<Vec<u8>, Error> {
    let r: Request = super::super::windows_reader::strict_json(input).map_err(|_| Error::Policy)?;
    if r.work_timeout_ms == 0 || r.work_timeout_ms > r.limits.remote_timeout_seconds.saturating_mul(1000) || input.len() > r.limits.file_bytes {
        return Err(Error::Limit);
    }
    let end = started.checked_add(Duration::from_millis(r.work_timeout_ms)).ok_or(Error::Limit)?;
    let (kind, distro) = runtime()?;
    if r.expected_runtime != kind || r.expected_distro != distro {
        return Err(Error::Identity);
    }
    let request = RemoteRequest {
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
        posix_reader: String::new(),
        windows_reader_program: None,
        git_program: Some(r.git_program.unwrap_or_else(|| "/usr/bin/git".into())),
        observed_at_ms: r.observed_at_ms,
        limits: r.limits,
    };
    let posix = Posix { runtime: tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|_| Error::Source)? };
    let capture = collect_with(&request, end, &posix, &posix)?;
    let mut out = serde_json::to_value(capture).map_err(|_| Error::Source)?;
    out["runtime"] = json!({"kind":kind,"platform":"posix","kernel_wsl":kind==RemoteRuntimeKind::Wsl,"distro":distro});
    out["schema"] = json!("katala_topology_capture.v1");
    let bytes = serde_json::to_vec(&out).map_err(|_| Error::Source)?;
    if bytes.len() > request.limits.stdout_bytes || Instant::now() >= end {
        return Err(Error::Limit);
    }
    Ok(bytes)
}
