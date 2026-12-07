//! Standalone stdin/stdout probe. Never opens the application DB or a fleet ledger.
use std::{process::ExitCode, time::Instant};
#[cfg(not(unix))]
pub fn main(_: &[String], _: Instant) -> ExitCode {
    ExitCode::from(2)
}
#[cfg(unix)]
pub fn main(args: &[String], started: Instant) -> ExitCode {
    use std::{
        io::{Read, Write},
        sync::mpsc,
        time::Duration,
    };
    let [flag, value] = args else { return ExitCode::from(2) };
    let Some(ms) = value.parse::<u64>().ok().filter(|ms| flag == "--budget-ms" && (1..=3_600_000).contains(ms) && value == &ms.to_string()) else {
        return ExitCode::from(2);
    };
    use tune_core::topology::adapters::native_reader::{NativeReaderError as E, posix};
    let timeout = Duration::from_millis(ms);
    let gate = posix::GitLifecycle::default();
    let worker_gate = gate.clone();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut data = vec![];
        if std::io::stdin().lock().take(2 * 1024 * 1024 + 1).read_to_end(&mut data).is_err() || data.len() > 2 * 1024 * 1024 || tx.send(None).is_err() {
            return;
        }
        let result = match posix::read(&data, started, timeout, worker_gate) {
            Ok(bytes) => {
                let mut stdout = std::io::stdout().lock();
                if stdout.write_all(&bytes).and_then(|()| stdout.flush()).is_ok() { 0 } else { 74 }
            }
            Err(E::Timeout) => 124,
            Err(E::Limit) => 75,
            Err(E::Unsupported | E::Policy | E::Identity) => 77,
            Err(E::Source | E::Utf8 | E::Git) => 65,
        };
        let _ = tx.send(Some(result));
    });
    let finish = |code| -> ! {
        gate.close();
        // SAFETY: this is a standalone CLI process with no application state.
        // _exit also bounds a worker blocked writing to an unread stdout pipe.
        #[allow(unsafe_code)]
        unsafe {
            libc::_exit(code)
        }
    };
    match rx.recv_timeout(timeout.min(Duration::from_secs(2)).saturating_sub(started.elapsed())) {
        Ok(None) => {}
        Err(mpsc::RecvTimeoutError::Timeout) => finish(124),
        _ => finish(65),
    }
    match rx.recv_timeout(timeout.saturating_sub(started.elapsed())) {
        Ok(Some(code)) => ExitCode::from(code),
        _ => finish(124),
    }
}
