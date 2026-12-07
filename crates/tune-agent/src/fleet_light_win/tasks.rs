//! Read the local Task Scheduler as the current user. No task definitions,
//! arguments, actions, credentials or Microsoft maintenance tasks are read.
use std::sync::mpsc::{self, Sender};
use std::time::{Duration, Instant};
use windows::{
    Win32::{
        Foundation::SYSTEMTIME,
        System::{
            Com::{CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize},
            TaskScheduler::{IRegisteredTask, ITaskFolder, ITaskService, TASK_ENUM_HIDDEN, TASK_STATE_DISABLED, TaskScheduler},
            Variant::{VARIANT, VariantTimeToSystemTime},
        },
    },
    core::{BSTR, Result},
};

enum Event {
    Row(String),
    Unavailable,
    Done,
}

struct Observations(Sender<(Instant, Event)>);

impl Observations {
    fn send(&self, event: Event) -> bool {
        self.0.send((Instant::now(), event)).is_ok()
    }
}

fn show_result(code: u32) -> bool {
    !matches!(code, 0 | 267009 | 267011 | 267014)
}

#[allow(unsafe_code)]
fn row(task: &IRegisteredTask) -> Result<Option<String>> {
    // SAFETY: the scheduler interface is live in this thread's COM apartment.
    unsafe {
        if task.State()? == TASK_STATE_DISABLED {
            return Ok(None);
        }
        let code = task.LastTaskResult()? as u32;
        if !show_result(code) {
            return Ok(None);
        }
        let name = task.Name()?.to_string().replace(['\r', '\n'], " ");
        let mut time = SYSTEMTIME::default();
        if VariantTimeToSystemTime(task.LastRunTime()?, &mut time) == 0 {
            return Err(windows::core::Error::from(windows::Win32::Foundation::E_INVALIDARG));
        }
        let pad = " ".repeat(45usize.saturating_sub(name.encode_utf16().count()));
        Ok(Some(format!("{name}{pad} rc=0x{code:X} last={:02}-{:02} {:02}:{:02}", time.wMonth, time.wDay, time.wHour, time.wMinute)))
    }
}

#[allow(unsafe_code)]
fn folder_tasks(folder: &ITaskFolder, tx: &Observations) -> Result<()> {
    // SAFETY: collection indices are one-based and bounded by Count.
    unsafe {
        let tasks = folder.GetTasks(TASK_ENUM_HIDDEN.0)?;
        for index in 1..=tasks.Count()? {
            let event = match tasks.get_Item(&VARIANT::from(index)).and_then(|task| row(&task)) {
                Ok(Some(text)) => Event::Row(text),
                Ok(None) => continue,
                Err(_) => Event::Unavailable,
            };
            if !tx.send(event) {
                break;
            }
        }
    }
    Ok(())
}

#[allow(unsafe_code)]
fn visit(folder: &ITaskFolder, tx: &Observations) -> Result<()> {
    if folder_tasks(folder, tx).is_err() {
        tx.send(Event::Unavailable);
    }
    // SAFETY: subfolders and tasks stay on the apartment that created them.
    unsafe {
        let folders = folder.GetFolders(0)?;
        for index in 1..=folders.Count()? {
            let result = folders
                .get_Item(&VARIANT::from(index))
                .and_then(|child| if child.Path()?.to_string().eq_ignore_ascii_case(r"\Microsoft") { Ok(()) } else { visit(&child, tx) });
            if result.is_err() && !tx.send(Event::Unavailable) {
                break;
            }
        }
    }
    Ok(())
}

#[allow(unsafe_code)]
fn collect(tx: &Observations) -> Result<()> {
    struct Apartment;
    impl Drop for Apartment {
        fn drop(&mut self) {
            unsafe { CoUninitialize() };
        }
    }
    // SAFETY: new worker thread, local server, current user and no credentials.
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok()?;
        let _apartment = Apartment;
        let service: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
        let empty = VARIANT::default();
        service.Connect(&empty, &empty, &empty, &empty)?;
        visit(&service.GetFolder(&BSTR::from(r"\"))?, tx)
    }
}

pub(crate) fn report() {
    println!("fleet_light_windows_tasks_v1");
    let (tx, rx) = mpsc::channel();
    let deadline = Instant::now() + Duration::from_secs(8);
    std::thread::spawn(move || {
        let tx = Observations(tx);
        if collect(&tx).is_err() {
            tx.send(Event::Unavailable);
        }
        tx.send(Event::Done);
    });
    let errors = receive(rx, deadline, |line| println!("{line}"));
    println!("KT_TASK_ERRORS {errors}");
}

fn receive(rx: mpsc::Receiver<(Instant, Event)>, deadline: Instant, mut emit: impl FnMut(String)) -> u64 {
    let mut errors = 0;
    // The sole producer timestamps events in order. A slow output sink may
    // drain the already-observed prefix after the cutoff, but cannot add work.
    while let Ok((observed, event)) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        if observed > deadline {
            break;
        }
        match event {
            Event::Row(line) => emit(line),
            Event::Unavailable => errors += 1,
            Event::Done => return errors,
        }
    }
    errors + 1
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retains_completed_rows_and_counts_missing_ones_on_deadline() {
        let (tx, rx) = mpsc::channel();
        tx.send((Instant::now(), Event::Row("observed".into()))).unwrap();
        tx.send((Instant::now(), Event::Unavailable)).unwrap();
        let mut lines = Vec::new();
        assert_eq!(receive(rx, Instant::now() + Duration::from_millis(100), |line| lines.push(line)), 2);
        assert_eq!(lines, ["observed"]);
        drop(tx);
    }
    #[test]
    fn slow_output_preserves_the_completed_prefix_without_accepting_late_work() {
        for completed in [false, true] {
            let (tx, rx) = mpsc::channel();
            let at = Instant::now();
            let deadline = at + Duration::from_millis(5);
            for e in [Event::Row("first".into()), Event::Row("second".into()), Event::Unavailable] {
                tx.send((at, e)).unwrap();
            }
            let last = if completed { at } else { deadline + Duration::from_millis(1) };
            if !completed {
                tx.send((last, Event::Row("late".into()))).unwrap();
            }
            tx.send((last, Event::Done)).unwrap();
            let mut lines = Vec::new();
            let errors = receive(rx, deadline, |line| {
                if lines.is_empty() {
                    std::thread::sleep(deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(1));
                }
                lines.push(line);
            });
            assert_eq!(lines, ["first", "second"]);
            assert_eq!(errors, if completed { 1 } else { 2 });
        }
    }
    #[test]
    fn hides_only_the_original_non_failure_codes() {
        for code in [0, 267009, 267011, 267014] {
            assert!(!super::show_result(code));
        }
        for code in [1, 267010, 267012, 0x80070005, u32::MAX] {
            assert!(super::show_result(code));
        }
    }
}
