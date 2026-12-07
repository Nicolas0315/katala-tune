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
fn folder_tasks(folder: &ITaskFolder, tx: &Sender<Event>) -> Result<()> {
    // SAFETY: collection indices are one-based and bounded by Count.
    unsafe {
        let tasks = folder.GetTasks(TASK_ENUM_HIDDEN.0)?;
        for index in 1..=tasks.Count()? {
            let event = match tasks.get_Item(&VARIANT::from(index)).and_then(|task| row(&task)) {
                Ok(Some(text)) => Event::Row(text),
                Ok(None) => continue,
                Err(_) => Event::Unavailable,
            };
            if tx.send(event).is_err() {
                break;
            }
        }
    }
    Ok(())
}

#[allow(unsafe_code)]
fn visit(folder: &ITaskFolder, tx: &Sender<Event>) -> Result<()> {
    if folder_tasks(folder, tx).is_err() {
        let _ = tx.send(Event::Unavailable);
    }
    // SAFETY: subfolders and tasks stay on the apartment that created them.
    unsafe {
        let folders = folder.GetFolders(0)?;
        for index in 1..=folders.Count()? {
            let result = folders
                .get_Item(&VARIANT::from(index))
                .and_then(|child| if child.Path()?.to_string().eq_ignore_ascii_case(r"\Microsoft") { Ok(()) } else { visit(&child, tx) });
            if result.is_err() && tx.send(Event::Unavailable).is_err() {
                break;
            }
        }
    }
    Ok(())
}

#[allow(unsafe_code)]
fn collect(tx: &Sender<Event>) -> Result<()> {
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
    std::thread::spawn(move || {
        if collect(&tx).is_err() {
            let _ = tx.send(Event::Unavailable);
        }
        let _ = tx.send(Event::Done);
    });
    let errors = receive(rx, Instant::now() + Duration::from_secs(8), |line| println!("{line}"));
    println!("KT_TASK_ERRORS {errors}");
}

fn receive(rx: mpsc::Receiver<Event>, deadline: Instant, mut emit: impl FnMut(String)) -> u64 {
    let mut errors = 0;
    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        match rx.recv_timeout(remaining) {
            Ok(Event::Row(line)) => emit(line),
            Ok(Event::Unavailable) => errors += 1,
            Ok(Event::Done) => return errors,
            Err(_) => break,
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
        tx.send(Event::Row("observed".into())).unwrap();
        tx.send(Event::Unavailable).unwrap();
        let mut lines = Vec::new();
        assert_eq!(receive(rx, Instant::now() + Duration::from_millis(100), |line| lines.push(line)), 2);
        assert_eq!(lines, ["observed"]);
        drop(tx);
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
