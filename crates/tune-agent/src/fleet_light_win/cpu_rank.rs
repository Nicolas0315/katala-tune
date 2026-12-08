//! Cumulative CPU time from the census. Only disclose values accessible through
//! the same limited-query handle and process-times API as Windows PowerShell.
use serde_json::{Value, json};
use tune_agent::FleetProcess;
use windows_sys::Win32::{
    Foundation::{CloseHandle, FILETIME},
    System::Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
};

#[allow(unsafe_code)]
fn creation_time(pid: u32) -> Option<i64> {
    if pid == 0 {
        return None;
    }
    // No debug privilege adjustment: match the rights of the collecting user.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return None;
    }
    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    let read = unsafe { GetProcessTimes(h, &mut created, &mut exited, &mut kernel, &mut user) };
    unsafe {
        CloseHandle(h);
    }
    (read != 0).then(|| (i64::from(created.dwHighDateTime) << 32) | i64::from(created.dwLowDateTime))
}

pub(super) fn collect(processes: &[FleetProcess]) -> Value {
    rank(processes, creation_time)
}

fn rank(processes: &[FleetProcess], mut created: impl FnMut(u32) -> Option<i64>) -> Value {
    let mut rows: Vec<_> = processes.iter().collect();
    rows.sort_unstable_by_key(|p| std::cmp::Reverse(p.cpu_ticks));
    let mut eligible = Vec::new();
    let mut missing = Vec::new();
    let mut tied = false;
    // Match .NET Framework TimeSpan.TotalSeconds, including double precision ties.
    let seconds = |ticks: i64| ticks as f64 * 1e-7;
    for p in rows {
        // A strictly lower census value cannot affect the top ten. Keep all
        // rows in the rare tied path because Windows PowerShell's sort is unstable.
        if eligible.len() == 10 && !tied && p.cpu_ticks.map(seconds) < eligible.last().map(|r: &(u32, i64)| seconds(r.1)) {
            break;
        }
        if let Some(ticks) = p.cpu_ticks
            && created(p.pid) == Some(p.created)
        {
            if eligible.len() <= 10 && eligible.last().is_some_and(|r| seconds(r.1) == seconds(ticks)) {
                tied = true;
            }
            eligible.push((p.pid, ticks));
        } else {
            missing.push(p.pid);
        }
    }
    if tied || eligible.len() < 10 {
        let mut values: Vec<_> = eligible.into_iter().map(|(pid, ticks)| (pid, Some(ticks))).collect();
        values.extend(missing.into_iter().map(|pid| (pid, None)));
        return json!({"mode":"runtime_sort","rows":values});
    }
    eligible.truncate(10);
    json!({"mode":"top","rows":eligible})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn permissions_process_identity_and_measured_zero_are_independent() {
        let p = |pid, t| FleetProcess {
            pid,
            parent: 0,
            session: 0,
            image: "fixture".into(),
            created: 22,
            cpu_ticks: Some(t),
            threads: 0,
            handles: 0,
            working_set: 0,
        };
        let r = rank(&[p(1, 111), p(2, 88), p(3, 0)], |pid| match pid {
            1 => None,
            2 => Some(23),
            _ => Some(22),
        });
        assert_eq!(r["mode"], "runtime_sort");
        assert!(r["rows"].as_array().unwrap().contains(&json!([3, 0])));
        for id in [1, 2] {
            assert!(r["rows"].as_array().unwrap().contains(&json!([id, null])));
        }
        let mut many: Vec<_> = (1..=20).map(|pid| p(pid, i64::from(pid))).collect();
        let mut checked = 0;
        let r = rank(&many, |_| {
            checked += 1;
            Some(22)
        });
        assert_eq!(r["mode"], "top");
        assert_eq!(checked, 10);
        many[19].cpu_ticks = Some(1 << 53);
        many[18].cpu_ticks = Some((1 << 53) + 1);
        assert_eq!(rank(&many, |_| Some(22))["mode"], "runtime_sort");
        many[19].cpu_ticks = Some(20);
        many[18].cpu_ticks = Some(19);
        many[0].cpu_ticks = Some(11);
        let r = rank(&many, |_| Some(22));
        assert_eq!(r["mode"], "runtime_sort");
        assert_eq!(r["rows"].as_array().unwrap().len(), 20);
    }
}
