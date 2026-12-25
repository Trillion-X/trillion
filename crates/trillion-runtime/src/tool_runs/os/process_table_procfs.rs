// src/tool_runs/os/process_table_procfs.rs: the process table from `/proc` (build-targets.json `process_table: "procfs"`).
// Only reads; a gone process is `Ok(None)`, any other failure an error; a listing past its bound is inconclusive.
//
// `/proc` has no list of one group's members (`group_members`): they are found by reading every process's `stat`. Whether
// a run has ended is always asked of a listing made now. A look at a running run's processes may answer from one listing of
// every group shared by every run that looks within the caller's `listed_within`: without it, many runs side by side would each list every
// process of the computer at every look. Each member's memory is still read now.

use super::{ProcessTable, This};
use std::{
    collections::HashMap,
    fs, io,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Every group's members, from one listing of `/proc`, and when that listing was made.
type Listing = (Instant, Arc<HashMap<u32, Vec<u32>>>);

/// The newest listing of every group, shared by the runs that look at their own (`group_members`).
static LISTED: Mutex<Option<Listing>> = Mutex::new(None);

#[cfg(test)]
thread_local! {
    /// How many times this thread listed `/proc` whole: a test counts its own memory reads, not those of the tests beside it.
    pub(crate) static LISTINGS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Whether a process ended before its file in `/proc` was read: its folder is not there, or, when it ended after the file was
/// opened, the read answers ESRCH. Before, that, and the group -1 of one just being cleared away (`every_group`), was
/// no answer about anybody, so a run that had answered well was called unknown because some other program ended just then
/// (1 of 1,000 on a quiet computer).
fn gone(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound || crate::refusal_cause::raw_os_error(error) == Some(libc::ESRCH)
}

impl ProcessTable for This {
    const IMPLEMENTATION: Option<&'static str> = Some("procfs");

    /// Field 22 (`starttime`, clock ticks since boot) of `/proc/<pid>/stat`, split into whole seconds and the rest of
    /// a second in ticks.
    fn started(pid: u32) -> io::Result<Option<(u64, u64)>> {
        let text = match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(text) => text,
            Err(error) if gone(&error) => return Ok(None),
            Err(error) => return crate::io_operation!(Err(error)),
        };
        let unreadable = || io::Error::from(io::ErrorKind::InvalidData);
        // The command name (field 2) sits in parentheses and may hold spaces or ')'. Fields after the last ')'
        // start at field 3, so `starttime` (field 22) is the 20th of them.
        let after = crate::io_operation!(text.rsplit_once(')').ok_or_else(unreadable))?.1;
        let start: u64 = crate::io_operation!(after.split_whitespace().nth(19).and_then(|field| field.parse().ok()).ok_or_else(unreadable))?;
        // SAFETY: sysconf only reads a configuration value.
        let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        let ticks = crate::io_operation!(u64::try_from(ticks).ok().filter(|ticks| *ticks > 0).ok_or_else(unreadable))?;
        Ok(Some((start / ticks, start % ticks)))
    }

    /// From the shared listing when it is at most `listed_within` old, else from a new listing that is then shared: a
    /// process that joined the group after that listing is found by the next one, at most one `listed_within` later.
    fn group_members(pid: u32, listed_within: Duration) -> Option<Vec<u32>> {
        Some(shared_listing(listed_within)?.get(&pid).cloned().unwrap_or_default())
    }

    /// The fourth field of `/proc/loadavg`, `runnable/all`. It counts threads too, of the whole computer.
    fn running() -> Option<usize> {
        fs::read_to_string("/proc/loadavg").ok()?.split_whitespace().nth(3)?.split_once('/')?.1.parse().ok()
    }

    /// Each process's resident memory (`/proc/<pid>/statm` field 2, in pages), summed.
    fn footprint(members: &[u32]) -> u64 {
        // SAFETY: sysconf only reads a configuration value.
        let page = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(0);
        let resident = |member: u32| -> Option<u64> {
            let statm = fs::read_to_string(format!("/proc/{member}/statm")).ok()?;
            Some(statm.split_whitespace().nth(1)?.parse::<u64>().ok()?.saturating_mul(page))
        };
        members.iter().copied().filter_map(resident).fold(0u64, u64::saturating_add)
    }
}

/// Every group's members from a listing at most `within` old: the shared one, or a new one that replaces it. A listing
/// that is inconclusive is never shared.
fn shared_listing(within: Duration) -> Option<Arc<HashMap<u32, Vec<u32>>>> {
    let mut listed = LISTED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, groups)) = listed.as_ref().filter(|(when, _)| when.elapsed() < within) {
        return Some(groups.clone());
    }
    let groups = Arc::new(every_group()?);
    *listed = Some((Instant::now(), groups.clone()));
    Some(groups)
}

/// Every process by the group it is in, from one listing of `/proc`. A process that ends while the list is read is in
/// no group; one that cannot be read, or a listing past its bound, is inconclusive (`None`).
fn every_group() -> Option<HashMap<u32, Vec<u32>>> {
    #[cfg(test)]
    LISTINGS.set(LISTINGS.get() + 1);
    let mut groups: HashMap<u32, Vec<u32>> = HashMap::new();
    for (count, entry) in fs::read_dir("/proc").ok()?.enumerate() {
        if count >= 65536 {
            return None;
        }
        let entry = entry.ok()?;
        let name = entry.file_name();
        let text = name.to_str()?;
        if !text.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let contents = match fs::read_to_string(entry.path().join("stat")) {
            Ok(value) if value.len() <= 16384 => value,
            Err(error) if gone(&error) => continue,
            _ => return None,
        };
        let end = contents.rfind(')')?;
        // Fields after the last ')' start at field 3; field 5 (`pgrp`) is the third of them.
        // One that is just being cleared away is in none, and says -1.
        let group: i64 = contents[end + 1..].split_whitespace().nth(2)?.parse().ok()?;
        let Ok(group) = u32::try_from(group) else { continue };
        groups.entry(group).or_default().push(text.parse().ok()?);
    }
    Some(groups)
}
