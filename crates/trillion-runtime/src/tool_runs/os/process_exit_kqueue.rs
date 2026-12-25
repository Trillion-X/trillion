// src/tool_runs/os/process_exit_kqueue.rs: a child's end as an open file on macOS (build-targets.json
// `process_exit: "kqueue"`): a kqueue of its own holding one EVFILT_PROC NOTE_EXIT event for the process. A kqueue is itself
// readable while it holds an event, so poll(2) waits on it beside the output pipes; the event is never taken from it, so it
// stays readable once the process has ended. It never reaps the process.

use super::{ProcessExit, This};
use std::{
    fs,
    os::fd::{AsRawFd, FromRawFd},
};

impl ProcessExit for This {
    const IMPLEMENTATION: Option<&'static str> = Some("kqueue");

    /// A process already ended before the event was added (ESRCH), or no open file number left, answers `None`.
    fn exit_file(pid: u32) -> Option<fs::File> {
        let pid = libc::pid_t::try_from(pid).ok().filter(|pid| *pid > 0)?;
        // SAFETY: kqueue(2) returns a new open file number or -1.
        let queue = unsafe { libc::kqueue() };
        if queue < 0 {
            return None;
        }
        // SAFETY: kqueue(2) just returned this open file number, owned by nothing else.
        let file = unsafe { fs::File::from_raw_fd(queue) };
        // A kqueue is not inherited across fork(2); close-on-exec keeps it out of an exec without one too.
        // SAFETY: a valid open file number this process owns.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return None;
        }
        let change = libc::kevent {
            ident: pid as libc::uintptr_t,
            filter: libc::EVFILT_PROC,
            flags: libc::EV_ADD,
            fflags: libc::NOTE_EXIT,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        // SAFETY: one valid change, no event list, no timeout: the call only adds the event.
        let added = unsafe { libc::kevent(file.as_raw_fd(), &change, 1, std::ptr::null_mut(), 0, std::ptr::null()) };
        (added == 0).then_some(file)
    }
}
