// src/tool_runs/os/process_exit_pidfd.rs: a child's end as an open file on Linux (build-targets.json
// `process_exit: "pidfd"`): pidfd_open(2), Linux 5.3 and later. The file becomes readable (POLLIN) once the process has
// ended, and stays readable; it never reaps the process, so the caller still reaps it itself after its last group signal.

use super::{ProcessExit, This};
use std::{fs, os::fd::FromRawFd};

impl ProcessExit for This {
    const IMPLEMENTATION: Option<&'static str> = Some("pidfd");

    /// A kernel older than 5.3 (ENOSYS), a process already reaped (ESRCH) or no open file number left answers `None`.
    fn exit_file(pid: u32) -> Option<fs::File> {
        let pid = libc::pid_t::try_from(pid).ok().filter(|pid| *pid > 0)?;
        // SAFETY: pidfd_open(2) takes a process id and flags and returns a new open file number (close-on-exec) or -1.
        let opened = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        let fd = libc::c_int::try_from(opened).ok().filter(|fd| *fd >= 0)?;
        // SAFETY: pidfd_open(2) just returned this open file number, owned by nothing else.
        Some(unsafe { fs::File::from_raw_fd(fd) })
    }
}
