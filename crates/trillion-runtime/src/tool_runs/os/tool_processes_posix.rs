// src/tool_runs/os/tool_processes_posix.rs: tool processes on POSIX (build-targets.json `tool_processes: "posix"`): each run
// leads its own process group, gets only the open file numbers it is given, and is bounded and stopped with its whole group.
// What left the group ends too, where the computer's binding can tell whose it is (crates/computer-binding `end`): on a Mac by
// the run's sandbox, on Linux from 6.12 on by the run's ender. Where it cannot, the report says so (`only_group_ended`).
// Never signal after reap; a permission failure never proves a process gone; an Unknown report stays unknown.

use super::{OwnerFiles, ProcessExit, ProcessTable, This, ToolProcesses};
use crate::tool_runs::*;
use computer_binding::Runs;
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{fs::PermissionsExt, process::ExitStatusExt},
    },
    path::PathBuf,
    sync::{atomic::AtomicU64, OnceLock},
    thread,
    time::{Duration, Instant},
};

/// How often a run's leader is looked at when the computer cannot tell this process of its end (os.rs `ProcessExit`
/// absent), and while a stopped group is cleaned up.
const POLL: Duration = Duration::from_millis(5);
/// The longest one wait for output or the leader's end lasts when the computer tells this process of the leader's end:
/// the wait ends at once on output, the end of a pipe or the leader's end, at the run's limit, its caller's deadline and
/// its next memory read; only a stop (`Stop`, flags nothing wakes) is seen up to this late, and a run that starts programs
/// without end or fills the disk. Looking every 5 ms (`POLL`) would wake the computer 200 times a second for each run,
/// with nothing to do. A run once started 800 programs in 55 ms on a busy Mac (load 144), so
/// the 500 ms this was let one take every process the person may have (10,666) between two looks.
const STOP_LOOK: Duration = Duration::from_millis(100);
/// The most processes one run may have at once. No tool comes near: the largest group of any program on a busy Mac had 161
/// (Dec 24 2026), and the Mac's own bound for everything a person runs is 10,666 there (2,666 on a small one). A run can pass it
/// by what it starts between two looks; only a limit of the computer's own (a container's pids limit) has no such gap.
const MOST_PROCESSES: usize = 1000;
/// How often a run's processes are counted when the computer as a whole did not grow enough for it to have reached the most.
const COUNT_AGAIN: Duration = Duration::from_secs(5);
/// A run may not take a disk below this many free bytes: five seconds of writing at 1 GB/s, so trillion, its records and
/// the person's programs go on.
const KEEP_FREE: u64 = 5_000_000_000;
/// It is the run that filled the disk when it wrote at least this much; a disk others filled ends nobody's run.
const OWN_SHARE: u64 = 1_000_000_000;
/// How often its folders are measured while the disk is almost full.
const MEASURE_AGAIN: Duration = Duration::from_secs(1);
const TERM_GRACE: Duration = Duration::from_millis(250);
const CLEANUP_BOUND: Duration = Duration::from_millis(1500);

fn nonblocking(pipe: &impl AsRawFd) -> io::Result<()> {
    let fd = pipe.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return crate::io_operation!(Err(io::Error::last_os_error()));
    }
    Ok(())
}

/// Wait until either open output pipe can be read (data, or its end, which a process's exit brings), or the leader's
/// `exit` file can (os.rs `ProcessExit`: it has ended), at most `wait`: the loop in `execute` looks at the leader, the
/// stop flags, the memory and the deadlines between waits and chooses `wait` so none of those is seen late (`STOP_LOOK`).
/// Without an exit file the wait is `POLL`, the tick the leader is looked at on; with neither pipe nor exit file there
/// is nothing to wait on but the leader's own exit, a moment off: one millisecond.
fn await_output(stdout: &Option<impl AsRawFd>, stderr: &Option<impl AsRawFd>, exit: Option<&fs::File>, wait: Duration) {
    #[cfg(any(test, feature = "test-support"))]
    crate::tool_runs::observation::observe_wait();
    let mut waiting: Vec<libc::pollfd> = [
        stdout.as_ref().map(AsRawFd::as_raw_fd),
        stderr.as_ref().map(AsRawFd::as_raw_fd),
        exit.map(AsRawFd::as_raw_fd),
    ]
    .into_iter()
    .flatten()
    .map(|fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    })
    .collect();
    if waiting.is_empty() {
        return thread::sleep(Duration::from_millis(1));
    }
    // Whole milliseconds, rounded up, so a wait shorter than one is not a wait of none.
    let milliseconds = libc::c_int::try_from(wait.as_micros().div_ceil(1000)).unwrap_or(libc::c_int::MAX);
    // SAFETY: `waiting` is a valid array of `len` pollfd structures that lives through the call.
    let ready = unsafe {
        libc::poll(
            waiting.as_mut_ptr(),
            waiting.len() as libc::nfds_t,
            milliseconds,
        )
    };
    if ready < 0 {
        thread::sleep(POLL);
    }
}

fn group_exists(pid: u32) -> bool {
    if pid <= 1 || pid > i32::MAX as u32 {
        return true;
    }
    (unsafe { libc::kill(-(pid as i32), 0) }) == 0
        || crate::refusal_cause::raw_os_error(&(io::Error::last_os_error())) != Some(libc::ESRCH)
}
fn signal_group(pid: u32, signal: i32) {
    if pid > 1 && pid <= i32::MAX as u32 {
        let _result = unsafe { libc::kill(-(pid as i32), signal) };
        #[cfg(any(test, feature = "test-support"))]
        crate::tool_runs::observation::observe_signal(pid, signal, _result);
    }
}

// WNOWAIT leaves the actual child's incarnation unreaped. Its numeric PID
// therefore cannot be reused while this owner still sends group signals.
fn leader_exited(pid: u32) -> io::Result<bool> {
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let result = unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if result < 0 {
        return crate::io_operation!(Err(io::Error::last_os_error()));
    }
    Ok(unsafe { info.si_pid() } == pid as libc::pid_t)
}

/// Read what `pipe` holds now into `output` (at most 16 reads, so a continuously writing child cannot postpone the
/// deadline check), counting every byte in `observed`. True when the pipe has ended; `refused` is set when `output`
/// could keep no more.
fn drain(
    pipe: &mut impl Read,
    error: bool,
    output: &mut dyn Output,
    observed: &mut u64,
    refused: &mut bool,
) -> io::Result<bool> {
    let mut bytes = [0u8; 8192];
    for _ in 0..16 {
        match pipe.read(&mut bytes) {
            Ok(0) => return Ok(true),
            Ok(n) => {
                *observed = observed.saturating_add(n as u64);
                if !*refused && !output.take(&bytes[..n], error) {
                    *refused = true;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return crate::io_operation!(Err(e)),
        }
    }
    Ok(false)
}
/// Drain both pipes; an ended pipe is closed. True when either could not be read.
fn capture(
    child_out: &mut Option<fs::File>,
    child_err: &mut Option<fs::File>,
    output: &mut dyn Output,
    observed: &mut u64,
    refused: &mut bool,
) -> bool {
    let mut failed = false;
    for (pipe, error) in [(child_out, false), (child_err, true)] {
        if let Some(open) = pipe {
            match drain(open, error, output, observed, refused) {
                Ok(true) => *pipe = None,
                Ok(false) => {}
                Err(_) => {
                    *pipe = None;
                    failed = true;
                }
            }
        }
    }
    failed
}

/// One started tool process: its id (the leader of its own process group) and this process's ends of its pipes.
struct Started {
    pid: u32,
    stdin: Option<fs::File>,
    stdout: fs::File,
    stderr: fs::File,
}

/// What one process starts as: its program inside the boundary the computer's binding rendered for it (`profile`), its arguments, exact environment, working
/// folder, whether its input is a pipe (else /dev/null), and the open file numbers it is given beyond 0-2 (target, this
/// process's end). Every command starts through it, as a fresh process.
pub(super) struct Launch<'a> {
    pub(super) executable: &'a std::path::Path,
    pub(super) args: &'a [String],
    pub(super) profile: &'a str,
    pub(super) environment: &'a [(&'a str, &'a str)],
    pub(super) cwd: &'a std::path::Path,
    pub(super) input: bool,
    pub(super) given: &'a [(i32, &'a fs::File)],
    pub(super) run: Option<Runs>,
}

/// What a run started now is called, so that its processes can be found again (`Runs`); `None` when this process cannot read
/// its own start, without which the name could be another engine's.
fn next_run() -> Option<Runs> {
    static STARTED: OnceLock<Option<(u64, u64)>> = OnceLock::new();
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let engine = (std::process::id(), (*STARTED.get_or_init(|| process_started(std::process::id())))?);
    Some(Runs { engine, only: Some(NEXT.fetch_add(1, Ordering::Relaxed)) })
}

/// Every process of a run: wherever it moved where the computer's binding can tell, else its group.
fn members(run: &Option<Runs>, pid: u32, within: Duration) -> Option<Vec<u32>> {
    let told = run.as_ref().and_then(|run| super::binding()?.members(run, within));
    told.or_else(|| This::group_members(pid, within))
}

/// Whether the files beneath `folders` that were made or changed since `began` (since 1970; the change time, which no
/// program can set) hold at least `share` bytes. Links are not followed.
fn wrote_since(folders: &[PathBuf], began: Duration, share: u64) -> bool {
    use std::os::unix::fs::MetadataExt;
    let (mut left, mut bytes) = (folders.to_vec(), 0u64);
    while let Some(folder) = left.pop() {
        for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
            let Ok(facts) = entry.metadata() else { continue };
            if facts.is_dir() {
                left.push(entry.path());
            } else if (facts.ctime(), facts.ctime_nsec()) >= (began.as_secs() as i64, i64::from(began.subsec_nanos())) {
                bytes = bytes.saturating_add(facts.blocks().saturating_mul(512));
                if bytes >= share {
                    return true;
                }
            }
        }
    }
    bytes >= share
}

/// The environment a command's process starts with: the command's own, then its network's, then its secrets'
/// (`validate` keeps the names apart).
fn environment_of(spec: &ToolCommand) -> Vec<(&str, &str)> {
    let mut environment: BTreeMap<&str, &str> = BTreeMap::new();
    environment.extend(
        spec.environment
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
    );
    environment.extend(
        spec.bound
            .environment
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
    );
    environment.extend(
        spec.held
            .environment
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
    );
    environment.into_iter().collect()
}

/// The lowest open file number a child's end is moved to before the start: above every number a child is given
/// (0-2 and `HELD_DESCRIPTORS`), so placing one end never overwrites another end not yet placed.
const STAGED_FROM: i32 = 64;

/// `file` moved above the open file numbers a child is given, close-on-exec in this process.
fn staged(file: fs::File) -> io::Result<fs::File> {
    // SAFETY: F_DUPFD_CLOEXEC returns a new open file number this process owns, or -1.
    let high = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, STAGED_FROM) };
    if high < 0 {
        return crate::io_operation!(Err(io::Error::last_os_error()));
    }
    // SAFETY: F_DUPFD_CLOEXEC just returned this open file number, owned by nothing else.
    Ok(unsafe { fs::File::from_raw_fd(high) })
}

/// A pipe (read end, write end), both close-on-exec in this process. This platform has no atomic pipe2(2), so a
/// process another thread starts between pipe(2) and the flag could inherit the ends; no tool process can, since
/// each starts with only the open file numbers it is given (`start`).
fn private_pipe() -> io::Result<(fs::File, fs::File)> {
    let mut ends = [0; 2];
    // SAFETY: `ends` holds the two open file numbers pipe(2) writes.
    if unsafe { libc::pipe(ends.as_mut_ptr()) } != 0 {
        return crate::io_operation!(Err(io::Error::last_os_error()));
    }
    // SAFETY: pipe(2) just returned these two open file numbers, owned by nothing else.
    let (read, write) = unsafe {
        (
            fs::File::from_raw_fd(ends[0]),
            fs::File::from_raw_fd(ends[1]),
        )
    };
    for end in [&read, &write] {
        // SAFETY: a valid open file number this process owns.
        if unsafe { libc::fcntl(end.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return crate::io_operation!(Err(io::Error::last_os_error()));
        }
    }
    Ok((read, write))
}

/// Wait for `pid` (a child of this process that has exited) and take its status.
fn reap(pid: u32) -> Option<std::process::ExitStatus> {
    let pid = libc::pid_t::try_from(pid).ok()?;
    let mut status = 0;
    loop {
        // SAFETY: `status` is valid memory for waitpid(2) to write.
        let result = unsafe { libc::waitpid(pid, &mut status, 0) };
        if result == pid {
            return Some(std::process::ExitStatus::from_raw(status));
        }
        if result < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return None;
    }
}

/// Whether nothing of a run goes on. `ended` is the binding's answer about everyone of the run, its first process too
/// (`ComputerBinding::end`); without one the first process has to be cleared away and its group gone. A first process that got
/// its end but is still being taken apart by the computer runs nothing any more (a Mac at load 90: 4 of 1,500 took
/// more than `CLEANUP_BOUND`, and their runs answered as if something might go on).
fn nothing_goes_on(ended: Option<bool>, killed: bool, reaped: bool, group_left: bool) -> bool {
    match ended {
        Some(ended) => ended && (killed || reaped),
        None => reaped && !group_left,
    }
}

fn execute(
    spec: &ToolCommand,
    cancelled: &dyn Stop,
    output: &mut dyn Output,
) -> Result<ExecutionReport, StartError> {
    if cancelled.stopped() {
        return Err(crate::cause!(reported: StartError::CancelledBeforeStart));
    }
    // The run ends at its limit after it starts, or at the request's `until`, whichever is earlier. An open-ended
    // command has no limit of its own: only its `until` ends it in time.
    let own = (!spec.open_ended).then_some(spec.deadline_ms);
    let limit = match (own, spec.until_ms) {
        (own, None) => own.map(Duration::from_millis),
        (own, Some(until)) => match until.saturating_sub(crate::tool_runs::now_ms()) {
            0 => return Err(crate::cause!(reported: StartError::UntilPast)),
            left => Some(Duration::from_millis(own.map_or(left, |own| own.min(left)))),
        },
    };
    let caller_deadline = cancelled.deadline();
    if caller_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        return Err(crate::cause!(reported: StartError::UntilPast));
    }
    let executable =
        fs::canonicalize(&spec.executable).map_err(|_| crate::cause!(reported: StartError::ExecutableUnavailable))?;
    let metadata = fs::metadata(&executable).map_err(|_| crate::cause!(reported: StartError::ExecutableUnavailable))?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
        return Err(crate::cause!(reported: StartError::ExecutableUnavailable));
    }
    let cwd = fs::canonicalize(&spec.cwd).map_err(|_| crate::cause!(reported: StartError::WorkingDirectoryUnavailable))?;
    if !cwd.is_dir() {
        return Err(crate::cause!(reported: StartError::WorkingDirectoryUnavailable));
    }
    let input_identity = spec.input_identity()?;
    let profile = crate::tool_runs::boundary(
        &spec.bound,
        &spec.local_doors,
        spec.containment.as_ref(),
        &spec.reads,
        &executable,
    )?;
    // The start carries the boundary, the program's path, its arguments and its environment to exec(2), which takes at most
    // ARG_MAX bytes of strings and their pointers (sysconf; 1,048,576 on a Mac). A start past it is
    // refused here in those words (`CommandTooLarge`) instead of failing at exec: measured on a Mac, a
    // 1,054,743-byte sandbox profile could not start ("argument list too long"). The binding may add a few words of its own
    // (a wrapper and its arguments on computers that need one); failure at exec is SpawnFailed.
    let environment = environment_of(spec);
    let pointer = std::mem::size_of::<*const libc::c_char>();
    let start_bytes = [profile.len(), spec.executable.as_os_str().len()]
        .into_iter()
        .chain(spec.args.iter().map(String::len))
        .chain(environment.iter().map(|(name, value)| name.len() + 1 + value.len()))
        .map(|bytes| bytes + 1 + pointer)
        .sum::<usize>();
    // SAFETY: sysconf reads a system limit and writes nothing.
    let most = unsafe { libc::sysconf(libc::_SC_ARG_MAX) };
    if usize::try_from(most).is_ok_and(|most| start_bytes > most) {
        crate::quiet_eprintln!("tool-run event=command-too-large bytes={start_bytes} most={most} boundary_bytes={}", profile.len());
        return Err(crate::cause!(reported: StartError::CommandTooLarge));
    }
    // Each secret travels on its own pipe. The read end is staged above the held range (close-on-exec) in this
    // process and placed on its named open file number in the child alone (`start`); this process writes the value after
    // the start and closes its end, so the child reads the value and then the end of the pipe.
    let mut held: Vec<(i32, fs::File, fs::File)> = Vec::new();
    for (target, _) in &spec.held.descriptors {
        let (read, write) = private_pipe().map_err(|_| crate::cause!(reported: StartError::SpawnFailed))?;
        held.push((
            *target,
            staged(read).map_err(|_| crate::cause!(reported: StartError::SpawnFailed))?,
            write,
        ));
    }
    if cancelled.stopped() {
        return Err(crate::cause!(reported: StartError::CancelledBeforeStart));
    }
    if caller_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        return Err(crate::cause!(reported: StartError::UntilPast));
    }
    let started = Instant::now();
    let placements: Vec<(i32, &fs::File)> = held
        .iter()
        .map(|(target, read, _)| (*target, read))
        .collect();
    // The process starts by the path the row chose, never its real file: a program finds its own installation from the
    // path it was started by (a .venv's bin/python is a link to the interpreter, and Python reads the .venv's pyvenv.cfg
    // beside the path it was started by). Started by the real file, one program's .venv python ran as the interpreter it links to
    // and could not import its packages; measured under the process boundary, the link path
    // answers sys.prefix = the .venv and the real path answers the interpreter's own folder. The real file is what is checked
    // above and what the boundary names (`profile`); a contained process started by the link is still held to it (the
    // same measurement under deny default with only the real file's exec rule started the link path).
    let chosen = if spec.executable.is_absolute() { spec.executable.as_path() } else { executable.as_path() };
    let run = next_run();
    let launch = Launch {
        run,
        executable: chosen,
        args: &spec.args,
        profile: &profile,
        environment: &environment,
        cwd: &cwd,
        input: spec.stdin.is_some() || output.takes_input(),
        given: &placements,
    };
    if !output.starting() {
        return Err(crate::cause!(reported: StartError::SpawnFailed));
    }
    let child = sandbox::start(&launch)?;
    let pid = child.pid;
    // The leader is this process's child and is reaped only below, so its number names it until then.
    let exit_file = <This as ProcessExit>::exit_file(pid);
    #[cfg(any(test, feature = "test-support"))]
    crate::tool_runs::observation::observe_spawn(pid);
    output.started(pid);
    // The input is written on its own thread so a process that writes before it reads cannot stall the output
    // capture below; dropping the pipe closes the process's input. A process that exits without reading ends
    // the write with a broken pipe, which is not an outcome of the command.
    // An output that writes the input itself (a session that takes calls) holds the pipe open instead.
    let writer = match (child.stdin, spec.stdin.clone()) {
        (Some(pipe), _) if output.takes_input() => {
            output.input(pipe);
            None
        }
        (Some(mut pipe), Some(input)) => Some(thread::spawn(move || {
            use std::io::Write;
            let _unread = pipe.write_all(input.as_bytes());
        })),
        _ => None,
    };
    let mut held_writers = Vec::new();
    drop(placements);
    for ((_, read, mut write), (_, value)) in held.into_iter().zip(&spec.held.descriptors) {
        drop(read);
        let value = value.clone();
        held_writers.push(thread::spawn(move || {
            use std::io::Write;
            let _unread = write.write_all(&value);
        }));
    }
    let mut stdout = Some(child.stdout);
    let mut stderr = Some(child.stderr);
    let ready = stdout.as_ref().map(nonblocking).transpose().is_ok()
        && stderr.as_ref().map(nonblocking).transpose().is_ok()
        && stdout.is_some()
        && stderr.is_some();
    let (mut observed, mut refused) = (0u64, false);
    let memory_every = spec.memory_read_every_ms.map(Duration::from_millis);
    let looks_every = memory_every.filter(|_| spec.max_memory_bytes.is_some()).unwrap_or(COUNT_AGAIN);
    let (mut looked, mut counted, mut running_then) = (started, 1, This::running());
    // Where it writes that trillion knows of: a computer run may be granted other folders, and `use-this-computer-as-you`
    // writes anywhere; what those hold is not measured.
    let writes = spec.containment.as_ref().map_or(&spec.reads.writable, |containment| &containment.private);
    let began = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or(Duration::MAX);
    let mut measured: Option<Instant> = None;
    let mut exited = false;
    let mut leader_owned = true;
    let reason = if !ready {
        stdout = None;
        stderr = None;
        StopReason::PipeFailure
    } else {
        loop {
            if capture(
                &mut stdout,
                &mut stderr,
                output,
                &mut observed,
                &mut refused,
            ) {
                break StopReason::PipeFailure;
            }
            match leader_exited(pid) {
                Ok(value) => exited = value,
                Err(error) => {
                    if crate::refusal_cause::raw_os_error(&(error)) == Some(libc::ECHILD) {
                        leader_owned = false;
                    }
                    break StopReason::WaitFailure;
                }
            }
            if refused {
                break StopReason::OutputLimit;
            }
            // `validate` holds a memory bound to a reading interval, both from the caller's DATA. Between those looks only
            // the computer's own count is asked, which costs nothing: a look is due when it grew by enough for this run to
            // have passed the most.
            let running = This::running();
            let grown = running.zip(running_then).is_some_and(|(now, then)| counted + now.saturating_sub(then) > MOST_PROCESSES);
            if grown || looked.elapsed() >= looks_every {
                (looked, running_then) = (Instant::now(), running);
                // Processes that cannot be read now are not proof it is over a bound; the next look decides.
                if let Some(members) = members(&run, pid, if grown { Duration::ZERO } else { looks_every }) {
                    counted = members.len();
                    if counted > MOST_PROCESSES {
                        break StopReason::ProcessLimit;
                    }
                    if spec.max_memory_bytes.is_some_and(|most| This::footprint(&members) > most) {
                        break StopReason::MemoryLimit;
                    }
                }
            }
            if measured.is_none_or(|measured| measured.elapsed() >= MEASURE_AGAIN)
                && writes.iter().any(|folder| This::free_bytes(folder).is_ok_and(|free| free < KEEP_FREE))
            {
                if wrote_since(writes, began, OWN_SHARE) {
                    break StopReason::DiskLimit;
                }
                measured = Some(Instant::now());
            }
            if cancelled.stopped_once_started() {
                break StopReason::Cancelled;
            }
            if limit.is_some_and(|limit| started.elapsed() >= limit)
                || caller_deadline.is_some_and(|deadline| Instant::now() >= deadline)
            {
                break StopReason::Deadline;
            }
            if exited && stdout.is_none() && stderr.is_none() {
                break match This::other_group_members(pid) {
                    Some(false) => StopReason::Exited,
                    Some(true) => StopReason::DescendantsRemain,
                    None => StopReason::WaitFailure,
                };
            }
            // An ended leader's exit file stays readable: it is waited on only until the leader has ended.
            let exit = exit_file.as_ref().filter(|_| !exited);
            let wait = match exit {
                None => POLL,
                Some(_) => {
                    let mut wait = STOP_LOOK;
                    wait = wait.min(looks_every.saturating_sub(looked.elapsed()));
                    if let Some(limit) = limit {
                        wait = wait.min(limit.saturating_sub(started.elapsed()));
                    }
                    if let Some(deadline) = caller_deadline {
                        wait = wait.min(deadline.saturating_duration_since(Instant::now()));
                    }
                    wait
                }
            };
            await_output(&stdout, &stderr, exit, wait);
        }
    };
    // A run past a bound is asked to end first, and has `TERM_GRACE` to. A cancelled one is not: the person wants it gone.
    if leader_owned && !matches!(reason, StopReason::Exited | StopReason::Cancelled) {
        signal_group(pid, libc::SIGTERM);
        let asked = Instant::now();
        while asked.elapsed() < TERM_GRACE && !(exited && This::other_group_members(pid) == Some(false)) {
            capture(&mut stdout, &mut stderr, output, &mut observed, &mut refused);
            thread::sleep(POLL);
            match leader_exited(pid) {
                Ok(value) => exited = value,
                Err(error) if crate::refusal_cause::raw_os_error(&(error)) == Some(libc::ECHILD) => {
                    leader_owned = false;
                    break;
                }
                Err(_) => {}
            }
        }
    }
    // The leader remains unreaped through the FINAL group signal, even on
    // an ordinary exit. Never signal this numeric group after wait below.
    let killed = leader_owned;
    if killed {
        signal_group(pid, libc::SIGKILL);
    }
    // Then what left the group, on an ordinary exit too: it is ended, and the run keeps its answer. The binding signals only
    // a process it proved to be this run's; where it can prove nothing, the group is all that ends, and the report says so.
    let ended = run.and_then(|run| super::binding()?.end(&run));
    let cleanup = Instant::now();
    while leader_owned && !exited && cleanup.elapsed() < CLEANUP_BOUND {
        capture(&mut stdout, &mut stderr, output, &mut observed, &mut refused);
        match leader_exited(pid) {
            Ok(value) => exited = value,
            Err(error) if crate::refusal_cause::raw_os_error(&(error)) == Some(libc::ECHILD) => leader_owned = false,
            Err(_) => {}
        }
        if !exited {
            thread::sleep(POLL);
        }
    }
    let status = if leader_owned && exited {
        reap(pid)
    } else {
        if leader_owned {
            // It is this process's child still: it is cleared away whenever it is done.
            thread::spawn(move || reap(pid));
        }
        None
    };
    #[cfg(any(test, feature = "test-support"))]
    crate::tool_runs::observation::observe_reap(pid, status.is_some());
    while status.is_some() && group_exists(pid) && cleanup.elapsed() < CLEANUP_BOUND {
        thread::sleep(POLL);
    }
    let cleanup_confirmed = nothing_goes_on(ended, killed, status.is_some(), group_exists(pid));
    // Every process of the group is gone or signalled, so the input pipe has no reader and the write has ended.
    if let Some(writer) = writer {
        let _ended = writer.join();
    }
    for writer in held_writers {
        let _ended = writer.join();
    }
    Ok(ExecutionReport {
        request_key: spec.request_key.clone(),
        input_identity,
        process_id: pid,
        executable,
        cwd,
        network: spec.network,
        outcome: if reason == StopReason::Exited && cleanup_confirmed {
            Outcome::Exited
        } else {
            Outcome::Unknown
        },
        reason,
        exit_code: status.and_then(|s| s.code()),
        signal: status.and_then(|s| s.signal()),
        elapsed_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        cleanup_confirmed,
        only_group_ended: ended.is_none(),
        // The bytes went to `output`; `execute_with_cancel` puts the ones it kept here.
        stdout_b64: String::new(),
        stderr_b64: String::new(),
        stdout_kept: None,
        observed_output_bytes: observed,
        output_truncated: refused,
    })
}

impl ToolProcesses for This {
    const IMPLEMENTATION: Option<&'static str> = Some("posix");
    fn execute(
        command: &ToolCommand,
        cancelled: &dyn Stop,
        output: &mut dyn Output,
    ) -> Result<ExecutionReport, StartError> {
        execute(command, cancelled, output)
    }
    fn kill_group(pid: u32) -> bool {
        signal_group(pid, libc::SIGKILL);
        pid > 1 && pid <= i32::MAX as u32
    }
    fn replace_this_process(command: &mut std::process::Command) -> std::io::Error {
        use std::os::unix::process::CommandExt;
        command.exec()
    }
    fn lead_group(command: &mut std::process::Command) -> Result<(), StartError> {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
        Ok(())
    }
}


/// The boundary a tool process starts inside: the computer's platform binding (os.rs `binding`) starts it, inside the
/// boundary the same binding rendered (`Launch::profile`, crate::tool_runs::boundary). With no binding nothing
/// contained starts, and nothing starts uncontained.
mod sandbox {
    use super::{Launch, StartError, Started};

    pub(super) fn start(launch: &Launch<'_>) -> Result<Started, StartError> {
        let binding =
            crate::tool_runs::os::binding().ok_or(crate::cause!(reported: StartError::NetworkContainmentUnavailable))?;
        let started = binding
            .start(&computer_binding::Launch {
                boundary: launch.profile,
                executable: launch.executable,
                args: launch.args,
                environment: launch.environment,
                cwd: launch.cwd,
                input: launch.input,
                given: launch.given,
                run: launch.run,
            })
            .map_err(crate::tool_runs::start_error)?;
        Ok(Started {
            pid: started.pid,
            stdin: started.stdin,
            stdout: started.stdout,
            stderr: started.stderr,
        })
    }
}

#[cfg(all(test, any(tool_sandbox = "sbpl", tool_sandbox = "landlock")))]
#[path = "tool_processes_tests.rs"]
mod tests;
