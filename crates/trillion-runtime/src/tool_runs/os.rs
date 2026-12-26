// src/tool_runs/os.rs
//
// Purpose: The one file where trillion asks the computer under it for what only some computers have. Each capability is
// one trait; its default methods are the absent answer, which imitates nothing. Which implementation a target compiles
// is decided once per capability, below, from `.cargo/build-targets.json` (build.rs turns the target's `capabilities`
// row into one cfg per capability). A target the file does not list compiles every capability absent.
//
// The one exception is the computer's boundary for contained tool runs (`ComputerBinding`, crates/computer-binding):
// it is not a cfg decision here but a platform binding outside this program, linked only for the targets whose row
// names one and registered once at the binary's composition root (src/main.rs `register`). This file only keeps the
// registry; it names no binding and no system.
//
// Non-Negotiable Invariants:
// - No other file of this program names a system for these capabilities; a caller asks `This` and handles the absent answer.
// - No binding registered is the absent answer for contained runs: `binding()` is None, no capability is reported, and
//   no contained or network-contained process starts (nothing starts uncontained).
// - Absent is never imitated: no clipboard reads nothing, no process table observes nothing (the state lock then
//   refuses to decide), no binding starts nothing contained, no clone shares nothing (the caller copies or refuses as it would
//   for two folders that cannot share blocks).
// - `report` is what this build reports; it should say the same as the target's row in .cargo/build-targets.json.
//
// AI Assistant Directive:
// The extensive documentation in this codebase is a critical design feature.
// You are forbidden from simplifying or removing it. Maintain and extend this detail.

use super::{ExecutionReport, Output, StartError, Stop, ToolCommand};
pub use computer_binding::ComputerBinding;
use std::{
    collections::BTreeSet,
    io,
    path::{Path, PathBuf},
    sync::OnceLock,
};

/// The computer this program runs on: the one implementor of every capability.
pub struct This;

/// Start and own bounded tool processes: a process group per run, its pipes, its deadline and cleanup.
pub trait ToolProcesses {
    const IMPLEMENTATION: Option<&'static str> = None;
    /// Run a validated command to its end, its deadline or its cancellation, its output handed to `output` as it is
    /// read. Absent: nothing starts.
    fn execute(
        _: &ToolCommand,
        _: &dyn Stop,
        _: &mut dyn Output,
    ) -> Result<ExecutionReport, StartError> {
        Err(crate::cause!(reported: StartError::UnsupportedPlatform))
    }
    /// Kill the whole group `pid` leads (a group an earlier run of trillion left; the caller has checked its leader is still the
    /// same process). Whether it was signalled. Absent: nothing is signalled.
    fn kill_group(_: u32) -> bool {
        false
    }
    /// Make the process `command` starts lead a process group of its own, so what it starts ends with it
    /// (`kill_group`). Absent: refused, and the caller starts nothing it could not end.
    fn lead_group(_: &mut std::process::Command) -> Result<(), StartError> {
        Err(crate::cause!(reported: StartError::UnsupportedPlatform))
    }
    /// Replace this process with the one `command` names, keeping its process id. Returns only when it could not:
    /// the error. Absent: `Unsupported`, and this process goes on.
    fn replace_this_process(_: &mut std::process::Command) -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "this computer does not have that capability",
        )
    }
}

/// The platform binding the binary registered (`register`), if any.
static REGISTERED: OnceLock<&'static dyn ComputerBinding> = OnceLock::new();

/// Register the computer's platform binding, once, before anything runs (the binary's composition root). Whether it
/// was registered: a second registration changes nothing.
pub fn register(binding: &'static dyn ComputerBinding) -> bool {
    REGISTERED.set(binding).is_ok()
}

/// The computer's platform binding for contained tool runs; None on a build that links none.
pub fn binding() -> Option<&'static dyn ComputerBinding> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(chosen) = composition::chosen() {
        return chosen;
    }
    REGISTERED.get().copied().or_else(composition::default)
}

/// The test build's composition root: a lib test has no binary to register a binding, so the binding the target's
/// row names is composed here for tests alone, and a test may choose another (or none) on its own thread.
#[cfg(any(test, feature = "test-support"))]
pub mod composition {
    use super::ComputerBinding;
    use std::cell::Cell;

    thread_local! {
        static CHOSEN: Cell<Option<Option<&'static dyn ComputerBinding>>> = const { Cell::new(None) };
    }

    /// The binding this thread's test chose, if it chose one.
    pub(super) fn chosen() -> Option<Option<&'static dyn ComputerBinding>> {
        CHOSEN.with(Cell::get)
    }

    /// Run the rest of this thread's test with `binding` (None: no binding) as the computer's.
    pub fn choose(binding: Option<&'static dyn ComputerBinding>) {
        CHOSEN.with(|chosen| chosen.set(Some(binding)));
    }

    /// Run the rest of this thread's test behind the walls this computer has, for a test that starts a process.
    #[cfg(test)]
    pub fn choose_this_computers() {
        #[cfg(target_os = "linux")]
        choose(computer_sandbox_landlock::binding().map(|binding| binding as _));
    }

    /// The macOS binding as the test build composes it (a dev-dependency of every target, so a test on any computer
    /// can read what it reports).
    pub fn sbpl() -> &'static dyn ComputerBinding {
        computer_sandbox_sbpl::binding().expect("the binding's DATA holds")
    }

    /// The binding a lib test has when its test chooses none: the macOS binding, on every computer, so what it reports
    /// and every refusal before a start are tested everywhere (this program compiled the same catalogue into every target
    /// before it moved into the binding). Starting a process under it needs macOS; elsewhere the start is refused as
    /// with no binding. A test of a computer with no binding chooses None (`choose`).
    pub(super) fn default() -> Option<&'static dyn ComputerBinding> {
        Some(sbpl())
    }
}

/// A build that is not a test has no composition of its own: only the binary registers.
#[cfg(not(any(test, feature = "test-support")))]
mod composition {
    pub(super) fn default() -> Option<&'static dyn super::ComputerBinding> {
        None
    }
}

/// Observe other processes: when one started, and whether a process group still has members.
pub trait ProcessTable {
    const IMPLEMENTATION: Option<&'static str> = None;
    /// When `pid` started (whole seconds, the rest in the system's units), compared for equality only; `Ok(None)`
    /// when no such process runs.
    fn started(_: u32) -> io::Result<Option<(u64, u64)>> {
        crate::io_operation!(Err(io::ErrorKind::Unsupported.into()))
    }
    /// Every process of the group `pid` leads, the leader too while it runs; `None` when this cannot be known, so no bound
    /// is met by a computer that cannot read it (the run's other bounds still end it).
    /// `listed_within`: a computer that can find a group's members only by listing every process may answer from one
    /// listing made less than this long ago, so the runs that each look at their own processes share one listing instead of
    /// each listing every process (process_table_procfs.rs).
    fn group_members(_: u32, _listed_within: std::time::Duration) -> Option<Vec<u32>> {
        None
    }
    /// Whether a process other than `pid` is in the group `pid` leads now; `None` when this cannot be known.
    fn other_group_members(pid: u32) -> Option<bool> {
        Some(Self::group_members(pid, std::time::Duration::ZERO)?.iter().any(|member| *member != pid))
    }
    /// About how many processes the whole computer runs now, asked without listing them: how much it grew says whether a run
    /// can have started many. `None` when it cannot be asked.
    fn running() -> Option<usize> {
        None
    }
    /// The physical memory `members` hold now, summed (one that ends or cannot be read while it is counted adds nothing).
    fn footprint(_members: &[u32]) -> u64 {
        0
    }
}

/// Be told when a child process ends, without looking again and again: an open file the computer makes readable once
/// the process `pid` (a child of this process, not yet reaped) has ended, waited on beside the process's output pipes
/// with poll(2) (tool_processes_posix.rs `execute`). The file is close-on-exec. Absent: `None` (also when the computer
/// refuses one now, or the process has already ended), and the caller looks at the process on a short tick instead.
pub trait ProcessExit {
    const IMPLEMENTATION: Option<&'static str> = None;
    fn exit_file(_: u32) -> Option<std::fs::File> {
        None
    }
}

/// Be told what changed in folders, without looking at each file again: a name added to, removed from or renamed in a
/// watched folder, or a file in one written or touched. The computer queues each change as it is made, so `changes`
/// answers at once, without waiting, every change made before it was asked. Absent: no watch (`start` is `None`), and
/// the caller looks at each file again itself.
pub trait FolderWatch {
    const IMPLEMENTATION: Option<&'static str> = None;
    /// What a watch holds while it is kept.
    type Watched: Send;
    /// A watch of no folder yet.
    fn start() -> Option<Self::Watched> {
        None
    }
    /// Watch the folder `folder` too (not the folders inside it); watching one already watched changes nothing. False
    /// when it cannot be watched.
    fn add(_: &mut Self::Watched, _folder: &Path) -> bool {
        false
    }
    /// Watch no folder but these from now on: every other folder added is given back to the computer, by the next look at
    /// the latest. A watch can hold a folder open, and a folder held open is one no clean-up may take away.
    fn keep_only(_: &mut Self::Watched, _: &BTreeSet<PathBuf>) {}
    /// Whether all of these folders still have registered watches after a look. Adding a watch and reading its queue
    /// can encounter a deletion that ends the registration before a reader can use it as a mark.
    fn covers(_: &Self::Watched, _: &BTreeSet<PathBuf>) -> bool {
        false
    }
    /// Each path a change was made at since the watch was last asked: a file's path when it was written or touched, both
    /// the folder's path and the name's path when a name in it was added, removed or renamed, and a watched folder's own
    /// path when it was itself removed or moved (its watch then ends). `None` when changes may have been lost (the
    /// computer's queue of them overflowed).
    fn changes(_: &mut Self::Watched) -> Option<Vec<PathBuf>> {
        None
    }
}

/// Make `to` (not there yet) share `from`'s blocks, a file or a whole folder: `Ok(false)` when it did not.
pub trait FileClone {
    const IMPLEMENTATION: Option<&'static str> = None;
    #[track_caller]
    fn clone_path(_: &Path, _: &Path) -> Result<bool, Absent> {
        Err(crate::cause!(caller: Absent))
    }
}

/// Files only their owner may read or change, and what the computer says about a file: its owner, mode, identity and
/// times. Keys and records are kept in such files; a computer without them (no owner, no mode, no way to refuse
/// following a link) answers every method absent, and the caller then refuses instead of writing a key file anyone could
/// read.
pub trait OwnerFiles {
    const IMPLEMENTATION: Option<&'static str> = None;
    /// What the computer says about the file `metadata` describes.
    fn facts(_: &std::fs::Metadata) -> io::Result<FileFacts> {
        crate::io_operation!(Err(absent()))
    }
    /// The mode bits `permissions` hold.
    fn mode_of(_: &std::fs::Permissions) -> io::Result<u32> {
        crate::io_operation!(Err(absent()))
    }
    /// Permissions holding exactly the mode bits `mode`.
    fn with_mode(_: u32) -> io::Result<std::fs::Permissions> {
        crate::io_operation!(Err(absent()))
    }
    /// Open `path` with `options`, as `how` says (not following a final link, not waiting, the mode a new file gets).
    fn open(_: &mut std::fs::OpenOptions, _: &Path, _: Open) -> io::Result<std::fs::File> {
        crate::io_operation!(Err(absent()))
    }
    /// Make one folder `path` whose mode is `mode`; `all` makes its missing parents too.
    fn make_folder(_: &Path, _: u32, _: bool) -> io::Result<()> {
        crate::io_operation!(Err(absent()))
    }
    /// Read exactly `buffer.len()` bytes of `file` from `offset`, without moving its cursor.
    fn read_exact_at(_: &std::fs::File, _: &mut [u8], _: u64) -> io::Result<()> {
        crate::io_operation!(Err(absent()))
    }
    /// Read up to `buffer.len()` bytes of `file` from `offset`, without moving its cursor.
    fn read_at(_: &std::fs::File, _: &mut [u8], _: u64) -> io::Result<usize> {
        crate::io_operation!(Err(absent()))
    }
    /// Write all of `bytes` into `file` at `offset`, without moving its cursor.
    fn write_all_at(_: &std::fs::File, _: &[u8], _: u64) -> io::Result<()> {
        crate::io_operation!(Err(absent()))
    }
    /// The owner number this process makes and reads files as.
    fn this_owner() -> io::Result<u32> {
        crate::io_operation!(Err(absent()))
    }
    /// The home folder of the person this process runs as, from the computer's account list (never the environment a
    /// parent could set).
    fn home_folder() -> io::Result<PathBuf> {
        crate::io_operation!(Err(absent()))
    }
    /// The login shell of the person trillion runs as, from the account database (never the environment).
    fn login_shell() -> io::Result<PathBuf> {
        crate::io_operation!(Err(absent()))
    }
    /// Bytes free to an unprivileged writer on the volume holding `path`.
    fn free_bytes(_: &Path) -> io::Result<u64> {
        crate::io_operation!(Err(absent()))
    }
    /// The free inodes to an unprivileged writer on the volume holding `path` (`statvfs` on a POSIX computer).
    fn free_inodes(_: &Path) -> io::Result<u64> {
        crate::io_operation!(Err(absent()))
    }
    /// Make `link` a link naming `target`.
    fn link(_: impl AsRef<Path>, _: impl AsRef<Path>) -> io::Result<()> {
        crate::io_operation!(Err(absent()))
    }
    /// Map the first `bytes` of `file` shared, readable and writable: a write to the mapping is in the file the moment
    /// it is made, for every process that maps it. The caller unmaps it once (`unmap`).
    fn map_shared(_: &std::fs::File, _: usize) -> io::Result<std::ptr::NonNull<u8>> {
        crate::io_operation!(Err(absent()))
    }
    /// Unmap what `map_shared` mapped.
    fn unmap(_: std::ptr::NonNull<u8>, _: usize) {}
    /// Ask the computer to write a shared mapping to the disk now.
    fn sync_map(_: std::ptr::NonNull<u8>, _: usize) {}
    /// Give the file or folder at `path` exactly the mode bits `mode`.
    fn set_mode(_: impl AsRef<Path>, _: u32) -> io::Result<()> {
        crate::io_operation!(Err(absent()))
    }
    /// Take, wait for, or give back the one exclusive lock of `file`: `Ok(false)` when `Lock::Try` finds another process
    /// has it. The lock is the one every trillion on this computer takes, held until given back or the file is closed. An
    /// interrupted wait answers `ErrorKind::Interrupted`, for the caller to wait again.
    fn lock(_: &std::fs::File, _: Lock) -> io::Result<bool> {
        crate::io_operation!(Err(absent()))
    }
}

/// What a computer with owner-only files says about one file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileFacts {
    /// The volume and the file's number on it: one file while both are the same.
    pub device: u64,
    pub inode: u64,
    /// The owner number, its group number, and the mode (type and permission bits).
    pub owner: u32,
    pub group: u32,
    pub mode: u32,
    /// How many names the file has.
    pub links: u64,
    /// When its bytes changed, and when anything about it changed: whole seconds and nanoseconds.
    pub modified: (i64, i64),
    pub changed: (i64, i64),
}

/// What `OwnerFiles::lock` does with a file's exclusive lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lock {
    Try,
    TryShared,
    Wait,
    Release,
}

/// How `OwnerFiles::open` opens a file. `Open::default()` is a plain open.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Open {
    /// Refuse when the last name is a link.
    pub no_follow: bool,
    /// Never wait on the file (a pipe, a device).
    pub nonblocking: bool,
    /// The file is a folder.
    pub folder: bool,
    /// The mode a file this open makes gets.
    pub mode: Option<u32>,
}
impl Open {
    /// Not following a final link, not waiting: how a key or record file is read.
    pub const NO_FOLLOW: Self = Self {
        no_follow: true,
        nonblocking: true,
        folder: false,
        mode: None,
    };
    /// A file only its owner may read or write, when this open makes it.
    pub const fn owner_only(mode: u32) -> Self {
        Self {
            no_follow: false,
            nonblocking: false,
            folder: false,
            mode: Some(mode),
        }
    }
}

/// Ask that a stop the person or the computer sends this process (an interrupt, a termination) set `flag`, and do
/// nothing else. Absent: no stop can be asked for, and the caller refuses to serve without one.
pub trait StopSignal {
    const IMPLEMENTATION: Option<&'static str> = None;
    fn on_stop(_: &'static std::sync::atomic::AtomicBool) -> io::Result<()> {
        crate::io_operation!(Err(absent()))
    }
}

/// Check that the program at the other end of a connected local socket (`fd`) satisfies `requirement`, a code requirement the
/// computer's config names (what that is depends on the implementation). Absent: no peer's code can be checked, and a computer
/// that is told a requirement it cannot check refuses to start.
pub trait PeerCode {
    const IMPLEMENTATION: Option<&'static str> = None;
    /// Whether `requirement` reads, so a config that names one that does not is refused at start.
    fn requirement_reads(_requirement: &str) -> io::Result<()> {
        crate::io_operation!(Err(absent()))
    }
    /// Whether the peer of `fd` satisfies `requirement`: an unsigned peer, or one signed to something else, does not.
    fn peer_satisfies(_fd: i32, _requirement: &str) -> io::Result<bool> {
        crate::io_operation!(Err(absent()))
    }
}

/// Revoke a listening socket this program owns, so no copy of it inherited elsewhere keeps accepting.
pub trait ListenerRevoke {
    const IMPLEMENTATION: Option<&'static str> = None;
    fn revoke(_: &std::net::TcpListener) -> io::Result<()> {
        crate::io_operation!(Err(absent()))
    }
}

/// How a write into a private pipe whose reader is gone is kept from ending the process. Implemented inside the
/// parent pipes (parent_pipes_posix.rs); without it no private pipe is written.
pub trait PipeSignal {
    const IMPLEMENTATION: Option<&'static str> = None;
}

/// The private pipes a parent process speaks to this program through, its standard input and output
/// (src/native.rs `PrivateInput`, `PrivateOutput`). Absent: the types exist but none is ever made.
pub trait ParentPipes {
    const IMPLEMENTATION: Option<&'static str> = None;
    /// Take ownership of the open descriptor `number` a parent handed this process, to read it once: closing the
    /// file closes the parent's copy here. Absent: no descriptor is taken.
    fn inherited(_: i32) -> io::Result<std::fs::File> {
        crate::io_operation!(Err(absent()))
    }
    /// The parent's private pipe on descriptor `number`, for writing: opened only when it is a pipe (a FIFO, or a
    /// socket pair) that is neither standard output nor standard error, so what is written reaches the parent's memory
    /// and nothing else; a terminal or a file is refused.
    fn private_pipe(_: i32) -> io::Result<std::fs::File> {
        crate::io_operation!(Err(absent()))
    }
}

fn absent() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "this computer does not have that capability",
    )
}

/// A capability this computer does not have.
#[derive(Debug, Clone)]
pub struct Absent(crate::refusal_cause::Cause);
impl Absent {
    pub fn cause(&self) -> crate::refusal_cause::Cause { self.0.clone() }
}
impl PartialEq for Absent {
    fn eq(&self, _: &Self) -> bool { true }
}
impl Eq for Absent {}
crate::impl_caused!(Absent);

// The decision points: one per capability, an implementation where the target's row names one, else absent.
#[cfg(tool_processes = "posix")]
#[path = "os/tool_processes_posix.rs"]
mod tool_processes;
#[cfg(not(tool_processes = "posix"))]
impl ToolProcesses for This {}

#[cfg(process_table = "proc-pidinfo")]
#[path = "os/process_table_proc_pidinfo.rs"]
mod process_table;

#[cfg(process_table = "procfs")]
#[path = "os/process_table_procfs.rs"]
mod process_table;
#[cfg(not(any(process_table = "proc-pidinfo", process_table = "procfs")))]
impl ProcessTable for This {}

#[cfg(process_exit = "pidfd")]
#[path = "os/process_exit_pidfd.rs"]
mod process_exit;

#[cfg(process_exit = "kqueue")]
#[path = "os/process_exit_kqueue.rs"]
mod process_exit;
#[cfg(not(any(process_exit = "pidfd", process_exit = "kqueue")))]
impl ProcessExit for This {}

#[cfg(folder_watch = "inotify")]
#[path = "os/folder_watch_inotify.rs"]
mod folder_watch;
#[cfg(folder_watch = "notify")]
#[path = "os/folder_watch_notify.rs"]
mod folder_watch;
#[cfg(not(any(folder_watch = "inotify", folder_watch = "notify")))]
impl FolderWatch for This {
    type Watched = std::convert::Infallible;
}

#[cfg(file_clone = "clonefile")]
#[path = "os/file_clone_clonefile.rs"]
mod file_clone;

#[cfg(file_clone = "ficlone")]
#[path = "os/file_clone_ficlone.rs"]
mod file_clone;
#[cfg(not(any(file_clone = "clonefile", file_clone = "ficlone")))]
impl FileClone for This {}

#[cfg(owner_files = "posix")]
#[path = "os/owner_files_posix.rs"]
mod owner_files;
#[cfg(stop_signal = "posix")]
#[path = "os/stop_signal_posix.rs"]
mod stop_signal;
#[cfg(not(stop_signal = "posix"))]
impl StopSignal for This {}
#[cfg(not(owner_files = "posix"))]
impl OwnerFiles for This {}

#[cfg(peer_code = "code-signature")]
#[path = "os/peer_code_code_signature.rs"]
mod peer_code;
#[cfg(not(peer_code = "code-signature"))]
impl PeerCode for This {}

#[cfg(listener_revoke = "disconnectx")]
#[path = "os/listener_revoke_disconnectx.rs"]
mod listener_revoke;

#[cfg(listener_revoke = "shutdown")]
#[path = "os/listener_revoke_shutdown.rs"]
mod listener_revoke;
#[cfg(not(any(listener_revoke = "disconnectx", listener_revoke = "shutdown")))]
impl ListenerRevoke for This {}

// The parent pipes and how their writes are kept from a gone reader's signal: both or neither.
#[cfg(all(
    parent_pipes = "posix",
    any(pipe_signal = "nosigpipe", pipe_signal = "thread-mask")
))]
#[path = "os/parent_pipes_posix.rs"]
pub mod parent_pipes;
#[cfg(not(all(
    parent_pipes = "posix",
    any(pipe_signal = "nosigpipe", pipe_signal = "thread-mask")
)))]
#[path = "os/parent_pipes_absent.rs"]
pub mod parent_pipes;

/// How many capabilities build-targets.json names, and `report` lists.
const CAPABILITIES: usize = 12;

/// Every capability by its name in build-targets.json, with the implementation this build has (`None`: absent).
/// `tool_sandbox` is the registered binding's (`binding`), so it is what this process registered, not a compile-time
/// choice; the computer capabilities that binding offers are `binding()?.report()`.
pub fn report() -> [(&'static str, Option<&'static str>); CAPABILITIES] {
    [
        ("tool_processes", <This as ToolProcesses>::IMPLEMENTATION),
        (
            "tool_sandbox",
            binding().map(|binding| binding.implementation()),
        ),
        ("process_table", <This as ProcessTable>::IMPLEMENTATION),
        ("process_exit", <This as ProcessExit>::IMPLEMENTATION),
        ("folder_watch", <This as FolderWatch>::IMPLEMENTATION),
        ("file_clone", <This as FileClone>::IMPLEMENTATION),
        ("owner_files", <This as OwnerFiles>::IMPLEMENTATION),
        ("listener_revoke", <This as ListenerRevoke>::IMPLEMENTATION),
        ("parent_pipes", <This as ParentPipes>::IMPLEMENTATION),
        ("pipe_signal", <This as PipeSignal>::IMPLEMENTATION),
        ("stop_signal", <This as StopSignal>::IMPLEMENTATION),
        ("peer_code", <This as PeerCode>::IMPLEMENTATION),
    ]
}


#[cfg(test)]
mod refusal_source_tests {
    use super::*;

    #[test]
    fn absent_file_clone_keeps_the_actual_caller_and_factory_without_private_paths() {
        struct NoClone;
        impl FileClone for NoClone {}
        let private_path = Path::new("synthetic-private-source-path");
        let first_line = line!() + 1;
        let first = NoClone::clone_path(private_path, private_path).unwrap_err();
        let second_line = line!() + 1;
        let second = NoClone::clone_path(private_path, private_path).unwrap_err();
        assert_eq!(first, second, "the existing absent-capability class still compares equal");
        assert_ne!(first.cause(), second.cause());
        assert_eq!(first.cause().line(), first_line);
        assert_eq!(second.cause().line(), second_line);
        for failure in [first, second] {
            assert_eq!(failure.cause().file(), "crates/trillion-runtime/src/tool_runs/os.rs");
            assert!(failure.cause().condition().starts_with("Absent via "));
            assert!(!failure.cause().id().contains("synthetic-private-source-path"));
        }
    }
}

#[cfg(test)]
mod waiting_tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// A child's exit file (`ProcessExit`) is not readable while the child runs and becomes readable when it ends, so a
    /// run waits on it with poll(2) instead of looking on a tick. A computer without the capability has nothing to test.
    #[test]
    fn a_childs_exit_file_becomes_readable_when_it_ends() {
        if <This as ProcessExit>::IMPLEMENTATION.is_none() {
            return;
        }
        let mut child = std::process::Command::new("/bin/sleep").arg("0.3").spawn().unwrap();
        let file = <This as ProcessExit>::exit_file(child.id()).expect("an exit file for a running child");
        let mut waiting = [libc::pollfd { fd: std::os::fd::AsRawFd::as_raw_fd(&file), events: libc::POLLIN, revents: 0 }];
        // SAFETY: one valid pollfd that lives through each call.
        assert_eq!(unsafe { libc::poll(waiting.as_mut_ptr(), 1, 0) }, 0, "not readable while the child runs");
        let began = Instant::now();
        // SAFETY: as above.
        assert_eq!(unsafe { libc::poll(waiting.as_mut_ptr(), 1, 5000) }, 1, "readable once the child ends");
        assert!(began.elapsed() < Duration::from_secs(3), "{:?}", began.elapsed());
        assert!(child.try_wait().unwrap().is_some(), "the child has ended");
    }

    /// Memory reads within one interval share one listing of every process (process_table_procfs.rs): 50 reads of a group
    /// list `/proc` once, not 50 times.
    #[cfg(process_table = "procfs")]
    #[test]
    fn memory_reads_within_one_interval_share_one_listing_of_every_process() {
        // SAFETY: getpgrp(2) only reads this process's group.
        let group = unsafe { libc::getpgrp() } as u32;
        let before = process_table::LISTINGS.get();
        for _ in 0..50 {
            assert!(<This as ProcessTable>::group_members(group, Duration::from_secs(60)).is_some());
        }
        let listed = process_table::LISTINGS.get() - before;
        eprintln!("listings of /proc for 50 memory reads: {listed}");
        assert!(listed <= 1, "{listed}");
    }

    /// A clone shares the file's bytes and mode, or answers false and leaves nothing behind (a filesystem that cannot
    /// share blocks), and the caller then copies.
    #[test]
    fn a_clone_is_the_same_file_or_nothing_at_all() {
        if <This as FileClone>::IMPLEMENTATION.is_none() {
            return;
        }
        let run_account = tempfile::tempdir().unwrap();
        let (from, to) = (run_account.path().join("from"), run_account.path().join("to"));
        std::fs::write(&from, b"the bytes").unwrap();
        for _ in 0..2 {
            let _ = std::fs::remove_file(&to);
            match <This as FileClone>::clone_path(&from, &to) {
                Ok(true) => assert_eq!(std::fs::read(&to).unwrap(), b"the bytes"),
                Ok(false) => assert!(std::fs::symlink_metadata(&to).is_err(), "a refused clone leaves no file"),
                Err(_) => panic!("a computer with the capability answers"),
            }
        }
    }
}
