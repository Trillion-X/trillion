// crates/computer-sandbox-landlock/src/linux.rs: start a tool process with its network contained (lib.rs says what),
// as the leader of a new process group, with exactly its input, outputs and given descriptors.
//
// The filter (`filter`) and the Landlock ruleset are made in this process before the start. In the new process,
// between its fork and its exec, only async-signal-safe system calls run (`std::os::unix::process::CommandExt::pre_exec`):
// every descriptor is marked close-on-exec, the run's ender is started (ender.rs), the given descriptors are placed, the process is made the first the kernel ends when memory
// runs out (`RUN_ENDS_FIRST`), no new privileges, the Landlock domain (its reads, its writes and its network ports), the filter.

use crate::{ender, Allowed, SYSTEM_FILES, SYSTEM_FOLDERS, SYSTEM_WRITABLE_FILES};
use computer_binding::{Launch, Refused, Started};
use std::{
    ffi::CString,
    fs::File,
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::{ffi::OsStrExt, process::CommandExt},
    path::Path,
    process::{Command, Stdio},
};

/// The lowest number a given descriptor is moved to before the start: above every number a child is given, so placing
/// one never overwrites another not yet placed (the engine's process owner stages the ends it gives above the same mark).
const STAGED_FROM: i32 = 64;

/// What a started process writes to its own `/proc/self/oom_score_adj` before its exec: the kernel's highest (1000), so when
/// the memory the engine and its runs share runs out, the kernel ends a run, never the engine that started it. The engine
/// ending ends every run it holds anyway, and stops answering everyone until it starts again; a run that ends is one step that
/// failed and says so. Raising the number needs no privilege, and the process's own children inherit it.
/// Why: with one number for both, the kernel's choice falls on the largest process. That is often the engine, and every run ends with it,
/// while it was a run that asked for the memory.
const RUN_ENDS_FIRST: &[u8] = b"1000";

// ---- Landlock (include/uapi/linux/landlock.h) ----
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;
/// Every write this domain handles (ABI 3): a file's write and truncate, and making, renaming into and removing names. A
/// process may do none of them but beneath what it may write.
const WRITES_HANDLED: u64 = LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK | LANDLOCK_ACCESS_FS_MAKE_SYM | LANDLOCK_ACCESS_FS_REFER
    | LANDLOCK_ACCESS_FS_TRUNCATE;
/// What a process may do beneath a folder it may write: everything handled but making a device (that takes a privilege a
/// run never holds).
const WRITES_IN_A_FOLDER: u64 = WRITES_HANDLED & !(LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_BLOCK);
/// What a process may do to a file it may write (a rule on a file takes only a file's rights).
const WRITES_TO_A_FILE: u64 = LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1;
const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 2;
const LANDLOCK_RULE_NET_PORT: u32 = 2;
const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1;
const LANDLOCK_SCOPE_SIGNAL: u64 = 2;
/// The first ABI that refuses a truncate (Linux 6.2): before it, a file outside what a process may write could still be
/// emptied, so its writes cannot be contained and nothing starts.
pub(crate) const ABI_WRITES: i64 = 3;
/// The first ABI with TCP rules (Linux 6.7), and the first with scopes (Linux 6.12).
const ABI_NET: i64 = 4;
pub(crate) const ABI_SCOPED: i64 = 6;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

/// `struct landlock_path_beneath_attr` is packed: a 64-bit access mask, then the descriptor of the folder or file.
#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct NetPortAttr {
    allowed_access: u64,
    port: u64,
}

/// The Landlock ABI this kernel answers, or 0 when it has none (or it is turned off).
pub(crate) fn landlock_abi() -> i64 {
    // SAFETY: a version query passes no attribute and changes nothing.
    let version = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, std::ptr::null::<RulesetAttr>(), 0usize, LANDLOCK_CREATE_RULESET_VERSION) };
    version.max(0)
}

/// A path opened only to name it in a Landlock rule (O_PATH: nothing of it is read), closed when the rule is made.
struct Opened(OwnedFd);

/// `path` opened to name it in a rule, a link followed to what it names, or none when it is not there: a system folder
/// this computer does not have is not part of the domain.
fn open_path(path: &Path) -> Option<Opened> {
    let text = CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `text` is a NUL-terminated path; open returns a new descriptor or -1.
    let fd = unsafe { libc::open(text.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    // SAFETY: open just returned this descriptor, owned by nothing else.
    (fd >= 0).then(|| Opened(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// How a rule lets a path be reached: a folder whole (its names and its files), only the names in a folder and every folder
/// under it, one file, a folder read whole and written beneath, or one file written.
#[derive(Clone, Copy)]
enum Read {
    Whole,
    Names,
    File,
    WriteFolder,
    WriteFile,
}

/// Let the ruleset `ruleset` reach what `fd` names, as `read` says.
fn allow_read(ruleset: i32, fd: i32, read: Read) -> io::Result<()> {
    let access = match read {
        Read::Whole => LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR,
        Read::Names => LANDLOCK_ACCESS_FS_READ_DIR,
        Read::File => LANDLOCK_ACCESS_FS_READ_FILE,
        Read::WriteFolder => LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR | WRITES_IN_A_FOLDER,
        Read::WriteFile => WRITES_TO_A_FILE,
    };
    let rule = PathBeneathAttr { allowed_access: access, parent_fd: fd };
    // SAFETY: `rule` is a valid path-beneath attribute; `ruleset` is a Landlock ruleset descriptor.
    let added = unsafe { libc::syscall(libc::SYS_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH, &rule as *const PathBeneathAttr, 0u32) };
    if added != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A ruleset that lets a process read only the system's start-up files, `allowed` (with the folders it only lists the
/// names in) and, in the process itself, /proc/self; write only beneath `allowed.writable` and to the system's empty
/// devices; bind no TCP port and connect only to `ports` (and, where the kernel has scopes, signal only what it started and
/// reach no abstract local socket outside its domain). Refused when the kernel cannot contain it: `WritesNotContained` below ABI 3 (a truncate is not
/// refused there), `Unavailable` when it names ports and has no TCP rules.
fn ruleset(ports: &[u16], allowed: &Allowed) -> Result<OwnedFd, Refused> {
    let abi = landlock_abi();
    if abi < ABI_WRITES {
        return Err(Refused::WritesNotContained);
    }
    if !ports.is_empty() && abi < ABI_NET {
        return Err(Refused::Unavailable);
    }
    let net = if abi >= ABI_NET { LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP } else { 0 };
    let attr = RulesetAttr {
        handled_access_fs: LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR | WRITES_HANDLED,
        handled_access_net: net,
        // Runs share the engine's user, so without the signal scope one run could end the engine and every other run.
        scoped: if abi >= ABI_SCOPED { LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL } else { 0 },
    };
    // An older ABI reads only the fields it has: the size names them.
    let size = match abi {
        abi if abi >= ABI_SCOPED => std::mem::size_of::<RulesetAttr>(),
        abi if abi >= ABI_NET => 2 * std::mem::size_of::<u64>(),
        _ => std::mem::size_of::<u64>(),
    };
    // SAFETY: `attr` is a valid ruleset attribute of `size` bytes; the call returns a new descriptor or -1.
    let fd = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, &attr as *const RulesetAttr, size, 0u32) };
    if fd < 0 {
        return Err(Refused::Unavailable);
    }
    // SAFETY: the kernel just returned this descriptor (close-on-exec), owned by nothing else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    let folders = SYSTEM_FOLDERS.iter().map(|path| (Path::new(*path), Read::Whole)).chain(allowed.folders.iter().map(|path| (path.as_path(), Read::Whole)));
    let listed = allowed.listed.iter().map(|path| (path.as_path(), Read::Names));
    let files = SYSTEM_FILES.iter().map(|path| (Path::new(*path), Read::File)).chain(allowed.files.iter().map(|path| (path.as_path(), Read::File)));
    let written = allowed.writable.iter().map(|path| (path.as_path(), Read::WriteFolder))
        .chain(SYSTEM_WRITABLE_FILES.iter().map(|path| (Path::new(*path), Read::WriteFile)));
    for (path, read) in folders.chain(listed).chain(files).chain(written) {
        if let Some(opened) = open_path(path) {
            // A file named as a folder is read as what it is, one file (a file takes no folder right); a file named as a
            // folder whose names are listed gives nothing to list and is left out.
            let is_folder = std::fs::metadata(path).is_ok_and(|metadata| metadata.is_dir());
            let read = match read {
                Read::Whole if !is_folder => Read::File,
                Read::Names if !is_folder => continue,
                Read::WriteFolder if !is_folder => Read::WriteFile,
                read => read,
            };
            allow_read(fd.as_raw_fd(), opened.0.as_raw_fd(), read).map_err(|_| Refused::Unavailable)?;
        }
    }
    if net != 0 {
        for port in ports {
            let rule = NetPortAttr { allowed_access: LANDLOCK_ACCESS_NET_CONNECT_TCP, port: u64::from(*port) };
            // SAFETY: `rule` is a valid net port attribute; `fd` is the ruleset made above.
            let added = unsafe { libc::syscall(libc::SYS_landlock_add_rule, fd.as_raw_fd(), LANDLOCK_RULE_NET_PORT, &rule as *const NetPortAttr, 0u32) };
            if added != 0 {
                return Err(Refused::Unavailable);
            }
        }
    }
    Ok(fd)
}

/// A domain that holds nothing but signals: who is in it may signal only who is in it, or in one inside it.
pub(crate) fn scope_of_signals() -> Option<OwnedFd> {
    let attr = RulesetAttr { handled_access_fs: 0, handled_access_net: 0, scoped: LANDLOCK_SCOPE_SIGNAL };
    // SAFETY: `attr` is a valid ruleset attribute of its own size; the call returns a new descriptor, owned by nothing else, or -1.
    unsafe {
        let fd = libc::syscall(libc::SYS_landlock_create_ruleset, &attr as *const RulesetAttr, std::mem::size_of::<RulesetAttr>(), 0u32);
        (fd >= 0).then(|| OwnedFd::from_raw_fd(fd as i32))
    }
}

// ---- seccomp (include/uapi/linux/seccomp.h, filter.h, audit.h) ----
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JEQ_K: u16 = 0x15;
const BPF_JGE_K: u16 = 0x35;
const BPF_AND_K: u16 = 0x54;
const BPF_RET_K: u16 = 0x06;
/// Where a call's number, architecture and arguments are in `struct seccomp_data` (the low 32 bits of an argument,
/// little-endian on both architectures this filter knows).
const NR: u32 = 0;
const ARCH: u32 = 4;
fn arg(index: u32) -> u32 {
    16 + 8 * index
}
#[cfg(target_arch = "x86_64")]
const THIS_ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const THIS_ARCH: u32 = 0xC000_00B7;
/// x86_64's x32 calls carry this bit; none is allowed.
#[cfg(target_arch = "x86_64")]
const X32_BIT: u32 = 0x4000_0000;
const SOCK_TYPE_MASK: u32 = 0xf;
const MSG_FASTOPEN: u32 = 0x2000_0000;

/// One instruction of the filter, with jumps to labels resolved by `assemble`.
enum Op {
    Load(u32),
    And(u32),
    Return(u32),
    /// Jump to `yes` when the accumulator equals (or, with `at_least`, is at least) `value`, else to `no`.
    Jump { value: u32, at_least: bool, yes: Label, no: Label },
    Here(Label),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Label {
    Next,
    Named(u32),
}

/// The classic BPF program the ops make, every jump a forward one within 255 instructions.
fn assemble(ops: &[Op]) -> Result<Vec<libc::sock_filter>, Refused> {
    let mut at = std::collections::BTreeMap::new();
    let mut index = 0usize;
    for op in ops {
        match op {
            Op::Here(Label::Named(name)) => {
                at.insert(*name, index);
            }
            Op::Here(Label::Next) => return Err(Refused::Invalid),
            _ => index += 1,
        }
    }
    let mut program = Vec::with_capacity(index);
    for op in ops {
        let here = program.len();
        let to = |label: Label| -> Result<u8, Refused> {
            let target = match label {
                Label::Next => here + 1,
                Label::Named(name) => *at.get(&name).ok_or(Refused::Invalid)?,
            };
            target.checked_sub(here + 1).and_then(|jump| u8::try_from(jump).ok()).ok_or(Refused::Invalid)
        };
        let instruction = |code: u16, jt: u8, jf: u8, k: u32| libc::sock_filter { code, jt, jf, k };
        match op {
            Op::Load(offset) => program.push(instruction(BPF_LD_W_ABS, 0, 0, *offset)),
            Op::And(mask) => program.push(instruction(BPF_AND_K, 0, 0, *mask)),
            Op::Return(value) => program.push(instruction(BPF_RET_K, 0, 0, *value)),
            Op::Jump { value, at_least, yes, no } => {
                let code = if *at_least { BPF_JGE_K } else { BPF_JEQ_K };
                program.push(instruction(code, to(*yes)?, to(*no)?, *value));
            }
            Op::Here(_) => {}
        }
    }
    Ok(program)
}

/// The filter of a process whose network policy names `ports` (none: no TCP socket at all).
pub(crate) fn filter(ports: &[u16]) -> Result<Vec<libc::sock_filter>, Refused> {
    use Label::{Named, Next};
    let refuse = SECCOMP_RET_ERRNO | libc::EACCES as u32;
    let missing = SECCOMP_RET_ERRNO | libc::ENOSYS as u32;
    let (allow, deny) = (100, 101);
    let mut ops = vec![
        Op::Load(ARCH),
        Op::Jump { value: THIS_ARCH, at_least: false, yes: Next, no: Named(102) },
        Op::Load(NR),
    ];
    #[cfg(target_arch = "x86_64")]
    ops.push(Op::Jump { value: X32_BIT, at_least: true, yes: Named(deny), no: Next });
    // One block per call this filter decides; each ends in a return, so a call skips every block but its own.
    let mut block = |number: libc::c_long, body: Vec<Op>, next: u32| {
        ops.push(Op::Jump { value: number as u32, at_least: false, yes: Next, no: Named(next) });
        ops.extend(body);
        ops.push(Op::Here(Named(next)));
    };
    let socket = if ports.is_empty() {
        vec![Op::Return(refuse)]
    } else {
        vec![
            Op::Load(arg(0)),
            Op::Jump { value: libc::AF_INET as u32, at_least: false, yes: Named(10), no: Next },
            Op::Jump { value: libc::AF_INET6 as u32, at_least: false, yes: Named(10), no: Named(11) },
            Op::Here(Named(10)),
            Op::Load(arg(1)),
            Op::And(SOCK_TYPE_MASK),
            Op::Jump { value: libc::SOCK_STREAM as u32, at_least: false, yes: Next, no: Named(11) },
            Op::Load(arg(2)),
            Op::Jump { value: 0, at_least: false, yes: Named(12), no: Next },
            Op::Jump { value: libc::IPPROTO_TCP as u32, at_least: false, yes: Named(12), no: Named(11) },
            Op::Here(Named(11)),
            Op::Return(refuse),
            Op::Here(Named(12)),
            Op::Return(SECCOMP_RET_ALLOW),
        ]
    };
    block(libc::SYS_socket, socket, 20);
    block(libc::SYS_socketpair, vec![
        Op::Load(arg(0)),
        Op::Jump { value: libc::AF_UNIX as u32, at_least: false, yes: Named(30), no: Next },
        Op::Return(refuse),
        Op::Here(Named(30)),
        Op::Return(SECCOMP_RET_ALLOW),
    ], 31);
    // TCP Fast Open connects inside a send, without the `connect` Landlock decides.
    for (number, flags, label) in [(libc::SYS_sendto, 3, 40), (libc::SYS_sendmsg, 2, 42), (libc::SYS_sendmmsg, 3, 44)] {
        block(number, vec![
            Op::Load(arg(flags)),
            Op::And(MSG_FASTOPEN),
            Op::Jump { value: 0, at_least: false, yes: Named(label + 1), no: Next },
            Op::Return(refuse),
            Op::Here(Named(label + 1)),
            Op::Return(SECCOMP_RET_ALLOW),
        ], label + 100);
    }
    // io_uring makes its calls outside this filter's view. Taking another process's descriptor or reading its memory
    // (pidfd_getfd, ptrace, process_vm_*) would hand a run a live socket of a process outside its boundary, such as the
    // engine's own: Landlock refuses that across domains, but a run on a kernel without Landlock has only this filter.
    for (number, label) in [(libc::SYS_io_uring_setup, 50), (libc::SYS_io_uring_enter, 51), (libc::SYS_io_uring_register, 52),
        (libc::SYS_pidfd_getfd, 53), (libc::SYS_ptrace, 54), (libc::SYS_process_vm_readv, 55), (libc::SYS_process_vm_writev, 56)] {
        block(number, vec![Op::Return(missing)], label);
    }
    // A limit put on another process ends it: with no processor time left the kernel kills it, and Landlock's signal scope does
    // not hold that (Dec 24 2026: it ended a program that `kill` was refused). A process sets its own by the number 0.
    // Being put behind everybody else is refused too. A gap, said plainly: a run may still lower the priority of another process
    // of its user, or bind it to one processor, because a program names its own threads by number in those calls.
    let own_only = SECCOMP_RET_ERRNO | libc::EPERM as u32;
    for (number, label) in [(libc::SYS_prlimit64, 60), (libc::SYS_sched_setscheduler, 62), (libc::SYS_sched_setparam, 64), (libc::SYS_sched_setattr, 66)] {
        block(number, vec![
            Op::Load(arg(0)),
            Op::Jump { value: 0, at_least: false, yes: Named(label), no: Next },
            Op::Return(own_only),
            Op::Here(Named(label)),
            Op::Return(SECCOMP_RET_ALLOW),
        ], label + 1);
    }
    ops.extend([
        Op::Here(Named(allow)),
        Op::Return(SECCOMP_RET_ALLOW),
        Op::Here(Named(deny)),
        Op::Return(missing),
        Op::Here(Named(102)),
        Op::Return(SECCOMP_RET_KILL_PROCESS),
    ]);
    assemble(&ops)
}

/// `file` moved above the descriptors a child is given, close-on-exec in this process.
fn staged(file: &File) -> io::Result<OwnedFd> {
    // SAFETY: F_DUPFD_CLOEXEC returns a new descriptor this process owns, or -1.
    let high = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, STAGED_FROM) };
    if high < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: F_DUPFD_CLOEXEC just returned this descriptor, owned by nothing else.
    Ok(unsafe { OwnedFd::from_raw_fd(high) })
}

/// Start `launch` with its network contained to `ports` (lib.rs `ComputerBinding::start`).
pub(crate) fn start(launch: &Launch<'_>, ports: &[u16], allowed: &Allowed) -> Result<Started, Refused> {
    let Launch { boundary: _, executable, args, environment, cwd, input, given, run } = launch;
    if given.iter().any(|(target, _)| *target < 3 || *target >= STAGED_FROM) {
        return Err(Refused::Invalid);
    }
    let program = filter(ports)?;
    // A run needs Landlock to read and write only what it was given, and, when it may reach ports, Landlock's TCP rules; a
    // kernel without them starts nothing, and says which (`ruleset`). A run that may reach no port has no TCP socket at all.
    let ruleset = ruleset(ports, allowed)?;
    let staged: Vec<(i32, OwnedFd)> = given.iter()
        .map(|(target, file)| staged(file).map(|fd| (*target, fd)))
        .collect::<io::Result<_>>()
        .map_err(|_| Refused::DidNotStart)?;
    let placements: Vec<(i32, i32)> = staged.iter().map(|(target, fd)| (fd.as_raw_fd(), *target)).collect();
    let ruleset_fd = ruleset.as_raw_fd();
    let own = CString::new("/proc/self").map_err(|_| Refused::Invalid)?;
    let own_at = own.as_ptr() as usize;
    let ends_first = CString::new("/proc/self/oom_score_adj").map_err(|_| Refused::Invalid)?;
    let ends_first_at = ends_first.as_ptr() as usize;
    let ends = run.as_ref().and_then(|_| ender::Prepared::new());
    let ends_with = ends.as_ref().map(ender::Prepared::numbers);
    let fprog = libc::sock_fprog { len: u16::try_from(program.len()).map_err(|_| Refused::Invalid)?, filter: program.as_ptr().cast_mut() };

    let mut command = Command::new(executable);
    command.args(args.iter())
        .env_clear()
        .envs(environment.iter().map(|(name, value)| (*name, *value)))
        .current_dir(cwd)
        .stdin(if *input { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let fprog_at = &fprog as *const libc::sock_fprog as usize;
    // SAFETY: the closure runs in the new process between fork and exec and makes only async-signal-safe system calls
    // on memory this process prepared before the fork (`placements`, `own`, `ends_first`, `fprog` and the program it points at).
    unsafe {
        command.pre_exec(move || {
            // Every descriptor above the three standard ones is closed at exec, then each given one is placed at its
            // number (dup2 leaves the copy open at exec).
            if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, libc::CLOSE_RANGE_CLOEXEC) != 0 {
                return Err(io::Error::last_os_error());
            }
            // Before the run is given anything, and before it is the first to end when memory runs out: the ender is not.
            if let Some(numbers) = ends_with {
                ender::start_ender(numbers)?;
            }
            for (from, to) in &placements {
                if libc::dup2(*from, *to) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            // The run is the first the kernel ends when memory runs out (`RUN_ENDS_FIRST`), before the Landlock domain,
            // which would refuse the write.
            let adjust = libc::open(ends_first_at as *const libc::c_char, libc::O_WRONLY | libc::O_CLOEXEC);
            if adjust < 0 {
                return Err(io::Error::last_os_error());
            }
            let wrote = libc::write(adjust, RUN_ENDS_FIRST.as_ptr().cast(), RUN_ENDS_FIRST.len());
            libc::close(adjust);
            if wrote != RUN_ENDS_FIRST.len() as isize {
                return Err(io::Error::last_os_error());
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            // This process's own /proc folder is named here, in the new process: before the fork it would name the engine's.
            let proc_self = libc::open(own_at as *const libc::c_char, libc::O_PATH | libc::O_CLOEXEC);
            if proc_self < 0 {
                return Err(io::Error::last_os_error());
            }
            let rule = PathBeneathAttr { allowed_access: LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR, parent_fd: proc_self };
            if libc::syscall(libc::SYS_landlock_add_rule, ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &rule as *const PathBeneathAttr, 0u32) != 0 {
                return Err(io::Error::last_os_error());
            }
            libc::close(proc_self);
            if libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0u32) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, 0u32, fprog_at as *const libc::sock_fprog) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let spawned = command.spawn();
    let ender = ends.and_then(ender::Prepared::started);
    let mut child = match (spawned, run, ender) {
        (Ok(child), Some(run), Some(ender)) => {
            ender::keep(run, Some(ender));
            child
        }
        (Ok(child), Some(run), None) => {
            ender::keep(run, None);
            child
        }
        (Ok(child), _, _) => child,
        (Err(_), _, ender) => {
            let _nobody = ender.map(ender::Ender::end);
            return Err(Refused::DidNotStart);
        }
    };
    // The program and the staged descriptors lived until the start; the child holds its own copies now.
    drop((program, staged, ruleset, own, ends_first));
    let file = |fd: OwnedFd| File::from(fd);
    let stdin = child.stdin.take().map(|pipe| file(pipe.into()));
    let stdout = child.stdout.take().map(|pipe| file(pipe.into())).ok_or(Refused::DidNotStart)?;
    let stderr = child.stderr.take().map(|pipe| file(pipe.into())).ok_or(Refused::DidNotStart)?;
    // The engine's process owner waits for the process by its id; the handle is let go without waiting or killing.
    Ok(Started { pid: child.id(), stdin, stdout, stderr })
}
