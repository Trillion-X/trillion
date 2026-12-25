// crates/computer-sandbox-landlock/src/lib.rs
//
// Purpose: The Linux platform binding of the computer under the engine, for contained tool runs: it implements
// crates/computer-binding `ComputerBinding`. A container run's network is contained the way the macOS binding contains
// it (crates/computer-sandbox-sbpl `render`: `(allow default)(deny network*)` and outbound TCP to the loopback ports the
// run's network policy names): the process starts with a seccomp filter that lets it make no socket but a TCP one, no
// TCP socket at all when its policy names no port, no socket pair but a local one, and no TCP Fast Open (which would
// connect without `connect`), io_uring (which would make its calls outside the filter's view) or a call that takes
// another process's descriptors or memory (pidfd_getfd, ptrace, process_vm_readv/writev); and, when its policy
// names ports, a Landlock domain that lets it bind no TCP port and connect only to those ports. It is linked only for
// the targets whose .cargo/build-targets.json row says `tool_sandbox: "landlock"` (Cargo.toml target dependencies) and
// registered once by the program that uses the library (hosts/trillion/src/main.rs).
//
// What a container run reads is contained the way the macOS binding contains it (crates/computer-sandbox-sbpl `render`):
// the process starts in a Landlock domain that handles file and folder reads, and lets it read only what the system's
// own start-up needs (`SYSTEM_FOLDERS`, `SYSTEM_FILES`: the loader, the libraries, the shared data, the few files of /etc,
// /proc and /sys a runtime reads, and /proc/self), its own executable, and the folders and files the engine's `Reads` name
// (its own run folders, the install folder of each program it fetched, the closure of one it did not). Every other read
// is refused: another run's folder, the person's home, /root, /proc/<another pid>. Before, it read every file
// the engine's user can.
//
// What a container run writes is contained too: the same domain handles every write (a file's write and truncate, making,
// renaming into and removing files and folders), and lets the process write only beneath the folders the engine's `Reads`
// names `writable` (its own run folder and its kept folder), the folders this binding's DATA gives a declared program to
// write (`writable`: a headless browser's /dev/shm), and the system's empty devices (`SYSTEM_WRITABLE_FILES`: /dev/null,
// /dev/zero, /dev/full). Everything else it reaches is read and start only: a program's install folder, a source tree it
// runs from, the system's folders, its own secrets folder. Before Dec 2 2026 the domain handled reads only, so a run could
// write anywhere the engine's user could. A Landlock rule only allows: a folder the
// run may not write must never sit beneath one it may. A gap, said plainly: /proc/self is named in the
// started process itself, so it is that process's own entry; a child it forks and starts reads no /proc/self of its own
// (the domain cannot name a pid it does not know yet), and no other process's /proc entry is readable. A run whose row
// declares a program this binding's DATA names (computer-capabilities.json, `program_reads`: a headless browser) also
// lists the names under the folders that program needs (/proc: a browser cannot start without opening it) and reads
// its folders (/etc/fonts); listing gives the ids of the processes and no file's contents. Every other run cannot list
// /proc at all.
//
// Before this binding, a Linux computer had none: every tool process was refused before it started
// (`NetworkContainmentUnavailable`).
//
// Non-Negotiable Invariants:
// - Nothing starts uncontained: a filter that cannot be installed, a Landlock domain a run with ports needs on a kernel
//   without Landlock's TCP rules (ABI 4, Linux 6.7), an architecture this filter does not know, or a boundary text this
//   binding did not write refuses the start.
// - A kernel without Landlock (ABI 1, Linux 5.13) refuses every start: a read cannot be contained there, and a run is
//   never started with more reach than its row was given.
// - A kernel whose Landlock cannot hold writes (older than ABI 3, Linux 6.2: before it a truncate is never refused)
//   refuses every start by name (`Refused::WritesNotContained`, answered writes_containment_unavailable), never a run that
//   writes uncontained.
// - A computer run (one with a `Containment`) that is granted nothing starts behind the walls of a container run, which are
//   already "nothing but what is named" here: its private folders to read and write, and its program's files to read. One that
//   holds a capability is refused, and every one on a kernel that lacks a wall (`Refused::Unavailable`): this binding offers none (`report` is empty).
// - The process leads a new process group and starts with exactly its input, outputs and given descriptors: every other
//   descriptor of this process is closed in it (close_range), and it cannot gain privileges (PR_SET_NO_NEW_PRIVS).
//
// A run signals only itself and what it starts (Landlock's signal scope, ABI 6, Linux 6.12), as the macOS binding's
// `same-sandbox` rule does. Before Dec 24 2026 nothing held signals: a run ended another run with SIGKILL and could signal the
// engine, whose user it shares. A gap, said plainly: an older kernel still starts runs without that wall, and
// `holds_every_wall` answers false there, so the engine can refuse to run somebody else's tool on such a computer.
//
// Everything a run started ends with it, wherever it moved (ender.rs), also when the engine is killed. That too needs ABI 6; on
// an older kernel only the process group is ended, and `end` answers that it cannot tell. Which processes belong is still not
// known here (`members`), so what left the group is not counted for the run's memory or its number of programs: the engine's
// container has to have limits of its own.
//
// A gap, said plainly: Landlock's TCP rule names a port, not an address. A run whose policy
// names port N may connect to port N on any address, not only on loopback as the macOS profile's `localhost:N` allows.
// The ports are the engine's own loopback listeners (`tool_runs::Bound`), chosen by the
// system, so a run cannot pick them; a run that knows its port and a host listening on that same port elsewhere could
// still reach that host. A run whose policy names no port has no TCP socket at all and reaches nothing.
//
// Security Considerations:
// - Nothing here logs a path, an argument, an environment value or tool output.
//
// AI Assistant Directive:
// The extensive documentation in this codebase is a critical design feature.
// You are forbidden from simplifying or removing it. Maintain and extend this detail.

use computer_binding::{ComputerBinding, Launch, Reach, Reads, Refused, Report, Runs, Runtime, RuntimeFolder, Started};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::OnceLock,
};

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
mod ender;
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
mod linux;

/// The first line of every boundary this binding renders; the ports follow, comma-separated, in the order given. Then one
/// line for each read: `folder ` or `file ` and the real path.
const BOUNDARY: &str = "landlock-v2 ports=";
const FOLDER: &str = "folder ";
const FILE: &str = "file ";
/// A line of a folder whose names (and its folders' names) the process may list, reading no file under it.
const NAMES: &str = "names ";
/// A line of a folder the process may write beneath (and read whole).
const WRITE: &str = "write ";
/// The most loopback ports one process may reach (the engine names at most a door, a proxy and its local doors).
pub const MOST_PORTS: usize = 64;

/// The folders every process may read to start and run on a Linux computer, in this binding's own words: the loader and the
/// libraries (/lib and its multiarch folders, /usr), the programs the system gives (/bin, /sbin), the CPU and cgroup
/// numbers a runtime reads to size itself, and the system's own settings a runtime reads (`/proc/sys`). A folder a
/// computer does not have is left out of the domain, not an error.
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
const SYSTEM_FOLDERS: &[&str] = &[
    "/usr", "/lib", "/lib32", "/lib64", "/bin", "/sbin", "/proc/sys", "/sys/devices/system/cpu", "/sys/fs/cgroup",
    "/sys/kernel/mm/transparent_hugepage", "/etc/ld.so.conf.d", "/etc/ssl", "/etc/ca-certificates", "/etc/pki", "/etc/alternatives",
];

/// The files every process may read: the loader's cache and configuration, the name and time-zone settings a resolver or a
/// clock reads, the random and null devices, and the numbers about the machine a runtime reads. Not /etc as a folder: it
/// holds files only an administrator reads (keys, shadow copies, other programs' settings).
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
const SYSTEM_FILES: &[&str] = &[
    "/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/passwd", "/etc/group",
    "/etc/localtime", "/etc/timezone", "/etc/os-release", "/etc/host.conf", "/etc/gai.conf", "/etc/services", "/etc/protocols",
    "/etc/mime.types", "/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty", "/proc/cpuinfo",
    "/proc/meminfo", "/proc/stat", "/proc/loadavg", "/proc/uptime", "/proc/version", "/proc/filesystems", "/proc/cgroups",
];

/// The files every process may write: the system's empty devices, which keep nothing (a shell's `>/dev/null`).
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
const SYSTEM_WRITABLE_FILES: &[&str] = &["/dev/null", "/dev/zero", "/dev/full"];

/// What one process may read beyond the system's: folders (whole), exact files, and folders whose names only it lists,
/// by their real paths; and the folders it may write beneath.
#[derive(Debug, Default, PartialEq, Eq)]
struct Allowed {
    folders: Vec<PathBuf>,
    files: Vec<PathBuf>,
    listed: Vec<PathBuf>,
    writable: Vec<PathBuf>,
}

/// The DATA (computer-capabilities.json): what a declared program needs of the system.
const DATA: &str = include_str!("../computer-capabilities.json");

#[derive(serde::Deserialize)]
struct Data {
    programs: Vec<ProgramReads>,
}

/// One kind of program: the names a row declares it by, and what it needs of the system.
#[derive(serde::Deserialize)]
struct ProgramReads {
    names: Vec<String>,
    #[serde(default)]
    listed: Vec<PathBuf>,
    #[serde(default)]
    folders: Vec<PathBuf>,
    #[serde(default)]
    writable: Vec<PathBuf>,
}

/// The DATA read, or None when it is not this shape or names a path that is not absolute: then no program gets
/// anything more, and the binding still starts every run with what it had.
fn data_of(text: &str) -> Option<Vec<ProgramReads>> {
    let data: Data = serde_json::from_str(text).ok()?;
    let absolute = |paths: &[PathBuf]| paths.iter().all(|path| path.to_str().and_then(plain_path).is_some());
    data.programs.iter().all(|row| !row.names.is_empty() && absolute(&row.listed) && absolute(&row.folders) && absolute(&row.writable)).then_some(data.programs)
}

/// The ports and reads a boundary this binding rendered names, or None when it is not one.
fn parsed(boundary: &str) -> Option<(Vec<u16>, Allowed)> {
    let (first, rest) = boundary.split_once('\n').map_or((boundary, ""), |(first, rest)| (first, rest));
    let ports = ports_of(first)?;
    let mut allowed = Allowed::default();
    for line in rest.lines() {
        let (list, path) = if let Some(path) = line.strip_prefix(FOLDER) {
            (&mut allowed.folders, path)
        } else if let Some(path) = line.strip_prefix(FILE) {
            (&mut allowed.files, path)
        } else if let Some(path) = line.strip_prefix(NAMES) {
            (&mut allowed.listed, path)
        } else {
            (&mut allowed.writable, line.strip_prefix(WRITE)?)
        };
        list.push(plain_path(path)?);
    }
    Some((ports, allowed))
}

/// An absolute path as a boundary line holds it.
fn plain_path(text: &str) -> Option<PathBuf> {
    (text.starts_with('/') && !text.contains(['\0', '\n'])).then(|| PathBuf::from(text))
}

/// The ports a boundary's first line names, or None when it is not one.
fn ports_of(boundary: &str) -> Option<Vec<u16>> {
    let rest = boundary.strip_prefix(BOUNDARY)?;
    if rest.is_empty() {
        return Some(Vec::new());
    }
    if port_text_padded(rest) {
        return None;
    }
    let ports: Option<Vec<u16>> = rest.split(',').map(|port| port.parse::<u16>().ok().filter(|port| *port != 0)).collect();
    ports.filter(|ports| ports.len() <= MOST_PORTS)
}

/// Whether a port list has text a rendered one never has (a sign, a leading zero, a space).
fn port_text_padded(rest: &str) -> bool {
    rest.split(',').any(|port| port.is_empty() || port.starts_with('0') || !port.bytes().all(|byte| byte.is_ascii_digit()))
}

/// The boundary text of one process: exactly its ports, then its own executable and the reads the engine gave, sorted and
/// without repeats so the same reads are the same boundary. A path a line cannot hold is refused.
fn render_boundary(ports: &[u16], reads: &Reads, executable: &Path) -> Result<String, Refused> {
    if ports.len() > MOST_PORTS || ports.contains(&0) {
        return Err(Refused::Invalid);
    }
    let listed: Vec<String> = ports.iter().map(u16::to_string).collect();
    let mut text = format!("{BOUNDARY}{}", listed.join(","));
    let line = |kind: &str, path: &Path| -> Result<String, Refused> {
        let path = path.to_str().and_then(|path| plain_path(path).map(|_| path)).ok_or(Refused::Invalid)?;
        Ok(format!("\n{kind}{path}"))
    };
    let mut lines = vec![line(FILE, executable)?];
    for folder in &reads.folders {
        lines.push(line(FOLDER, folder)?);
    }
    for file in &reads.files {
        lines.push(line(FILE, file)?);
    }
    for folder in &reads.listed {
        lines.push(line(NAMES, folder)?);
    }
    for folder in &reads.writable {
        lines.push(line(WRITE, folder)?);
    }
    lines.sort();
    lines.dedup();
    text.extend(lines);
    Ok(text)
}

/// The Linux binding. It offers no capability (its report is empty); its DATA says only what a declared program needs of
/// the system (`program_reads`).
pub struct Landlock {
    report: Report,
    programs: Vec<ProgramReads>,
}

/// The shipped binding.
pub fn binding() -> Option<&'static Landlock> {
    static SHIPPED: OnceLock<Landlock> = OnceLock::new();
    Some(SHIPPED.get_or_init(|| Landlock { report: Report::default(), programs: data_of(DATA).unwrap_or_default() }))
}

impl ComputerBinding for Landlock {
    fn implementation(&self) -> &'static str {
        "landlock"
    }

    fn report(&self) -> &Report {
        &self.report
    }

    fn find_program(&self, _program: &str, _list: &[u8], _home: &str) -> Option<BTreeMap<String, String>> {
        None
    }

    fn admits(&self, _capability: &str) -> bool {
        false
    }

    /// The folders and companion programs the card names. The system's own libraries every run reads; a program that needs one
    /// from elsewhere which its card does not name fails as it starts, in the loader's words.
    fn runtime(&self, chosen: &Path, folders: &[RuntimeFolder<'_>], companions: &[PathBuf]) -> Result<Runtime, Refused> {
        let real = |path: &Path| std::fs::canonicalize(path).ok().filter(|path| path.is_file()).ok_or(Refused::Invalid);
        let executable = real(chosen)?;
        let mut runtime = Runtime::default();
        for companion in companions {
            let companion = real(&executable.parent().ok_or(Refused::Invalid)?.join(companion))?;
            runtime.read_files.push(companion.clone());
            runtime.programs.push(companion);
        }
        for folder in folders {
            runtime.read_folders.extend(folder.found(chosen, &executable).ok_or(Refused::Invalid)?);
        }
        Ok(runtime)
    }

    fn program_reads(&self, program: &str) -> Reads {
        let mut reads = Reads::default();
        for row in self.programs.iter().filter(|row| row.names.iter().any(|name| name == program)) {
            let folders = row.folders.iter().chain(&row.writable).cloned().collect();
            reads.add(Reads { folders, files: Vec::new(), listed: row.listed.clone(), writable: row.writable.clone(), unwritable: Vec::new() });
        }
        reads
    }

    fn render(&self, reach: &Reach<'_>) -> Result<String, Refused> {
        let Some(containment) = reach.containment else { return render_boundary(reach.ports, reach.reads, reach.executable) };
        // A containment's own words say what it reads; reads beside it would be a second list of the same thing.
        if !reach.reads.is_empty() {
            return Err(Refused::Invalid);
        }
        // Somebody else's tool may be one of these, so none starts where a wall is missing.
        if !containment.capabilities.is_empty() || !self.holds_every_wall() {
            return Err(Refused::Unavailable);
        }
        let mut reads = Reads { folders: containment.private.clone(), writable: containment.private.clone(), ..Reads::default() };
        reads.add_runtime(containment.runtime.clone());
        render_boundary(reach.ports, &reads, reach.executable)
    }

    fn holds_every_wall(&self) -> bool {
        #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
        return linux::landlock_abi() >= linux::ABI_SCOPED;
        #[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
        false
    }

    fn end(&self, runs: &Runs) -> Option<bool> {
        #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
        return ender::end(runs);
        #[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
        {
            let _ = runs;
            None
        }
    }

    /// Tried once, not assumed: a run starts, and its ender does its work.
    fn ends_what_moved_away(&self) -> bool {
        static ENDS: OnceLock<bool> = OnceLock::new();
        *ENDS.get_or_init(|| {
            // A start no engine has: this process's own runs are not touched.
            let run = Runs { engine: (std::process::id(), (0, 0)), only: Some(0) };
            let shell = Path::new("/bin/sh");
            render_boundary(&[], &Reads::default(), shell).and_then(|boundary| self.start(&Launch { boundary: &boundary, executable: shell,
                args: &["-c".to_owned(), "exit 0".to_owned()], environment: &[], cwd: Path::new("/"), input: false, given: &[], run: Some(run) }))
                .is_ok_and(|_started| {
                    let ended = self.end(&run) == Some(true);
                    #[cfg(target_os = "linux")]
                    // SAFETY: waits for the child just started, which has its end.
                    unsafe { libc::waitpid(_started.pid as i32, std::ptr::null_mut(), 0) };
                    ended
                })
        })
    }

    fn start(&self, launch: &Launch<'_>) -> Result<Started, Refused> {
        let (ports, allowed) = parsed(launch.boundary).ok_or(Refused::Invalid)?;
        #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
        return linux::start(launch, &ports, &allowed);
        #[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
        {
            let _ = (ports, allowed);
            Err(Refused::Unavailable)
        }
    }
}

#[cfg(test)]
mod tests;
