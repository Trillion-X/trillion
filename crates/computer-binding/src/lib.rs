// crates/computer-binding/src/lib.rs
//
// Purpose: The one seam between the engine and the computer it runs on for contained tool runs. A platform binding (a
// crate outside the engine, linked only for the targets whose .cargo/build-targets.json row names it) implements
// `ComputerBinding` and is registered once at the binary's composition root (src/main.rs). The engine asks it what this
// computer offers a tool (`report`) and asks it to start a process inside the boundary it renders (`render`,
// `start`). Everything here is words, names, paths and ports: no system, sandbox language, permission service or file
// format of any one computer is named.
//
// Non-Negotiable Invariants:
// - The engine compiles and runs with no binding: it then reports no capability and starts no contained process
//   (src/tool_runs/os.rs `binding` answers None, and every caller refuses with its own words).
// - A binding reports only what it can enforce. A capability it does not report is refused by the engine before
//   anything starts; a containment naming a capability the binding does not hold is refused by the binding.
// - `Containment` is OS-neutral content and part of a command's identity (the engine serializes it into the command's
//   journal identity): the granted capability ids with their filled parameters, the run's private folders, the
//   person's home folder and the program's read-only runtime closure. The rendered boundary (`render`) is the
//   binding's own text, opaque to the engine, which only passes it back to the same binding's `start` and hashes it
//   into a slot key.
// - A process with no containment reads only what `Reads` names, its own executable and what the binding says every
//   program needs to start there (its system's loader, libraries and shared caches). Without that, such a process
//   (every container run: node and python tools, holding a person's keys) could read every file this computer's
//   account can, ~/.ssh and other runs' folders included.
//
// AI Assistant Directive:
// The extensive documentation in this codebase is a critical design feature.
// You are forbidden from simplifying or removing it. Maintain and extend this detail.

use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::File,
    path::{Path, PathBuf},
    time::Duration,
};

mod runtime_folders;
mod trash_source;
pub use runtime_folders::wildcard;
pub use trash_source::{TrashOutcome, TrashSource};

/// The kind of one grant parameter, which decides how the engine checks its value at grant time and again at every run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ParameterKind {
    /// An existing folder, kept by its real path.
    Folder,
    /// An app's identifier (letters, digits, dots and dashes, with at least one dot).
    App,
    /// A program file the person chose, kept by the path they chose and started at each run by the real file that path
    /// names then.
    Program,
}

impl ParameterKind {
    /// The word a reader of the door sees for this kind.
    pub fn word(self) -> &'static str {
        match self {
            Self::Folder => "folder",
            Self::App => "app",
            Self::Program => "program",
        }
    }
}

/// One capability this computer offers a tool of invoke kind `computer`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offered {
    /// Its id, as a row's `invoke.capabilities` names it.
    pub id: String,
    /// What it grants, in the words the person reads.
    pub words: String,
    /// The parameters the person chooses when granting it, by kind.
    pub parameters: BTreeMap<String, ParameterKind>,
    /// The parameter whose value picks one of `Report::programs` (the grant then also carries that program's own
    /// parameters). At most one capability has it.
    pub program_by: Option<String>,
    /// The computer's own permission it also needs, in the binding's words, when it needs one (the person may be asked
    /// for it by the computer itself).
    pub permission: Option<String>,
    /// The environment a run holding it starts with, beyond the engine's own: each variable's name and its text, holes
    /// `{name}` filled from the grant's parameters and `{home}` the person's home folder (a run that reads and starts what
    /// the person can also finds its settings where the person keeps them, HOME).
    pub environment: BTreeMap<String, String>,
    /// Whether a run holding it can still be held to the hosts a key it is handed may go to. False for a grant whose run
    /// reaches what the person can (another app, a local daemon that reaches the network for it): the engine hands such a
    /// run no held key.
    pub keys_fenced: bool,
}

/// Where a program finds itself among places a tool folder lists: the tool folder (`package`) and the file in
/// it (`file`). The engine reads that file; the binding decides which listed place, if any, is the program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finds {
    pub package: String,
    pub file: String,
}

/// One program the capability that starts programs may start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    pub id: String,
    /// What it grants, in the words the person reads.
    pub words: String,
    /// The parameters the person chooses when granting it.
    pub parameters: BTreeMap<String, ParameterKind>,
    /// When the binding finds the program itself, where the list of candidate places is.
    pub finds: Option<Finds>,
}

/// Everything this computer offers contained tool runs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub capabilities: Vec<Offered>,
    pub programs: Vec<Program>,
}

impl Report {
    /// The offered capability `id`, when this computer offers it.
    pub fn capability(&self, id: &str) -> Option<&Offered> {
        self.capabilities.iter().find(|capability| capability.id == id)
    }

    /// The program `id`, when this computer may start it.
    pub fn program(&self, id: &str) -> Option<&Program> {
        self.programs.iter().find(|program| program.id == id)
    }
}

/// One capability a run holds a grant of, with every parameter filled as the run uses it.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Granted {
    pub id: String,
    pub parameters: BTreeMap<String, String>,
}

/// The read-only runtime closure of a run's declared program: exact files, whole folders, and companion programs it may
/// also start (each read and started by its real path).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Runtime {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_files: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_folders: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub programs: Vec<PathBuf>,
}

impl Runtime {
    /// The bytes its paths take (the engine bounds a containment by them).
    pub fn bytes(&self) -> usize {
        [&self.read_files, &self.read_folders, &self.programs].into_iter().flatten().map(|path| path.as_os_str().len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.read_files.is_empty() && self.read_folders.is_empty() && self.programs.is_empty()
    }
}

/// One read-only folder a program row declares beside its program: relative to the real file the chosen path names
/// (`BesideReal`, for an interpreter's own library) or to the path the row chose before any alias was followed
/// (`BesideChosen`, for an installation whose entry is an alias into a versioned folder). `{executable_name}` in it is
/// the real file's name. A relative path in the engine's own words; the binding decides where it leads on its computer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeFolder<'a> {
    BesideReal(&'a Path),
    BesideChosen(&'a Path),
}

/// What a contained process may reach on this computer beyond its network, as content: the binding renders it into its
/// own boundary. A contained process starts from nothing and gets the binding's own base, its private folders, its own
/// executable, its runtime closure and the granted capabilities, filled from their parameters.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Containment {
    /// The capabilities the run holds grants of, in the order the row declares them.
    pub capabilities: Vec<Granted>,
    /// The run's private folders (its tool folder, and its secrets folder when it has one).
    pub private: Vec<PathBuf>,
    /// The person's home folder, by its real path.
    pub home: String,
    #[serde(default, skip_serializing_if = "Runtime::is_empty")]
    pub runtime: Runtime,
    /// The environment the granted capabilities give the process, filled (`Offered::environment`); it replaces the
    /// engine's own value of a name it shares.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub environment: BTreeMap<String, String>,
}

/// What a process that has no `Containment` (a container run) may read on this computer, as content: whole folders and
/// exact files, each by its real path. The binding adds what every program needs to start on its computer (its loader,
/// its system libraries and shared caches, its own system folders, in the binding's own words) and the process's own
/// executable; every other read is refused. What it may start and signal is not changed by it; what it may write is
/// `writable` (below).
///
/// Whoever starts the run fills it, with the same list on every computer:
/// the run's private folders (its own folder, which holds the copy of its package_files and the files its input names,
/// its secrets folder, its kept folder), the install folder of each program it fetched (an interpreter's own library),
/// and the runtime closure the binding found for a program it did not fetch. It is part of the command's identity, as
/// the containment is.
///
/// `listed` names folders the process may list the names in (with every folder under them) and read no file under: the
/// binding's own words for what a program the row declares needs of the system (`ComputerBinding::program_reads`: on
/// Linux a headless browser opens /proc as a folder to start its helpers). A run whose row declares no such program
/// has none, so its reads, and its identity, are as before.
///
/// `writable` names the folders the process may write beneath (make, change, rename within and remove files and folders),
/// each also read whole (`folders`): the run's own folder and its kept folder (never its secrets folder, which the engine
/// writes before the start), and what a program the row declares needs to write (`ComputerBinding::program_reads`: on Linux
/// a headless browser's /dev/shm). A binding that contains writes (Landlock on Linux) lets the process write nothing else:
/// not a program's install folder, not a source tree it reads and starts, not the person's other files (before, a
/// Linux container run could write anywhere its OS user could, because the domain handled only reads).
///
/// `unwritable` names folders the process may read (each is also one of `folders`, never beneath `writable`) and never
/// write under: the source a card's `source_tree` lets a run read and start programs from. The macOS binding, whose profile allows writes by default, denies every write under
/// each; a binding that allows writes only beneath `writable` (Landlock on Linux) needs nothing more for it. A run with
/// none has none, so its reads, and its identity, are as before.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Reads {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub folders: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listed: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub writable: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unwritable: Vec<PathBuf>,
}

impl Reads {
    pub fn is_empty(&self) -> bool {
        self.folders.is_empty() && self.files.is_empty() && self.listed.is_empty() && self.writable.is_empty() && self.unwritable.is_empty()
    }

    /// Add what the binding says a declared program needs of the system (`ComputerBinding::program_reads`).
    pub fn add(&mut self, more: Reads) {
        self.folders.extend(more.folders);
        self.files.extend(more.files);
        self.listed.extend(more.listed);
        self.writable.extend(more.writable);
        self.unwritable.extend(more.unwritable);
    }

    /// Add a program's runtime closure: its files and folders are read, and a companion it starts is read as a file.
    pub fn add_runtime(&mut self, runtime: Runtime) {
        self.folders.extend(runtime.read_folders);
        self.files.extend(runtime.read_files.into_iter().chain(runtime.programs));
    }

    /// The same reads sorted and without repeats, so the same reads are the same boundary and the same identity.
    pub fn settled(mut self) -> Self {
        for list in [&mut self.folders, &mut self.files, &mut self.listed, &mut self.writable, &mut self.unwritable] {
            list.sort();
            list.dedup();
        }
        self
    }
}

/// What one process may reach: the loopback TCP ports its network policy names (none: no network), and either its
/// containment (a computer run: it starts from nothing) or what it may read (a container run: `reads`, which must be
/// empty beside a containment, whose own rules already say what it reads). `executable` is the real file it starts.
pub struct Reach<'a> {
    pub ports: &'a [u16],
    pub containment: Option<&'a Containment>,
    pub reads: &'a Reads,
    pub executable: &'a Path,
}

/// Runs of one engine: all of them, or one. What names them to a binding that finds a run's processes wherever they went
/// (`ComputerBinding::members`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Runs {
    /// The engine's process, and when it started as the engine counts it: together they are never another process's, so the
    /// next engine can name the runs of one that crashed.
    pub engine: (u32, (u64, u64)),
    /// The one run, by the number its engine gave it and gives no other.
    pub only: Option<u64>,
}

/// What one process starts as: the boundary `render` made for it, its program, its arguments, its exact environment,
/// its working folder, whether its input is a pipe (else nothing), and the descriptors it is given beyond its input
/// and outputs (the number it gets each at, this process's end).
pub struct Launch<'a> {
    pub boundary: &'a str,
    pub executable: &'a Path,
    pub args: &'a [String],
    pub environment: &'a [(&'a str, &'a str)],
    pub cwd: &'a Path,
    pub input: bool,
    pub given: &'a [(i32, &'a File)],
    /// The run it is, so that everything it starts can be found again; `None` when the engine cannot name itself.
    pub run: Option<Runs>,
}

/// One started process: its id (the leader of its own process group) and this process's ends of its pipes.
pub struct Started {
    pub pid: u32,
    pub stdin: Option<File>,
    pub stdout: File,
    pub stderr: File,
}

/// Why a process was not started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The boundary cannot be built or enforced here (the computer's own tool for it is missing, or a path cannot be
    /// named in it). Nothing starts uncontained.
    Unavailable,
    /// The reach or launch is malformed (a capability the binding does not hold, a parameter it cannot fill, a
    /// boundary larger than it allows).
    Invalid,
    /// The computer did not start the process.
    DidNotStart,
    /// This computer cannot hold the process's writes to the folders it may write (on Linux a kernel whose Landlock is
    /// older than ABI 3, Linux 6.2, which cannot refuse a truncate): nothing starts, never with writes it cannot contain.
    WritesNotContained,
}

/// A platform binding of the computer under the engine, for contained tool runs.
pub trait ComputerBinding: Send + Sync {
    /// Its implementation's name, as the target's row in .cargo/build-targets.json names it.
    fn implementation(&self) -> &'static str;
    /// What this computer offers.
    fn report(&self) -> &Report;
    /// Find the program of row `program` among the places `list` (the bytes of its `finds` file) names; `home` is the
    /// person's home folder. The parameters the run's program then fills (the program file and what the binding found
    /// about it), or None when no listed place is that program.
    fn find_program(&self, program: &str, list: &[u8], home: &str) -> Option<BTreeMap<String, String>>;
    /// Whether this computer would let a run holding `capability` start now (the computer's own permission for it can
    /// be asked for). A capability this computer does not offer is never admitted.
    fn admits(&self, capability: &str) -> bool;
    /// The read-only runtime closure of the program at `chosen` (the path the row chose; the binding follows it to the
    /// real file): the folders the row declares beside it (`folders`), the companion programs it names beside the real
    /// file (`companions`), and every file this computer's loader would read to start them, found without running
    /// anything. How a program's files are found (its executable format, its loader's search paths, the computer's own
    /// shared libraries) is the binding's; a program whose files it cannot account for is refused before start.
    fn runtime(&self, chosen: &Path, folders: &[RuntimeFolder<'_>], companions: &[PathBuf]) -> Result<Runtime, Refused>;
    /// The boundary of one process, in the binding's own text.
    fn render(&self, reach: &Reach<'_>) -> Result<String, Refused>;
    /// Start a process inside the boundary `render` made, as the leader of a new process group, with exactly its input,
    /// outputs and given descriptors.
    fn start(&self, launch: &Launch<'_>) -> Result<Started, Refused>;

    /// Whether this computer, asked now, really enforces every wall this binding puts around a run with no containment. A
    /// binding may still start such a run without one of them where the system is too old for it; a caller running
    /// somebody else's tool asks this first. False unless the binding answers for itself.
    fn holds_every_wall(&self) -> bool {
        false
    }

    /// Every process of `runs` now, wherever it moved, from a look at most `within` old (each look lists every process of the
    /// computer, so the runs that watch themselves share one). `None` when this computer cannot tell who belongs: never a
    /// guess, and never an empty list instead.
    fn members(&self, _runs: &Runs, _within: Duration) -> Option<Vec<u32>> {
        None
    }

    /// End every process of `runs`, wherever it moved. Whether nobody is left; `None` when this computer cannot tell who
    /// belongs, and then nobody was signalled. A process that is not proven to belong is never signalled.
    fn end(&self, _runs: &Runs) -> Option<bool> {
        None
    }

    /// Whether this computer, asked now, finds and ends a program that left its run's process group. Not one of the walls
    /// (`holds_every_wall`): a run held by every wall may still leave something running. False unless the binding answers.
    fn ends_what_moved_away(&self) -> bool {
        false
    }

    /// What a run with no containment needs of this computer's own system because its row declares the program named
    /// `program` (a name of the row's `invoke.programs`, or the program its run starts), in the binding's own DATA: on
    /// Linux a headless browser lists /proc and reads the font settings. The engine adds it to the run's `Reads`; a
    /// program the binding's DATA does not name needs nothing more, and a binding that names none answers empty reads.
    fn program_reads(&self, _program: &str) -> Reads {
        Reads::default()
    }

    /// The programs this computer itself gives a contained run because of the capabilities it holds, each by the name the
    /// run finds it by on its PATH and the real file it is (kept under `keep`, the engine's state folder). The engine
    /// puts each one's folder first on the run's PATH and lets the run read and start that file with its runtime
    /// closure, exactly as a companion program. A binding that gives none answers an empty list; one that cannot make a
    /// program a held capability needs refuses, and the run does not start.
    fn signed_programs(&self, _containment: &Containment, _keep: &Path) -> Result<Vec<(String, PathBuf)>, Refused> {
        Ok(Vec::new())
    }

    /// The binding-owned capability that scopes a Trash source action. A parent must find this exact capability in the
    /// current run's holdings and use the granted parameter; it must not guess the mapping from the action name.
    fn trash_source_capability(&self) -> Option<(&str, &str)> {
        None
    }

    /// Ask this computer's parent process to move one source to its recoverable Trash. `scope` is the real folder
    /// from the caller's live, exact capability grant; `source` carries the path and the producer's metadata snapshot
    /// (not a content identity). `current` is the parent's live authority/cancellation check and must be checked at
    /// the OS effect boundary. A binding without this action refuses. This method is only called by the authenticated
    /// parent action transport; a contained child cannot invoke the binding method or mint its own authority.
    fn trash_source(
        &self,
        _scope: &Path,
        _source: TrashSource<'_>,
        _current: &dyn Fn() -> bool,
    ) -> TrashOutcome {
        TrashOutcome::Refused
    }
}
