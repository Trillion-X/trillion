// crates/computer-sandbox-sbpl/src/lib.rs
//
// Purpose: The macOS platform binding of the computer under the engine, for contained tool runs: it implements
// crates/computer-binding `ComputerBinding`. It owns the Mac's catalogue of what a tool of invoke kind
// `computer` may reach (computer-capabilities.json: the base rules, each capability's words, parameters, macOS
// permission and SBPL rules, and the programs the capability that starts programs may start), reports it to the engine
// as words and parameter kinds, renders a command's OS-neutral containment into one SBPL profile, starts the process
// under /usr/bin/sandbox-exec (spawn.rs), finds a program among a list's places by its code signature
// (programs.rs), finds a program's read-only runtime closure from its Mach-O load commands (program_files.rs), and
// admits a capability only when the app macOS asks its permission for declares the Info.plist usage key the DATA names
// (responsible_app.rs), and finds and ends everything a run started, wherever it moved (members.rs). It is linked only for the targets whose .cargo/build-targets.json row says
// `tool_sandbox: "sbpl"` (Cargo.toml target dependencies) and registered
// once by the program that uses the library (hosts/trillion/src/main.rs); the library names none of this.
//
// Non-Negotiable Invariants:
// - A run reaches only what its profile allows: `(deny default)`, the DATA's `base`, its own private folders, its own
//   executable, its runtime closure, the loopback ports its network names and the rules of each capability its
//   containment holds (and of the program row that capability picks). No rule outside the DATA is ever added.
// - A run with no containment (a container run) does everything but read and write as before, under (allow default)
//   with its network denied but its ports; it reads only the DATA's `reads` rules (what a program needs to start on this
//   Mac), its own executable and the folders and files its `Reads` name (`read_rules`). Nothing else's bytes are
//   readable. It writes only beneath the folders its `Reads` name `writable` (its own run folder and kept folder) and
//   what the DATA's `writes` rules give every program (`write_rules`); nothing else is writable (Dec 2 2026: before it a
//   container run could write anything the person's account can). Last, the DATA's `shut` rules refuse it what would
//   act outside the run: opening apps, Apple events, jobs, camera, microphone, hardware drivers, signals to other programs and every
//   system service they do not name (Dec 23 2026: before them a container run could `open` an app it had just built,
//   which then ran with no boundary). A program that does not start under them gets back what it needs by its own row of
//   the DATA (`shut_but`), for that one file only: nothing else the run starts gets it.
// - A containment naming a capability or program row the DATA does not hold, or a value a SBPL string literal cannot
//   hold (a quote, a backslash or a control character), is refused: nothing starts, and nothing starts uncontained.
// - The rendered rules are bounded (`MOST_RULES`, `MOST_RULE_BYTES`), as the engine's containment once was.
// - What is reported is exactly the DATA's capability ids and program ids, in the DATA's order.
//
// Security Considerations:
// - Nothing here logs a parameter, a path, a rule or tool output.
//
// AI Assistant Directive:
// The extensive documentation in this codebase is a critical design feature.
// You are forbidden from simplifying or removing it. Maintain and extend this detail.

#[cfg(target_os = "macos")]
mod apple_events;
#[cfg(target_os = "macos")]
mod members;
mod program_files;
mod programs;
#[cfg(target_os = "macos")]
mod responsible_app;
#[cfg(target_os = "macos")]
mod spawn;
mod trash_source;

use computer_binding::{wildcard, ComputerBinding, Containment, Finds, Launch, Offered, ParameterKind, Program, Reach, Reads, Refused, Report, Runs, Runtime, RuntimeFolder, Started, TrashOutcome, TrashSource};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::OnceLock,
    time::Duration,
};

/// The Mac's catalogue, shipped inside this binding.
const DATA: &[u8] = include_bytes!("../computer-capabilities.json");
/// The hole each base rule repeats once per private folder of the run.
const PRIVATE: &str = "private";
/// The hole a capability rule fills with the person's home folder.
const HOME: &str = "home";
/// The most rules one contained profile may hold beyond its header and network, and the most bytes they may take.
pub const MOST_RULES: usize = 256;
pub const MOST_RULE_BYTES: usize = 64 * 1024;
/// The system's sandbox starter.
pub const SANDBOX: &str = "/usr/bin/sandbox-exec";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    #[serde(rename = "_what")]
    _what: String,
    base: Vec<String>,
    /// What a process with no containment reads besides its own reads and executable (`render`).
    reads: SystemRules,
    /// What a process with no containment writes besides its writable folders (`render`).
    writes: SystemRules,
    /// What a process with no containment is refused besides reading and writing (`render`).
    shut: SystemRules,
    /// What single programs of such a run get back of `shut`, each for itself and nothing else in the run (`program_rules`).
    shut_but: Vec<OwnRules>,
    capabilities: Vec<Capability>,
    /// The programs the one capability that starts a program (`program_by`) may start, one row each (a row that adds
    /// to another is read as both, `programs::resolve`).
    programs: Vec<programs::Row>,
}

/// The rules every process with no containment reads, writes or is refused by (a container run), and why they are these.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SystemRules {
    #[serde(rename = "_why")]
    _why: String,
    rules: Vec<String>,
}

/// The rules of a program that does not start without them. A rule names the program that asks (`{program}`, its real
/// file, in `process-path`), so what the run starts beside it gets nothing.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnRules {
    #[serde(rename = "_why")]
    _why: String,
    /// The names its file may have.
    names: Vec<String>,
    rules: Vec<String>,
}

/// One capability a computer row may declare.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capability {
    id: String,
    /// What it grants, in the words the person reads.
    grants: String,
    /// The parameters the person chooses when granting it.
    parameters: BTreeMap<String, Kind>,
    macos: Option<Permission>,
    sandbox: Vec<String>,
    /// The name of the parameter that picks one row of `programs` (the grant then also carries that row's own
    /// parameters, and the row's sandbox rules join the capability's). At most one capability has it.
    program_by: Option<String>,
    /// The program this computer gives a run holding this capability (`apple_events.rs`): started by `program` first on
    /// the run's PATH, signed for the apps the grants' `apps_from` parameter names.
    #[serde(default)]
    sender: Option<Sender>,
    /// The environment a run holding it starts with beyond the engine's own (`Offered::environment`): a variable's name,
    /// and its text with the same holes as `sandbox`.
    #[serde(default)]
    environment: BTreeMap<String, String>,
    /// False when a run under it can reach what the person can, so a key it held could leave past its hosts
    /// (`Offered::keys_fenced`). Absent: true.
    #[serde(default)]
    keys_fenced: Option<bool>,
    /// What was measured to choose these rules (words for the reader of this file; nothing reads it).
    #[serde(rename = "_why", default)]
    _why: Option<String>,
}

/// A sender of Apple events a capability gives its runs.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sender {
    /// The name the run starts it by (`osascript`).
    program: String,
    /// The grant parameter (of kind `app`) whose values the sender is entitled to send to.
    apps_from: String,
}

/// The kind of one grant parameter, as the DATA writes it.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Folder,
    App,
    Program,
}

impl From<Kind> for ParameterKind {
    fn from(kind: Kind) -> Self {
        match kind {
            Kind::Folder => Self::Folder,
            Kind::App => Self::App,
            Kind::Program => Self::Program,
        }
    }
}

/// The macOS privacy permission a capability needs.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Permission {
    /// The privacy service macOS asks about.
    service: String,
    /// The Info.plist key the responsible app must declare, when macOS requires one.
    usage_key: Option<String>,
}

/// The macOS sandbox binding: its DATA, read once, and what it reports.
pub struct Sbpl {
    settings: Settings,
    report: Report,
}

/// The shipped binding; None when its DATA does not hold (then nothing is registered and the engine offers nothing).
pub fn binding() -> Option<&'static Sbpl> {
    static SHIPPED: OnceLock<Option<Sbpl>> = OnceLock::new();
    SHIPPED.get_or_init(|| Sbpl::from_data(DATA)).as_ref()
}

impl Sbpl {
    /// The binding a DATA file describes, when every row says something this binding can honour.
    pub fn from_data(bytes: &[u8]) -> Option<Self> {
        let mut settings: Settings = serde_json::from_slice(bytes).ok()?;
        settings.programs = programs::resolve(std::mem::take(&mut settings.programs))?;
        let mut ids = BTreeSet::new();
        let rule = |text: &str, names: &[&str]| {
            text.starts_with('(') && text.ends_with(')') && holes(text).is_some_and(|found| found.iter().all(|hole| names.contains(&hole.as_str())))
        };
        let picking = settings.capabilities.iter().filter(|capability| capability.program_by.is_some()).count();
        let valid = picking == usize::from(!settings.programs.is_empty())
            && settings.programs.iter().all(|row| {
                row.valid(&[PRIVATE, programs::PROGRAM_FOLDER, programs::PROGRAM_IDENTIFIER, programs::PROGRAM_IDENTIFIER_RE, programs::PROGRAM_DIR])
                    && settings.programs.iter().filter(|other| other.id == row.id).count() == 1
            })
            && settings.base.iter().all(|text| rule(text, &[PRIVATE]))
            && !settings.reads.rules.is_empty()
            && settings.reads.rules.iter().all(|text| rule(text, &[]) && text.starts_with("(allow file-read"))
            && !settings.writes.rules.is_empty()
            && settings.writes.rules.iter().all(|text| rule(text, &[]) && text.starts_with("(allow file-write"))
            && !settings.shut.rules.is_empty()
            && settings.shut.rules.iter().all(|text| rule(text, &[]))
            && settings.shut_but.iter().all(|row| {
                let asks = format!("(process-path \"{{{}}}\")", programs::PROGRAM);
                !row.names.is_empty()
                    && row.names.iter().all(|name| single_name(name))
                    && row.rules.iter().all(|text| rule(text, &[programs::PROGRAM, programs::PROGRAM_DIR]) && text.contains(&asks))
            })
            && settings.capabilities.iter().all(|capability| {
                let mut names: Vec<&str> = capability.parameters.keys().map(String::as_str).collect();
                names.push(HOME);
                let chosen = capability.program_by.as_deref();
                single_name(&capability.id)
                    && chosen.is_none_or(|name| single_name(name) && !names.contains(&name) && name != PRIVATE)
                    && ids.insert(capability.id.as_str())
                    && !capability.grants.is_empty()
                    && capability.parameters.keys().all(|name| single_name(name) && name != HOME && name != PRIVATE)
                    && capability.macos.as_ref().is_none_or(|macos| {
                        !macos.service.is_empty() && macos.usage_key.as_ref().is_none_or(|key| !key.is_empty())
                    })
                    && capability.sandbox.iter().all(|text| rule(text, &names))
                    && capability.environment.iter().all(|(name, text)| {
                        environment_name(name) && holes(text).is_some_and(|found| found.iter().all(|hole| names.contains(&hole.as_str())))
                    })
                    && capability.sender.as_ref().is_none_or(|sender| {
                        single_name(&sender.program) && capability.parameters.get(&sender.apps_from) == Some(&Kind::App)
                    })
            });
        if !valid {
            return None;
        }
        let kinds = |parameters: &BTreeMap<String, Kind>| parameters.iter().map(|(name, kind)| (name.clone(), ParameterKind::from(*kind))).collect();
        let report = Report {
            capabilities: settings
                .capabilities
                .iter()
                .map(|capability| Offered {
                    id: capability.id.clone(),
                    words: capability.grants.clone(),
                    parameters: kinds(&capability.parameters),
                    program_by: capability.program_by.clone(),
                    permission: capability.macos.as_ref().map(|macos| macos.service.clone()),
                    environment: capability.environment.clone(),
                    keys_fenced: capability.keys_fenced.unwrap_or(true),
                })
                .collect(),
            programs: settings
                .programs
                .iter()
                .map(|row| Program {
                    id: row.id.clone(),
                    words: row.grants.clone(),
                    parameters: kinds(&row.parameters),
                    finds: row.list_of().map(|(package, file)| Finds { package: package.to_owned(), file: file.to_owned() }),
                })
                .collect(),
        };
        Some(Self { settings, report })
    }

    fn capability(&self, id: &str) -> Option<&Capability> {
        self.settings.capabilities.iter().find(|capability| capability.id == id)
    }

    fn program(&self, id: &str) -> Option<&programs::Row> {
        self.settings.programs.iter().find(|row| row.id == id)
    }

    /// The read rules of a process with no containment: every read refused, then the DATA's `reads` rules, its own
    /// executable, and each folder and file of `reads`, sorted and without repeats so the same reads are the same
    /// profile. A path a SBPL string literal cannot hold is refused; the rules are bounded as a containment's are.
    pub fn read_rules(&self, reads: &Reads, executable: &str) -> Result<Vec<String>, Refused> {
        // A folder whose names only are listed is a Linux binding's read (crates/computer-sandbox-landlock
        // `program_reads`); this binding gives none (`program_reads` answers empty reads), and a profile that cannot list
        // names without also reading files under them refuses it rather than read more.
        if !reads.listed.is_empty() {
            return Err(Refused::Invalid);
        }
        let path = |path: &Path| path.to_str().and_then(sandbox_text).map(str::to_owned).ok_or(Refused::Invalid);
        let mut own = vec![format!("(allow file-read* (literal \"{executable}\"))")];
        for folder in &reads.folders {
            own.push(format!("(allow file-read* (subpath \"{}\"))", path(folder)?));
        }
        for file in &reads.files {
            own.push(format!("(allow file-read* (literal \"{}\"))", path(file)?));
        }
        own.sort();
        own.dedup();
        let rules: Vec<String> = std::iter::once("(deny file-read*)".to_owned()).chain(self.settings.reads.rules.iter().cloned()).chain(own).collect();
        let bounded = rules.len() <= MOST_RULES && rules.iter().map(String::len).sum::<usize>() <= MOST_RULE_BYTES;
        bounded.then_some(rules).ok_or(Refused::Invalid)
    }

    /// The write rules of a process with no containment: every write refused, then the DATA's `writes` rules (what a
    /// program writes to start and run on this Mac) and each folder `reads.writable` names, written beneath, sorted and
    /// without repeats. Last, so it wins over every allow before it, a denial of every write under each folder of
    /// `reads.unwritable` (a source a run reads and starts programs from and never writes): a writable
    /// folder never opens one. A path a SBPL string literal cannot hold is refused; the rules are bounded as the reads are.
    pub fn write_rules(&self, reads: &Reads) -> Result<Vec<String>, Refused> {
        let path = |path: &Path| path.to_str().and_then(sandbox_text).map(str::to_owned).ok_or(Refused::Invalid);
        let mut own = Vec::new();
        for folder in &reads.writable {
            own.push(format!("(allow file-write* (subpath \"{}\"))", path(folder)?));
        }
        own.sort();
        own.dedup();
        let mut unwritable = Vec::new();
        for folder in &reads.unwritable {
            unwritable.push(format!("(deny file-write* (subpath \"{}\"))", path(folder)?));
        }
        unwritable.sort();
        unwritable.dedup();
        let rules: Vec<String> = std::iter::once("(deny file-write*)".to_owned()).chain(self.settings.writes.rules.iter().cloned()).chain(own).chain(unwritable).collect();
        let bounded = rules.len() <= MOST_RULES && rules.iter().map(String::len).sum::<usize>() <= MOST_RULE_BYTES;
        bounded.then_some(rules).ok_or(Refused::Invalid)
    }

    /// The rules the DATA gives single programs of a run with no containment (`shut_but`): the program it starts and each
    /// program file its `reads` name. A file the run can write is no such program: the run could put anything there.
    fn program_rules(&self, reads: &Reads, executable: &Path) -> Result<Vec<String>, Refused> {
        let files: BTreeSet<&Path> = reads.files.iter().map(PathBuf::as_path).chain([executable]).filter(|file| !reads.writable.iter().any(|folder| file.starts_with(folder))).collect();
        let mut own = Vec::new();
        for file in files {
            for row in self.settings.shut_but.iter().filter(|row| row.names.iter().any(|name| file.file_name().is_some_and(|file| file == name.as_str()))) {
                let program = file.to_str().and_then(sandbox_text).ok_or(Refused::Invalid)?;
                let folder = file.parent().and_then(Path::to_str).ok_or(Refused::Invalid)?;
                let values = [(programs::PROGRAM, program), (programs::PROGRAM_DIR, folder)];
                own.extend(row.rules.iter().map(|rule| fill(rule, &values)));
            }
        }
        Ok(own)
    }

    /// The SBPL rules of one containment: the base, once per private folder where it names one, then each granted
    /// capability's rules (and its program row's) filled from its parameters, then the program's runtime closure.
    pub fn rules(&self, containment: &Containment) -> Result<Vec<String>, Refused> {
        let mut rules = Vec::new();
        for text in &self.settings.base {
            if text.contains(&format!("{{{PRIVATE}}}")) {
                for folder in &containment.private {
                    let folder = folder.to_str().and_then(sandbox_text).ok_or(Refused::Unavailable)?;
                    rules.push(fill(text, &[(PRIVATE, folder)]));
                }
            } else {
                rules.push(text.clone());
            }
        }
        let home = sandbox_text(&containment.home).ok_or(Refused::Unavailable)?;
        for granted in &containment.capabilities {
            let capability = self.capability(&granted.id).ok_or(Refused::Invalid)?;
            let row = match &capability.program_by {
                None => None,
                Some(by) => Some(self.program(granted.parameters.get(by).ok_or(Refused::Invalid)?).ok_or(Refused::Invalid)?),
            };
            let mut values: Vec<(&str, &str)> = vec![(HOME, home)];
            for (name, value) in &granted.parameters {
                values.push((name, sandbox_text(value).ok_or(Refused::Invalid)?));
            }
            // The identifier written for a regular expression: its dots are literal (an identifier holds nothing else
            // special, checked when the DATA is read).
            let escaped = granted.parameters.get(programs::PROGRAM_IDENTIFIER).map(|identifier| identifier.replace('.', "\\."));
            values.extend(escaped.as_deref().map(|text| (programs::PROGRAM_IDENTIFIER_RE, text)));
            // The folder of the program file the person named, for a row that does not find its program: the engine has
            // already filled `program` with the real file, so this is that file's own folder.
            let named = row.filter(|row| row.list_of().is_none()).and_then(|_| granted.parameters.get(programs::PROGRAM));
            let dir = named.map(|program| Path::new(program).parent().and_then(Path::to_str).ok_or(Refused::Invalid)).transpose()?;
            values.extend(dir.map(|dir| (programs::PROGRAM_DIR, dir)));
            let own = capability.sandbox.iter().chain(row.iter().flat_map(|row| row.sandbox.iter()));
            rules.extend(own.map(|text| fill(text, &values)));
        }
        // The runtime closure: exact files and whole folders read, companion programs also started, each by its real
        // path; sorted and without repeats, so the same closure is the same profile.
        let path = |path: &Path| path.to_str().and_then(sandbox_text).map(str::to_owned).ok_or(Refused::Invalid);
        let mut runtime = Vec::new();
        for file in &containment.runtime.read_files {
            runtime.push(format!("(allow file-read* (literal \"{}\"))", path(file)?));
        }
        for folder in &containment.runtime.read_folders {
            runtime.push(format!("(allow file-read* (subpath \"{}\"))", path(folder)?));
        }
        for program in &containment.runtime.programs {
            let program = path(program)?;
            runtime.push(format!("(allow file-read* (literal \"{program}\"))"));
            runtime.push(format!("(allow process-exec (literal \"{program}\"))"));
        }
        runtime.sort();
        runtime.dedup();
        rules.extend(runtime);
        let bounded = rules.len() <= MOST_RULES
            && rules.iter().map(String::len).sum::<usize>() <= MOST_RULE_BYTES
            && rules.iter().all(|rule| rule.starts_with('(') && rule.ends_with(')') && !rule.contains('\0'));
        bounded.then_some(rules).ok_or(Refused::Invalid)
    }
}

impl ComputerBinding for Sbpl {
    fn implementation(&self) -> &'static str {
        "sbpl"
    }

    fn report(&self) -> &Report {
        &self.report
    }

    fn find_program(&self, program: &str, list: &[u8], home: &str) -> Option<BTreeMap<String, String>> {
        let found = self.program(program)?.find(list, home)?;
        Some(BTreeMap::from([
            (programs::PROGRAM.to_owned(), found.program),
            (programs::PROGRAM_FOLDER.to_owned(), found.folder),
            (programs::PROGRAM_IDENTIFIER.to_owned(), found.identifier),
        ]))
    }

    fn admits(&self, capability: &str) -> bool {
        let Some(capability) = self.capability(capability) else { return false };
        match capability.macos.as_ref().and_then(|macos| macos.usage_key.as_deref()) {
            None => true,
            Some(key) => responsible_app().is_some_and(|app| declares_usage(&app, key)),
        }
    }

    /// A program's runtime closure from its Mach-O load commands (program_files.rs). Anything it cannot account for is
    /// `Invalid`: the run is refused, never started with less than it needs or more than it declared.
    fn runtime(&self, chosen: &Path, folders: &[RuntimeFolder<'_>], companions: &[PathBuf]) -> Result<Runtime, Refused> {
        program_files::closure(chosen, folders, companions).map_err(|()| Refused::Invalid)
    }

    /// Tried once, not assumed: this computer's sandbox starts a program that is allowed and refuses the same one when it is
    /// not. Every wall of a run is a rule of that one sandbox.
    fn holds_every_wall(&self) -> bool {
        static HOLDS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *HOLDS.get_or_init(|| {
            let starts = |profile: &str| {
                std::process::Command::new(SANDBOX).args(["-p", profile, "/usr/bin/true"]).env_clear()
                    .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
                    .status().is_ok_and(|status| status.success())
            };
            starts("(version 1)(allow default)") && !starts("(version 1)(allow default)(deny process-exec)")
        })
    }

    /// The sandbox profile of a process: every network policy denies the network except the loopback ports it names.
    /// Without a containment the process starts from `(allow default)`: it reads only the DATA's `reads` rules, its
    /// own executable and its `reads` (`read_rules`), writes as `write_rules` says, and is refused what `shut` names, but for
    /// what `shut_but` gives back to one of its programs. With one it starts from nothing and gets its rules and the right
    /// to start and read its own executable. A process whose executable or reads the profile cannot name is refused,
    /// never run with more.
    fn render(&self, reach: &Reach<'_>) -> Result<String, Refused> {
        // `localhost` in a sandbox address names the loopback addresses (127.0.0.1 and ::1) only. The ports are exactly
        // the ones the command's policy names (the engine checks them before the start).
        let allow = |port: &u16| format!("(allow network-outbound (remote ip \"localhost{}{port}\"))", ':');
        let network: String = reach.ports.iter().map(allow).collect();
        // A path the sandbox reads as one string literal: a path holding a quote or a backslash is not started.
        let executable = reach
            .executable
            .to_str()
            .filter(|path| !path.contains('"') && !path.contains('\\'))
            .ok_or(Refused::Unavailable)?;
        let Some(containment) = reach.containment else {
            let mut profile = format!("(version 1)(allow default)(deny network*){network}");
            for rule in self.read_rules(reach.reads, executable)?.into_iter().chain(self.write_rules(reach.reads)?) {
                profile.push_str(&rule);
            }
            profile.extend(self.settings.shut.rules.iter().map(String::as_str));
            profile.extend(self.program_rules(reach.reads, reach.executable)?);
            return Ok(profile);
        };
        // A containment's own rules say what it reads; reads beside it would be a second list of the same thing.
        if !reach.reads.is_empty() {
            return Err(Refused::Invalid);
        }
        let mut profile = format!("(version 1)(deny default)(allow process-exec file-read* (literal \"{executable}\"))");
        for rule in self.rules(containment)? {
            profile.push_str(&rule);
        }
        profile.push_str(&network);
        Ok(profile)
    }

    fn start(&self, launch: &Launch<'_>) -> Result<Started, Refused> {
        #[cfg(target_os = "macos")]
        return spawn::start(launch);
        #[cfg(not(target_os = "macos"))]
        {
            let _ = launch;
            Err(Refused::Unavailable)
        }
    }

    fn members(&self, runs: &Runs, within: Duration) -> Option<Vec<u32>> {
        #[cfg(target_os = "macos")]
        return members::members(runs, within);
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (runs, within);
            None
        }
    }

    fn end(&self, runs: &Runs) -> Option<bool> {
        #[cfg(target_os = "macos")]
        return members::end(runs);
        #[cfg(not(target_os = "macos"))]
        {
            let _ = runs;
            None
        }
    }

    fn ends_what_moved_away(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            static ENDS: OnceLock<bool> = OnceLock::new();
            *ENDS.get_or_init(|| members::ends_what_moved_away(Path::new(SANDBOX)))
        }
        #[cfg(not(target_os = "macos"))]
        false
    }

    /// For each sender the held capabilities give (`sender`), the engine's own executable signed for exactly the apps
    /// their grants name, kept under `keep` (apple_events.rs). A sender that cannot be made refuses the run.
    fn signed_programs(&self, containment: &Containment, keep: &Path) -> Result<Vec<(String, PathBuf)>, Refused> {
        let mut apps: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for granted in &containment.capabilities {
            let capability = self.capability(&granted.id).ok_or(Refused::Invalid)?;
            if let Some(sender) = &capability.sender {
                let app = granted.parameters.get(&sender.apps_from).ok_or(Refused::Invalid)?;
                apps.entry(sender.program.as_str()).or_default().push(app.clone());
            }
        }
        #[cfg(target_os = "macos")]
        return apps
            .into_iter()
            .map(|(name, apps)| apple_events::sender(name, &apps, keep).map(|file| (name.to_owned(), file)).ok_or(Refused::Unavailable))
            .collect();
        #[cfg(not(target_os = "macos"))]
        {
            let _ = keep;
            if apps.is_empty() { Ok(Vec::new()) } else { Err(Refused::Unavailable) }
        }
    }

    fn trash_source_capability(&self) -> Option<(&str, &str)> {
        let capability = self.capability("change-a-folder")?;
        (capability.parameters.get("folder") == Some(&Kind::Folder)).then_some(("change-a-folder", "folder"))
    }

    fn trash_source(&self, scope: &Path, source: TrashSource<'_>, current: &dyn Fn() -> bool) -> TrashOutcome {
        trash_source::move_source(scope, source, current)
    }
}

/// When this process was started under the name of a sender the DATA gives (`sender.program`), it is that sender
/// (apple_events.rs): its exit code once it has answered. None for every other start, which runs as the engine.
pub fn as_sender(started_as: &str, arguments: &[String]) -> Option<i32> {
    #[cfg(target_os = "macos")]
    {
        let name = Path::new(started_as).file_name()?.to_str()?;
        let names: Vec<&str> = binding()?.settings.capabilities.iter().filter_map(|c| c.sender.as_ref()).map(|s| s.program.as_str()).collect();
        apple_events::is_sender(name, &names).then(|| apple_events::main(arguments))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (started_as, arguments);
        None
    }
}

/// The app bundle macOS asks privacy permissions for on behalf of this process and its children.
fn responsible_app() -> Option<std::path::PathBuf> {
    #[cfg(target_os = "macos")]
    return responsible_app::responsible_app();
    #[cfg(not(target_os = "macos"))]
    None
}

/// Whether the app bundle's Info.plist declares `key`. A key is held as its own text in both plist forms (XML and
/// binary), so its being in the file's bytes is the declaration; a missing or unreadable file declares nothing.
fn declares_usage(app: &Path, key: &str) -> bool {
    const MOST_PLIST_BYTES: u64 = 4 * 1024 * 1024;
    let file = app.join("Contents").join("Info.plist");
    let bytes = match fs::metadata(&file) {
        Ok(metadata) if metadata.len() <= MOST_PLIST_BYTES => fs::read(&file).unwrap_or_default(),
        _ => return false,
    };
    !key.is_empty() && bytes.windows(key.len()).any(|window| window == key.as_bytes())
}

/// Text a sandbox rule may hold inside one string literal: no quote, backslash or control character.
fn sandbox_text(text: &str) -> Option<&str> {
    (!text.is_empty() && !text.chars().any(|c| c == '"' || c == '\\' || c.is_control())).then_some(text)
}

/// The real file an absolute program path names, when it is a file someone may execute and a sandbox string can
/// hold its path.
fn real_program(path: &Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    if !path.is_absolute() {
        return None;
    }
    let real = fs::canonicalize(path).ok()?;
    let metadata = fs::metadata(&real).ok()?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
        return None;
    }
    sandbox_text(real.to_str()?).map(str::to_owned)
}

/// Whether `name` is one an environment variable may have: letters, digits and `_`, not starting with a digit.
fn environment_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// One ordinary name: not empty, not `.` or `..`, no `/` and no NUL.
fn single_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains('/') && !name.contains('\0')
}

/// The `{name}` holes of a rule; None when a brace is unbalanced.
fn holes(text: &str) -> Option<Vec<String>> {
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find('{') {
        let end = rest[start..].find('}')? + start;
        let name = &rest[start + 1..end];
        if !single_name(name) || name.contains('{') {
            return None;
        }
        found.push(name.to_owned());
        rest = &rest[end + 1..];
    }
    (!rest.contains('}')).then_some(found)
}

/// A rule with each `{name}` replaced by its value (every value already checked by `sandbox_text`).
fn fill(text: &str, values: &[(&str, &str)]) -> String {
    values.iter().fold(text.to_owned(), |filled, (name, value)| filled.replace(&format!("{{{name}}}"), value))
}

#[cfg(test)]
mod tests;
