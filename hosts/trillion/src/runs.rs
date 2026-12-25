//! One tool, ready to be registered: it opens its own files, finds its program, grants the run what its card and the person named
//! and nothing else, and says what was granted from the grant itself.

use crate::{
    cards::{Card, Files, Start, Takes},
    programs::{self, Program},
    starters::{unpack, Unpacked},
    words::{refuse, say, texts, Refusal},
};
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::OnceLock,
};
use trillion::{
    registry::Tool,
    tool_runs::{NetworkPolicy, Reads, Stop, ToolCommand},
};

pub struct Loaded {
    pub card: Card,
    unpacked: OnceLock<Unpacked>,
}

/// What a run may reach and what it is refused, in the words a person reads.
pub struct Walls {
    pub allowed: Vec<String>,
    pub refused: Vec<String>,
}

impl Walls {
    /// "read notes.txt, read its own files and the system's programs"
    pub fn allowed(&self) -> String {
        self.allowed.join(", ")
    }

    pub fn refused(&self) -> String {
        if self.refused.is_empty() { say("allowed_nothing_else", &[]) } else { self.refused.join(", ") }
    }

    pub fn line(&self) -> String {
        say("walls", &[("allowed", &self.allowed()), ("refused", &self.refused())])
    }
}

impl Loaded {
    pub fn new(card: Card) -> Self {
        Self { card, unpacked: OnceLock::new() }
    }

    /// The tool's own folder: a starter's is unpacked the first time it is asked for and removed with this value.
    pub fn folder(&self) -> Result<Option<&Path>, Refusal> {
        match &self.card.files {
            Files::Named => Ok(None),
            Files::Folder(folder) => Ok(Some(folder)),
            Files::Shipped(name) => {
                if self.unpacked.get().is_none() {
                    let _ = self.unpacked.set(unpack(name)?);
                }
                Ok(self.unpacked.get().map(Unpacked::path))
            }
        }
    }

    pub fn example(&self) -> Result<Option<PathBuf>, Refusal> {
        let (Some(example), Some(folder)) = (&self.card.example, self.folder()?) else { return Ok(None) };
        let file = fs::canonicalize(folder.join(example)).ok().filter(|file| file.starts_with(folder) && file.is_file());
        file.map(Some).ok_or_else(|| refuse("card_example", &[("card", &self.card.id), ("name", example)]))
    }

    /// Whether the card names, by a bare word, a file in its own folder that is no program of this computer. The file is never
    /// started for that word: a file in a folder somebody downloaded can't take the place of a program by having its name.
    pub fn means_its_own_file(&self) -> bool {
        let (Start::Program { name, .. }, Files::Folder(folder)) = (&self.card.start, &self.card.files) else { return false };
        !name.contains('/') && folder.join(name).is_file() && !programs::is_here(name)
    }

    /// The program this tool starts, found on this computer now. `started`: only one that starts right now.
    pub fn program(&self, started: bool, stop: &dyn Stop) -> Result<Program, Refusal> {
        match &self.card.start {
            Start::Program { name, .. } if name.contains('/') => programs::own(self.folder()?.unwrap_or(Path::new("/")), name),
            Start::Program { name, .. } if self.means_its_own_file() => {
                Err(refuse("needs", &[("program", name), ("why", &say("why_own_file", &[("name", name)]))]))
            }
            Start::Program { name, least, .. } => programs::find(name, least.as_deref(), started, stop),
            Start::Command(command) => {
                let name = command.executable.file_name().unwrap_or_default().to_string_lossy().into_owned();
                let missing = |why: &str| refuse("needs", &[("program", &name), ("why", &say(why, &[]))]);
                let file = fs::canonicalize(&command.executable).ok().filter(|file| programs::is_program(file)).ok_or_else(|| missing("why_absent"))?;
                programs::with_its_files(&file, &Value::Null)?.ok_or_else(|| missing("why_does_not_start"))
            }
        }
    }

    /// The whole process of one run. `named` is the one file the person gave a tool that takes a file.
    pub fn granted(&self, program: &Program, named: Option<&Path>) -> Result<ToolCommand, Refusal> {
        let mut command = match &self.card.start {
            Start::Command(command) => {
                let mut command = (**command).clone();
                // The walls know a file by its real path alone: one named through a link would be said to be allowed, and refused.
                let reads = &mut command.reads;
                for path in [&mut reads.folders, &mut reads.files, &mut reads.listed, &mut reads.writable, &mut reads.unwritable].into_iter().flatten() {
                    *path = real(path);
                }
                command.reads.add(program.reads.clone());
                command
            }
            Start::Program { args, .. } => {
                let folder = self.folder()?.unwrap_or(Path::new("/"));
                let file = named.and_then(Path::to_str).unwrap_or_default();
                let args = args.iter().map(|arg| arg.replace("{file}", file)).collect();
                let mut command = programs::command(&self.card.id, program, args, folder);
                command.reads.folders.push(folder.to_path_buf());
                command.reads.files.extend(named.map(Path::to_path_buf));
                command
            }
        };
        if !self.card.policy.is_null() {
            hold_to_policy(&self.card.id, &self.card.policy, &mut command)?;
        }
        command.reads = command.reads.settled();
        Ok(command)
    }

    /// What `command` was granted, read from the command: what its program needs and its own folder are "its own files", and
    /// everything else is named.
    pub fn walls(&self, command: &ToolCommand, program: &Program, named: Option<&str>) -> Walls {
        let name_of = |path: &Path| path.file_name().map_or_else(|| "/".to_owned(), |name| name.to_string_lossy().into_owned());
        let own = match &self.card.files {
            Files::Named => None,
            _ => self.folder().ok().flatten(),
        };
        let mut allowed = Vec::new();
        match (named, self.card.takes) {
            (Some(file), _) => allowed.push(say("allowed_file", &[("file", file)])),
            (None, Takes::Json | Takes::AnyJson) => allowed.push(say("allowed_input", &[])),
            _ => {}
        }
        allowed.push(say("allowed_own", &[]));
        let writes = &command.reads.writable;
        for path in command.reads.folders.iter().chain(&command.reads.listed).chain(&command.reads.files) {
            let its_program = program.reads.folders.contains(path) || program.reads.files.contains(path) || *path == program.file;
            let the_named_file = named.is_some_and(|named| command.args.iter().any(|arg| path.to_str().is_some_and(|path| arg.contains(path))) && name_of(path) == named);
            if !its_program && !the_named_file && own != Some(path.as_path()) && !writes.contains(path) {
                allowed.push(say("allowed_folder", &[("file", &name_of(path))]));
            }
        }
        allowed.extend(writes.iter().map(|folder| say("allowed_write", &[("folder", &name_of(folder))])));
        let ports = &command.local_doors;
        allowed.extend(ports.iter().map(|port| say("allowed_port", &[("port", &port.to_string())])));
        let mut refused = vec![say("refused_reads", &[]), say(if writes.is_empty() { "refused_writes" } else { "refused_other_writes" }, &[])];
        match (command.network, ports.is_empty()) {
            (NetworkPolicy::Deny, true) => refused.push(say("refused_network", &[])),
            (NetworkPolicy::Deny, false) => refused.push(say("refused_other_network", &[])),
            _ => allowed.push(say("allowed_network", &[])),
        }
        Walls { allowed, refused }
    }
}

impl Tool for Loaded {
    /// `input` is what goes to the tool as JSON; for a tool that takes a file, `{"file": <its real path>}`. Answers the run's
    /// report, its output as text when it is text, with what the run was allowed and refused. The report leaves out the
    /// program's path and the folder it ran in: they are this computer's, not the answer's.
    fn run(&self, input: &Value, stop: &dyn Stop) -> Result<Value, Refusal> {
        let named = input["file"].as_str().filter(|_| self.card.takes == Takes::File).map(Path::new);
        // A run the person stopped says so itself.
        let nothing_ran = |why: Refusal| {
            if stop.stopped() { why } else { Refusal::with_cause(say("cannot_run", &[("tool", &self.card.id), ("why", &why.code)]), why.cause()) }
        };
        let program = self.program(false, stop).map_err(nothing_ran)?;
        let mut command = self.granted(&program, named)?;
        if named.is_none() && self.card.takes != Takes::Nothing {
            command.stdin = Some(input.to_string());
        }
        let name = named.and_then(Path::file_name).map(|name| name.to_string_lossy().into_owned());
        let walls = self.walls(&command, &program, name.as_deref());
        let report = programs::run(&command, stop).map_err(nothing_ran)?;
        let mut answer = serde_json::to_value(&report)
            .map_err(|error| Refusal::with_cause(error.to_string(), trillion::refusal_cause::Caused::cause(&error)))?;
        for (encoded, text) in [("stdout_b64", "stdout"), ("stderr_b64", "stderr")] {
            let bytes = STANDARD_NO_PAD.decode(answer[encoded].as_str().unwrap_or_default()).unwrap_or_default();
            if let Ok(words) = String::from_utf8(bytes) {
                answer[text] = json!(words);
                remove(&mut answer, encoded);
            }
        }
        for private in ["executable", "cwd", "request_key"] {
            remove(&mut answer, private);
        }
        answer["tool"] = json!(self.card.id);
        answer["allowed"] = json!(walls.allowed);
        answer["refused"] = json!(walls.refused);
        Ok(answer)
    }
}

fn remove(answer: &mut Value, key: &str) {
    if let Some(members) = answer.as_object_mut() {
        members.remove(key);
    }
}

/// Where a path really leads, or the path as it is when nothing is there.
fn real(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Hold a run to its card's `sandbox_policy`, or refuse it: a policy is never accepted and left unused.
///
/// `allowWrite` names folders beside the tool (in the folder it runs in), and becomes the only folders it may write in.
/// `denyRead` names folders in the person's home. A run reads only what is granted, so such a folder is already refused, unless
/// one of the run's own reads covers it or lies in it: a grant can't leave a part out, so that run is refused as a whole.
fn hold_to_policy(tool: &str, policy: &Value, command: &mut ToolCommand) -> Result<(), Refusal> {
    let refused = |key: &str, entry: &str| refuse(key, &[("tool", tool), ("entry", entry)]);
    let beside = real(&command.cwd);
    let mut writable = Vec::new();
    for entry in texts(&policy["allowWrite"]) {
        let folder = fs::canonicalize(beside.join(&entry)).ok().filter(|folder| folder.is_dir()).ok_or_else(|| refused("policy_no_folder", &entry))?;
        if !folder.starts_with(&beside) {
            return Err(refused("policy_outside", &entry));
        }
        writable.push(folder);
    }
    if command.reads.writable.iter().any(|asked| !writable.iter().any(|allowed| real(asked).starts_with(allowed))) {
        return Err(refused("policy_writes", ""));
    }
    command.reads.add(Reads { folders: writable.clone(), writable, ..Reads::default() });
    let denied = texts(&policy["denyRead"]);
    if denied.is_empty() {
        return Ok(());
    }
    let home = std::env::home_dir().and_then(|home| fs::canonicalize(home).ok()).ok_or_else(|| refused("policy_no_home", ""))?;
    let folders: Vec<PathBuf> = command.reads.folders.iter().chain(&command.reads.listed).map(|folder| real(folder)).collect();
    let files: Vec<PathBuf> = command.reads.files.iter().chain([&command.executable]).map(|file| real(file)).collect();
    for entry in denied {
        let shut = real(&home.join(&entry));
        if folders.iter().any(|folder| shut.starts_with(folder)) || folders.iter().chain(&files).any(|path| path.starts_with(&shut)) {
            return Err(refused("policy_reads", &entry));
        }
    }
    Ok(())
}
