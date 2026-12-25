//! Finds the program a tool names and the files that program needs to start, so a run is granted those and nothing beside them.
//!
//! The files are the platform binding's answer (`ComputerBinding`): it reads which libraries a program asks for and runs nothing
//! to find out. What a language keeps beside its program (Python's own library) is data, in settings.json.
//!
//! "Ready" means the program was started just now, behind the same walls a tool gets, and answered. A program that is only there
//! (a version manager's script, the system's stand-in, a version that is too old) isn't ready.

use crate::words::{number, refuse, say, settings, texts, Refusal};
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use serde_json::{json, Value};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
use trillion::tool_runs::{execute_with_cancel, os, os::ComputerBinding, ExecutionReport, Outcome, Reads, StartError, Stop, StopReason, ToolCommand};

#[derive(Clone, Debug, Default)]
pub struct Program {
    pub file: PathBuf,
    /// What it reads to start, beyond the system's own files and itself.
    pub reads: Reads,
}

fn known(name: &str) -> &'static Value {
    &settings()["programs"][name]
}

/// The program and the oldest version a tool runs on, as a person reads it: "Node 20.10 or newer".
fn called(name: &str, least: Option<&str>) -> String {
    let program = known(name)["called"].as_str().unwrap_or(name);
    least.map_or_else(|| program.to_owned(), |least| say("program_least", &[("program", program), ("least", least)]))
}

/// What is missing: "needs Node 20.10 or newer: not found".
#[track_caller]
fn needs(name: &str, least: Option<&str>, why: &str) -> Refusal {
    refuse("needs", &[("program", &called(name, least)), ("why", why)])
}

pub fn binding() -> Result<&'static dyn ComputerBinding, Refusal> {
    os::binding().ok_or_else(|| refuse("no_walls", &[]))
}

/// A real file somebody may start.
pub fn is_program(file: &Path) -> bool {
    fs::metadata(file).is_ok_and(|file| file.is_file() && file.permissions().mode() & 0o111 != 0)
}

/// Every file on this computer that may be the program `name`, the first choice first, each by its real path once.
fn candidates(name: &str) -> Vec<PathBuf> {
    let known = known(name);
    let listed = |key: &str| texts(&known[key]).into_iter().map(PathBuf::from).collect::<Vec<_>>();
    let on_the_path = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).filter(|folder| folder.is_absolute()).map(|folder| folder.join(name)).collect::<Vec<_>>();
    let stand_in = &known["stand_in"];
    let stands_in = |file: &Path| stand_in["file"].as_str().is_some_and(|only| file == Path::new(only)) && stand_in["where"].as_str().is_some_and(|sign| Path::new(sign).exists());
    let mut found = Vec::new();
    for file in listed("at").into_iter().chain(on_the_path).chain(listed("also_at")) {
        let Ok(real) = fs::canonicalize(&file) else { continue };
        if !stands_in(&file) && !stands_in(&real) && is_program(&real) && !found.contains(&real) {
            found.push(real);
        }
    }
    found
}

/// Whether this computer has a program called `name`, whether or not it starts.
pub fn is_here(name: &str) -> bool {
    !candidates(name).is_empty()
}

/// What the program `file` reads to start. None when the binding can't account for all of it.
pub fn with_its_files(file: &Path, known: &Value) -> Result<Option<Program>, Refusal> {
    let binding = binding()?;
    let beside = |path: String| file.parent().map(|folder| folder.join(path));
    let starts: Vec<PathBuf> = texts(&known["starts"]).into_iter().map(PathBuf::from).filter(|start| file.parent().is_some_and(|folder| folder.join(start).is_file())).collect();
    let Ok(needed) = binding.runtime(file, &[], &starts) else { return Ok(None) };
    let mut reads = Reads { folders: needed.read_folders, files: needed.read_files, ..Reads::default() };
    reads.files.extend(needed.programs);
    let name = file.file_name().and_then(|name| name.to_str()).unwrap_or_default();
    for folder in texts(&known["beside"]) {
        let Some(folder) = beside(folder.replace("{name}", name)).and_then(|folder| fs::canonicalize(folder).ok()) else { continue };
        // A module whose libraries aren't on this computer is one the language does without, so it isn't a reason to refuse.
        for module in known["modules"].as_str().and_then(|modules| fs::read_dir(folder.join(modules)).ok()).into_iter().flatten().flatten() {
            if let Ok(needed) = binding.runtime(&module.path(), &[], &[]) {
                reads.files.extend(needed.read_files);
            }
        }
        reads.files.retain(|file| !file.starts_with(&folder));
        reads.folders.push(folder);
    }
    Ok(Some(Program { file: file.to_path_buf(), reads: reads.settled() }))
}

/// The program `name` on this computer. `started`: only one that starts behind the walls right now. A version is always asked of
/// the program itself.
pub fn find(name: &str, least: Option<&str>, started: bool, stop: &dyn Stop) -> Result<Program, Refusal> {
    let known = known(name);
    let mut why = say("why_absent", &[]);
    for file in candidates(name) {
        let Some(program) = with_its_files(&file, known)? else {
            why = say("why_does_not_start", &[]);
            continue;
        };
        let asks = texts(&known["asks"]);
        if asks.is_empty() || (!started && least.is_none()) {
            return Ok(program);
        }
        let report = run(&asking(&program, asks), stop)?;
        if report.outcome != Outcome::Exited || report.exit_code != Some(0) {
            why = say("why_does_not_start", &[]);
            continue;
        }
        let Some(least) = least else { return Ok(program) };
        let said = version(&(output(&report.stdout_b64) + &output(&report.stderr_b64)));
        if said >= version(least) {
            return Ok(program);
        }
        why = say("why_old", &[("version", &said.map_or_else(|| "?".to_owned(), |(major, minor)| format!("{major}.{minor}")))]);
    }
    Err(needs(name, least, &why))
}

/// A program named by its path in the tool's own folder.
pub fn own(folder: &Path, name: &str) -> Result<Program, Refusal> {
    let file = fs::canonicalize(folder.join(name)).ok().filter(|file| file.starts_with(folder) && is_program(file));
    let file = file.ok_or_else(|| needs(name, None, &say("why_absent", &[])))?;
    with_its_files(&file, &Value::Null)?.ok_or_else(|| needs(name, None, &say("why_does_not_start", &[])))
}

fn asking(program: &Program, args: Vec<String>) -> ToolCommand {
    ToolCommand { deadline_ms: number("start_deadline_ms"), ..command("asking", program, args, Path::new("/")) }
}

/// A process with the limits, the environment and the reads every tool of a card gets: no network and nothing to write.
pub fn command(name: &str, program: &Program, args: Vec<String>, cwd: &Path) -> ToolCommand {
    let limits = json!({
        "request_key": name, "executable": "/", "args": args, "cwd": "/", "environment": settings()["environment"],
        "deadline_ms": number("deadline_ms"), "max_output_bytes": number("max_output_bytes"),
        "max_memory_bytes": number("max_memory_bytes"), "memory_read_every_ms": number("memory_read_every_ms"),
    });
    let command: ToolCommand = serde_json::from_value(limits).expect("the command's own settings make a process command");
    ToolCommand { executable: program.file.clone(), cwd: cwd.to_path_buf(), reads: program.reads.clone(), ..command }
}

/// Run a process once, or say in plain words why nothing ran.
pub fn run(command: &ToolCommand, stop: &dyn Stop) -> Result<ExecutionReport, Refusal> {
    let report = execute_with_cancel(command, stop).map_err(|error| {
        let words = match &error {
            StartError::NetworkContainmentUnavailable(_) | StartError::UnsupportedPlatform(_) => say("no_walls", &[]),
            StartError::WritesContainmentUnavailable(_) => say("old_kernel", &[]),
            StartError::CancelledBeforeStart(_) => say("stopped", &[]),
            other => say("start_refused", &[("why", &other.to_string())]),
        };
        Refusal::with_cause(words, trillion::refusal_cause::Caused::cause(&error))
    })?;
    if report.reason == StopReason::Cancelled {
        return Err(refuse("stopped", &[]));
    }
    // A tool can say this too, so a process that says nothing is asked before it's believed.
    if says_inside_walls(&report) {
        let shell = Program { file: PathBuf::from("/bin/sh"), ..Default::default() };
        let quiet = self::command("inside-walls", &shell, vec!["-c".to_owned(), "exit 0".to_owned()], Path::new("/"));
        if execute_with_cancel(&quiet, stop).is_ok_and(|report| says_inside_walls(&report)) {
            return Err(refuse("inside_walls", &[]));
        }
    }
    Ok(report)
}

/// Whether the system's own starter ended before the program started, because this command already runs behind other walls.
fn says_inside_walls(report: &ExecutionReport) -> bool {
    let sign = &settings()["inside_walls"];
    report.exit_code.map(i64::from) == sign["exit_code"].as_i64() && sign["says"].as_str().is_some_and(|sign| output(&report.stderr_b64).contains(sign))
}

/// What a process wrote, as text.
fn output(encoded: &str) -> String {
    String::from_utf8_lossy(&STANDARD_NO_PAD.decode(encoded).unwrap_or_default()).into_owned()
}

/// The first two numbers of a version, wherever it stands in `text`: `v22.18.0`, `Python 3.9.6`.
fn version(text: &str) -> Option<(u32, u32)> {
    let mut parts = text[text.find(|c: char| c.is_ascii_digit())?..].split(|c: char| !c.is_ascii_digit());
    Some((parts.next()?.parse().ok()?, parts.next().and_then(|minor| minor.parse().ok()).unwrap_or(0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_compared_as_numbers() {
        assert_eq!(version("v22.4.0\n"), Some((22, 4)));
        assert_eq!(version("Python 3.10.9"), Some((3, 10)));
        assert!(version("v22.4.0") < version("22.18"));
        assert!(version("Python 3.9.6") >= version("3.8"));
        assert!(version("no number here") < version("3.8"));
    }
}
