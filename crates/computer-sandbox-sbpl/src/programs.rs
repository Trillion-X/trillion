// crates/computer-sandbox-sbpl/src/programs.rs
//
// Purpose: The programs a computer run may start. computer-capabilities.json `programs` is the one list: each row says
// how its program is found on this computer (a file the person names, or the first of a list of places that is the
// program the row accepts), which folders the person chooses for it, and the sandbox rules it gets. The capability
// `start-a-program` lets a tool start one row, only while the person's grant of that row to that tool stands (the
// engine's computer kind checks the grant; this binding finds the program and renders the row's rules); no program,
// place or rule is named here.
//
// Non-Negotiable Invariants:
// - What may run is decided by the product DATA alone. A row that finds its program takes the candidate places from a
//   file of the tool's folder (a list to look in, nothing more), and a candidate is the program only when it is a file
//   someone may execute inside a signed app bundle (`.app`) that satisfies one of the row's code-signing requirements,
//   checked by the system's own `codesign` at every run. A candidate that fails is skipped; with none left the run is
//   refused. A list that names /bin/sh, an unsigned copy or a wrongly signed one therefore starts nothing.
// - The sandbox's program folder is that signed bundle's root, never a plain folder: the folder a rule's
//   `{program_folder}` names is the `.app` the requirement was checked on, and the program file lies inside it.
// - A row that does not find its program is the person's named file, as before, with the folders the person chose;
//   it carries no signing requirement because the person chose that exact file.
// - A row that `adds_to` another is that row with more rules: it takes the other row's parameters, way of finding and
//   signers, and its rules are the other row's followed by its own. It names none of those itself, and the row it adds
//   to adds to no row, so a program row's rules are always one row's, or two rows' read in order.
//
// Security Considerations:
// - The check and the start are two steps: a file replaced between them is still only started if it is the one the
//   sandbox allows to execute by its real path, and the bundle's own signature is checked again at the next run.
// - Nothing here logs a path, a requirement or tool output.
//
// AI Assistant Directive:
// The extensive documentation in this codebase is a critical design feature.
// You are forbidden from simplifying or removing it. Maintain and extend this detail.

use super::{holes, real_program, sandbox_text, single_name, wildcard, Kind as Parameter, HOME};
use serde::Deserialize;
use serde_json::Value;
use std::{
    cmp::Ordering,
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// The hole a row's rules fill with the program file the run starts.
pub(super) const PROGRAM: &str = "program";
/// The hole a row's rules fill with the signed bundle the program lies in (rows that find their program only).
pub(super) const PROGRAM_FOLDER: &str = "program_folder";
/// The holes a row's rules fill with the identifier of the signer the program satisfied (its bundle identifier, as the
/// DATA pins it), as it is and written for a regular expression (rows that find their program only).
pub(super) const PROGRAM_IDENTIFIER: &str = "program_identifier";
pub(super) const PROGRAM_IDENTIFIER_RE: &str = "program_identifier_re";
/// The hole a row's rules fill with the folder that holds the program file the person named (rows that do not find
/// their program only): the real file's own folder, so a rule may name a program the same release ships beside it.
pub(super) const PROGRAM_DIR: &str = "program_dir";

/// The most places a row's list may name and the most names one wildcard may take (the engine bounds the list's bytes
/// when it reads the file).
const MOST_PLACES: usize = 64;
const MOST_MATCHES: usize = 8;
/// How long the system's signature check may take for one bundle.
const MOST_CHECK: Duration = Duration::from_secs(60);
/// The system's signature checker.
const CODESIGN: &str = "/usr/bin/codesign";
/// A place starting with this character is under the person's home folder.
const HOME_MARK: char = '~';

/// One program a run may start.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Row {
    pub(super) id: String,
    /// What it grants, in the words the person reads.
    pub(super) grants: String,
    /// Why the row's rules are what they are: what was measured, in words the engine never reads.
    #[serde(default, rename = "_why")]
    _why: Option<String>,
    /// The row this row adds rules to (`resolve`); such a row names no parameters, finds nothing and names no signer.
    #[serde(default)]
    adds_to: Option<String>,
    /// The parameters the person chooses when granting it (a row that does not find its program has `program`).
    #[serde(default)]
    pub(super) parameters: BTreeMap<String, Parameter>,
    /// Where to look for its program, when the person does not name the file.
    #[serde(default)]
    finds: Option<Finds>,
    /// The signers one of which the program's bundle must satisfy.
    #[serde(default)]
    signed: Vec<Signer>,
    pub(super) sandbox: Vec<String>,
}

/// The rows as the engine is given them: each row that adds to another becomes the other row's parameters, finding and
/// signers, with the other row's rules followed by its own. None when a row adds to a row the DATA does not hold, to a
/// row that itself adds to one, or names parameters, a way of finding or signers of its own.
pub(super) fn resolve(rows: Vec<Row>) -> Option<Vec<Row>> {
    let resolved = rows
        .iter()
        .map(|row| {
            let Some(base) = &row.adds_to else {
                return Some(None);
            };
            let base = rows.iter().find(|other| other.id == *base && other.adds_to.is_none())?;
            let names_its_own = !row.parameters.is_empty() || row.finds.is_some() || !row.signed.is_empty();
            (!names_its_own).then(|| {
                Some(Row {
                    id: row.id.clone(),
                    grants: row.grants.clone(),
                    _why: None,
                    adds_to: None,
                    parameters: base.parameters.clone(),
                    finds: base.finds.clone(),
                    signed: base.signed.clone(),
                    sandbox: base.sandbox.iter().chain(&row.sandbox).cloned().collect(),
                })
            })
        })
        .collect::<Option<Vec<Option<Row>>>>()?;
    Some(rows.into_iter().zip(resolved).map(|(row, resolved)| resolved.unwrap_or(row)).collect())
}

/// One signer a program may be: the bundle identifier the program has when it is that signer's, and the code-signing
/// requirement (the system's requirement language) its bundle must satisfy.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signer {
    identifier: String,
    requirement: String,
}

impl Signer {
    fn valid(&self) -> bool {
        !self.identifier.is_empty()
            && self.identifier.len() <= 255
            && self.identifier.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-')
            && !self.requirement.is_empty()
            && self.requirement.len() <= 512
            && !self.requirement.chars().any(char::is_control)
    }
}

/// A list of candidate places in a tool folder: `{places: [path]}`, a place beginning with the home mark
/// under the person's home folder, `*` in a folder name any characters (the highest match is tried first).
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Finds {
    package: String,
    file: String,
}

/// What a found program is: the real file to start and the signed bundle it lies in.
pub(super) struct Found {
    pub(super) program: String,
    pub(super) folder: String,
    pub(super) identifier: String,
}

impl Row {
    /// Whether the row says something this engine can honour. `reserved` are names a parameter may not take.
    pub(super) fn valid(&self, reserved: &[&str]) -> bool {
        let finds = self.finds.is_some();
        let mut names: Vec<&str> = self.parameters.keys().map(String::as_str).collect();
        names.push(HOME);
        if finds {
            names.extend([PROGRAM, PROGRAM_FOLDER, PROGRAM_IDENTIFIER, PROGRAM_IDENTIFIER_RE]);
        } else {
            names.push(PROGRAM_DIR);
        }
        single_name(&self.id)
            && !self.grants.is_empty()
            && self.parameters.keys().all(|name| single_name(name) && name != HOME && !reserved.contains(&name.as_str()))
            && self.parameters.get(PROGRAM).is_some_and(|kind| *kind == Parameter::Program) != finds
            && self.finds.as_ref().is_none_or(|finds| single_name(&finds.package) && single_name(&finds.file))
            && finds != self.signed.is_empty()
            && self.signed.iter().all(Signer::valid)
            && self.sandbox.iter().all(|text| {
                text.starts_with('(') && text.ends_with(')') && holes(text).is_some_and(|found| found.iter().all(|hole| names.contains(&hole.as_str())))
            })
    }

    /// The tool folder and file holding this row's list of places, when it has one.
    pub(super) fn list_of(&self) -> Option<(&str, &str)> {
        self.finds.as_ref().map(|finds| (finds.package.as_str(), finds.file.as_str()))
    }

    /// The program this row accepts among the places `list` (the text of the list file) names: the first candidate
    /// that is an executable file inside a signed bundle that satisfies one of the row's requirements. None when
    /// there is none.
    pub(super) fn find(&self, list: &[u8], home: &str) -> Option<Found> {
        self.finds.as_ref()?;
        let places: Vec<String> = serde_json::from_slice::<Value>(list)
            .ok()?
            .get("places")?
            .as_array()?
            .iter()
            .map(|place| place.as_str().map(str::to_owned))
            .collect::<Option<_>>()?;
        if places.len() > MOST_PLACES {
            return None;
        }
        places.iter().flat_map(|place| expand(place, home)).find_map(|candidate| self.accepts(&candidate))
    }

    /// `candidate` as the program, when it is an executable file in a signed bundle that satisfies a requirement.
    fn accepts(&self, candidate: &Path) -> Option<Found> {
        let program = real_program(candidate)?;
        let bundle = Path::new(&program).ancestors().skip(1).find(|folder| folder.extension().is_some_and(|ext| ext == "app"))?;
        let folder = sandbox_text(bundle.to_str()?)?.to_owned();
        let signer = self.signed.iter().find(|signer| satisfies(bundle, &signer.requirement))?;
        Some(Found { program, folder, identifier: signer.identifier.clone() })
    }
}

/// The absolute paths one place names, the highest names of a wildcard first.
fn expand(place: &str, home: &str) -> Vec<PathBuf> {
    let text = match place.strip_prefix(HOME_MARK).and_then(|rest| rest.strip_prefix('/')) {
        Some(rest) => format!("{home}/{rest}"),
        None => place.to_owned(),
    };
    if !text.starts_with('/') || text.contains('\0') || text.split('/').any(|part| part == "..") {
        return Vec::new();
    }
    let mut paths = vec![PathBuf::from("/")];
    for part in text.split('/').filter(|part| !part.is_empty()) {
        let mut next = Vec::new();
        for base in &paths {
            if !part.contains('*') {
                next.push(base.join(part));
                continue;
            }
            let mut names: Vec<String> = fs::read_dir(base)
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|entry| entry.file_name().into_string().ok())
                .filter(|name| wildcard(part, name))
                .collect();
            names.sort_by(|left, right| natural(right, left));
            next.extend(names.into_iter().take(MOST_MATCHES).map(|name| base.join(name)));
        }
        paths = next;
    }
    paths
}

/// Names ordered so that a run of digits compares as a number (chromium-999 before chromium-1248).
fn natural(left: &str, right: &str) -> Ordering {
    let (mut left, mut right) = (left.chars().peekable(), right.chars().peekable());
    loop {
        match (left.peek().copied(), right.peek().copied()) {
            (None, None) => return Ordering::Equal,
            (None, _) => return Ordering::Less,
            (_, None) => return Ordering::Greater,
            (Some(a), Some(b)) if a.is_ascii_digit() && b.is_ascii_digit() => {
                let number = |chars: &mut std::iter::Peekable<std::str::Chars<'_>>| {
                    let mut digits = String::new();
                    while let Some(digit) = chars.next_if(char::is_ascii_digit) {
                        digits.push(digit);
                    }
                    digits.trim_start_matches('0').to_owned()
                };
                let (a, b) = (number(&mut left), number(&mut right));
                let order = a.len().cmp(&b.len()).then_with(|| a.cmp(&b));
                if order != Ordering::Equal {
                    return order;
                }
            }
            (Some(a), Some(b)) => {
                if a != b {
                    return a.cmp(&b);
                }
                left.next();
                right.next();
            }
        }
    }
}

/// Whether the system's own check says `bundle` is validly signed and satisfies `requirement`. A computer without
/// the system's checker accepts nothing.
fn satisfies(bundle: &Path, requirement: &str) -> bool {
    let started = Instant::now();
    let Ok(mut check) = Command::new(CODESIGN)
        .args(["--verify", "--strict", "--deep"])
        .arg(format!("-R={requirement}"))
        .arg(bundle)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    loop {
        match check.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if started.elapsed() < MOST_CHECK => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = check.kill();
                let _ = check.wait();
                return false;
            }
        }
    }
}

#[cfg(test)]
#[path = "programs_tests.rs"]
mod tests;
