// crates/computer-binding/src/runtime_folders.rs: the folders a tool's card names beside its program (an interpreter's standard
// library), found the same way on every system.

use crate::RuntimeFolder;
use std::{fs, path::{Component, Path, PathBuf}};

type Failed = ();

/// The folders of an installation that hold its code, never what somebody keeps with it.
const CODE: [&str; 5] = ["lib", "lib64", "libexec", "Resources", "Frameworks"];

/// Whether many programs are installed at `place` side by side, with what they keep: `/usr/local`, `/opt/homebrew`, `~/.local`.
fn a_shared_place(place: &Path, home: Option<&Path>) -> bool {
    ["var", "etc", "state"].iter().any(|kept| place.join(kept).exists()) || home.is_some_and(|home| place.parent() == Some(home))
}

impl RuntimeFolder<'_> {
    /// The real folders this names for the program chosen at `selected`, whose real file is `executable`. A card is somebody's
    /// words, so it names folders of the program's own installation only: beside the program, or the code beside its folder
    /// (`bin` and `lib` are side by side, `CODE`), or all of the folder above when that is the program's alone (`a_shared_place`).
    /// `../../root` and `../var` are refused, and so is every folder where that place holds the person's home. A link in the
    /// installation may lead out of it: whoever installed the program made it. None when it names none.
    pub fn found(&self, selected: &Path, executable: &Path) -> Option<Vec<PathBuf>> {
        let (base, relative) = match *self {
            Self::BesideReal(path) => (executable.parent()?, path),
            Self::BesideChosen(path) => (selected.parent()?, path),
        };
        let name = executable.file_name().and_then(|name| name.to_str())?;
        let pattern = relative.to_str()?.replace("{executable_name}", name);
        let mut parts = Path::new(&pattern).components().peekable();
        let above = parts.next_if_eq(&Component::ParentDir).is_some();
        let code = parts.peek().is_none_or(|part| CODE.iter().any(|name| part.as_os_str() == *name));
        let all_of_it = above && parts.peek().is_none();
        if above && !code || !parts.all(|part| matches!(part, Component::Normal(_) | Component::CurDir)) {
            return None;
        }
        let within = fs::canonicalize(if above { base.join("..") } else { base.to_path_buf() }).ok()?;
        let home = std::env::home_dir().and_then(|home| fs::canonicalize(home).ok());
        let holds_home = |folder: &Path| folder == Path::new("/") || home.as_ref().is_some_and(|home| home.starts_with(folder));
        if holds_home(&within) || all_of_it && a_shared_place(&within, home.as_deref()) {
            return None;
        }
        runtime_candidates(base, Path::new(&pattern)).ok()?.into_iter()
            .map(|candidate| fs::canonicalize(candidate).ok().filter(|folder| folder.is_dir() && !holds_home(folder)))
            .collect()
    }
}

/// Expand only bounded, single-segment `*` patterns from DATA. Symlinks are not traversed while matching; after
/// canonicalization the selected directory is walked without following any links it contains.
fn runtime_candidates(base: &Path, pattern: &Path) -> Result<Vec<PathBuf>, Failed> {
    let mut paths = vec![base.to_path_buf()];
    for part in pattern.components() {
        if part == std::path::Component::ParentDir {
            paths = paths.into_iter().map(|path| path.join("..")).collect();
            continue;
        }
        let std::path::Component::Normal(name) = part else { continue };
        let name = name.to_str().ok_or(())?;
        let mut next = Vec::new();
        for path in &paths {
            if name.contains('*') {
                for entry in fs::read_dir(path).map_err(|_| ())? {
                    let entry = entry.map_err(|_| ())?;
                    let candidate = entry.file_name();
                    let candidate = candidate.to_str().ok_or(())?;
                    if wildcard(name, candidate) {
                        let kind = entry.file_type().map_err(|_| ())?;
                        if !kind.is_dir() && !kind.is_symlink() { continue }
                        if kind.is_symlink() {
                            match fs::metadata(entry.path()) {
                                Ok(metadata) if metadata.is_dir() => {},
                                Ok(_) => continue,
                                Err(error) if matches!(error.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => continue,
                                Err(_) => return Err(()),
                            }
                        }
                        next.push(path.join(candidate));
                        if next.len() > 64 { return Err(()) }
                    }
                }
            } else {
                let candidate = path.join(name);
                match fs::symlink_metadata(&candidate) {
                    Ok(metadata) if metadata.is_dir() || metadata.file_type().is_symlink() => next.push(candidate),
                    Ok(_) => {},
                    Err(error) if matches!(error.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => {},
                    Err(_) => return Err(()),
                }
            }
        }
        paths = next;
    }
    if paths.is_empty() { return Err(()) }
    Ok(paths)
}

/// Whether one path segment fits a `*` pattern.
pub fn wildcard(pattern: &str, name: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == name;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if !name.starts_with(first) || name.len() < first.len() + last.len() || !name.ends_with(last) {
        return false;
    }
    let mut rest = &name[first.len()..name.len() - last.len()];
    for middle in &parts[1..parts.len() - 1] {
        match rest.find(middle) {
            Some(at) => rest = &rest[at + middle.len()..],
            None => return false,
        }
    }
    true
}
