// src/installed_artefact.rs
//
// Purpose: Keep one tool's installed copy under the BLAKE3 identity of its files, read-only, so a run reads exactly the
// bytes it named and never a folder that can change under it.
//
// Non-Negotiable Invariants:
// - The key is the identity of the installed bytes (`manifest_identity`), never a path, a commit name or a path name: two
//   installs of the same files give the same key and the same folder.
// - An installed folder has no write bit on any file or folder, and its key is checked against its bytes when it is made.
// - A run holds an artefact by a pin file named for the run; the pin is written before the run and cleared after it, and a
//   pinned artefact is never removed. A run that names an artefact that is not installed refuses before it starts.
// - The store opens no database, account, registry or tool source: it is a folder the caller names and plain files in it.
//
// Key Concepts:
// - `InstalledArtefact`: the record `{tool_id, source_commit, artefact_hash, store_path, read_only, pinned_by}`.
// - Layout under the store's root: `<hash>/` the tree, `records/<hash>.json` the record, `pins/<hash>/<run>` one empty
//   file per run that holds it. `pinned_by` is read from the pin files, so a pin is one file made or removed and two runs
//   never read-modify-write one record.
// - The identity is BLAKE3 of the JSON text of {path: BLAKE3 hex of the file},
//   keys in byte order, no spaces. Regular files only; a link is left out, as `git archive` leaves it.
//
// Security Considerations:
// - A source file is read once into the staging folder; the key is read from the staged bytes, so the label always names
//   what is installed even when the source changes while it is copied.
// - A run name is one file name (no separator, no leading dot): it cannot reach another folder.
//
// AI Assistant Directive:
// The extensive documentation in this codebase is a critical design feature.
// You are forbidden from simplifying or removing it. Maintain and extend this detail.

//! A tool's installed copy, keyed by the BLAKE3 of its files, read-only, held by the runs that use it.

use crate::refusal_cause::CodedError;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

type Refusal = CodedError<String>;

const RECORDS: &str = "records";
const PINS: &str = "pins";
const STAGING_PREFIX: &str = ".installing-";

/// What an installed folder is, as the plain file `records/<artefact_hash>.json` holds it (with `pinned_by` read from the
/// pin files when the record is read, never stored: a stored list would be read, changed and written by two runs at once).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InstalledArtefact {
    /// The tool's id, `tool:<name>`.
    pub tool_id: String,
    /// The git commit the files came from (40 hex): an external fact the tool's source records.
    pub source_commit: String,
    /// BLAKE3 of the installed files (`manifest_identity`): this store's own identity for the folder.
    pub artefact_hash: String,
    /// The folder's name under the store's root; never an absolute path, so one record serves every computer.
    pub store_path: String,
    /// Always true: no write bit on any file or folder of the installed copy.
    pub read_only: bool,
    /// The runs that hold the artefact now (their pin files), in name order.
    #[serde(default)]
    pub pinned_by: Vec<String>,
}

/// One store: a folder the caller names. Making it opens nothing.
#[derive(Debug, Clone)]
pub struct ArtefactStore {
    root: PathBuf,
}

/// A run's hold on one installed artefact. The pin is cleared when this is dropped, however the run ends.
#[derive(Debug)]
pub struct Held {
    pin: PathBuf,
    tree: PathBuf,
}

impl Held {
    /// The installed folder the run reads instead of any checkout.
    pub fn path(&self) -> &Path { &self.tree }
}

impl Drop for Held {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.pin);
        if let Some(folder) = self.pin.parent() {
            let _ = fs::remove_dir(folder);
        }
    }
}

fn refuse(words: String) -> Refusal { CodedError::new(words) }

fn io_refusal(what: &str, path: &Path, error: &std::io::Error) -> Refusal {
    refuse(format!("{what} {}: {error}", path.display()))
}

fn is_commit(text: &str) -> bool {
    text.len() == 40 && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_hash(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_tool_id(text: &str) -> bool {
    text.split_once(':').is_some_and(|(kind, name)| {
        kind == "tool"
            && !name.is_empty()
            && name.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    })
}

fn is_run_name(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 255
        && !text.starts_with('.')
        && !text.bytes().any(|byte| byte == b'/' || byte == 0)
}

/// The manifest identity of `{path: BLAKE3 hex}`: BLAKE3 of its JSON text, keys in byte order (a `BTreeMap` of `String`
/// orders by UTF-8 bytes), no spaces, as bare 64 hex.
pub fn manifest_identity(digests: &BTreeMap<String, String>) -> Result<String, Refusal> {
    let text = serde_json::to_string(digests).map_err(|error| refuse(format!("the manifest is not JSON: {error}")))?;
    Ok(blake3::hash(text.as_bytes()).to_hex().to_string())
}

fn file_digest(path: &Path) -> Result<String, Refusal> {
    let mut file = crate::io_operation!(fs::File::open(path)).map_err(|error| io_refusal("cannot read", path, &error))?;
    let mut hasher = blake3::Hasher::new();
    crate::io_operation!(hasher.update_reader(&mut file)).map_err(|error| io_refusal("cannot read", path, &error))?;
    Ok(hasher.finalize().to_hex().to_string())
}

fn collect_digests(root: &Path, folder: &Path, digests: &mut BTreeMap<String, String>) -> Result<(), Refusal> {
    let entries = crate::io_operation!(fs::read_dir(folder)).map_err(|error| io_refusal("cannot list", folder, &error))?;
    for entry in entries {
        let entry = entry.map_err(|error| io_refusal("cannot list", folder, &error))?;
        let path = entry.path();
        let kind = entry.file_type().map_err(|error| io_refusal("cannot read", &path, &error))?;
        if kind.is_dir() {
            collect_digests(root, &path, digests)?;
        } else if kind.is_file() {
            let relative = path.strip_prefix(root).map_err(|_| refuse(format!("{} is outside {}", path.display(), root.display())))?;
            let name = relative.to_str().ok_or_else(|| refuse(format!("{} is not a UTF-8 name", path.display())))?;
            digests.insert(name.to_owned(), file_digest(&path)?);
        }
    }
    Ok(())
}

/// The identity of the regular files under `folder`: what `ArtefactStore::install` keys the copy by. A folder with no
/// file has none.
pub fn tree_identity(folder: &Path) -> Result<String, Refusal> {
    let mut digests = BTreeMap::new();
    collect_digests(folder, folder, &mut digests)?;
    if digests.is_empty() {
        return Err(refuse(format!("{} holds no file, so it has no identity", folder.display())));
    }
    manifest_identity(&digests)
}

fn copy_files(from: &Path, to: &Path) -> Result<(), Refusal> {
    crate::io_operation!(fs::create_dir_all(to)).map_err(|error| io_refusal("cannot make", to, &error))?;
    let entries = crate::io_operation!(fs::read_dir(from)).map_err(|error| io_refusal("cannot list", from, &error))?;
    for entry in entries {
        let entry = entry.map_err(|error| io_refusal("cannot list", from, &error))?;
        let source = entry.path();
        let target = to.join(entry.file_name());
        let kind = entry.file_type().map_err(|error| io_refusal("cannot read", &source, &error))?;
        if kind.is_dir() {
            copy_files(&source, &target)?;
        } else if kind.is_file() {
            crate::io_operation!(fs::copy(&source, &target)).map_err(|error| io_refusal("cannot copy", &source, &error))?;
        }
    }
    Ok(())
}

/// No write bit on `folder` and everything under it, its files keeping only whether they run. Deepest first, so a folder
/// is closed after its contents are.
fn make_read_only(folder: &Path) -> Result<(), Refusal> {
    let entries = crate::io_operation!(fs::read_dir(folder)).map_err(|error| io_refusal("cannot list", folder, &error))?;
    for entry in entries {
        let entry = entry.map_err(|error| io_refusal("cannot list", folder, &error))?;
        let path = entry.path();
        if path.is_dir() {
            make_read_only(&path)?;
        } else {
            let mode = fs::metadata(&path).map_err(|error| io_refusal("cannot read", &path, &error))?.permissions().mode();
            let kept = if mode & 0o111 != 0 { 0o555 } else { 0o444 };
            crate::io_operation!(fs::set_permissions(&path, fs::Permissions::from_mode(kept))).map_err(|error| io_refusal("cannot close", &path, &error))?;
        }
    }
    set_mode(folder, 0o555)
}

fn set_mode(folder: &Path, mode: u32) -> Result<(), Refusal> {
    crate::io_operation!(fs::set_permissions(folder, fs::Permissions::from_mode(mode))).map_err(|error| io_refusal("cannot close", folder, &error))
}

/// Give back the write bit, so the folder can be removed.
fn make_writable(folder: &Path) -> Result<(), Refusal> {
    crate::io_operation!(fs::set_permissions(folder, fs::Permissions::from_mode(0o755))).map_err(|error| io_refusal("cannot open", folder, &error))?;
    let entries = crate::io_operation!(fs::read_dir(folder)).map_err(|error| io_refusal("cannot list", folder, &error))?;
    for entry in entries {
        let entry = entry.map_err(|error| io_refusal("cannot list", folder, &error))?;
        let path = entry.path();
        if path.is_dir() {
            make_writable(&path)?;
        } else {
            crate::io_operation!(fs::set_permissions(&path, fs::Permissions::from_mode(0o644))).map_err(|error| io_refusal("cannot open", &path, &error))?;
        }
    }
    Ok(())
}

/// Whether `folder` and everything under it has no write bit.
fn has_no_write_bit(folder: &Path) -> Result<bool, Refusal> {
    let metadata = fs::metadata(folder).map_err(|error| io_refusal("cannot read", folder, &error))?;
    if metadata.permissions().mode() & 0o222 != 0 {
        return Ok(false);
    }
    if !metadata.is_dir() {
        return Ok(true);
    }
    let entries = crate::io_operation!(fs::read_dir(folder)).map_err(|error| io_refusal("cannot list", folder, &error))?;
    for entry in entries {
        let entry = entry.map_err(|error| io_refusal("cannot list", folder, &error))?;
        if !has_no_write_bit(&entry.path())? {
            return Ok(false);
        }
    }
    Ok(true)
}

impl ArtefactStore {
    /// The store whose root is `root`. Nothing is read or made until a call needs it.
    pub fn open(root: impl Into<PathBuf>) -> Self { Self { root: root.into() } }

    fn tree_of(&self, hash: &str) -> PathBuf { self.root.join(hash) }
    fn record_of(&self, hash: &str) -> PathBuf { self.root.join(RECORDS).join(format!("{hash}.json")) }
    fn pins_of(&self, hash: &str) -> PathBuf { self.root.join(PINS).join(hash) }

    /// Install the regular files of `source` read-only under their identity and write the record. `expected` is the
    /// identity the caller already holds for these files (a tool-copy record's `copied_at_files_blake3`): when it differs
    /// from the files' own, nothing is installed. Installing the same files again changes nothing and answers the same record.
    pub fn install(&self, tool_id: &str, source_commit: &str, source: &Path, expected: Option<&str>) -> Result<InstalledArtefact, Refusal> {
        if !is_tool_id(tool_id) {
            return Err(refuse(format!("{tool_id:?} is not a tool id (tool:<name>)")));
        }
        if !is_commit(source_commit) {
            return Err(refuse(format!("{source_commit:?} is not a whole git commit (40 lowercase hex)")));
        }
        if let Some(expected) = expected.filter(|expected| !is_hash(expected)) {
            return Err(refuse(format!("{expected:?} is not a BLAKE3 identity (64 lowercase hex)")));
        }
        static STAGED: AtomicU64 = AtomicU64::new(0);
        crate::io_operation!(fs::create_dir_all(self.root.join(RECORDS))).map_err(|error| io_refusal("cannot make", &self.root, &error))?;
        let staging = self.root.join(format!("{STAGING_PREFIX}{}-{}", std::process::id(), STAGED.fetch_add(1, Ordering::Relaxed)));
        let result = self.install_staged(tool_id, source_commit, source, expected, &staging);
        if staging.exists() {
            let _ = make_writable(&staging);
            let _ = fs::remove_dir_all(&staging);
        }
        result
    }

    fn install_staged(&self, tool_id: &str, source_commit: &str, source: &Path, expected: Option<&str>, staging: &Path) -> Result<InstalledArtefact, Refusal> {
        copy_files(source, staging)?;
        let artefact_hash = tree_identity(staging)?;
        if let Some(expected) = expected.filter(|expected| *expected != artefact_hash) {
            return Err(refuse(format!("the files of {tool_id} at {source_commit} are {artefact_hash}, not the {expected} the caller holds; nothing is installed")));
        }
        let tree = self.tree_of(&artefact_hash);
        let installed = InstalledArtefact {
            tool_id: tool_id.to_owned(),
            source_commit: source_commit.to_owned(),
            store_path: artefact_hash.clone(),
            artefact_hash,
            read_only: true,
            pinned_by: Vec::new(),
        };
        if tree.exists() {
            let held = self.read(&installed.artefact_hash)?.ok_or_else(|| refuse(format!("{} is in the store with no record", installed.artefact_hash)))?;
            if held.tool_id != installed.tool_id || held.source_commit != installed.source_commit {
                return Err(refuse(format!("{} is already installed for {} at {}, not for {} at {}", installed.artefact_hash, held.tool_id, held.source_commit, installed.tool_id, installed.source_commit)));
            }
            return Ok(held);
        }
        make_read_only(staging)?;
        // macOS 15 renames no folder its owner may not write to (macOS 27 and Linux do), so the top folder is closed again
        // only once it is in place. Before, such a Mac could install nothing.
        set_mode(staging, 0o755)?;
        crate::io_operation!(fs::rename(staging, &tree)).map_err(|error| io_refusal("cannot move", &tree, &error))?;
        // One that does not close is taken away: with no record beside it, every later install of these files would refuse.
        set_mode(&tree, 0o555).inspect_err(|_| {
            let _ = make_writable(&tree);
            let _ = fs::remove_dir_all(&tree);
        })?;
        self.write_record(&installed)?;
        Ok(installed)
    }

    fn write_record(&self, installed: &InstalledArtefact) -> Result<(), Refusal> {
        let record = self.record_of(&installed.artefact_hash);
        let pending = record.with_extension("json.pending");
        let text = serde_json::to_vec_pretty(installed).map_err(|error| refuse(format!("the record is not JSON: {error}")))?;
        let mut file = crate::io_operation!(fs::File::create(&pending)).map_err(|error| io_refusal("cannot write", &pending, &error))?;
        crate::io_operation!(file.write_all(&text)).map_err(|error| io_refusal("cannot write", &pending, &error))?;
        crate::io_operation!(file.sync_all()).map_err(|error| io_refusal("cannot write", &pending, &error))?;
        crate::io_operation!(fs::set_permissions(&pending, fs::Permissions::from_mode(0o444))).map_err(|error| io_refusal("cannot close", &pending, &error))?;
        crate::io_operation!(fs::rename(&pending, &record)).map_err(|error| io_refusal("cannot write", &record, &error))
    }

    /// The record of the artefact with this identity and the runs holding it now, or none when it is not installed. It
    /// reads two small files and the pin names; it never walks the tree.
    pub fn read(&self, hash: &str) -> Result<Option<InstalledArtefact>, Refusal> {
        if !is_hash(hash) {
            return Err(refuse(format!("{hash:?} is not a BLAKE3 identity (64 lowercase hex)")));
        }
        let record = self.record_of(hash);
        let text = match fs::read(&record) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(io_refusal("cannot read", &record, &error)),
        };
        if !self.tree_of(hash).is_dir() {
            return Ok(None);
        }
        let mut installed: InstalledArtefact = serde_json::from_slice(&text).map_err(|error| refuse(format!("{} is not an installed-artefact record: {error}", record.display())))?;
        if installed.artefact_hash != hash {
            return Err(refuse(format!("{} names {}, not {hash}", record.display(), installed.artefact_hash)));
        }
        installed.pinned_by = self.pinned_by(hash)?;
        Ok(Some(installed))
    }

    fn pinned_by(&self, hash: &str) -> Result<Vec<String>, Refusal> {
        let folder = self.pins_of(hash);
        let entries = match fs::read_dir(&folder) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(io_refusal("cannot list", &folder, &error)),
        };
        let mut runs = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| io_refusal("cannot list", &folder, &error))?;
            runs.push(entry.file_name().to_string_lossy().into_owned());
        }
        runs.sort();
        Ok(runs)
    }

    /// A run's start, before its first step: confirm the artefact is installed and read-only, then write the run's pin.
    /// The refusal names the identity the run asked for. Dropping the answer clears the pin.
    pub fn hold(&self, hash: &str, run: &str) -> Result<Held, Refusal> {
        if !is_run_name(run) {
            return Err(refuse(format!("{run:?} is not a run name (one file name, no leading dot)")));
        }
        let installed = self.read(hash)?.ok_or_else(|| refuse(format!("the artefact {hash} is not installed under {}; the run {run} does not start", self.root.display())))?;
        let tree = self.tree_of(&installed.artefact_hash);
        if !has_no_write_bit(&tree)? {
            return Err(refuse(format!("the artefact {hash} has a write bit under {}; the run {run} does not start", tree.display())));
        }
        let folder = self.pins_of(hash);
        crate::io_operation!(fs::create_dir_all(&folder)).map_err(|error| io_refusal("cannot make", &folder, &error))?;
        let pin = folder.join(run);
        crate::io_operation!(fs::OpenOptions::new().write(true).create(true).truncate(false).open(&pin)).map_err(|error| io_refusal("cannot pin", &pin, &error))?;
        Ok(Held { pin, tree })
    }

    /// Check the installed bytes still hash to their key (a full read of the tree: for an audit, never per run).
    pub fn verify(&self, hash: &str) -> Result<(), Refusal> {
        let installed = self.read(hash)?.ok_or_else(|| refuse(format!("the artefact {hash} is not installed under {}", self.root.display())))?;
        let found = tree_identity(&self.tree_of(&installed.artefact_hash))?;
        if found != hash {
            return Err(refuse(format!("the artefact {hash} now holds bytes that hash to {found}")));
        }
        Ok(())
    }

    /// Remove an artefact no run holds. A pinned one is refused, naming its runs.
    pub fn remove(&self, hash: &str) -> Result<(), Refusal> {
        let Some(installed) = self.read(hash)? else { return Ok(()) };
        if !installed.pinned_by.is_empty() {
            return Err(refuse(format!("the artefact {hash} is held by {}; it is not removed", installed.pinned_by.join(", "))));
        }
        let tree = self.tree_of(hash);
        make_writable(&tree)?;
        crate::io_operation!(fs::remove_dir_all(&tree)).map_err(|error| io_refusal("cannot remove", &tree, &error))?;
        let record = self.record_of(hash);
        crate::io_operation!(fs::remove_file(&record)).map_err(|error| io_refusal("cannot remove", &record, &error))?;
        let _ = fs::remove_dir(self.pins_of(hash));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tool_runs::{execute, Bound, HeldInputs, NetworkPolicy, Reads, ToolCommand};

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
    const TOOL: &str = "tool:say-hello";

    fn source(folder: &Path) {
        fs::create_dir_all(folder.join("read-data")).unwrap();
        fs::write(folder.join("README.md"), "a tool\n").unwrap();
        fs::write(folder.join("read-data/says.sh"), "#!/bin/sh\necho installed\n").unwrap();
        fs::set_permissions(folder.join("read-data/says.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn stored(store: &Path) -> (ArtefactStore, InstalledArtefact, tempfile::TempDir) {
        let from = tempfile::tempdir().unwrap();
        source(from.path());
        let store = ArtefactStore::open(store);
        let installed = store.install(TOOL, COMMIT, from.path(), None).unwrap();
        (store, installed, from)
    }

    /// Another program can work out the same identity: BLAKE3 of the JSON text, its keys in byte order, no spaces.
    #[test]
    fn the_identity_is_the_blake3_of_the_sorted_list_of_files() {
        let digests: BTreeMap<String, String> = [("read-data/names.json", "3"), ("README.md", "1"), ("do-work/hello.sh", "2")]
            .into_iter()
            .map(|(path, digit)| (path.to_owned(), digit.repeat(64)))
            .collect();
        assert_eq!(manifest_identity(&digests).unwrap(), "792cdde0b1bc8de9538962108b33502e59be9d89058124301330e8888d1fd440");
    }

    #[test]
    fn an_install_is_read_only_keyed_by_its_files_and_recorded() {
        let root = tempfile::tempdir().unwrap();
        let (store, installed, from) = stored(root.path());
        assert_eq!(installed.artefact_hash, tree_identity(from.path()).unwrap());
        assert_eq!(installed.store_path, installed.artefact_hash);
        assert!(installed.read_only && installed.pinned_by.is_empty());
        let tree = root.path().join(&installed.store_path);
        assert!(has_no_write_bit(&tree).unwrap());
        assert!(fs::write(tree.join("README.md"), "changed").is_err());
        assert!(fs::write(tree.join("added.txt"), "new").is_err());
        assert!(fs::remove_file(tree.join("README.md")).is_err());
        assert_eq!(fs::metadata(tree.join("read-data/says.sh")).unwrap().permissions().mode() & 0o777, 0o555);
        assert_eq!(fs::metadata(tree.join("README.md")).unwrap().permissions().mode() & 0o777, 0o444);
        assert_eq!(store.read(&installed.artefact_hash).unwrap().unwrap(), installed);
        store.verify(&installed.artefact_hash).unwrap();
        let on_disk: serde_json::Value = serde_json::from_slice(&fs::read(root.path().join(RECORDS).join(format!("{}.json", installed.artefact_hash))).unwrap()).unwrap();
        for field in ["tool_id", "source_commit", "artefact_hash", "store_path", "read_only", "pinned_by"] {
            assert!(on_disk.get(field).is_some(), "{field} is on the record");
        }
        store.remove(&installed.artefact_hash).unwrap();
    }

    #[test]
    fn two_installs_of_the_same_files_are_one_folder_with_one_identity() {
        let root = tempfile::tempdir().unwrap();
        let (store, first, from) = stored(root.path());
        let second = store.install(TOOL, COMMIT, from.path(), Some(&first.artefact_hash)).unwrap();
        assert_eq!(first, second);
        let folders: Vec<_> = fs::read_dir(root.path()).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect();
        assert_eq!(folders.iter().filter(|name| name.len() == 64).count(), 1);
        assert!(folders.iter().all(|name| !name.starts_with(STAGING_PREFIX)), "no staging folder is left: {folders:?}");
        let other = tempfile::tempdir().unwrap();
        source(other.path());
        assert_eq!(store.install(TOOL, COMMIT, other.path(), None).unwrap().artefact_hash, first.artefact_hash);
        store.remove(&first.artefact_hash).unwrap();
    }

    #[test]
    fn other_bytes_are_another_artefact_and_a_wrong_expectation_installs_nothing() {
        let root = tempfile::tempdir().unwrap();
        let (store, first, from) = stored(root.path());
        let wrong = "0".repeat(64);
        let refused = store.install(TOOL, COMMIT, from.path(), Some(&wrong)).unwrap_err();
        assert!(refused.contains(&first.artefact_hash) && refused.contains(&wrong), "{refused}");
        fs::write(from.path().join("README.md"), "another version\n").unwrap();
        let next = store.install(TOOL, COMMIT, from.path(), None).unwrap();
        assert_ne!(next.artefact_hash, first.artefact_hash);
        let claimed = store.install("tool:another", COMMIT, from.path(), None).unwrap_err();
        assert!(claimed.contains("already installed for tool:say-hello"), "{claimed}");
        for bad in [("say-hello", COMMIT), (TOOL, "0123456"), ("tool:", COMMIT)] {
            assert!(store.install(bad.0, bad.1, from.path(), None).is_err(), "{bad:?}");
        }
        let empty = tempfile::tempdir().unwrap();
        assert!(store.install(TOOL, COMMIT, empty.path(), None).is_err());
        store.remove(&first.artefact_hash).unwrap();
        store.remove(&next.artefact_hash).unwrap();
    }

    #[test]
    fn a_pin_is_written_before_a_run_and_cleared_after_and_a_pinned_artefact_stays() {
        let root = tempfile::tempdir().unwrap();
        let (store, installed, _from) = stored(root.path());
        let hash = &installed.artefact_hash;
        let first = store.hold(hash, "run-one").unwrap();
        let second = store.hold(hash, "run-two").unwrap();
        assert_eq!(store.read(hash).unwrap().unwrap().pinned_by, ["run-one", "run-two"]);
        assert_eq!(first.path(), root.path().join(hash));
        let refused = store.remove(hash).unwrap_err();
        assert!(refused.contains("run-one") && refused.contains("run-two"), "{refused}");
        drop(first);
        assert_eq!(store.read(hash).unwrap().unwrap().pinned_by, ["run-two"]);
        drop(second);
        assert!(store.read(hash).unwrap().unwrap().pinned_by.is_empty());
        assert!(!root.path().join(PINS).join(hash).exists());
        for bad in ["", ".hidden", "a/b", "../x"] {
            assert!(store.hold(hash, bad).is_err(), "{bad:?}");
        }
        store.remove(hash).unwrap();
        assert!(store.read(hash).unwrap().is_none());
    }

    #[test]
    fn a_run_that_names_a_missing_artefact_fails_before_its_first_step() {
        let root = tempfile::tempdir().unwrap();
        let (store, installed, _from) = stored(root.path());
        let missing = "f".repeat(64);
        let steps = tempfile::tempdir().unwrap();
        let marker = steps.path().join("first-step-ran");
        let run = |hash: &str| -> Result<(), Refusal> {
            let held = store.hold(hash, "run-a")?;
            // The first step: only reached when the hold answered.
            fs::write(&marker, held.path().display().to_string()).unwrap();
            Ok(())
        };
        let refused = run(&missing).unwrap_err();
        assert!(refused.contains(&missing), "the refusal names the identity: {refused}");
        assert!(!marker.exists(), "no step ran");
        assert!(!root.path().join(PINS).join(&missing).exists(), "a refused run leaves no pin");
        run(&installed.artefact_hash).unwrap();
        assert!(marker.exists());
        // An artefact whose folder was taken away is not installed either, and a write bit is refused.
        let tree = root.path().join(&installed.artefact_hash);
        fs::set_permissions(&tree, fs::Permissions::from_mode(0o755)).unwrap();
        let writable = store.hold(&installed.artefact_hash, "run-b").unwrap_err();
        assert!(writable.contains("write bit"), "{writable}");
        make_read_only(&tree).unwrap();
        store.remove(&installed.artefact_hash).unwrap();
        assert!(store.hold(&installed.artefact_hash, "run-c").unwrap_err().contains("not installed"));
    }

    #[test]
    fn a_run_executes_a_program_from_the_installed_copy_not_from_the_source() {
        crate::tool_runs::os::composition::choose_this_computers();
        let root = tempfile::tempdir().unwrap();
        let (store, installed, from) = stored(root.path());
        let held = store.hold(&installed.artefact_hash, "run-use").unwrap();
        // The source can change or vanish: the run reads the installed copy.
        fs::remove_dir_all(from.path().join("read-data")).unwrap();
        let command = ToolCommand {
            request_key: "run-use".into(),
            executable: held.path().join("read-data/says.sh").canonicalize().unwrap(),
            args: Vec::new(),
            cwd: root.path().canonicalize().unwrap(),
            deadline_ms: 10_000,
            until_ms: None,
            max_output_bytes: 4096,
            max_memory_bytes: None,
            memory_read_every_ms: None,
            open_ended: false,
            network: NetworkPolicy::Deny,
            containment: None,
            reads: Reads::default(),
            local_doors: Vec::new(),
            environment: BTreeMap::new(),
            stdin: None,
            held: HeldInputs::default(),
            bound: Bound::default(),
            withhold_input: false,
            asked: None,
        };
        let report = execute(&command).unwrap();
        // "installed\n" as unpadded base64: what the installed program printed.
        assert_eq!(report.stdout_b64, "aW5zdGFsbGVkCg");
        drop(held);
        store.remove(&installed.artefact_hash).unwrap();
    }
}
