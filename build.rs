//! Holds the program to three promises wherever it is built, because a commit hook runs only on some computers.
//!
//! 1. Every refusal names its cause (crates/trillion-runtime/src/refusal_cause/cause_gate.rs reads the source tree).
//! 2. What once left this repository doesn't come back. `product-shrink-ledger.json` is the list; a copy of the repository
//!    without that file skips this check. Its numbers only go down:
//!    - `folder` and `files`: every file under a folder that is leaving, with the most bytes it may have;
//!    - `readers`: the most times each source file may name `readers.word`;
//!    - `host_lists`: files of DATA in which a key named `hosts` or ending `_hosts` may sit only at the paths the row
//!      allows, because the program names no third-party host;
//!    - `left`: files that went elsewhere, by path, by content identity (BLAKE3 of the bytes, and of the text with
//!      whitespace folded) and by name. A copy of one under `left.scan` stops the build.
//!
//! 3. It says which release it is.
//!
//! It names the release this binary is (every refusal cause carries it, src/refusal_cause/cause.rs): the builder of a release sets
//! `RELEASE_COMMIT` (40 hex) and `TRILLION_RELEASE_SEQUENCE` (a whole number); a build without them is
//! "unknown" at sequence 0, which every signed release is newer than. The build target is passed as
//! `TRILLION_RELEASE_TARGET`. A value of the wrong shape stops the build.
//!
//! And it makes the one decision of what the computer under the engine has (`target_capabilities`): the building
//! target's row in .cargo/build-targets.json becomes one cfg per capability, read only by src/tool_runs/os.rs (and, for
//! `tool_sandbox`, by the binary's composition root src/main.rs, which registers the platform binding Cargo.toml links
//! for that target, and by tests that need a binding to start a process).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[allow(dead_code)]
#[path = "crates/trillion-runtime/src/refusal_cause/cause_gate.rs"]
mod cause_gate;

const LEDGER: &str = "product-shrink-ledger.json";

fn main() {
    release_identity();
    let root = std::env::var("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR");
    let root = Path::new(&root).join("../..");
    target_capabilities(&root);
    if env!("CARGO_PKG_NAME") == "trillion" {
        return; // Only the runtime package runs the repository-wide source checks.
    }
    let root = root.as_path();
    for folder in cause_gate::SOURCE_FOLDERS { watch(folder); }
    let causes = cause_gate::check_tree(root);
    if !causes.is_empty() {
        for cause in causes { eprintln!("refusal cause contract: {cause}"); }
        panic!("every engine refusal must retain its construction cause");
    }
    if !root.join(LEDGER).exists() {
        return; // A copy without the ledger has nothing to hold on to.
    }
    let text = fs::read_to_string(root.join(LEDGER)).unwrap_or_else(|error| refuse(&[format!("{LEDGER}: {error}")]));
    let ledger: serde_json::Value =
        serde_json::from_str(&text).unwrap_or_else(|error| refuse(&[format!("{LEDGER}: {error}")]));
    watch(LEDGER);
    let mut found = Vec::new();

    let folder = ledger["folder"].as_str().unwrap_or("product/").to_owned();
    watch(&folder);
    for (path, bytes) in files_under(root, &folder) {
        match limit(&ledger["files"], &path) {
            None => found.push(format!("{path}: {bytes} bytes, not in {LEDGER}")),
            Some(most) if bytes > most => found.push(format!("{path}: {bytes} bytes, above its {most} in {LEDGER}")),
            Some(_) => {}
        }
    }

    let readers = &ledger["readers"];
    let word = readers["word"].as_str().unwrap_or_default();
    if !word.is_empty() {
        let pattern = regex::Regex::new(&regex::escape(word)).unwrap_or_else(|error| refuse(&[format!("{LEDGER}: {error}")]));
        names_above(root, &pattern, &texts(&readers["folders"]), &texts(&readers["extensions"]), &readers["files"],
            &format!("{word} (no new reader of {folder})"), &mut found);
    }

    host_lists(root, &ledger["host_lists"], &mut found);

    let left = &ledger["left"];
    let least = left["min_bytes"].as_u64().unwrap_or(0);
    let mut by_identity: BTreeMap<String, &serde_json::Value> = BTreeMap::new();
    let mut by_name: BTreeMap<&str, &serde_json::Value> = BTreeMap::new();
    for row in rows(&left["files"]) {
        for key in ["blake3", "blake3_folded"] {
            if let Some(identity) = row[key].as_str() {
                by_identity.insert(identity.to_owned(), row);
            }
        }
        if let Some(name) = row["name"].as_str() {
            by_name.insert(name, row);
        }
    }
    for folder in texts(&left["scan"]) {
        watch(&folder);
        for (path, bytes) in files_under(root, &folder) {
            let name = path.rsplit('/').next().unwrap_or(&path);
            let mut rows_found = Vec::new();
            if let Some(row) = by_name.get(name) {
                rows_found.push(*row);
            }
            if bytes >= least {
                if let Ok(content) = fs::read(root.join(&path)) {
                    if let Some(row) = by_identity.get(&identity(&content)) {
                        rows_found.push(*row);
                    }
                    if let Ok(text) = std::str::from_utf8(&content) {
                        let folded = text.split_whitespace().collect::<Vec<_>>().join(" ");
                        if let Some(row) = by_identity.get(&identity(folded.as_bytes())) {
                            rows_found.push(*row);
                        }
                    }
                }
            }
            if let Some(row) = rows_found.into_iter().find(|row| row["path"].as_str() != Some(path.as_str())) {
                found.push(format!("{path}: is {} (engine-feature-boundary.json), which may only leave this repository; it \
                    lands in {}", row["path"].as_str().unwrap_or_default(), row["lands_in"].as_str().unwrap_or_default()));
            }
        }
    }
    if !found.is_empty() {
        refuse(&found);
    }
}

/// Each key named `hosts` or ending `_hosts`, anywhere in a file of `rule.files` (path -> the key paths allowed there,
/// joined by dots), that the row does not allow is a line of `found`.
fn host_lists(root: &Path, rule: &serde_json::Value, found: &mut Vec<String>) {
    fn walk(value: &serde_json::Value, path: &str, allowed: &[String], file: &str, found: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(members) => {
                for (key, member) in members {
                    let here = if path.is_empty() { key.clone() } else { format!("{path}.{key}") };
                    if (key == "hosts" || key.ends_with("_hosts")) && member.is_array() && !allowed.contains(&here) {
                        found.push(format!("{file}: {here} is a host list; the engine names no third-party host \
                            (a tool's source is the pinned entry in its own row), see host_lists in {LEDGER}"));
                    }
                    walk(member, &here, allowed, file, found);
                }
            }
            serde_json::Value::Array(items) => items.iter().for_each(|item| walk(item, path, allowed, file, found)),
            _ => {}
        }
    }
    let Some(files) = rule["files"].as_object() else { return };
    for (file, allowed) in files {
        watch(file);
        let text = fs::read_to_string(root.join(file)).unwrap_or_else(|error| refuse(&[format!("{file}: {error}")]));
        let data: serde_json::Value =
            serde_json::from_str(&text).unwrap_or_else(|error| refuse(&[format!("{file}: {error}")]));
        walk(&data, "", &texts(allowed), file, found);
    }
}

/// Each file under `folders` (with one of `extensions`, when any are named) that holds `pattern` more times than
/// `table` allows it (0 when it has no row) is a line of `found`.
fn names_above(root: &Path, pattern: &regex::Regex, folders: &[String], extensions: &[String], table: &serde_json::Value,
    said: &str, found: &mut Vec<String>) {
    for folder in folders {
        watch(folder);
        for (path, _) in files_under(root, folder) {
            if !extensions.is_empty() && !extensions.iter().any(|extension| path.ends_with(extension.as_str())) {
                continue;
            }
            let Ok(bytes) = fs::read(root.join(&path)) else { continue };
            let count = pattern.find_iter(&String::from_utf8_lossy(&bytes)).count() as u64;
            let most = limit(table, &path).unwrap_or(0);
            if count > most {
                found.push(format!("{path}: names {said} {count} times, above its {most} in {LEDGER}"));
            }
        }
    }
}

/// The BLAKE3 identity of `bytes` as lowercase hex.
fn identity(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

fn rows(value: &serde_json::Value) -> impl Iterator<Item = &serde_json::Value> {
    value.as_array().into_iter().flatten()
}

fn texts(value: &serde_json::Value) -> Vec<String> {
    rows(value).filter_map(|one| one.as_str().map(str::to_owned)).collect()
}

fn limit(table: &serde_json::Value, path: &str) -> Option<u64> {
    table.get(path).and_then(serde_json::Value::as_u64)
}

/// (repository-relative path, bytes) of every file under `folder` (a folder, or one file); nothing when it is not there.
fn files_under(root: &Path, folder: &str) -> Vec<(String, u64)> {
    let relative = |path: &Path| path.strip_prefix(root).unwrap_or(path).to_string_lossy().replace('\\', "/");
    let mut found = Vec::new();
    let mut pending = vec![root.join(folder)];
    while let Some(place) = pending.pop() {
        if place.is_file() {
            found.push((relative(&place), place.metadata().map(|metadata| metadata.len()).unwrap_or(0)));
            continue;
        }
        let Ok(entries) = fs::read_dir(&place) else { continue };
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with('.') {
                continue; // a folder viewer's own file (.DS_Store), never committed
            }
            if entry.file_name() == "target" && entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue; // a build's own output, never committed
            }
            pending.push(entry.path());
        }
    }
    found.sort();
    found
}

/// The one decision point for what the computer under the engine has: the building target's `capabilities` row in
/// .cargo/build-targets.json becomes one `cfg` per capability (`process_table = "procfs"`), read by src/tool_runs/os.rs.
/// A capability the row names as null, or a target the file does not list, gets no cfg: that capability is absent.
fn watch(path: impl std::fmt::Display) {
    let path = Path::new("../..").join(path.to_string());
    // The boundary ledger deliberately names retired folders. Cargo treats a
    // missing rerun-if-changed input as dirty on every invocation, recompiling
    // the runtime even when nothing changed. Watch only inputs which exist;
    // an inspection error remains a conservative watch rather than a skip.
    // Every actual build still checks every ledger path, including absent ones.
    // Existing source/ledger edits and RELEASE_COMMIT changes rerun those checks.
    if path.try_exists().unwrap_or(true) {
        println!("cargo:rerun-if-changed={}", path.display());
    }
}

fn target_capabilities(root: &Path) {
    const TARGETS: &str = ".cargo/build-targets.json";
    watch(TARGETS);
    let target = std::env::var("TARGET").expect("cargo sets TARGET");
    let text = fs::read_to_string(root.join(TARGETS)).unwrap_or_else(|error| panic!("{TARGETS}: {error}"));
    let file: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|error| panic!("{TARGETS}: {error}"));
    let names: Vec<&String> = file["capabilities"].as_object().map(|all| all.keys().collect()).unwrap_or_default();
    let rows = file["targets"].as_array().cloned().unwrap_or_default();
    for name in &names {
        let mut values: Vec<String> = rows.iter().filter_map(|row| row["capabilities"][name.as_str()].as_str())
            .map(|value| format!("{value:?}")).collect();
        values.sort();
        values.dedup();
        println!("cargo:rustc-check-cfg=cfg({name}, values({}))", values.join(", "));
    }
    let Some(row) = rows.iter().find(|row| row["target"] == target.as_str()) else { return };
    for name in &names {
        if let Some(value) = row["capabilities"][name.as_str()].as_str() {
            println!("cargo:rustc-cfg={name}={value:?}");
        }
    }
}

/// Pass the release this binary is into it: its commit, its sequence and its build target.
fn release_identity() {
    println!("cargo:rerun-if-env-changed=RELEASE_COMMIT");
    println!("cargo:rerun-if-env-changed=TRILLION_RELEASE_SEQUENCE");
    let commit = std::env::var("RELEASE_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
    let sequence = std::env::var("TRILLION_RELEASE_SEQUENCE").unwrap_or_else(|_| "0".to_owned());
    let commit_shape = commit == "unknown"
        || (commit.len() == 40 && commit.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
    if !commit_shape {
        eprintln!("RELEASE_COMMIT must be 40 lowercase hex characters");
        std::process::exit(1);
    }
    if sequence.parse::<u64>().is_err() {
        eprintln!("TRILLION_RELEASE_SEQUENCE must be a whole number");
        std::process::exit(1);
    }
    let target = std::env::var("TARGET").unwrap_or_default();
    println!("cargo:rustc-env=RELEASE_COMMIT={commit}");
    println!("cargo:rustc-env=TRILLION_RELEASE_SEQUENCE={sequence}");
    println!("cargo:rustc-env=TRILLION_RELEASE_TARGET={target}");
}

fn refuse(found: &[String]) -> ! {
    eprintln!("The engine may not take back what it is giving up ({LEDGER}):");
    for line in found {
        eprintln!("  {line}");
    }
    eprintln!("An optional capability lives in its own project. When something shrinks or leaves, lower or drop its number in");
    eprintln!("{LEDGER}; its numbers never go up, and its `left` rows stay.");
    std::process::exit(1);
}
