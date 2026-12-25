// hosts/trillion/tests/owner_blind.rs
//
// Purpose: Hold the engine blind to whose engine it is. A name, a mark, a host or a command word comes from
// caller-supplied configuration; the foundation holds generic tool and transport fields. So no file in either source tree may name an owner concept a value would hide behind: the words are this test's DATA
// (`OWNER_CONCEPTS`), each a whole word in any case, so "brand" in a comment, a field or a test name is caught alike.
//
// Non-Negotiable Invariants:
// - Every file in either source tree is read, whatever its kind (code, DATA, words, notes).
// - The pattern is checked against planted lines first, so a pattern that stops matching fails here instead of passing
//   everything, and against plain words that only contain a concept's letters, so it does not refuse them.

#[path = "support/source_paths.rs"]
mod source_paths;

use regex::Regex;
use std::{fs, path::Path};

/// The owner concepts an engine has no use for: its values come from the caller.
const OWNER_CONCEPTS: [&str; 3] = ["brand", "branding", "white[ -]?label"];

fn pattern() -> Regex {
    // A concept is a whole word between anything that is not a letter or digit: `_` ends a word too, so a field or
    // function that holds the concept (`with_default_brand`) is caught.
    Regex::new(&format!(r"(?i)(^|[^a-z0-9])({})(s|ed|ing)?([^a-z0-9]|$)", OWNER_CONCEPTS.join("|"))).unwrap()
}

/// Every line under `folder` the pattern matches, as `path:line`.
fn found(folder: &Path) -> Vec<String> {
    let pattern = pattern();
    let mut found = Vec::new();
    let mut pending = vec![folder.to_path_buf()];
    while let Some(next) = pending.pop() {
        for entry in fs::read_dir(&next).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else { continue };
            for (number, line) in text.lines().enumerate() {
                if pattern.is_match(line) {
                    found.push(format!("{}:{}", path.strip_prefix(source_paths::repository()).unwrap_or(&path).display(), number + 1));
                }
            }
        }
    }
    found.sort();
    found
}

#[test]
fn the_pattern_finds_each_planted_owner_concept_and_leaves_plain_words() {
    let planted = tempfile::tempdir().unwrap();
    for line in ["let brand = door[\"brand\"];", "// Every Brand is a row.", "fn with_default_brand()", "\"brands\": []", "a white-label app", "the whitelabel option"] {
        fs::write(planted.path().join("planted.rs"), line).unwrap();
        assert!(!found(planted.path()).is_empty(), "not found: {line}");
    }
    fs::write(planted.path().join("planted.rs"), "// A brandy glass, Brandenburg, a firebrand's label.").unwrap();
    assert_eq!(found(planted.path()), Vec::<String>::new());
}

#[test]
fn no_source_file_names_an_owner_concept() {
    let found: Vec<_> = source_paths::source_roots().iter().flat_map(|dir| found(dir)).collect();
    assert!(found.is_empty(), "the engine names an owner concept; its value comes from the caller:\n{}", found.join("\n"));
}
