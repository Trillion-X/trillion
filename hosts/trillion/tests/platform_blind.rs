// hosts/trillion/tests/platform_blind.rs
//
// Purpose: Hold the engine platform-blind for contained tool runs. What a computer lets a tool reach is its
// platform binding's (crates/computer-binding, crates/computer-sandbox-sbpl): no file in either source tree may hold a sandbox
// rule of the macOS sandbox language (SBPL), an Info.plist usage key, or the name of a macOS privacy service the
// binding's DATA asks for. The binding crates have their own source trees, so deleting every binding leaves an engine that still
// compiles and still passes this test.
//
// Non-Negotiable Invariants:
// - Every file in either source tree is read, whatever its kind (code, DATA, words, notes).
// - The privacy service names are read from the binding's own DATA (`macos.service`), so a capability added there is
//   held out of the engine without editing this test.
// - The patterns are checked against planted lines first, so a pattern that stops matching fails here instead of
//   passing everything; and against the binding's own files, so the guard sees each kind of text it guards against
//   where that text really lives.
// - No engine source outside the binary's composition root (hosts/trillion/src/main.rs) decides on a binding's cfg (`tool_sandbox`,
//   `responsible_app`); a test module or test file may still ask for the sandbox its tests run in.

#[path = "support/source_paths.rs"]
mod source_paths;

use regex::Regex;
use serde_json::Value;
use std::{fs, path::Path};

/// The patterns that name the macOS sandbox, its usage keys and its privacy services, each with what it names.
fn patterns() -> Vec<(Regex, String)> {
    let mut patterns: Vec<(String, String)> = [
        (r"\((allow|deny) (default|[a-z]+(-[a-z*]+)+\*?|[a-z]+\*)", "an SBPL rule"),
        (r"\(version 1\)\(", "an SBPL profile header"),
        (r"\((subpath|literal|regex|global-name|remote ip) ", "an SBPL filter"),
        (r"\bSBPL\b", "the macOS sandbox language"),
        (r"sandbox-exec", "the macOS sandbox starter"),
        (r"NS[A-Za-z]+UsageDescription", "an Info.plist usage key"),
        (r"Info\.plist|usage_key", "the Info.plist usage-key check"),
        (r"kTCCService", "a macOS privacy service"),
    ]
    .into_iter()
    .map(|(pattern, names)| (pattern.to_owned(), names.to_owned()))
    .collect();
    let data: Value = serde_json::from_str(
        &fs::read_to_string(source_paths::foundation().join("crates/computer-sandbox-sbpl/computer-capabilities.json")).unwrap(),
    )
    .unwrap();
    for capability in data["capabilities"].as_array().unwrap() {
        if let Some(service) = capability["macos"]["service"].as_str() {
            patterns.push((format!("\"{}\"", regex::escape(service)), format!("the macOS privacy service {service}")));
        }
        if let Some(key) = capability["macos"]["usage_key"].as_str() {
            patterns.push((regex::escape(key), format!("the Info.plist usage key {key}")));
        }
    }
    patterns.into_iter().map(|(pattern, names)| (Regex::new(&pattern).unwrap(), names)).collect()
}

/// Every line under `folder` that one of the patterns matches, as `path:line: what it names`.
fn leaks(folder: &Path, patterns: &[(Regex, String)]) -> Vec<String> {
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
                for (pattern, names) in patterns {
                    if pattern.is_match(line) {
                        found.push(format!("{}:{}: {names}", path.strip_prefix(source_paths::repository()).unwrap_or(&path).display(), number + 1));
                    }
                }
            }
        }
    }
    found.sort();
    found
}

#[test]
fn the_patterns_find_each_kind_of_planted_line() {
    let patterns = patterns();
    let planted = tempfile::tempdir().unwrap();
    for line in [
        r#"let rule = "(allow file-read* (subpath \"/Users\"))";"#,
        r#"profile.push_str("(deny default)");"#,
        r#"let start = "(version 1)(";"#,
        r#"const STARTER: &str = "/usr/bin/sandbox-exec";"#,
        r#"declares_usage(&app, "NSCameraUsageDescription")"#,
        r#"let file = app.join("Contents").join("Info.plist");"#,
        r#"{"service": "Camera"}"#,
        r#"rules.push(format!("(subpath \"{folder}\")"));"#,
        r#"(literal "/dev/null")"#,
        r#"(global-name "com.apple.windowserver.active")"#,
        r#"// The SBPL profile below starts from nothing."#,
    ] {
        fs::write(planted.path().join("planted.rs"), line).unwrap();
        assert!(!leaks(planted.path(), &patterns).is_empty(), "not found: {line}");
    }
    // Plain words about a person's camera, an app's bundle identifier or a record's version are not the sandbox's.
    fs::write(planted.path().join("planted.rs"), "// Turn on a camera; the app com.example.Photos opened; on one copy once (version 1).").unwrap();
    assert_eq!(leaks(planted.path(), &patterns), Vec::<String>::new());
}

#[test]
fn no_source_file_names_the_macos_sandbox_its_usage_keys_or_its_privacy_services() {
    let patterns = patterns();
    let found: Vec<_> = source_paths::source_roots().iter().flat_map(|dir| leaks(dir, &patterns)).collect();
    assert!(found.is_empty(), "the engine names its computer; this belongs in the platform binding:\n{}", found.join("\n"));
}

#[test]
fn the_patterns_find_each_kind_of_text_in_the_binding_itself() {
    let found = leaks(&source_paths::foundation().join("crates/computer-sandbox-sbpl"), &patterns());
    for names in [
        "an SBPL rule",
        "an SBPL profile header",
        "an SBPL filter",
        "the macOS sandbox starter",
        "an Info.plist usage key",
        "the macOS privacy service Camera",
        "the Info.plist usage key NSCameraUsageDescription",
    ] {
        assert!(found.iter().any(|line| line.ends_with(names)), "the guard does not see {names} in the binding");
    }
}

#[test]
fn no_engine_source_outside_the_composition_root_decides_on_a_bindings_cfg() {
    let decides = Regex::new(r"cfg.*\b(tool_sandbox|responsible_app)\s*=").unwrap();
    let mut found = Vec::new();
    let mut pending = Vec::from(source_paths::source_roots());
    while let Some(next) = pending.pop() {
        for entry in fs::read_dir(&next).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
                continue;
            }
            let name = path.file_name().unwrap().to_str().unwrap();
            if path.extension().is_none_or(|ext| ext != "rs")
                || path == Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs")
                || name == "tests.rs"
                || name.ends_with("_tests.rs")
            {
                continue;
            }
            let text = fs::read_to_string(&path).unwrap();
            // A file's own test module may ask for the sandbox its tests run in.
            let engine = text.split("#[cfg(test)]\nmod tests").next().unwrap();
            for (number, line) in engine.lines().enumerate() {
                // A line compiled only for tests decides nothing in the program.
                if decides.is_match(line) && !line.contains("cfg(all(test,") {
                    found.push(format!("{}:{}", path.strip_prefix(source_paths::repository()).unwrap().display(), number + 1));
                }
            }
        }
    }
    found.sort();
    assert!(found.is_empty(), "only the composition root (hosts/trillion/src/main.rs) decides on a binding:\n{}", found.join("\n"));
}
