//! The built `trillion` command, run as a person runs it.
#![allow(dead_code)] // Each test file uses its own part.

use serde_json::Value;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Output},
};

pub fn command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_trillion"));
    command.current_dir(std::env::temp_dir());
    command
}

pub struct Said {
    pub good: bool,
    pub out: String,
    pub err: String,
}

impl From<Output> for Said {
    fn from(output: Output) -> Self {
        let text = |bytes| String::from_utf8(bytes).expect("a person's screen holds text");
        Self { good: output.status.success(), out: text(output.stdout), err: text(output.stderr) }
    }
}

pub fn trillion(args: &[&str]) -> Said {
    command().args(args).output().unwrap().into()
}

pub fn json(args: &[&str]) -> Value {
    let said = trillion(args);
    assert!(said.good, "{args:?}: {}", said.err);
    serde_json::from_str(&said.out).unwrap_or_else(|error| panic!("{args:?} isn't JSON ({error}): {}", said.out))
}

/// A tool folder of one card and its files. A file that starts with `#!` may be started.
pub fn tool(folder: &Path, card: Value, files: &[(&str, &str)]) {
    fs::create_dir_all(folder).unwrap();
    fs::write(folder.join("card.json"), card.to_string()).unwrap();
    for (name, text) in files {
        fs::write(folder.join(name), text).unwrap();
        if text.starts_with("#!") {
            fs::set_permissions(folder.join(name), fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
}
