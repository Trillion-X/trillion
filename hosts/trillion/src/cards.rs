//! Tool cards: what a tool is called, what it does, what it takes and which program starts it. They come from the starters inside
//! this program, from a folder of tools, or from a file of registrations that name a complete process command.
//!
//! A card that says something this program doesn't know is refused, never read halfway: a misspelled limit would look like one.

use crate::{
    starters,
    words::{refuse, texts, why, Refusal},
};
use serde_json::Value;
use std::{
    fs,
    path::{Component, Path, PathBuf},
};
use trillion::tool_runs::ToolCommand;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Takes {
    /// One file of the person's, filled into `{file}` and readable for that run alone.
    File,
    /// JSON on standard input.
    Json,
    Nothing,
    /// JSON on standard input when the person gives it: a registration doesn't say.
    AnyJson,
}

#[derive(Clone, Debug)]
pub enum Start {
    /// As in a shell: a bare name (`awk`) is a program of this computer, a path (`./greet`) is a file in the tool's own folder.
    Program { name: String, least: Option<String>, args: Vec<String> },
    /// Everything about the process, as its registration gives it.
    Command(Box<ToolCommand>),
}

/// Where the tool's own files are.
#[derive(Clone, Debug)]
pub enum Files {
    Shipped(&'static str),
    Folder(PathBuf),
    /// A registration names every file itself.
    Named,
}

#[derive(Clone, Debug)]
pub struct Card {
    pub id: String,
    pub label: String,
    pub job: String,
    pub description: String,
    pub takes: Takes,
    pub takes_what: String,
    pub start: Start,
    pub example: Option<String>,
    pub policy: Value,
    /// The route and pin of a tool that is also reached from elsewhere, checked when it is registered.
    pub reach: Value,
    pub files: Files,
}

impl Card {
    /// What a search looks through, and the fields a registry checks. Never the command, its environment or a path.
    pub fn registered(&self) -> Value {
        let mut card = serde_json::json!({"label": self.label, "job": self.job, "description": self.description});
        for (key, value) in [("sandbox_policy", &self.policy), ("reach", &self.reach)] {
            if !value.is_null() {
                card[key] = value.clone();
            }
        }
        card
    }
}

/// The tools `from` names, or the starters.
pub fn load(from: Option<&str>) -> Result<Vec<Card>, Refusal> {
    let Some(from) = from else {
        return starters::cards().map(|(name, bytes)| card(name, bytes, Files::Shipped(name))).collect();
    };
    let real = fs::canonicalize(from).map_err(|_| refuse("from_missing", &[("from", from)]))?;
    if real.is_dir() { folder_of_tools(from, &real) } else { registrations(from, &real) }
}

fn folder_of_tools(from: &str, real: &Path) -> Result<Vec<Card>, Refusal> {
    let home = std::env::home_dir().and_then(|home| fs::canonicalize(home).ok());
    let mut folders = vec![real.to_path_buf()];
    if !real.join("card.json").is_file() {
        let entries = fs::read_dir(real).map_err(|error| refuse("file_unreadable", &[("file", from), ("why", &why(&error))]))?;
        folders = entries.flatten().filter_map(|entry| fs::canonicalize(entry.path()).ok()).filter(|folder| folder.join("card.json").is_file()).collect();
        folders.sort();
    }
    if folders.is_empty() {
        return Err(refuse("from_empty", &[("from", from)]));
    }
    folders
        .into_iter()
        .map(|folder| {
            let name = folder.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
            if home.as_ref().is_some_and(|home| home.starts_with(&folder)) {
                return Err(refuse("from_home", &[("from", from)]));
            }
            let file = folder.join("card.json");
            let bytes = fs::read(&file).map_err(|error| refuse("file_unreadable", &[("file", &format!("{name}: card.json")), ("why", &why(&error))]))?;
            card(&name, &bytes, Files::Folder(folder))
        })
        .collect()
}

fn registrations(from: &str, real: &Path) -> Result<Vec<Card>, Refusal> {
    let not_a_list = || refuse("from_not_list", &[("from", from)]);
    let bytes = fs::read(real).map_err(|error| refuse("file_unreadable", &[("file", from), ("why", &why(&error))]))?;
    let rows: Value = serde_json::from_slice(&bytes).map_err(|_| not_a_list())?;
    rows.as_array().ok_or_else(not_a_list)?.iter().map(|row| {
        let id = row["id"].as_str().ok_or_else(not_a_list)?;
        let command: ToolCommand = serde_json::from_value(row["command"].clone())
            .map_err(|error| refuse("card_command", &[("card", id), ("why", &error.to_string())]))?;
        // A containment can hold wide permissions, such as the camera, and folders to write in. It is for apps that ask a person first.
        if command.containment.is_some() {
            return Err(refuse("card_containment", &[("card", id)]));
        }
        let text = |key: &str| row[key].as_str().unwrap_or_default().to_owned();
        let job = text("job");
        Ok(Card {
            id: id.to_owned(),
            label: row["label"].as_str().map_or_else(|| job.clone(), str::to_owned),
            job,
            description: text("description"),
            takes: Takes::AnyJson,
            takes_what: String::new(),
            start: Start::Command(Box::new(command)),
            example: None,
            policy: row["sandbox_policy"].clone(),
            reach: row["reach"].clone(),
            files: Files::Named,
        })
    }).collect()
}

const KEYS: [&str; 12] =
    ["id", "label", "job", "description", "takes", "takes_what", "program", "least", "args", "example", "sandbox_policy", "reach"];

fn card(name: &str, bytes: &[u8], files: Files) -> Result<Card, Refusal> {
    let row: Value = serde_json::from_slice(bytes).map_err(|_| refuse("card_not_object", &[("card", name)]))?;
    let members = row.as_object().ok_or_else(|| refuse("card_not_object", &[("card", name)]))?;
    if let Some(key) = members.keys().find(|key| !KEYS.contains(&key.as_str())) {
        return Err(refuse("card_unknown", &[("card", name), ("key", key)]));
    }
    let optional = |key: &str| match &row[key] {
        Value::Null => Ok(None),
        Value::String(text) if !text.trim().is_empty() => Ok(Some(text.clone())),
        _ => Err(refuse("card_text", &[("card", name), ("key", key)])),
    };
    let needed = |key: &str| optional(key)?.ok_or_else(|| refuse("card_needs", &[("card", name), ("key", key)]));
    let takes = match row["takes"].as_str() {
        Some("file") => Takes::File,
        Some("json") => Takes::Json,
        Some("nothing") => Takes::Nothing,
        _ => return Err(refuse("card_takes", &[("card", name)])),
    };
    let args = texts(&row["args"]);
    if args.len() != row["args"].as_array().map_or(0, Vec::len) || !matches!(row["args"], Value::Null | Value::Array(_)) {
        return Err(refuse("card_args", &[("card", name)]));
    }
    if args.iter().any(|arg| arg.contains("{file}")) != (takes == Takes::File) {
        return Err(refuse("card_file_hole", &[("card", name)]));
    }
    let program = needed("program")?;
    let example = optional("example")?;
    for (key, path) in [("program", Some(&program)), ("example", example.as_ref())] {
        if path.is_some_and(|path| !stays_inside(path)) {
            return Err(refuse("card_path", &[("card", name), ("key", key)]));
        }
    }
    let job = needed("job")?;
    Ok(Card {
        id: needed("id")?,
        label: optional("label")?.unwrap_or_else(|| job.clone()),
        job,
        description: optional("description")?.unwrap_or_default(),
        takes,
        takes_what: if takes == Takes::Nothing { String::new() } else { needed("takes_what")? },
        start: Start::Program { name: program, least: optional("least")?, args },
        example,
        policy: row["sandbox_policy"].clone(),
        reach: row["reach"].clone(),
        files,
    })
}

/// Whether a path of a card (`example.csv`, `./greet`) can only lead to a file in the tool's own folder.
fn stays_inside(path: &str) -> bool {
    Path::new(path).components().all(|part| matches!(part, Component::Normal(_) | Component::CurDir))
}
