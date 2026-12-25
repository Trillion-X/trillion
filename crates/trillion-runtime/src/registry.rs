//! Register and find tools without choosing a registry, account model, storage provider, or transport.
//! A registration holds its own metadata and callable implementation; loading or publishing those records belongs to its caller.
use serde::Deserialize;
use serde_json::Value;
use std::{collections::BTreeMap, sync::Arc};
use crate::{refusal_cause::CodedError, tool_runs::Stop};

/// A caller supplies the implementation it registered. Its storage, credentials, transport and scheduling are its own.
pub trait Tool: Send + Sync {
    /// Run once. `stop` is how the caller ends a run early; an implementation that can't be ended early ignores it.
    fn run(&self, input: &Value, stop: &dyn Stop) -> Result<Value, CodedError<String>>;
}

impl<F> Tool for F
where F: Fn(&Value) -> Result<Value, CodedError<String>> + Send + Sync {
    fn run(&self, input: &Value, _stop: &dyn Stop) -> Result<Value, CodedError<String>> { self(input) }
}

struct Registration {
    metadata: Value,
    tool: Arc<dyn Tool>,
}

/// The registrations handed to one caller. No constructor opens a file, connects to a database, or installs a tool.
#[derive(Default)]
pub struct Registry {
    registrations: BTreeMap<String, Registration>,
    search: Search,
}

/// A match borrows the metadata the registering owner supplied.
pub struct Found<'a> {
    pub id: &'a str,
    pub metadata: &'a Value,
    pub score: f64,
}

impl Registry {
    pub fn with_search(search: Search) -> Self {
        Self { registrations: BTreeMap::new(), search }
    }

    /// Register one implementation. Duplicate names and a tool card whose `sandbox_policy` or `reach` is not valid
    /// (`tool_card_policy`) are refused before anything changes; replacing one is explicit.
    pub fn register(&mut self, id: String, metadata: Value, tool: Arc<dyn Tool>) -> Result<(), CodedError<String>> {
        if id.trim().is_empty() || id.contains('\0') {
            return Err(CodedError::new("a registered tool needs a nonempty name without NUL".to_owned()));
        }
        crate::tool_card_policy::validate_tool_card(&metadata)?;
        if self.registrations.contains_key(&id) {
            return Err(CodedError::new("that tool name is already registered".to_owned()));
        }
        self.registrations.insert(id, Registration { metadata, tool });
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> bool { self.registrations.remove(id).is_some() }

    pub fn get(&self, id: &str) -> Option<&Value> {
        self.registrations.get(id).map(|entry| &entry.metadata)
    }

    /// Rank the caller's current registrations by the words given (BM25).
    /// An empty query returns every registration in stable name order. The caller chooses any presentation limit.
    pub fn find(&self, words: &str) -> Vec<Found<'_>> {
        let asked = words_of(words);
        let scores = self.search.rank(&asked, self.registrations.iter().map(|(id, entry)| (id.as_str(), &entry.metadata)));
        let mut found: Vec<_> = self.registrations.iter().zip(scores)
            .filter(|(_, score)| asked.is_empty() || *score > 0.0)
            .map(|((id, entry), score)| Found { id, metadata: &entry.metadata, score })
            .collect();
        found.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.id.cmp(b.id)));
        found
    }

    /// Invoke the implementation registered under this exact name once. Retries and durable receipts belong to the caller.
    /// A caller that never ends a run early hands `&AtomicBool::new(false)`.
    pub fn run(&self, id: &str, input: &Value, stop: &dyn Stop) -> Result<Value, CodedError<String>> {
        let entry = self.registrations.get(id)
            .ok_or_else(|| CodedError::new("no tool is registered under that name".to_owned()))?;
        entry.tool.run(input, stop)
    }
}

/// The foundation's existing contained process executor, usable as a registered implementation.
/// Input is JSON on standard input; arguments and environment stay as explicitly supplied in the command.
pub struct CommandTool {
    command: crate::tool_runs::ToolCommand,
}

impl CommandTool {
    pub fn new(command: crate::tool_runs::ToolCommand) -> Result<Self, crate::tool_runs::StartError> {
        command.validate()?;
        Ok(Self { command })
    }
}

impl Tool for CommandTool {
    fn run(&self, input: &Value, stop: &dyn Stop) -> Result<Value, CodedError<String>> {
        let mut command = self.command.clone();
        command.stdin = Some(serde_json::to_string(input)
            .map_err(|error| CodedError::with_cause("the tool input could not be encoded".to_owned(), crate::refusal_cause::Caused::cause(&error)))?);
        let report = crate::tool_runs::execute_with_cancel(&command, stop)
            .map_err(|error| CodedError::with_cause(error.to_string(), error.cause()))?;
        serde_json::to_value(report)
            .map_err(|error| CodedError::with_cause("the process report could not be encoded".to_owned(), crate::refusal_cause::Caused::cause(&error)))
    }
}

/// How a list's `words` find rows (registry.json): every row whose fields hold any of the words, ranked by
/// BM25 over the four fields with each field's weight, the words' weights read from the listed rows themselves (a word
/// most rows hold weighs little), so no word list is kept and no tool is named.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Search {
    #[serde(rename = "_what", default)]
    _what: Value,
    /// The weight of a word found in each field, by the field's name (`key`, `label`, `job`, `description`).
    weights: BTreeMap<String, f64>,
    /// BM25's term-frequency saturation and length normalisation.
    k1: f64,
    b: f64,
    /// A row's word and an asked word are one word when they are equal, or when the shorter has at least this many
    /// characters and starts the longer, which is at most `ending_chars` longer (database, databases; never data,
    /// database).
    prefix_chars: usize,
    ending_chars: usize,
    /// What a list with words answers in `hint` when no row holds any of them.
    pub none_found: String,
    #[serde(rename = "methods_what", default)]
    _methods_what: Value,
    /// Jobs the caller does itself, by name, for a caller that ranks them beside the tools as `method:<name>`. None by default.
    pub methods: BTreeMap<String, String>,
}

/// The words of a text: its runs of letters and digits, lower-cased (so `add-up-a-table` is four words).
fn words_of(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric()).filter(|word| !word.is_empty()).map(str::to_lowercase).collect()
}

impl Search {
    /// Whether a row's word `have` is the asked word `asked`: equal, or the shorter, of at least `prefix_chars`, starts
    /// the longer, which goes on for at most `ending_chars` more.
    fn same(&self, have: &str, asked: &str) -> bool {
        let (short, long) = if have.len() <= asked.len() { (have, asked) } else { (asked, have) };
        let (short_chars, long_chars) = (short.chars().count(), long.chars().count());
        have == asked
            || (short_chars >= self.prefix_chars && long_chars - short_chars <= self.ending_chars && long.starts_with(short))
    }

    /// Each row's BM25 score for `asked` (each word once), in the rows' order: the fields `key` (given), `label`, `job`
    /// and `description` (the row's), each word found counted by its field's weight, the length normalised by the
    /// weighted length against the rows' average, each asked word weighted by how few of these rows hold it. Linear in
    /// the rows' words times the asked words; nothing is kept.
    pub fn rank<'a>(&self, asked: &[String], rows: impl Iterator<Item = (&'a str, &'a Value)>) -> Vec<f64> {
        let mut unique: Vec<String> = Vec::new();
        for word in asked.iter().flat_map(|word| words_of(word)) {
            if !unique.contains(&word) {
                unique.push(word);
            }
        }
        let weight = |field: &str| self.weights.get(field).copied().unwrap_or(0.0);
        // Per row: per asked word the weighted count, and the row's weighted length.
        let counted: Vec<(Vec<f64>, f64)> = rows
            .map(|(key, row)| {
                let fields = [("key", key), ("label", row["label"].as_str().unwrap_or_default()),
                    ("job", row["job"].as_str().unwrap_or_default()), ("description", row["description"].as_str().unwrap_or_default())];
                let mut counts = vec![0.0; unique.len()];
                let mut length = 0.0;
                for (field, text) in fields {
                    let field_weight = weight(field);
                    for word in words_of(text) {
                        length += field_weight;
                        for (at, asked) in unique.iter().enumerate() {
                            if self.same(&word, asked) {
                                counts[at] += field_weight;
                            }
                        }
                    }
                }
                (counts, length)
            })
            .collect();
        let rows = counted.len() as f64;
        if rows == 0.0 {
            return Vec::new();
        }
        let average = (counted.iter().map(|(_, length)| length).sum::<f64>() / rows).max(f64::MIN_POSITIVE);
        let idf: Vec<f64> = (0..unique.len())
            .map(|at| {
                let holding = counted.iter().filter(|(counts, _)| counts[at] > 0.0).count() as f64;
                (1.0 + (rows - holding + 0.5) / (holding + 0.5)).ln()
            })
            .collect();
        counted
            .iter()
            .map(|(counts, length)| {
                counts.iter().zip(&idf).map(|(tf, idf)| {
                    if *tf == 0.0 {
                        return 0.0;
                    }
                    idf * tf * (self.k1 + 1.0) / (tf + self.k1 * (1.0 - self.b + self.b * length / average))
                }).sum()
            })
            .collect()
    }
}

impl Default for Search {
    fn default() -> Self {
        static SETTINGS: std::sync::OnceLock<Search> = std::sync::OnceLock::new();
        SETTINGS.get_or_init(|| serde_json::from_slice(include_bytes!("registry.json")).expect("the declared generic search settings are valid")).clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[test]
    fn independent_registries_find_and_run_only_their_registered_implementations() {
        let never = AtomicBool::new(false);
        let count = Arc::new(AtomicUsize::new(0));
        let calls = count.clone();
        let mut first = Registry::default();
        let second = Registry::default();
        first.register("tool:query".into(), json!({"job":"Query my database"}), Arc::new(move |input: &Value| {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(input.clone())
        })).unwrap();
        assert_eq!(first.find("database")[0].id, "tool:query");
        assert!(first.find("unrelated").is_empty());
        assert!(second.find("").is_empty());
        assert!(second.run("tool:query", &Value::Null, &never).is_err());
        assert_eq!(count.load(Ordering::SeqCst), 0);
        assert_eq!(first.run("tool:query", &json!({"answer":42}), &never).unwrap(), json!({"answer":42}));
        assert_eq!(count.load(Ordering::SeqCst), 1);
        assert!(first.register("tool:query".into(), Value::Null, Arc::new(|_: &Value| Ok(Value::Null))).is_err());
        assert_eq!(first.get("tool:query").unwrap()["job"], "Query my database");
        assert!(first.remove("tool:query"));
        assert!(first.run("tool:query", &Value::Null, &never).is_err());
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn discovery_keeps_the_existing_word_boundary_and_plural_rules() {
        let mut registry = Registry::default();
        for (id, job) in [("tool:market", "Read market data"), ("tool:sql", "Query databases")] {
            registry.register(id.into(), json!({"job":job}), Arc::new(|_: &Value| Ok(Value::Null))).unwrap();
        }
        let ids: Vec<_> = registry.find("database").into_iter().map(|found| found.id).collect();
        assert_eq!(ids, ["tool:sql"]);
        assert_eq!(registry.find("data")[0].id, "tool:market");
    }

    #[cfg(tool_sandbox = "sbpl")]
    #[test]
    fn a_caller_ends_a_registered_command_while_it_runs() {
        let command = json!({"request_key":"wait","executable":"/bin/sleep","args":["30"],"cwd":"/","deadline_ms":30_000,"max_output_bytes":1024});
        let mut registry = Registry::default();
        registry.register("wait".into(), Value::Null, Arc::new(CommandTool::new(serde_json::from_value(command).unwrap()).unwrap())).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let asked = stop.clone();
        let started = std::time::Instant::now();
        let asking = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(500));
            asked.store(true, Ordering::Release);
        });
        let report = registry.run("wait", &Value::Null, &stop).unwrap();
        asking.join().unwrap();
        assert_eq!(report["reason"], "cancelled", "{report}");
        assert_eq!(report["cleanup_confirmed"], true, "{report}");
        assert!(started.elapsed().as_secs() < 20, "it ended when it was asked, not when it was done");
    }
}

