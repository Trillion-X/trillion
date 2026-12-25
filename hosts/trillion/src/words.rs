//! Every sentence a person reads (words.json) and every number and program name (settings.json), each in one file.

use serde_json::Value;
use std::sync::OnceLock;
use trillion::refusal_cause::CodedError;

/// Why something was refused, in the words the person reads.
pub type Refusal = CodedError<String>;

fn data(text: &str) -> Value {
    serde_json::from_str(text).expect("the command's own data is JSON")
}

pub fn settings() -> &'static Value {
    static SETTINGS: OnceLock<Value> = OnceLock::new();
    SETTINGS.get_or_init(|| data(include_str!("settings.json")))
}

/// A number of settings.json.
pub fn number(name: &str) -> u64 {
    settings()[name].as_u64().expect("the setting is a number")
}

/// The sentence `key`, each `{name}` in it filled once from `values`. A value is never filled again.
pub fn say(key: &str, values: &[(&str, &str)]) -> String {
    static WORDS: OnceLock<Value> = OnceLock::new();
    let sentence = WORDS.get_or_init(|| data(include_str!("words.json")))[key].as_str().unwrap_or(key);
    let mut said = String::new();
    let mut rest = sentence;
    while let Some((before, after)) = rest.split_once('{') {
        said.push_str(before);
        let filled = after.split_once('}').and_then(|(name, after)| Some((values.iter().find(|(known, _)| *known == name)?.1, after)));
        rest = match filled {
            Some((value, after)) => {
                said.push_str(value);
                after
            }
            None => {
                said.push('{');
                after
            }
        };
    }
    said + rest
}

#[track_caller]
pub fn refuse(key: &str, values: &[(&str, &str)]) -> Refusal {
    CodedError::new(say(key, values))
}

/// The texts of a JSON list.
pub fn texts(list: &Value) -> Vec<String> {
    list.as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_owned).collect()
}

/// What the system said about a failed file operation, without the error number Rust adds.
pub fn why(error: &std::io::Error) -> String {
    let said = error.to_string();
    said.split(" (os error").next().unwrap_or(&said).to_lowercase()
}

/// `text` with the person's home folder written as `~`, for what `find` and `show` print.
pub fn without_home(text: &str) -> String {
    match std::env::home_dir().and_then(|home| home.to_str().map(str::to_owned)).filter(|home| home.len() > 1) {
        Some(home) => text.replace(&home, "~"),
        None => text.to_owned(),
    }
}

/// `text` for a terminal: no control characters but line breaks and tabs, so a tool can't steer the person's terminal with
/// what it found in somebody's file.
pub fn for_a_terminal(text: &str) -> String {
    text.chars().filter(|c| !c.is_control() || matches!(c, '\n' | '\t')).collect()
}

/// 1234567 as 1,234,567.
pub fn grouped(count: usize) -> String {
    let digits = count.to_string();
    let first = digits.len() % 3;
    let mut said = digits[..first].to_owned();
    for (at, digit) in digits[first..].chars().enumerate() {
        if at % 3 == 0 && !said.is_empty() {
            said.push(',');
        }
        said.push(digit);
    }
    said
}

/// JSON with a line for each member, written from the text itself: no number is read and written again, and the members stay in
/// the order the tool gave them. `None` when the text isn't one JSON object or list.
pub fn json_on_lines(text: &str) -> Option<String> {
    let text = text.trim();
    if !text.starts_with(['{', '[']) || serde_json::from_str::<Value>(text).is_err() {
        return None;
    }
    let mut lines = String::new();
    let mut depth = 0;
    let mut quoted = false;
    let mut escaped = false;
    let mut rest = text.chars().peekable();
    let line = |lines: &mut String, depth: usize| {
        lines.push('\n');
        lines.push_str(&"  ".repeat(depth));
    };
    while let Some(c) = rest.next() {
        if quoted {
            lines.push(c);
            quoted = escaped || c != '"';
            escaped = !escaped && c == '\\';
            continue;
        }
        match c {
            c if c.is_whitespace() => {}
            '{' | '[' => {
                lines.push(c);
                while rest.next_if(|c| c.is_whitespace()).is_some() {}
                match rest.next_if(|c| matches!(c, '}' | ']')) {
                    Some(end) => lines.push(end),
                    None => {
                        depth += 1;
                        line(&mut lines, depth);
                    }
                }
            }
            '}' | ']' => {
                depth -= 1;
                line(&mut lines, depth);
                lines.push(c);
            }
            ',' => {
                lines.push(c);
                line(&mut lines, depth);
            }
            ':' => lines.push_str(": "),
            c => {
                quoted = c == '"';
                lines.push(c);
            }
        }
    }
    Some(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_keeps_its_order_its_numbers_and_its_texts() {
        let said = json_on_lines(r#"{"b":[1.10,12345678901234567890123],"a":"x, {y}: \"z\\","n":{},"l":[ ]}"#).unwrap();
        assert_eq!(said, "{\n  \"b\": [\n    1.10,\n    12345678901234567890123\n  ],\n  \"a\": \"x, {y}: \\\"z\\\\\",\n  \"n\": {},\n  \"l\": []\n}");
        assert_eq!(json_on_lines("just words"), None);
        assert_eq!(json_on_lines("[1] and more"), None);
    }

    #[test]
    fn a_value_is_filled_once_and_numbers_are_grouped() {
        assert_eq!(say("cannot_run", &[("tool", "{why}"), ("why", "x")]), "{why}: x. Nothing ran.");
        assert_eq!([0, 999, 1000, 1234567].map(grouped), ["0", "999", "1,000", "1,234,567"]);
        assert_eq!(for_a_terminal("a\u{1b}[2Jb\tc\n"), "a[2Jb\tc\n");
    }

    #[test]
    fn every_sentence_the_code_names_is_there_and_every_sentence_is_used() {
        let words = data(include_str!("words.json"));
        let source = [include_str!("main.rs"), include_str!("cards.rs"), include_str!("programs.rs"), include_str!("runs.rs"), include_str!("starters.rs"), include_str!("words.rs")].concat();
        for key in words.as_object().unwrap().keys() {
            assert!(source.contains(&format!("\"{key}\"")), "no code says {key}");
        }
        for call in ["say(\"", "refuse(\""] {
            for part in source.split(call).skip(1) {
                let key = part.split('"').next().unwrap();
                assert!(key.contains([',', ' ']) || words[key].is_string(), "words.json has no {key}");
            }
        }
    }
}
