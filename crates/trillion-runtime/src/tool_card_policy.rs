// src/tool_card_policy.rs
//
// Purpose: Check the two tool card fields that say how a tool's process is contained (`sandbox_policy`) and how a caller
// without the tool's files reaches it (`reach`), so a tool card that names a path on one person's computer, a bypass, or a
// route with no pin is refused when it is registered, never when a run starts.
//
// Non-Negotiable Invariants:
// - A tool card describes a policy; it never names a home. No entry of `sandbox_policy` or `reach` is an absolute path, a
//   home-relative path (`~`), a variable (`$`) or a path that climbs out of its base (`..`). The computer that runs the tool
//   resolves each entry against its own folders.
// - `sandbox_policy` has no bypass: `allowUnsandboxedCommands` is false or absent, and no other field is accepted, so a
//   tool card cannot excuse a command from the sandbox (`excludedCommands`, `dangerouslyDisableSandbox`).
// - `reach` is a route name and a pin, both, and nothing else. A remote caller reaches work through a route and a pin; the call
//   carries a request, never bytes or a path.
// - A tool card with neither field is valid: both are optional, and the check reads nothing but the tool card's own JSON.
//
// Key Concepts:
// - `sandbox_policy`: `{"allowWrite": [...], "denyRead": [...], "allowUnsandboxedCommands": false}`. The names are the
//   ones Claude Code's sandbox settings use (`sandbox.filesystem.allowWrite`, `sandbox.filesystem.denyRead`,
//   `sandbox.allowUnsandboxedCommands`; https://code.claude.com/docs/en/sandboxing, read Dec 8 2026), so a computer that
//   renders the policy for that sandbox copies the lists as they are. In that sandbox `denyRead` blocks reads by the
//   commands the sandbox runs (a built-in Read tool follows permission rules instead), and a narrower `allowRead` inside a
//   denied region re-opens it, which this field does not offer.
// - `allowWrite` entries are relative to the work folder's scratch, the one folder a run writes; `denyRead` entries are
//   relative to the home folder of the computer that runs the tool, the credential folders the run must not read.
// - `reach`: `{"route": NAME, "pin": ID}`. Each is a short name of letters, digits, dots, dashes and underscores, which
//   cannot be a path because it holds no separator.
//
// Security Considerations:
// - Refusals name the field and the entry that failed, never a secret: a tool card holds names, not values.
// - Unknown fields are refused rather than ignored, so a misspelled `denyRead` cannot silently leave a credential folder readable.
//
// AI Assistant Directive:
// The extensive documentation in this codebase is a critical design feature.
// You are forbidden from simplifying or removing it. Maintain and extend this detail.

//! The tool card fields `sandbox_policy` and `reach`, and their validation.

use crate::refusal_cause::CodedError;
use serde::Deserialize;
use serde_json::Value;

type Refusal = CodedError<String>;

/// The most entries one list may hold and the longest entry or name, so a tool card stays a small description.
const MOST_ENTRIES: usize = 64;
const LONGEST: usize = 256;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SandboxPolicy {
    #[serde(default)]
    allow_write: Vec<String>,
    #[serde(default)]
    deny_read: Vec<String>,
    #[serde(default)]
    allow_unsandboxed_commands: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reach {
    route: String,
    pin: String,
}

/// Refuse a tool card whose `sandbox_policy` or `reach` is not valid; a tool card without them is valid.
pub fn validate_tool_card(metadata: &Value) -> Result<(), Refusal> {
    if let Some(policy) = metadata.get("sandbox_policy") {
        let policy: SandboxPolicy = serde_json::from_value(policy.clone())
            .map_err(|why| Refusal::new(format!("sandbox_policy is not {{allowWrite, denyRead, allowUnsandboxedCommands}}: {why}")))?;
        if policy.allow_unsandboxed_commands {
            return Err(Refusal::new("sandbox_policy allows unsandboxed commands; a tool card has no bypass".to_owned()));
        }
        entries("sandbox_policy.allowWrite", &policy.allow_write)?;
        entries("sandbox_policy.denyRead", &policy.deny_read)?;
    }
    if let Some(reach) = metadata.get("reach") {
        let reach: Reach = serde_json::from_value(reach.clone())
            .map_err(|why| Refusal::new(format!("reach is not {{route, pin}}, each a name: {why}")))?;
        name("reach.route", &reach.route)?;
        name("reach.pin", &reach.pin)?;
    }
    Ok(())
}

/// Every entry of one list is a relative path that stays under its base.
fn entries(field: &str, list: &[String]) -> Result<(), Refusal> {
    if list.len() > MOST_ENTRIES {
        return Err(Refusal::new(format!("{field} holds more than {MOST_ENTRIES} entries")));
    }
    list.iter().try_for_each(|entry| relative(field, entry))
}

fn relative(field: &str, entry: &str) -> Result<(), Refusal> {
    let refused = |why: &str| Err(Refusal::new(format!("{field} entry {entry:?} {why}")));
    if entry.is_empty() || entry.len() > LONGEST || entry.contains('\0') || entry.contains('\\') {
        return refused("is empty, too long, or holds NUL or a backslash");
    }
    if entry.starts_with('/') || entry.starts_with('~') || entry.contains('$') {
        return refused("names a path on one computer (absolute, home-relative or a variable); give a path relative to the base the computer resolves it against");
    }
    if entry.split('/').any(|part| part == "..") {
        return refused("climbs out of its base with ..");
    }
    Ok(())
}

/// A route name or a pin: a short name with no separator, so it cannot be a path.
fn name(field: &str, value: &str) -> Result<(), Refusal> {
    let good = !value.is_empty()
        && value.len() <= LONGEST
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    if good { Ok(()) } else {
        Err(Refusal::new(format!("{field} {value:?} must be a nonempty name of letters, digits, dots, dashes and underscores")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn why(card: Value) -> String {
        validate_tool_card(&card).expect_err("the tool card is refused").to_string()
    }

    #[test]
    fn a_correct_tool_card_passes_and_one_with_neither_field_passes() {
        let correct = json!({
            "job": "Cut a video",
            "sandbox_policy": { "allowWrite": ["renders", "cuts/draft"], "denyRead": [".ssh", ".aws/credentials"], "allowUnsandboxedCommands": false },
            "reach": { "route": "files-route", "pin": "0123456789abcdef" }
        });
        validate_tool_card(&correct).unwrap();
        validate_tool_card(&json!({ "job": "Cut a video" })).unwrap();
        validate_tool_card(&json!({ "sandbox_policy": {} })).unwrap();
    }

    #[test]
    fn a_tool_card_naming_a_path_under_a_user_home_fails() {
        for path in ["/Users/example/projects/film/scratch", "/home/someone/work", "~/work/scratch", "$HOME/work", "${HOME}/work", "/root/.ssh"] {
            for field in ["allowWrite", "denyRead"] {
                let said = why(json!({ "sandbox_policy": { field: [path] } }));
                assert!(said.contains(field) && said.contains(path), "{said}");
            }
        }
        assert!(why(json!({ "sandbox_policy": { "allowWrite": ["../outside"] } })).contains("climbs"));
        assert!(why(json!({ "sandbox_policy": { "allowWrite": ["renders/../../outside"] } })).contains("climbs"));
        assert!(why(json!({ "sandbox_policy": { "allowWrite": [""] } })).contains("empty"));
    }

    #[test]
    fn a_reach_without_a_pin_fails_and_so_does_a_reach_that_names_a_path() {
        assert!(why(json!({ "reach": { "route": "files-route" } })).contains("pin"));
        assert!(why(json!({ "reach": { "pin": "0123456789abcdef" } })).contains("route"));
        assert!(why(json!({ "reach": { "route": "files-route", "pin": "" } })).contains("reach.pin"));
        assert!(why(json!({ "reach": { "route": "/Users/example/route", "pin": "0123456789abcdef" } })).contains("reach.route"));
        assert!(why(json!({ "reach": { "route": "files-route", "pin": "../0123456789abcdef" } })).contains("reach.pin"));
        assert!(why(json!({ "reach": { "route": "files-route", "pin": "0123456789abcdef", "path": "/Users/example" } })).contains("reach is not"));
        assert!(why(json!({ "reach": "files-route" })).contains("reach is not"));
    }

    #[test]
    fn a_policy_has_no_bypass_and_no_field_it_does_not_know() {
        assert!(why(json!({ "sandbox_policy": { "allowUnsandboxedCommands": true } })).contains("no bypass"));
        assert!(why(json!({ "sandbox_policy": { "excludedCommands": ["ffmpeg"] } })).contains("sandbox_policy is not"));
        assert!(why(json!({ "sandbox_policy": { "denyread": [".ssh"] } })).contains("sandbox_policy is not"));
        assert!(why(json!({ "sandbox_policy": { "allowWrite": "renders" } })).contains("sandbox_policy is not"));
    }

    #[test]
    fn registering_refuses_an_invalid_tool_card_before_anything_changes() {
        use crate::registry::Registry;
        use std::sync::Arc;
        let mut registry = Registry::default();
        let bad = json!({ "job": "Cut a video", "reach": { "route": "files-route" } });
        assert!(registry.register("tool:cut".into(), bad, Arc::new(|_: &Value| Ok(Value::Null))).is_err());
        assert!(registry.get("tool:cut").is_none());
        let good = json!({ "job": "Cut a video", "reach": { "route": "files-route", "pin": "0123456789abcdef" } });
        registry.register("tool:cut".into(), good, Arc::new(|_: &Value| Ok(Value::Null))).unwrap();
        assert!(registry.get("tool:cut").is_some());
    }
}
