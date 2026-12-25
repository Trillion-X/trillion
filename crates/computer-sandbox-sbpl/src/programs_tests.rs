//! Program rows: which places a row accepts, and the DATA a row may be written as. The signed bundle used as the
//! program is Apple's own Calculator (present on every Mac, signed by Apple); a copy of a system program that is
//! unsigned or signed ad hoc stands for a program a tool's list names that the row must refuse. Tests that need a real signature run
//! on a Mac only.
use super::*;
use serde_json::json;
use std::os::unix::fs::PermissionsExt;

const CALCULATOR: &str = "/System/Applications/Calculator.app/Contents/MacOS/Calculator";
const CALCULATOR_APP: &str = "/System/Applications/Calculator.app";
const APPLE_CALCULATOR: &str = "anchor apple and identifier \"com.apple.calculator\"";

/// A row that finds its program, whose signers carry the given requirements, each as the signer `com.test.<n>`.
fn row(signed: &[&str]) -> Row {
    let signers: Vec<Value> = signed.iter().enumerate()
        .map(|(number, requirement)| json!({"identifier": format!("com.test.{number}"), "requirement": requirement})).collect();
    serde_json::from_value(json!({"id": "browser", "grants": "Start a browser.", "parameters": {},
        "finds": {"package": "headless-browser", "file": "browser-places.json"}, "signed": signers,
        "sandbox": ["(allow process-exec* file-read* (subpath \"{program_folder}\"))"]})).unwrap()
}

/// A requirement for the right bundle identifier signed by someone else.
fn third_party() -> &'static str {
    "anchor apple generic and certificate leaf[subject.OU] = \"ZZZZZZZZZZ\" and identifier \"com.apple.calculator\""
}

fn list(places: &[&str]) -> Vec<u8> {
    json!({"places": places}).to_string().into_bytes()
}

/// A bundle `<folder>/Fake.app` holding a copy of `/usr/bin/true` as its program, signed ad hoc when `sign`.
fn bundle_with_true(folder: &Path, sign: bool) -> PathBuf {
    let app = folder.join("Fake.app");
    fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
    let program = app.join("Contents/MacOS/Fake");
    fs::copy("/usr/bin/true", &program).unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    if sign {
        let status = Command::new(CODESIGN).args(["--force", "--sign", "-"]).arg(&program).status().unwrap();
        assert!(status.success());
    }
    program
}

#[test]
#[cfg_attr(not(target_os = "macos"), ignore = "needs a Mac and its signed Calculator")]
fn a_candidate_inside_a_bundle_that_satisfies_a_requirement_is_the_program_and_its_bundle_is_the_folder() {
    let found = row(&[APPLE_CALCULATOR]).find(&list(&[CALCULATOR]), "/nowhere").unwrap();
    let real = fs::canonicalize(CALCULATOR).unwrap();
    assert_eq!(found.program, real.to_str().unwrap());
    assert_eq!(found.folder, fs::canonicalize(CALCULATOR_APP).unwrap().to_str().unwrap(), "the signed bundle's root");
    // The identifier is the one the DATA pins for the signer that matched, not one read from the bundle.
    let found = row(&[third_party(), APPLE_CALCULATOR]).find(&list(&[CALCULATOR]), "/nowhere").unwrap();
    assert_eq!(found.identifier, "com.test.1");
}

#[test]
fn a_list_naming_a_system_program_or_a_plain_folder_starts_nothing() {
    let browser = row(&[APPLE_CALCULATOR]);
    for place in ["/bin/sh", "/usr/bin/true", "/System/Applications/Calculator.app/Contents/MacOS", "/System/Applications"] {
        assert!(browser.find(&list(&[place]), "/nowhere").is_none(), "{place}");
    }
}

#[test]
#[cfg_attr(not(target_os = "macos"), ignore = "needs a Mac and its signed Calculator")]
fn a_requirement_the_bundle_does_not_satisfy_skips_the_candidate() {
    let wrong_name = "anchor apple and identifier \"com.apple.not-the-calculator\"";
    for requirement in [wrong_name, third_party()] {
        assert!(row(&[requirement]).find(&list(&[CALCULATOR]), "/nowhere").is_none(), "{requirement}");
    }
    // An earlier candidate that fails does not stop a later one that passes.
    assert!(row(&[APPLE_CALCULATOR]).find(&list(&["/bin/sh", CALCULATOR]), "/nowhere").is_some());
}

#[test]
#[cfg_attr(not(target_os = "macos"), ignore = "needs a Mac and its signed Calculator")]
fn an_unsigned_copy_and_an_ad_hoc_signed_copy_are_refused() {
    let folder = tempfile::tempdir().unwrap();
    let real = fs::canonicalize(folder.path()).unwrap();
    let unsigned = bundle_with_true(&real, false);
    let browser = row(&["anchor apple generic and certificate leaf[subject.OU] = \"EQHXZ8M8AV\" and identifier \"com.google.Chrome\"",
        "anchor apple generic"]);
    assert!(browser.find(&list(&[unsigned.to_str().unwrap()]), "/nowhere").is_none(), "unsigned");
    let signed_here = bundle_with_true(&real, true);
    assert!(browser.find(&list(&[signed_here.to_str().unwrap()]), "/nowhere").is_none(), "ad hoc");
}

#[test]
fn a_program_is_accepted_only_inside_an_app_bundle() {
    // Apple's own tools are signed, but a plain folder is never the program folder.
    assert!(row(&["anchor apple"]).find(&list(&["/usr/bin/true"]), "/nowhere").is_none());
}

#[test]
fn a_list_that_is_not_a_list_of_places_names_nothing() {
    let browser = row(&[APPLE_CALCULATOR]);
    for text in ["{}", "{\"places\": [1]}", "{\"places\": \"x\"}", "[]", "not json"] {
        assert!(browser.find(text.as_bytes(), "/nowhere").is_none(), "{text}");
    }
    let many: Vec<String> = (0..=MOST_PLACES).map(|number| format!("/nowhere/{number}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert!(row(&[APPLE_CALCULATOR]).find(&list(&[&many[..], &[CALCULATOR]].concat()), "/nowhere").is_none(), "too long a list");
    // A relative place or one that climbs out of its folder is not a place.
    for place in ["System/Applications/Calculator.app/Contents/MacOS/Calculator", "/System/../System/Applications/Calculator.app/Contents/MacOS/Calculator"] {
        assert!(browser.find(&list(&[place]), "/nowhere").is_none(), "{place}");
    }
}

#[test]
fn the_home_mark_and_a_wildcard_take_the_highest_name_first() {
    let folder = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(folder.path()).unwrap();
    for name in ["chromium-999", "chromium-1248", "chromium-1243", "other-5"] {
        fs::create_dir_all(home.join("cache").join(name)).unwrap();
    }
    let places = expand(&format!("{HOME_MARK}/cache/chromium-*/x"), home.to_str().unwrap());
    let names: Vec<&str> = places.iter().map(|place| place.parent().unwrap().file_name().unwrap().to_str().unwrap()).collect();
    assert_eq!(names, ["chromium-1248", "chromium-1243", "chromium-999"]);
    assert!(wildcard("Google Chrome*.app", "Google Chrome for Testing.app"));
    assert!(wildcard("a*b*c", "aXbYc") && !wildcard("a*b*c", "aXcYb") && !wildcard("abc", "abcd"));
}

fn capabilities_json() -> Value {
    serde_json::from_slice(super::super::DATA).unwrap()
}

#[test]
fn the_data_refuses_a_program_row_it_cannot_honour() {
    let refused = |change: &dyn Fn(&mut Value)| {
        let mut data = capabilities_json();
        change(&mut data);
        super::super::Sbpl::from_data(data.to_string().as_bytes()).is_none()
    };
    assert!(super::super::Sbpl::from_data(capabilities_json().to_string().as_bytes()).is_some());
    // A found program with no requirement, a named program with one, a found program that also asks for a path.
    let signer = |requirement: &str| json!([{"identifier": "com.test.one", "requirement": requirement}]);
    assert!(refused(&|data| data["programs"][1]["signed"] = json!([])));
    assert!(refused(&|data| data["programs"][0]["signed"] = signer("anchor apple")));
    assert!(refused(&|data| data["programs"][1]["parameters"] = json!({"program": "program"})));
    // A hole the row cannot fill, a duplicate id, a row nobody can pick, a capability that picks no row.
    assert!(refused(&|data| data["programs"][0]["sandbox"] = json!(["(allow file-read* (subpath \"{program_folder}\"))"])));
    assert!(refused(&|data| data["programs"][1]["sandbox"] = json!(["(allow file-read* (subpath \"{elsewhere}\"))"])));
    assert!(refused(&|data| data["programs"][1]["id"] = json!("ai-command")));
    assert!(refused(&|data| data["capabilities"].as_array_mut().unwrap().iter_mut().for_each(|capability| {
        capability["program_by"] = Value::Null;
    })));
    assert!(refused(&|data| data["programs"][1]["finds"]["package"] = json!("../headless-browser")));
    assert!(refused(&|data| data["programs"][1]["signed"] = signer("anchor apple\n")));
    assert!(refused(&|data| data["programs"][1]["signed"] = json!([{"identifier": "com.test.\"one", "requirement": "anchor apple"}])));
    assert!(refused(&|data| data["programs"][1]["signed"] = json!([{"identifier": "", "requirement": "anchor apple"}])));
}

#[test]
fn a_row_that_adds_to_another_is_that_row_with_its_own_rules_after_and_names_nothing_else() {
    let at = |data: &Value, id: &str| data["programs"].as_array().unwrap().iter().position(|row| row["id"] == id).unwrap();
    let refused = |change: &dyn Fn(&mut Value, usize)| {
        let mut data = capabilities_json();
        let codex = at(&data, "ai-developer-codex");
        change(&mut data, codex);
        super::super::Sbpl::from_data(data.to_string().as_bytes()).is_none()
    };
    // A row it cannot add to: one the DATA does not hold, itself, or a row that adds to another.
    assert!(refused(&|data, codex| data["programs"][codex]["adds_to"] = json!("teleporter")));
    assert!(refused(&|data, codex| data["programs"][codex]["adds_to"] = json!("ai-developer-codex")));
    assert!(refused(&|data, codex| {
        let mut chained = data["programs"][codex].clone();
        chained["id"] = json!("ai-developer-codex-again");
        chained["adds_to"] = json!("ai-developer-codex");
        data["programs"].as_array_mut().unwrap().push(chained);
    }));
    // A row that adds to another names no parameters, way of finding or signers of its own.
    assert!(refused(&|data, codex| data["programs"][codex]["parameters"] = json!({"work": "folder"})));
    assert!(refused(&|data, codex| data["programs"][codex]["finds"] = json!({"package": "headless-browser", "file": "browser-places.json"})));
    assert!(refused(&|data, codex| data["programs"][codex]["signed"] = json!([{"identifier": "com.test.one", "requirement": "anchor apple"}])));
    // Its own rules are held to the row it adds to: a hole that row cannot fill is refused.
    assert!(refused(&|data, codex| data["programs"][codex]["sandbox"] = json!(["(allow file-read* (subpath \"{elsewhere}\"))"])));
    let data = capabilities_json();
    let rows = super::resolve(serde_json::from_value(data["programs"].clone()).unwrap()).unwrap();
    let (base, codex) = (&rows[at(&data, "ai-developer")], &rows[at(&data, "ai-developer-codex")]);
    assert_eq!(codex.parameters, base.parameters);
    assert_eq!(codex.sandbox[..base.sandbox.len()], base.sandbox[..]);
    assert_eq!(codex.sandbox.len(), base.sandbox.len() + 4);
    // `{program_dir}` is a hole only a row that does not find its program may name, and no parameter may take its name.
    assert!(refused(&|data, _| data["programs"][1]["sandbox"] = json!(["(allow process-exec (literal \"{program_dir}/helper\"))"])));
    assert!(refused(&|data, _| data["programs"][0]["parameters"]["program_dir"] = json!("folder")));
}
