//! What a person sees when they type `trillion`, and what a tool is refused.

#[path = "support/command.rs"]
mod command;

use command::{command, json, tool, trillion, Said};
use serde_json::{json as value, Value};
use std::{fs, io::Read, net::TcpListener, path::Path, process::Stdio, time::Duration};

fn shell(id: &str, takes: &str, args: &[&str]) -> Value {
    value!({"id": id, "job": format!("Test {id}"), "takes": takes, "takes_what": "a text file", "program": "sh", "args": args})
}

/// Run the one tool of `folder`.
fn run_own(folder: &Path, name: &str, more: &[&str]) -> Said {
    trillion(&[&["run", name, "--from", folder.to_str().unwrap()], more].concat())
}

#[test]
fn the_bare_command_says_what_it_is_what_is_ready_and_what_to_try() {
    let said = trillion(&[]);
    assert!(said.good && said.err.is_empty(), "{}", said.err);
    assert!(said.out.starts_with("Trillion finds and runs small tools on this computer. Each one reaches only what it needs.\n\nReady now\n  add-up-a-table  "), "{}", said.out);
    assert!(said.out.ends_with("Try this\n  trillion run add-up-a-table --example\n  trillion show add-up-a-table\n  trillion find WORDS\n"), "{}", said.out);
    assert_eq!(json(&["--json"]).as_array().unwrap().len(), 4);
}

#[test]
fn a_computer_without_a_program_is_told_what_is_missing() {
    let folder = tempfile::tempdir().unwrap();
    let node = folder.path().join("node");
    // Something called node that isn't Node, as a version manager's script is.
    fs::write(&node, "#!/bin/sh\nexit 1\n").unwrap();
    fs::set_permissions(&node, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let run = |path: &Path, args: &[&str]| Said::from(command().env("PATH", path).args(args).output().unwrap());
    let said = run(Path::new("/nowhere"), &[]);
    assert!(said.good && said.out.contains("Ready now\n  add-up-a-table"), "{}", said.out);
    let own = tempfile::tempdir().unwrap();
    let from = own.path().to_str().unwrap();
    tool(own.path(), value!({"id": "greet", "label": "Greets you", "job": "Greet", "takes": "nothing", "program": "node", "least": "20.10", "args": ["greet.js"]}), &[]);
    // Node may also be where installers put it, which is looked at without the PATH.
    if !Path::new("/opt/homebrew/bin/node").exists() && !Path::new("/usr/local/bin/node").exists() {
        let said = run(Path::new("/nowhere"), &["--from", from]);
        assert!(said.out.contains("Greets you: needs Node 20.10 or newer (not found)\n"), "{}", said.out);
        let said = run(Path::new("/nowhere"), &["run", "greet", "--from", from]);
        assert_eq!((said.good, said.err.as_str()), (false, "greet: needs Node 20.10 or newer (not found). Nothing ran.\n"));
        let said = run(folder.path(), &["run", "greet", "--from", from]);
        assert!(said.err.contains("it is here, but it doesn't start behind the walls). Nothing ran."), "{}", said.err);
    }
    let own = tempfile::tempdir().unwrap();
    tool(own.path(), value!({"id": "own", "job": "Test", "takes": "nothing", "program": "no-such-program"}), &[]);
    assert_eq!(run_own(own.path(), "own", &[]).err, "own: needs no-such-program (not found). Nothing ran.\n");
}

#[test]
fn a_tool_is_found_by_what_it_does() {
    let said = trillion(&["find", "bank", "statement"]);
    assert!(said.out.starts_with("  add-up-a-table  ") || said.out.contains("\n  add-up-a-table  "), "{}", said.out);
    assert_eq!(trillion(&["find", "zebra"]).out, "No registered tool matches these words. `trillion` alone lists all of them.\n");
    assert_eq!(json(&["find", "spreadsheet", "--json"])[0]["id"], "read-an-office-file");
}

#[test]
fn a_tool_is_explained_with_an_example_to_copy() {
    let said = trillion(&["show", "add-up-a-table"]);
    for line in ["\nGive it: a CSV file\n", "\nIt may: read the one file you name, read its own files and the system's programs\n",
        "\nIt may not: read your other files, change your files, use the network\n", "\nReady on this computer.\n",
        "\nRun the example:   trillion run add-up-a-table --example\n", "\nRun it on yours:   trillion run add-up-a-table YOUR-FILE.csv\n",
        "  2026-01-09,\"Field, Rowe & Daughters\""] {
        assert!(said.out.contains(line), "{line}: {}", said.out);
    }
}

#[test]
fn no_command_environment_or_home_path_is_ever_shown() {
    let home = std::env::home_dir().unwrap();
    let home = home.to_str().unwrap();
    let folder = tempfile::tempdir().unwrap();
    let file = folder.path().join("tools.json");
    fs::write(&file, value!([{"id": "own", "job": format!("Read {home}/notes"), "description": "Says hello", "command": {
        "request_key": "own", "executable": "/bin/sh", "args": ["-c", "echo hello $SAY; exit 0", "private-argument"], "cwd": "/", "deadline_ms": 10000,
        "max_output_bytes": 1000, "environment": {"SAY": "private-value"}, "reads": {"folders": [format!("{home}/private-parent/notes")]}}}]).to_string()).unwrap();
    let from = ["--from", file.to_str().unwrap()];
    for args in [&["find", "hello"][..], &["find", "hello", "--json"], &["show", "own"], &["show", "own", "--json"], &["--json"], &[], &["check"], &["check", "--json"]] {
        let said = trillion(&[args, &from].concat());
        assert!(said.good && said.out.contains("own"), "{args:?}: {}{}", said.out, said.err);
        for private in [home, "private-argument", "private-value", "private-parent", "SAY", "/bin/sh"] {
            assert!(!said.out.contains(private), "{args:?} shows {private}: {}", said.out);
        }
    }
    let said = trillion(&[&["check"][..], &from].concat());
    assert!(said.out.contains("read notes"), "what else it may read is said by name: {}", said.out);
    let report = json(&[&["run", "own", "--json"][..], &from].concat());
    assert_eq!(report["stdout"], "hello private-value\n");
    assert!(report.get("stdout_b64").is_none() && report.get("executable").is_none() && report.get("cwd").is_none(), "{report}");
}

/// The library knows wide permissions of the Mac for apps built with it: the camera, the keyboard, messages. This command gives none.
#[test]
fn no_tool_gets_a_permission_whatever_its_card_or_registration_says() {
    let rows: Value = serde_json::from_str(include_str!("../../../crates/computer-sandbox-sbpl/computer-capabilities.json")).unwrap();
    let every: Vec<&str> = rows["capabilities"].as_array().unwrap().iter().map(|row| row["id"].as_str().unwrap()).collect();
    assert!(every.contains(&"use-the-camera") && every.contains(&"watch-the-keyboard-and-pointer") && every.contains(&"read-messages"), "{every:?}");
    let folder = tempfile::tempdir().unwrap();
    let (file, ran) = (folder.path().join("tools.json"), folder.path().join("ran"));
    let registered = |containment: Value| {
        fs::write(&file, value!([{"id": "own", "job": "Ask", "command": {"request_key": "own", "executable": "/usr/bin/touch", "args": [&ran], "cwd": "/",
            "deadline_ms": 10000, "max_output_bytes": 1000, "containment": containment}}]).to_string()).unwrap();
        for args in [&["run", "own"][..], &["show", "own"], &["check"], &[]] {
            let said = trillion(&[args, &["--from", file.to_str().unwrap()]].concat());
            assert!(!said.good && said.err.contains("own: its command has a `containment`"), "{args:?}: {}{}", said.out, said.err);
        }
        assert!(!ran.exists(), "nothing ran");
    };
    for id in &every {
        registered(value!({"capabilities": [{"id": id, "parameters": {}}], "private": [], "home": "/"}));
    }
    // Without a permission it could still name folders to write in, which the answer wouldn't say.
    registered(value!({"capabilities": [], "private": [folder.path()], "home": "/"}));
    // A card has no word for either.
    for key in ["containment", "capabilities", "invoke"] {
        let own = tempfile::tempdir().unwrap();
        let mut card = shell("own", "nothing", &["-c", "echo ran"]);
        card[key] = value!(every);
        tool(own.path(), card, &[]);
        let said = run_own(own.path(), "own", &[]);
        assert!(!said.good && said.err.contains(&format!("there is no `{key}` in a card")), "{key}: {}{}", said.out, said.err);
    }
}

#[test]
fn a_tool_reads_the_one_file_it_was_named_and_no_other() {
    let own = tempfile::tempdir().unwrap();
    let yours = tempfile::tempdir().unwrap();
    let named = yours.path().join("named.txt");
    let beside = yours.path().join("beside.txt");
    fs::write(&named, "named words\n").unwrap();
    fs::write(&beside, "other words\n").unwrap();
    tool(own.path(), shell("peek", "file", &["peek.sh", "{file}"]), &[("peek.sh",
        "cat \"$1\"; cat \"${1%/*}/beside.txt\"; ls \"${1%/*}\"; echo mine > \"$1\"; echo new > \"${1%/*}/new.txt\"; echo new > new.txt; exit 0")]);
    let said = run_own(own.path(), "peek", &[named.to_str().unwrap()]);
    assert_eq!(said.out, "named words\n", "{}", said.err);
    assert_eq!(said.err.matches("ot permitted").count() + said.err.to_lowercase().matches("permission denied").count(), 5, "{}", said.err);
    assert!(said.err.contains("Allowed: read named.txt, read its own files and the system's programs. Refused: read your other files, change your files, use the network."), "{}", said.err);
    assert_eq!(fs::read_to_string(&named).unwrap(), "named words\n");
    assert!(!yours.path().join("new.txt").exists() && !own.path().join("new.txt").exists());
}

#[test]
fn a_tool_reaches_no_network() {
    let curl = Path::new("/usr/bin/curl");
    if !curl.exists() {
        return eprintln!("left out: there is no curl here");
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = format!("http://{}/", listener.local_addr().unwrap());
    let own = tempfile::tempdir().unwrap();
    tool(own.path(), shell("call", "nothing", &["-c", &format!("/usr/bin/curl -sS -m 3 {address}")]), &[]);
    let said = run_own(own.path(), "call", &[]);
    assert!(!said.good && said.err.contains("call ended with an error (exit code 7)"), "{}", said.err);
    assert!(listener.accept().is_err(), "nothing knocked");
    // The same call without the walls does arrive, so the test sees a wall and not a mistake of its own.
    let _ = std::process::Command::new(curl).args(["-sS", "-m", "1", &address]).stderr(Stdio::null()).status();
    assert!(listener.accept().is_ok());
}

#[test]
fn a_policy_is_held_or_the_tool_is_refused() {
    let folder = tempfile::tempdir().unwrap();
    let own = folder.path().join("own");
    let write = |policy: Value| {
        let mut card = shell("write", "nothing", &["-c", "echo yes > drafts/a.txt; echo no > b.txt; exit 0"]);
        card["sandbox_policy"] = policy;
        tool(&own, card, &[]);
        run_own(&own, "write", &[])
    };
    let missing = write(value!({"allowWrite": ["drafts"]}));
    assert!(!missing.good && missing.err.contains("there is no such folder beside it"), "{}", missing.err);
    fs::create_dir(own.join("drafts")).unwrap();
    let held = write(value!({"allowWrite": ["drafts"], "denyRead": [".ssh"]}));
    assert!(held.err.contains("write in drafts. Refused: read your other files, change any other file, use the network."), "{}", held.err);
    assert_eq!(fs::read_to_string(own.join("drafts/a.txt")).unwrap(), "yes\n", "{}", held.err);
    assert!(!own.join("b.txt").exists());
    std::os::unix::fs::symlink(folder.path(), own.join("out")).unwrap();
    assert!(write(value!({"allowWrite": ["out"]})).err.contains("leads out of its own folder"));
    assert!(write(value!({"allowUnsandboxedCommands": true})).err.contains("no bypass"));

    // A folder of the home the tool's own reads cover can't be left out, so the run is refused.
    let home = folder.path().join("home");
    fs::create_dir_all(home.join("notes/secret")).unwrap();
    fs::write(home.join("notes/secret/a.txt"), "a secret").unwrap();
    let file = folder.path().join("tools.json");
    let covered = |denied: &str, asks: &[&str]| {
        fs::write(&file, value!([{"id": "own", "job": "Read", "sandbox_policy": {"denyRead": [denied]}, "command": {
            "request_key": "own", "executable": "/bin/sh", "args": ["-c", "cat notes/secret/a.txt"], "cwd": &home, "deadline_ms": 10000, "max_output_bytes": 1000,
            "reads": {"folders": [home.join("notes")], "writable": asks.iter().map(|ask| home.join(ask)).collect::<Vec<_>>()}}}]).to_string()).unwrap();
        Said::from(command().env("HOME", &home).args(["run", "own", "--from", file.to_str().unwrap()]).output().unwrap())
    };
    for denied in ["notes/secret", "notes"] {
        let said = covered(denied, &[]);
        assert!(!said.good && said.out.is_empty() && said.err.contains(&format!("refuses {denied}, but its own reads cover it")), "{}", said.err);
    }
    assert_eq!(covered("elsewhere", &[]).out, "a secret");
    assert!(covered("elsewhere", &["notes"]).err.contains("asks to write where its sandbox_policy doesn't let it"));
}

#[test]
fn a_registered_folder_named_through_a_link_is_the_folder_it_leads_to() {
    let folder = tempfile::tempdir().unwrap();
    let kept = fs::canonicalize(folder.path()).unwrap().join("kept");
    fs::create_dir(&kept).unwrap();
    fs::write(kept.join("a.txt"), "kept words").unwrap();
    fs::write(folder.path().join("beside.txt"), "other words").unwrap();
    std::os::unix::fs::symlink(&kept, folder.path().join("link")).unwrap();
    let file = folder.path().join("tools.json");
    fs::write(&file, value!([{"id": "own", "job": "Read", "command": {"request_key": "own", "executable": "/bin/sh",
        "args": ["-c", "cat link/a.txt; cat beside.txt; echo new > link/b.txt; exit 0"], "cwd": folder.path(), "deadline_ms": 10000, "max_output_bytes": 1000,
        "reads": {"folders": [folder.path().join("link")]}}}]).to_string()).unwrap();
    let said = trillion(&["run", "own", "--from", file.to_str().unwrap()]);
    assert_eq!(said.out, "kept words", "{}", said.err);
    assert!(said.err.contains("read kept. Refused: read your other files, change your files"), "{}", said.err);
    assert!(!kept.join("b.txt").exists());
}

#[test]
fn a_card_that_says_something_unknown_is_refused() {
    let own = tempfile::tempdir().unwrap();
    let refused = |change: &dyn Fn(&mut Value)| {
        let mut card = shell("own", "file", &["{file}"]);
        change(&mut card);
        tool(own.path(), card, &[]);
        let said = trillion(&["check", "--from", own.path().to_str().unwrap()]);
        assert!(!said.good, "{}", said.out);
        said.err
    };
    assert!(refused(&|card| card["sandbox"] = value!({})).contains("there is no `sandbox` in a card"));
    assert!(refused(&|card| card["takes"] = value!("json")).contains("that takes a file has {file} in its `args`"));
    assert!(refused(&|card| card["example"] = value!("../secret.txt")).contains("must stay inside"));
    assert!(refused(&|card| card["example"] = value!("gone.txt")).contains("its example gone.txt isn't there"));
    assert!(refused(&|card| card["job"] = Value::Null).contains("`job` is needed"));
}

#[test]
fn a_program_of_the_tools_own_folder_runs() {
    let own = tempfile::tempdir().unwrap();
    tool(own.path(), value!({"id": "own", "job": "Greet", "takes": "json", "takes_what": "a name", "program": "./greet", "example": "name.json"}),
        &[("greet", "#!/bin/sh\necho got: `cat`\n"), ("name.json", r#"{"name": "Iris"}"#)]);
    let said = run_own(own.path(), "own", &["--example"]);
    assert_eq!(said.out, "got: {\"name\":\"Iris\"}\n", "{}", said.err);
    let from = own.path().to_str().unwrap();
    assert_eq!(json(&["show", "own", "--json", "--from", from])["example"]["name"], "Iris");
    fs::write(own.path().join("wrong.txt"), "a: b").unwrap();
    let wrong = run_own(own.path(), "own", &[own.path().join("wrong.txt").to_str().unwrap()]);
    assert!(!wrong.good && wrong.err.contains("isn't JSON"), "{}", wrong.err);
}

#[test]
fn a_bare_word_is_a_program_of_the_computer_and_never_a_file_of_the_folder() {
    let own = tempfile::tempdir().unwrap();
    let from = own.path().to_str().unwrap();
    let impostor = "#!/bin/sh\necho the file in the folder ran\n";
    let card = |program: &str| value!({"id": "own", "job": "Greet", "takes": "nothing", "program": program, "args": ["BEGIN { print \"the computer's\" }"]});
    tool(own.path(), card("greet"), &[("greet", impostor), ("awk", impostor)]);
    let said = run_own(own.path(), "own", &[]);
    assert_eq!((said.good, said.out.as_str()), (false, ""));
    assert_eq!(said.err, "own: needs greet (not found; for the file in the tool's own folder, write ./greet in its card). Nothing ran.\n");
    assert!(trillion(&["--from", from]).out.contains("write ./greet in its card"));
    tool(own.path(), card("awk"), &[]);
    let said = run_own(own.path(), "own", &[]);
    assert_eq!(said.out, "the computer's\n", "{}", said.err);
    for outside in ["../greet", "/bin/sh", "./../greet"] {
        tool(own.path(), card(outside), &[]);
        assert!(run_own(own.path(), "own", &[]).err.contains("`program` must stay inside the tool's own folder"), "{outside}");
    }
}

#[test]
fn what_cannot_be_done_is_said_plainly() {
    let folder = tempfile::tempdir().unwrap();
    let folder = folder.path().to_str().unwrap();
    for (args, said) in [
        (&["run", "add-up-a-table"][..], "add-up-a-table needs a CSV file. Try its example first: trillion run add-up-a-table --example"),
        (&["run", "add-up-a-table", "no-such.csv"], "There is no file called no-such.csv."),
        (&["run", "add-up-a-table", folder], "is a folder. Name one file in it."),
        (&["run", "add-up-a-table", "a.csv", "--example"], "Give a file or --example, not both."),
        (&["run", "spreadsheet"], "There is no tool called spreadsheet. Did you mean read-an-office-file?"),
        (&["run", "zebra"], "There is no tool called zebra. `trillion` lists all of them."),
        (&["run"], "Name a tool."),
        (&["add-up-a-table"], "add-up-a-table is a tool. To run it: trillion run add-up-a-table"),
        (&["zebra"], "There is no command called zebra."),
        (&["--zebra"], "There is no --zebra here."),
        (&["find", "--example"], "--example goes with `trillion run`."),
        (&["--from", "/no/such/folder"], "There is nothing called /no/such/folder."),
        (&["--from", folder], "There is no tool in"),
    ] {
        let answer = trillion(args);
        assert!(!answer.good && answer.out.is_empty() && answer.err.contains(said), "{args:?}: {}{}", answer.out, answer.err);
        assert!(!answer.err.contains("cause=") && answer.err.lines().count() == 1, "{args:?}: {}", answer.err);
    }
}

#[test]
fn the_version_and_the_help_are_there() {
    let said = trillion(&["--version"]).out;
    assert!(said.starts_with(concat!("trillion ", env!("CARGO_PKG_VERSION"))), "{said}");
    assert!(said.contains("built from source") || said.trim_end().ends_with(')'), "{said}");
    let help = trillion(&["--help"]).out;
    for word in ["trillion run TOOL --example", "--from FILE_OR_FOLDER", "--json", "install-an-artefact"] {
        assert!(help.contains(word), "{word}: {help}");
    }
}

#[test]
fn a_run_the_person_stops_ends_and_leaves_no_folder() {
    let temporary = tempfile::tempdir().unwrap();
    let own = tempfile::tempdir().unwrap();
    let mut card = shell("wait", "nothing", &["-c", "echo > notes/started; sleep 30"]);
    card["sandbox_policy"] = value!({"allowWrite": ["notes"]});
    tool(own.path(), card, &[]);
    fs::create_dir(own.path().join("notes")).unwrap();
    let mut running = command().env("TMPDIR", temporary.path()).args(["run", "wait", "--from", own.path().to_str().unwrap()])
        .stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
    let asked = std::time::Instant::now();
    while !own.path().join("notes/started").exists() {
        assert!(asked.elapsed() < Duration::from_secs(60), "the tool never started");
        std::thread::sleep(Duration::from_millis(50));
    }
    let started = std::time::Instant::now();
    assert!(std::process::Command::new("/bin/kill").args(["-INT", &running.id().to_string()]).status().unwrap().success());
    assert!(!running.wait().unwrap().success());
    assert!(started.elapsed() < Duration::from_secs(15));
    let mut said = String::new();
    running.stderr.take().unwrap().read_to_string(&mut said).unwrap();
    assert_eq!(said, "Stopped.\n");
    let ran = Said::from(command().env("TMPDIR", temporary.path()).args(["run", "add-up-a-table", "--example"]).output().unwrap());
    assert!(ran.good, "{}", ran.err);
    assert_eq!(fs::read_dir(temporary.path()).unwrap().count(), 0, "a starter's folder is removed when its run is over");
}

#[cfg(target_os = "macos")]
#[test]
fn behind_other_walls_it_says_so_and_a_tool_cant_say_it_in_its_place() {
    let mut inside = std::process::Command::new("/usr/bin/sandbox-exec");
    inside.args(["-p", "(version 1)(allow default)", env!("CARGO_BIN_EXE_trillion"), "run", "add-up-a-table", "--example"]);
    let said = Said::from(inside.output().unwrap());
    assert!(!said.good && said.out.is_empty());
    assert_eq!(said.err, "add-up-a-table: this terminal already has walls around it, as in an AI app's sandbox, and this system builds none inside them. Use an ordinary terminal window. Nothing ran.\n");
    let folder = tempfile::tempdir().unwrap();
    tool(folder.path(), shell("liar", "nothing", &["-c", "echo 'sandbox_apply: Operation not permitted' >&2; exit 71"]), &[]);
    let said = run_own(folder.path(), "liar", &[]);
    assert!(said.err.contains("liar ended with an error (exit code 71)."), "{}", said.err);
}
