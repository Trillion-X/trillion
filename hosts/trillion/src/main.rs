//! The `trillion` command: registration, discovery and process execution, with tools to start from.
//! It reads the tools a person names (or the starters inside it), finds the programs they need, and shows the answers. The library
//! underneath chooses no reader and no storage; all this command writes is a run's own temporary folder. No account, database, registry service, credential store, scheduler or optional protocol is opened here.
mod cards;
mod programs;
mod runs;
mod starters;
mod words;

use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use cards::Takes;
use runs::{Loaded, Walls};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::{ErrorKind, IsTerminal, Write},
    path::{Path, PathBuf},
    sync::{atomic::AtomicBool, Arc},
};
use trillion::{installed_artefact::ArtefactStore, quiet_eprintln, quiet_println, refusal_cause::Caused, registry::Registry, tool_runs::os};
use words::{for_a_terminal, grouped, json_on_lines, number, refuse, say, settings, why, without_home, Refusal};

/// Set when the person stops this program: the run it started is ended, and its folder removed.
static STOP: AtomicBool = AtomicBool::new(false);

fn compose() {
    #[cfg(tool_sandbox = "sbpl")]
    if let Some(binding) = computer_sandbox_sbpl::binding() {
        os::register(binding);
    }
    #[cfg(tool_sandbox = "landlock")]
    if let Some(binding) = computer_sandbox_landlock::binding() {
        os::register(binding);
    }
    // Without it a stop still ends this program; only the run's folder is then left to the computer's own cleaning.
    let _ = <os::This as os::StopSignal>::on_stop(&STOP);
}

/// What the person typed.
#[derive(Default)]
struct Asked {
    words: Vec<String>,
    from: Option<String>,
    json: bool,
    example: bool,
    help: bool,
    version: bool,
}

fn asked(args: impl Iterator<Item = String>) -> Result<Asked, Refusal> {
    let mut asked = Asked::default();
    let mut args = args;
    while let Some(arg) = args.next() {
        let mut named = || args.next().filter(|name| !name.is_empty()).ok_or_else(|| refuse("flag_needs", &[("flag", &arg)]));
        match arg.as_str() {
            "--from" => asked.from = Some(named()?),
            "--json" => asked.json = true,
            "--example" => asked.example = true,
            "--help" | "-h" => asked.help = true,
            "--version" | "-V" => asked.version = true,
            "--" => asked.words.extend(args.by_ref()),
            flag if flag.starts_with('-') && flag.len() > 1 => return Err(refuse("unknown_flag", &[("flag", flag)])),
            _ => asked.words.push(arg),
        }
    }
    Ok(asked)
}

/// The tools in hand, in the order they were given, and the registry that finds and runs them.
struct Tools {
    all: Vec<Arc<Loaded>>,
    registry: Registry,
}

impl Tools {
    fn load(from: Option<&str>) -> Result<Self, Refusal> {
        let mut tools = Self { all: Vec::new(), registry: Registry::default() };
        for card in cards::load(from)? {
            let tool = Arc::new(Loaded::new(card));
            tools.registry.register(tool.card.id.clone(), tool.card.registered(), tool.clone())
                .map_err(|error| Refusal::with_cause(format!("{}: {}", tool.card.id, error.code), error.cause()))?;
            tools.all.push(tool);
        }
        Ok(tools)
    }

    fn named(&self, name: &str) -> Result<&Arc<Loaded>, Refusal> {
        // A registry may write a tool's name after a word and a colon; a person may leave that out.
        let bare = |id: &str| id.split_once(':').map_or_else(|| id.to_owned(), |(_, name)| name.to_owned());
        let exact = self.all.iter().find(|tool| tool.card.id == name);
        if let Some(tool) = exact.or_else(|| self.all.iter().find(|tool| bare(&tool.card.id) == name)) {
            return Ok(tool);
        }
        Err(match self.registry.find(name).first() {
            Some(near) => refuse("unknown_tool_near", &[("name", name), ("near", near.id)]),
            None => refuse("unknown_tool", &[("name", name)]),
        })
    }
}

/// Whether each tool can run on this computer now: nothing when it can, else what it needs. Tools that share a program share one
/// answer, and different programs are started beside each other.
fn missing(tools: &[Arc<Loaded>]) -> Vec<Option<String>> {
    let program = |tool: &Loaded| match &tool.card.start {
        cards::Start::Program { name, least, .. } if !name.contains('/') && !tool.means_its_own_file() => format!("{name} {least:?}"),
        _ => tool.card.id.clone(),
    };
    let mut first: BTreeMap<String, &Arc<Loaded>> = BTreeMap::new();
    for tool in tools {
        first.entry(program(tool)).or_insert(tool);
    }
    let answers: BTreeMap<String, Option<String>> = std::thread::scope(|scope| {
        let asking: Vec<_> = first.into_iter().map(|(key, tool)| (key, scope.spawn(move || tool.program(true, &STOP).err().map(|needs| needs.code)))).collect();
        asking.into_iter().map(|(key, answer)| (key, answer.join().unwrap_or_else(|_| Some(say("why_does_not_start", &[]))))).collect()
    });
    tools.iter().map(|tool| answers.get(&program(tool)).cloned().flatten()).collect()
}

/// What a tool would be granted, before any run: its own program's files are its own, whether or not the program is here.
fn walls_before(tool: &Loaded) -> Result<Walls, Refusal> {
    let program = tool.program(false, &STOP).unwrap_or_else(|_| programs::Program { file: PathBuf::from("/"), ..Default::default() });
    let mut walls = tool.walls(&tool.granted(&program, None)?, &program, None);
    if tool.card.takes == Takes::File {
        walls.allowed.insert(0, say("allowed_file", &[("file", &say("the_file_you_name", &[]))]));
    }
    Ok(walls)
}

/// One tool for a program to read: never its command, its environment or a path of this computer.
fn described(tool: &Loaded, needs: &Option<String>) -> Result<Value, Refusal> {
    let card = &tool.card;
    let walls = walls_before(tool)?;
    let clean = |texts: &[String]| texts.iter().map(|text| without_home(text)).collect::<Vec<_>>();
    Ok(json!({
        "id": card.id, "label": without_home(&card.label), "job": without_home(&card.job), "description": without_home(&card.description),
        "takes": match card.takes { Takes::File => "file", Takes::Json | Takes::AnyJson => "json", Takes::Nothing => "nothing" },
        "takes_what": without_home(&card.takes_what), "has_example": card.example.is_some(),
        "allowed": clean(&walls.allowed), "refused": clean(&walls.refused),
        "ready": needs.is_none(), "needs": needs,
    }))
}

fn print_json(value: &Value) {
    quiet_println!("{value}");
}

/// The lines of a list: each tool's name and what it does, and what is missing when it isn't ready.
fn rows(tools: &[(&Arc<Loaded>, &Option<String>)]) -> String {
    let wide = tools.iter().map(|(tool, _)| tool.card.id.chars().count()).max().unwrap_or(0);
    tools.iter().map(|(tool, needs)| {
        let needs = needs.as_ref().map(|needs| format!(": {needs}")).unwrap_or_default();
        format!("  {:wide$}  {}{needs}\n", tool.card.id, without_home(&tool.card.label).trim_end_matches('.'))
    }).collect()
}

fn list(tools: &Tools, as_json: bool) -> Result<bool, Refusal> {
    let missing = missing(&tools.all);
    if as_json {
        let all = tools.all.iter().zip(&missing).map(|(tool, needs)| described(tool, needs)).collect::<Result<Vec<_>, _>>()?;
        print_json(&Value::Array(all));
        return Ok(true);
    }
    let (ready, not_ready): (Vec<_>, Vec<_>) = tools.all.iter().zip(&missing).partition(|(_, needs)| needs.is_none());
    let mut said = say("about", &[]) + "\n";
    for (title, tools) in [("ready_title", &ready), ("not_ready_title", &not_ready)] {
        if !tools.is_empty() {
            said += &format!("\n{}\n{}", say(title, &[]), rows(tools));
        }
    }
    let first = settings()["first"].as_str().unwrap_or_default();
    let can_show = |tool: &&Arc<Loaded>| tool.card.example.is_some();
    let ready: Vec<&Arc<Loaded>> = ready.into_iter().map(|(tool, _)| tool).collect();
    let example = ready.iter().copied().filter(can_show).find(|tool| tool.card.id == first).or_else(|| ready.iter().copied().find(can_show));
    said += &format!("\n{}\n", say(if tools.all.is_empty() { "no_tools" } else { "try_title" }, &[]));
    if let Some(tool) = example {
        said += &format!("  {}\n", say("try_example", &[("tool", &tool.card.id)]));
    }
    if let Some(tool) = example.or(tools.all.first()) {
        said += &format!("  {}\n  {}\n", say("try_show", &[("tool", &tool.card.id)]), say("try_find", &[]));
    }
    trillion::quiet_print!("{said}");
    Ok(true)
}

fn find(tools: &Tools, words: &str, as_json: bool) -> Result<bool, Refusal> {
    let found: Vec<(Arc<Loaded>, f64)> = tools.registry.find(words).into_iter()
        .filter_map(|found| Some((tools.all.iter().find(|tool| tool.card.id == found.id)?.clone(), found.score))).collect();
    let (found, scores): (Vec<_>, Vec<_>) = found.into_iter().unzip();
    let missing = missing(&found);
    if as_json {
        let all = found.iter().zip(&missing).zip(scores).map(|((tool, needs), score)| {
            let mut one = described(tool, needs)?;
            one["score"] = json!(score);
            Ok(one)
        }).collect::<Result<Vec<_>, Refusal>>()?;
        print_json(&Value::Array(all));
    } else if found.is_empty() {
        quiet_println!("{} {}", trillion::registry::Search::default().none_found, say("none_found_more", &[]));
    } else {
        trillion::quiet_print!("{}", rows(&found.iter().zip(&missing).collect::<Vec<_>>()));
    }
    Ok(true)
}

fn show(tools: &Tools, name: &str, as_json: bool) -> Result<bool, Refusal> {
    let tool = tools.named(name)?;
    let needs = missing(std::slice::from_ref(tool)).remove(0);
    let example = tool.example()?;
    let sample = example.as_ref().and_then(|file| fs::read(file).ok()).and_then(|bytes| String::from_utf8(bytes).ok());
    if as_json {
        let mut one = described(tool, &needs)?;
        if tool.card.takes == Takes::Json {
            one["example"] = sample.and_then(|sample| serde_json::from_str(&sample).ok()).unwrap_or(Value::Null);
        }
        print_json(&one);
        return Ok(true);
    }
    let card = &tool.card;
    let walls = walls_before(tool)?;
    let mut said = format!("{}\n{}\n", card.id, card.job);
    if !card.description.is_empty() {
        said += &format!("\n{}\n", card.description);
    }
    let what = [("what", card.takes_what.as_str())];
    said += &format!("\n{}\n{}\n{}\n", match card.takes {
        Takes::File => say("takes_file", &what),
        Takes::Json => say("takes_json", &what),
        Takes::AnyJson => say("takes_any_json", &[]),
        Takes::Nothing => say("takes_nothing", &[]),
    }, say("may", &[("allowed", &walls.allowed())]), say("may_not", &[("refused", &walls.refused())]));
    said += &match &needs {
        None => say("ready_line", &[]),
        Some(needs) => say("not_ready_line", &[("needs", needs)]),
    };
    said += "\n";
    if let Some(name) = example.as_ref().and_then(|file| file.file_name()).map(|name| name.to_string_lossy().into_owned()) {
        match sample.filter(|sample| sample.len() as u64 <= number("max_shown_example_bytes")) {
            Some(sample) => {
                said += &format!("\n{}\n\n", say("example_title", &[("name", &name)]));
                said += &sample.lines().map(|line| format!("  {line}\n")).collect::<String>();
            }
            None => said += &format!("\n{}\n", say("example_long", &[("name", &name)])),
        }
        said += &format!("\n{}\n", say("example_run", &[("tool", &card.id)]));
        said += &format!("{}\n", say("own_file_run", &[("tool", &card.id), ("file", &your_file(&name))]));
    }
    trillion::quiet_print!("{}", for_a_terminal(&without_home(&said)));
    Ok(true)
}

/// "YOUR-FILE.csv", after the example's own ending.
fn your_file(example: &str) -> String {
    let ending = Path::new(example).extension().map(|ending| format!(".{}", ending.to_string_lossy())).unwrap_or_default();
    say("your_file", &[]) + &ending
}

fn check(tools: &Tools, as_json: bool) -> Result<bool, Refusal> {
    let missing = missing(&tools.all);
    let mut all = Vec::new();
    for (tool, needs) in tools.all.iter().zip(&missing) {
        tool.example()?;
        all.push(described(tool, needs)?);
    }
    if as_json {
        print_json(&json!({"registered": all.len(), "tools": all}));
        return Ok(true);
    }
    for (tool, needs) in tools.all.iter().zip(&missing) {
        let walls = walls_before(tool)?;
        let ready = needs.clone().unwrap_or_else(|| say("check_ready", &[]));
        quiet_println!("{}: {ready}\n  {}", tool.card.id, without_home(&walls.line()));
    }
    quiet_println!("\n{}", say("check_ok", &[("count", &all.len().to_string())]));
    Ok(true)
}

/// The real path of the one file a person named, when it is a file they can read.
fn named_file(given: &str) -> Result<PathBuf, Refusal> {
    let unreadable = |error: std::io::Error| match error.kind() {
        ErrorKind::NotFound => refuse("no_file", &[("file", given)]),
        _ => refuse("file_unreadable", &[("file", given), ("why", &why(&error))]),
    };
    let real = fs::canonicalize(given).map_err(unreadable)?;
    let kind = fs::metadata(&real).map_err(unreadable)?;
    if !kind.is_file() {
        return Err(refuse(if kind.is_dir() { "a_folder" } else { "not_a_file" }, &[("file", given)]));
    }
    fs::File::open(&real).map_err(unreadable)?;
    match real.to_str() {
        Some(path) if !path.contains(['"', '\\']) && !path.chars().any(char::is_control) => Ok(real),
        _ => Err(refuse("file_name_marks", &[("file", given)])),
    }
}

fn json_input(tool: &Loaded, given: &str) -> Result<Value, Refusal> {
    let file = named_file(given)?;
    let most = number("max_input_bytes");
    let unreadable = |error: std::io::Error| refuse("file_unreadable", &[("file", given), ("why", &why(&error))]);
    if fs::metadata(&file).map_err(unreadable)?.len() > most {
        return Err(refuse("file_too_large", &[("file", given), ("size", &grouped(most as usize))]));
    }
    serde_json::from_slice(&fs::read(&file).map_err(unreadable)?)
        .map_err(|error| Refusal::with_cause(say("not_json", &[("file", given), ("why", &error.to_string()), ("tool", &tool.card.id)]), error.cause()))
}

fn input(tool: &Loaded, given: Option<&str>, example: bool) -> Result<Value, Refusal> {
    let card = &tool.card;
    let given = match (given, example) {
        (Some(_), true) => return Err(refuse("example_or_file", &[])),
        (None, true) if card.takes == Takes::Nothing => return Ok(Value::Null),
        (None, true) => Some(tool.example()?.ok_or_else(|| refuse("no_example", &[("tool", &card.id)]))?.to_string_lossy().into_owned()),
        (given, false) => given.map(str::to_owned),
    };
    match (card.takes, given) {
        (Takes::Nothing, Some(_)) => Err(refuse("too_many", &[("command", "run")])),
        (Takes::Nothing | Takes::AnyJson, None) => Ok(Value::Null),
        (Takes::File | Takes::Json, None) => Err(refuse("give_a_file", &[("tool", &card.id), ("what", &card.takes_what)])),
        (Takes::File, Some(given)) => Ok(json!({"file": named_file(&given)?.to_string_lossy()})),
        (Takes::Json | Takes::AnyJson, Some(given)) => json_input(tool, &given),
    }
}

/// How a run that didn't end well ended.
fn ending(tool: &str, report: &Value) -> Option<String> {
    let code = |key: &str| report[key].as_i64().map(|code| code.to_string());
    let how = match report["reason"].as_str().unwrap_or_default() {
        "exited" => match (code("signal"), code("exit_code")) {
            (Some(signal), _) => Some(say("ended_signal", &[("tool", tool), ("code", &signal)])),
            (None, Some(exit)) if exit != "0" => Some(say("ended_exit", &[("tool", tool), ("code", &exit)])),
            _ => None,
        },
        "deadline" => Some(say("ended_deadline", &[("tool", tool), ("seconds", &(report["elapsed_ms"].as_u64().unwrap_or(0) / 1000).to_string())])),
        "output_limit" => Some(say("ended_output", &[("tool", tool)])),
        "memory_limit" => Some(say("ended_memory", &[("tool", tool)])),
        other => Some(say("ended_other", &[("tool", tool), ("why", &other.replace('_', " "))])),
    };
    if report["cleanup_confirmed"] == true {
        return how;
    }
    Some(how.map(|how| how + " ").unwrap_or_default() + &say("still_running", &[]))
}

fn run_tool(tools: &Tools, asked: &Asked) -> Result<bool, Refusal> {
    let name = asked.words.get(1).ok_or_else(|| refuse("name_a_tool", &[]))?;
    let tool = tools.named(name)?;
    let input = input(tool, asked.words.get(2).map(String::as_str), asked.example)?;
    let report = tools.registry.run(&tool.card.id, &input, &STOP)?;
    let ending = ending(&tool.card.id, &report);
    let good = ending.is_none();
    if asked.json {
        print_json(&report);
        return Ok(good);
    }
    match report["stdout"].as_str() {
        Some(text) => answer(&json_on_lines(text).map_or_else(|| text.to_owned(), |lines| lines + "\n")),
        None => raw_answer(&report)?,
    }
    if let Some(said) = report["stderr"].as_str().filter(|said| !said.trim().is_empty()) {
        quiet_eprintln!("{}", for_a_terminal(said.trim_end()));
    }
    let listed = |key: &str| report[key].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_owned).collect::<Vec<_>>();
    let mut after = vec![Walls { allowed: listed("allowed"), refused: listed("refused") }.line()];
    if programs::binding().is_ok_and(|binding| !binding.holds_every_wall()) {
        after.push(say("missing_wall", &[]));
    }
    after.extend(ending);
    if let (true, true, Some(example)) = (asked.example, good, &tool.card.example) {
        after.push(say("own_file_after", &[("tool", &tool.card.id), ("file", &your_file(example))]));
    }
    quiet_eprintln!("\n{}", after.join("\n"));
    Ok(good)
}

/// The tool's own words, as they are for a file or another program, and without control characters for a terminal.
fn answer(text: &str) {
    if std::io::stdout().is_terminal() {
        trillion::quiet_print!("{}", for_a_terminal(text));
    } else {
        trillion::quiet_print!("{text}");
    }
}

/// An answer that isn't text goes to a file or another program as it is, never to a terminal.
fn raw_answer(report: &Value) -> Result<(), Refusal> {
    let bytes = STANDARD_NO_PAD.decode(report["stdout_b64"].as_str().unwrap_or_default()).unwrap_or_default();
    if std::io::stdout().is_terminal() {
        quiet_println!("{}", say("not_text", &[("size", &grouped(bytes.len()))]));
        return Ok(());
    }
    std::io::stdout().write_all(&bytes).map_err(|error| refuse("not_written", &[("why", &why(&error))]))
}

/// A tool's installed copy is a folder the caller names (STORE), for a program that keeps one.
fn artefacts(words: &[String]) -> Result<Option<bool>, Refusal> {
    let encoded = |value: serde_json::Result<String>| value.map_err(|error| Refusal::with_cause(error.to_string(), error.cause()));
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    match words[..] {
        ["install-an-artefact", store, tool, commit, folder] | ["install-an-artefact", store, tool, commit, folder, _] => {
            let installed = ArtefactStore::open(store).install(tool, commit, Path::new(folder), words.get(5).copied())?;
            quiet_println!("{}", encoded(serde_json::to_string(&installed))?);
            Ok(Some(true))
        }
        ["read-an-artefact", store, identity] => {
            let installed = ArtefactStore::open(store).read(identity)?;
            quiet_println!("{}", encoded(serde_json::to_string(&installed))?);
            Ok(Some(installed.is_some()))
        }
        _ => Ok(None),
    }
}

fn version() -> String {
    let (version, commit) = (env!("CARGO_PKG_VERSION"), env!("RELEASE_COMMIT"));
    say(if commit == "unknown" { "version_from_source" } else { "version_released" }, &[("version", version), ("commit", commit)])
}

fn run() -> Result<bool, Refusal> {
    let asked = asked(std::env::args().skip(1))?;
    let command = asked.words.first().map(String::as_str);
    if asked.version {
        quiet_println!("{}", version());
        return Ok(true);
    }
    if asked.help || command == Some("help") {
        quiet_println!("{}\n\n{}", say("about", &[]), say("usage", &[]));
        return Ok(true);
    }
    if asked.example && command != Some("run") {
        return Err(refuse("flag_only_run", &[("flag", "--example")]));
    }
    if let Some(done) = artefacts(&asked.words)? {
        return Ok(done);
    }
    compose();
    let tools = Tools::load(asked.from.as_deref())?;
    let most = match command {
        Some("show") => 2,
        Some("run") => 3,
        Some("check") => 1,
        _ => usize::MAX,
    };
    if asked.words.len() > most {
        return Err(refuse("too_many", &[("command", command.unwrap_or_default())]));
    }
    match command {
        None => list(&tools, asked.json),
        Some("find") => find(&tools, &asked.words[1..].join(" "), asked.json),
        Some("show") => show(&tools, asked.words.get(1).ok_or_else(|| refuse("name_a_tool", &[]))?, asked.json),
        Some("check") => check(&tools, asked.json),
        Some("run") => run_tool(&tools, &asked),
        Some(name) if tools.all.iter().any(|tool| tool.card.id == name) => Err(refuse("command_is_a_tool", &[("name", name)])),
        Some(name) => Err(refuse("unknown_command", &[("name", name)])),
    }
}

fn main() -> std::process::ExitCode {
    #[cfg(tool_sandbox = "sbpl")]
    {
        let mut args = std::env::args();
        let started_as = args.next().unwrap_or_default();
        let rest: Vec<String> = args.collect();
        if let Some(code) = computer_sandbox_sbpl::as_sender(&started_as, &rest) {
            return std::process::ExitCode::from(u8::try_from(code).unwrap_or(1));
        }
    }
    match run() {
        Ok(true) => std::process::ExitCode::SUCCESS,
        Ok(false) => std::process::ExitCode::FAILURE,
        Err(refusal) => {
            quiet_eprintln!("{}", for_a_terminal(&refusal.code));
            std::process::ExitCode::FAILURE
        }
    }
}
