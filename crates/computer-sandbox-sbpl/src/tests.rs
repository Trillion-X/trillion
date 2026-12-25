//! The binding's own DATA and rendering: what it reports is exactly its DATA, a profile holds only the DATA's rules
//! filled from a containment, and nothing it cannot fill or name is ever started.
use super::*;
use computer_binding::{Granted, Runtime};
use serde_json::{json, Value};
use std::path::PathBuf;

fn data() -> Value {
    serde_json::from_slice(DATA).unwrap()
}

fn sbpl() -> &'static Sbpl {
    binding().expect("the shipped DATA holds")
}

fn granted(id: &str, parameters: &[(&str, &str)]) -> Granted {
    Granted { id: id.to_owned(), parameters: parameters.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect() }
}

fn containment(capabilities: Vec<Granted>) -> Containment {
    Containment { capabilities, private: vec![PathBuf::from("/private/run")], home: "/Users/example".into(), runtime: Runtime::default(), environment: Default::default() }
}

#[test]
fn the_report_is_exactly_the_datas_capabilities_and_programs_in_order() {
    let data = data();
    let ids = |rows: &Value| rows.as_array().unwrap().iter().map(|row| row["id"].as_str().unwrap().to_owned()).collect::<Vec<_>>();
    let report = sbpl().report();
    assert_eq!(report.capabilities.iter().map(|offered| offered.id.clone()).collect::<Vec<_>>(), ids(&data["capabilities"]));
    assert_eq!(report.programs.iter().map(|program| program.id.clone()).collect::<Vec<_>>(), ids(&data["programs"]));
    for (offered, row) in report.capabilities.iter().zip(data["capabilities"].as_array().unwrap()) {
        assert_eq!(offered.words, row["grants"].as_str().unwrap());
        let kinds: Vec<(String, &str)> = offered.parameters.iter().map(|(name, kind)| (name.clone(), kind.word())).collect();
        let listed: Vec<(String, &str)> = row["parameters"].as_object().unwrap().iter().map(|(name, kind)| (name.clone(), kind.as_str().unwrap())).collect();
        assert_eq!(kinds, listed, "{}", offered.id);
        assert_eq!(offered.permission.as_deref(), row["macos"]["service"].as_str());
        // The environment and key fence a row declares reach the engine as written (absent: none, and keys fenced).
        let environment: Vec<(String, String)> = row["environment"].as_object().into_iter().flatten()
            .map(|(name, text)| (name.clone(), text.as_str().unwrap().to_owned())).collect();
        assert_eq!(offered.environment.clone().into_iter().collect::<Vec<_>>(), environment, "{}", offered.id);
        assert_eq!(offered.keys_fenced, row["keys_fenced"].as_bool().unwrap_or(true), "{}", offered.id);
    }
    assert_eq!(sbpl().implementation(), "sbpl");
}

#[test]
fn the_data_refuses_a_rule_with_a_hole_it_cannot_fill() {
    let mut data = data();
    assert!(Sbpl::from_data(data.to_string().as_bytes()).is_some());
    data["capabilities"][0]["sandbox"] = json!(["(allow file-read* (subpath \"{elsewhere}\"))"]);
    assert!(Sbpl::from_data(data.to_string().as_bytes()).is_none());
    data["capabilities"][0]["sandbox"] = json!(["(allow file-read* (subpath \"{folder\"))"]);
    assert!(Sbpl::from_data(data.to_string().as_bytes()).is_none());
}

#[test]
fn a_usage_key_is_declared_only_by_the_app_whose_info_plist_holds_it() {
    let place = tempfile::tempdir().unwrap();
    let app = place.path().join("Probe.app");
    fs::create_dir_all(app.join("Contents")).unwrap();
    fs::write(app.join("Contents/Info.plist"), "<plist><dict><key>NSCameraUsageDescription</key><string>x</string></dict></plist>").unwrap();
    assert!(declares_usage(&app, "NSCameraUsageDescription"));
    assert!(!declares_usage(&app, "NSMicrophoneUsageDescription"));
    assert!(!declares_usage(&place.path().join("Missing.app"), "NSCameraUsageDescription"));
    assert!(!declares_usage(Path::new(""), "NSCameraUsageDescription"));
}

#[test]
fn a_capability_without_a_usage_key_is_admitted_and_an_unknown_one_never_is() {
    assert!(sbpl().admits("read-a-folder"));
    assert!(!sbpl().admits("use-a-teleporter"));
    // A capability whose DATA names a usage key is admitted only when the responsible app declares it.
    let expected = responsible_app().is_some_and(|app| declares_usage(&app, "NSCameraUsageDescription"));
    assert_eq!(sbpl().admits("use-the-camera"), expected);
}

#[test]
fn current_user_lookup_grants_only_the_directory_service() {
    let base = sbpl().rules(&containment(Vec::new())).unwrap().len();
    let rules = sbpl()
        .rules(&containment(vec![granted("resolve-current-user", &[])]))
        .unwrap();
    assert_eq!(
        &rules[base..],
        &[String::from(
            "(allow mach-lookup (global-name \"com.apple.system.opendirectoryd.libinfo\"))"
        )]
    );
    assert!(sbpl().admits("resolve-current-user"));
}

#[cfg(target_os = "macos")]
#[test]
fn ssh_resolves_its_default_configuration_without_filesystem_grants() {
    use std::process::Command;

    let profile = sbpl()
        .render(&Reach {
            ports: &[],
            containment: Some(&containment(vec![granted("resolve-current-user", &[])])),
            reads: &Reads::default(),
            executable: Path::new("/usr/bin/ssh"),
        })
        .unwrap();
    let output = Command::new(SANDBOX)
        .args(["-p", &profile, "/usr/bin/ssh", "-G", "localhost"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(target_os = "macos")]
#[test]
fn synthetic_ssh_connect_reaches_only_the_configured_loopback_proxy() {
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        process::{Command, Stdio},
        thread,
    };

    fn run_nc(profile: &str, proxy: &str) -> std::process::Output {
        Command::new(SANDBOX)
            .args(["-p", profile, "/usr/bin/nc", "-w", "3", "-X", "connect", "-x", proxy, "192.0.2.10", "443"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("sandbox-exec runs the system netcat")
    }

    let proxy = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = proxy.local_addr().unwrap().port();
    let rendered = sbpl()
        .render(&Reach {
            ports: &[port],
            containment: Some(&containment(vec![granted("resolve-current-user", &[])])),
            reads: &Reads::default(),
            executable: Path::new("/usr/bin/nc"),
        })
        .unwrap();
    let configured = format!("127.0.0.1:{port}");
    let server = thread::spawn(move || {
        let (mut stream, _) = proxy.accept().unwrap();
        let mut request = String::new();
        BufReader::new(stream.try_clone().unwrap())
            .read_line(&mut request)
            .unwrap();
        stream
            .write_all(b"HTTP/1.0 200 Connection Established\r\n\r\n")
            .unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        request
    });
    let output = run_nc(&rendered, &configured);
    let request = server.join().unwrap();
    assert_eq!(request, "CONNECT 192.0.2.10:443 HTTP/1.0\r\n");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let other_proxy = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let other_port = other_proxy.local_addr().unwrap().port();
    let denied_loopback = run_nc(&rendered, &format!("127.0.0.1:{other_port}"));
    assert!(!denied_loopback.status.success(), "an unconfigured loopback port was reached");
    other_proxy.set_nonblocking(true).unwrap();
    assert!(other_proxy.accept().is_err(), "an unconfigured loopback port accepted a connection");

    let denied_remote = run_nc(&rendered, &format!("192.0.2.1:{port}"));
    assert!(!denied_remote.status.success(), "a non-loopback proxy was reached");
}

#[test]
fn a_found_programs_rules_name_its_bundle_and_its_signers_identifier_and_nothing_else() {
    let found = granted("start-a-program", &[("program_kind", "headless-browser"), ("program", "/Apps/Some.app/Contents/MacOS/Some"),
        ("program_folder", "/Apps/Some.app"), ("program_identifier", "com.example.Some")]);
    let rules = sbpl().rules(&containment(vec![found])).unwrap().join("\n");
    assert!(rules.contains("(subpath \"/Apps/Some.app\")"), "the signed bundle's root is the program folder");
    assert!(rules.contains("/com\\.example\\.Some\\.[A-Za-z0-9]+/SingletonSocket$"), "{rules}");
    assert!(rules.contains("^com\\.example\\.Some\\.MachPortRendezvousServer\\.[0-9]+$"));
    assert!(!rules.contains("{program") && !rules.contains("/Users/example"), "every hole is filled and none reaches the home folder");
}

#[test]
fn a_profile_holds_the_base_once_per_private_folder_and_only_the_granted_capabilities_rules() {
    let folder = granted("read-a-folder", &[("folder", "/Users/example/Granted")]);
    let mut contained = containment(vec![folder]);
    contained.private.push(PathBuf::from("/private/secrets"));
    let profile = sbpl().render(&Reach { ports: &[4100], containment: Some(&contained), reads: &Reads::default(), executable: Path::new("/bin/ls") }).unwrap();
    assert!(profile.starts_with("(version 1)(deny default)(allow process-exec file-read* (literal \"/bin/ls\"))"), "{profile}");
    assert!(profile.contains("(allow file-read* file-write* (subpath \"/private/run\"))"));
    assert!(profile.contains("(allow file-read* file-write* (subpath \"/private/secrets\"))"));
    assert!(profile.contains("(allow file-read* (subpath \"/Users/example/Granted\"))"));
    assert!(profile.ends_with("(allow network-outbound (remote ip \"localhost:4100\"))"), "{profile}");
    assert!(!profile.contains("launchservicesd"), "an ungranted capability adds nothing");
    // Reads beside a containment are a second list of what its rules already say: refused.
    let reads = Reads { folders: vec![PathBuf::from("/private/run")], ..Reads::default() };
    assert_eq!(sbpl().render(&Reach { ports: &[], containment: Some(&contained), reads: &reads, executable: Path::new("/bin/ls") }), Err(Refused::Invalid));
}

#[test]
fn a_process_with_no_containment_reads_only_the_datas_reads_its_executable_and_its_own_reads() {
    let reads = Reads { folders: vec![PathBuf::from("/private/run"), PathBuf::from("/opt/programs/abc")], files: vec![PathBuf::from("/opt/lib/a.dylib")], ..Reads::default() };
    let open = sbpl().render(&Reach { ports: &[4100], containment: None, reads: &reads, executable: Path::new("/opt/programs/abc/bin/node") }).unwrap();
    let mut expected = String::from("(version 1)(allow default)(deny network*)(allow network-outbound (remote ip \"localhost:4100\"))(deny file-read*)");
    for rule in data()["reads"]["rules"].as_array().unwrap() {
        expected.push_str(rule.as_str().unwrap());
    }
    expected.push_str(concat!(
        "(allow file-read* (literal \"/opt/lib/a.dylib\"))",
        "(allow file-read* (literal \"/opt/programs/abc/bin/node\"))",
        "(allow file-read* (subpath \"/opt/programs/abc\"))",
        "(allow file-read* (subpath \"/private/run\"))",
        "(deny file-write*)",
    ));
    for rule in data()["writes"]["rules"].as_array().unwrap() {
        expected.push_str(rule.as_str().unwrap());
    }
    // `shut` comes after every allow, so it wins.
    for rule in data()["shut"]["rules"].as_array().unwrap() {
        expected.push_str(rule.as_str().unwrap());
    }
    assert_eq!(open, expected);
    // The folders its Reads name writable are written beneath, sorted and without repeats; one a string literal cannot
    // hold is refused.
    let writes = Reads { folders: vec![PathBuf::from("/private/run")], writable: vec![PathBuf::from("/private/run"), PathBuf::from("/private/kept"), PathBuf::from("/private/run")], ..Reads::default() };
    let profile = sbpl().render(&Reach { ports: &[], containment: None, reads: &writes, executable: Path::new("/bin/sh") }).unwrap();
    assert!(profile.contains("(allow file-write* (subpath \"/private/kept\"))(allow file-write* (subpath \"/private/run\"))"), "{profile}");
    let quoted = Reads { writable: vec![PathBuf::from("/a\"b")], ..Reads::default() };
    assert_eq!(sbpl().render(&Reach { ports: &[], containment: None, reads: &quoted, executable: Path::new("/bin/ls") }), Err(Refused::Invalid));
    // A read a string literal cannot hold, and more than a profile holds, are refused; nothing starts with more.
    let quoted = Reads { folders: vec![PathBuf::from("/a\"b")], ..Reads::default() };
    assert_eq!(sbpl().render(&Reach { ports: &[], containment: None, reads: &quoted, executable: Path::new("/bin/ls") }), Err(Refused::Invalid));
    let many = Reads { files: (0..MOST_RULES).map(|number| PathBuf::from(format!("/opt/lib/{number}.dylib"))).collect(), ..Reads::default() };
    assert_eq!(sbpl().render(&Reach { ports: &[], containment: None, reads: &many, executable: Path::new("/bin/ls") }), Err(Refused::Invalid));
    assert_eq!(sbpl().render(&Reach { ports: &[], containment: None, reads: &Reads::default(), executable: Path::new("/tmp/a\"b") }), Err(Refused::Unavailable));
}

/// A real process with no containment, on this Mac: it reads its own folder and refuses a file beside it, and writes
/// nothing but its writable folders (none here).
#[cfg(target_os = "macos")]
#[test]
fn a_process_with_no_containment_reads_its_own_folder_and_nothing_beside_it() {
    use std::process::Command;
    let place = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(place.path()).unwrap();
    let (own, beside) = (root.join("own"), root.join("beside"));
    std::fs::create_dir_all(&own).unwrap();
    std::fs::create_dir_all(&beside).unwrap();
    std::fs::write(own.join("mine.txt"), "mine").unwrap();
    std::fs::write(beside.join("not-mine.txt"), "not mine").unwrap();
    let reads = Reads { folders: vec![own.clone()], ..Reads::default() };
    let profile = sbpl().render(&Reach { ports: &[], containment: None, reads: &reads, executable: Path::new("/bin/sh") }).unwrap();
    let run = |script: String| Command::new(SANDBOX).args(["-p", &profile, "/bin/sh", "-c", &script]).output().unwrap();
    let mine = run(format!("cat '{}'", own.join("mine.txt").display()));
    assert_eq!((mine.status.success(), String::from_utf8_lossy(&mine.stdout).as_ref()), (true, "mine"), "{}", String::from_utf8_lossy(&mine.stderr));
    let not_mine = run(format!("cat '{}'", beside.join("not-mine.txt").display()));
    assert!(!not_mine.status.success() && not_mine.stdout.is_empty(), "a file beside its own folder was read");
    assert!(String::from_utf8_lossy(&not_mine.stderr).contains("Operation not permitted"), "{}", String::from_utf8_lossy(&not_mine.stderr));
    // Its folder's list of names is not readable either; its metadata is (stat).
    assert!(!run(format!("ls '{}'", beside.display())).status.success(), "a folder beside its own was listed");
    assert!(run(format!("test -f '{}'", beside.join("not-mine.txt").display())).status.success(), "metadata is readable");
    // A folder it reads is not one it writes: a write beside its folder, or in a folder it only reads, is refused.
    for folder in [&beside, &own] {
        let written = run(format!("echo written > '{}'", folder.join("written.txt").display()));
        assert!(!written.status.success(), "a write in {} landed", folder.display());
        assert!(!folder.join("written.txt").exists());
    }
}

/// A real process with no containment, on this Mac, writes beneath its own writable folders and nowhere else (Dec 2 2026:
/// before it, a container run wrote anything the person's account can). A source tree it reads and starts (here `tree`,
/// read whole) is read and started, and never written, emptied, renamed out of, linked into or removed from; a file it
/// reads alone cannot be emptied; the empty devices and its own outputs by name are written; a folder beside its own, the
/// folder above, and /tmp are not; a child it starts is held the same. The same matrix as the Linux binding's
/// (crates/computer-sandbox-landlock a_run_writes_only_beneath_its_own_folders).
#[cfg(target_os = "macos")]
#[test]
fn a_process_with_no_containment_writes_only_beneath_its_own_folders() {
    use std::process::Command;
    let place = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(place.path()).unwrap();
    let (own, kept, tree, beside) = (root.join("own"), root.join("kept"), root.join("tree"), root.join("beside"));
    for folder in [&own, &kept, &tree, &beside] {
        std::fs::create_dir_all(folder).unwrap();
    }
    std::fs::write(tree.join("start.sh"), "echo started-from-the-tree\n").unwrap();
    std::fs::write(tree.join("kept.txt"), "kept").unwrap();
    let single = root.join("single.txt");
    std::fs::write(&single, "single").unwrap();
    // A folder named unwritable stays unwritable even inside a writable one (its denial is the profile's last rule).
    let locked = own.join("locked");
    std::fs::create_dir_all(&locked).unwrap();
    let reads = Reads {
        folders: vec![own.clone(), kept.clone(), tree.clone()],
        files: vec![single.clone()],
        writable: vec![own.clone(), kept.clone()],
        unwritable: vec![locked.clone()],
        ..Reads::default()
    };
    let profile = sbpl().render(&Reach { ports: &[], containment: None, reads: &reads.settled(), executable: Path::new("/bin/sh") }).unwrap();
    let run = |script: &str| {
        // Started in its own folder and with no environment of ours, as a run is: the test's own folder is not one it may read, and
        // neither is a wrapped `rm` somebody has on their PATH.
        let out = Command::new(SANDBOX).env_clear().env("PATH", "/usr/bin:/bin").current_dir(&own).args(["-p", &profile, "/bin/sh", "-c", script]).output().unwrap();
        (out.status.success(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
    };
    let at = |path: &Path| path.display().to_string();
    // Its own folders: make, write, append, make a folder, rename within and across them, empty, remove.
    let script = format!(
        "set -e; echo one > '{o}/a.txt'; echo two >> '{o}/a.txt'; mkdir '{o}/sub'; mv '{o}/a.txt' '{o}/sub/b.txt'; \
         cp '{o}/sub/b.txt' '{k}/c.txt'; : > '{k}/c.txt'; rm '{o}/sub/b.txt'; rmdir '{o}/sub'; echo ok > /dev/null; echo done",
        o = at(&own), k = at(&kept));
    assert_eq!(run(&script), (true, "done\n".to_owned()));
    assert_eq!(std::fs::read_to_string(kept.join("c.txt")).unwrap(), "");
    // Its own outputs, reopened by name, are written.
    assert_eq!(run("echo out > /dev/stdout; echo fd > /dev/fd/1; echo err > /dev/stderr"), (true, "out\nfd\nerr\n".to_owned()));
    // The tree it reads and starts from: read and started, never written.
    assert_eq!(run(&format!("cat '{t}/kept.txt' && /bin/sh '{t}/start.sh'", t = at(&tree))), (true, "keptstarted-from-the-tree\n".to_owned()));
    let refused = |script: String| {
        let (done, said) = run(&script);
        assert!(!done && said.contains("Operation not permitted"), "{script}: {said}");
    };
    for script in [
        format!("echo x > '{}/new.txt'", at(&tree)),
        format!("echo x >> '{}/kept.txt'", at(&tree)),
        format!(": > '{}/kept.txt'", at(&tree)),
        format!("rm '{}/kept.txt'", at(&tree)),
        format!("mkdir '{}/made'", at(&tree)),
        format!("mv '{}/kept.txt' '{}/moved.txt'", at(&tree), at(&own)),
        format!("echo x > '{}/start.sh'", at(&tree)),
        format!("ln -s /etc/passwd '{}/link'", at(&tree)),
        format!(": > '{}'", at(&single)),
        format!("echo x > '{}/new.txt'", at(&beside)),
        format!("echo x > '{}/escaped.txt'", at(&root)),
        "echo x > /private/tmp/trillion-sbpl-write-check".to_owned(),
        format!("/bin/sh -c \"echo x > '{}/child.txt'\"", at(&beside)),
        format!("echo x > '{}/x.txt'", at(&locked)),
    ] {
        refused(script);
    }
    assert_eq!(std::fs::read_to_string(tree.join("kept.txt")).unwrap(), "kept", "the tree is as it was");
    assert_eq!(std::fs::read_to_string(&single).unwrap(), "single");
    for made in [tree.join("new.txt"), tree.join("made"), tree.join("link"), beside.join("new.txt"), beside.join("child.txt"), root.join("escaped.txt"), own.join("moved.txt")] {
        assert!(!made.exists(), "{} was made", made.display());
    }
    assert!(!Path::new("/private/tmp/trillion-sbpl-write-check").exists());
}

#[test]
fn the_runtime_closure_is_read_and_started_by_exact_path_and_sorted() {
    let mut contained = containment(Vec::new());
    contained.runtime = Runtime {
        read_files: vec!["/opt/lib/b.dylib".into(), "/opt/lib/a.dylib".into()],
        read_folders: vec!["/opt/lib/python".into()],
        programs: vec!["/opt/bin/helper".into()],
    };
    let rules = sbpl().rules(&contained).unwrap();
    let base = sbpl().rules(&containment(Vec::new())).unwrap();
    assert_eq!(&rules[base.len()..], [
        "(allow file-read* (literal \"/opt/bin/helper\"))",
        "(allow file-read* (literal \"/opt/lib/a.dylib\"))",
        "(allow file-read* (literal \"/opt/lib/b.dylib\"))",
        "(allow file-read* (subpath \"/opt/lib/python\"))",
        "(allow process-exec (literal \"/opt/bin/helper\"))",
    ]);
}

#[test]
fn what_a_profile_cannot_hold_is_refused_and_never_started_uncontained() {
    let render = |contained: &Containment, executable: &str| sbpl().render(&Reach { ports: &[], containment: Some(contained), reads: &Reads::default(), executable: Path::new(executable) });
    // A capability or program row the DATA does not hold.
    assert_eq!(render(&containment(vec![granted("use-a-teleporter", &[])]), "/bin/ls"), Err(Refused::Invalid));
    assert_eq!(render(&containment(vec![granted("start-a-program", &[("program_kind", "teleporter")])]), "/bin/ls"), Err(Refused::Invalid));
    // A value a string literal cannot hold.
    assert_eq!(render(&containment(vec![granted("read-a-folder", &[("folder", "/a\"b")])]), "/bin/ls"), Err(Refused::Invalid));
    let mut private = containment(Vec::new());
    private.private = vec![PathBuf::from("/private/a\\b")];
    assert_eq!(render(&private, "/bin/ls"), Err(Refused::Unavailable));
    // An executable the profile cannot name.
    assert_eq!(render(&containment(Vec::new()), "/tmp/a\"b"), Err(Refused::Unavailable));
    // More rules than a profile may hold.
    let mut many = containment(Vec::new());
    many.runtime.read_files = (0..MOST_RULES).map(|number| PathBuf::from(format!("/opt/lib/{number}.dylib"))).collect();
    assert_eq!(render(&many, "/bin/ls"), Err(Refused::Invalid));
}

#[test]
fn a_program_row_that_does_not_find_its_program_finds_nothing() {
    // The named-program row is the person's own file: the binding finds nothing for it.
    assert!(sbpl().find_program("ai-command", br#"{"places": ["/bin/sh"]}"#, "/nowhere").is_none());
    assert!(sbpl().find_program("teleporter", br#"{"places": []}"#, "/nowhere").is_none());
    assert!(sbpl().find_program("headless-browser", br#"{"places": ["/bin/sh"]}"#, "/nowhere").is_none());
}

#[test]
fn the_codex_program_row_is_ai_developer_and_only_its_preference_reads_and_ai_developer_has_none_of_them() {
    let base = sbpl().rules(&containment(Vec::new())).unwrap().len();
    let given = [("program", "/Users/example/.codex/bin/codex"), ("settings", "/Users/example/codex-home"), ("work", "/Users/example/code")];
    let own = |kind: &str| {
        let mut parameters = vec![("program_kind", kind)];
        parameters.extend(given);
        sbpl().rules(&containment(vec![granted("start-a-program", &parameters)])).unwrap()[base..].to_vec()
    };
    let developer = own("ai-developer");
    let codex = own("ai-developer-codex");
    assert_eq!(codex[..developer.len()], developer[..], "ai-developer's rules come first, unchanged");
    let added = codex[developer.len()..].join("\n");
    assert_eq!(codex.len(), developer.len() + 4, "{added}");
    assert!(added.contains("(global-name \"com.apple.cfprefsd.daemon\") (global-name \"com.apple.cfprefsd.agent\")"), "{added}");
    assert!(added.contains("(ipc-posix-name \"apple.cfprefs.daemonv1\") (ipc-posix-name-regex #\"^apple\\.cfprefs\\.[0-9]+v1$\")"), "{added}");
    assert!(added.contains("(allow user-preference-read (preference-domain \"com.openai.codex\"))"), "{added}");
    assert!(added.contains("(allow process-exec (literal \"/Users/example/.codex/bin/codex-code-mode-host\"))"), "{added}");
    // Each added rule is bounded by a name: no bare service lookup, preference read or shared-memory read.
    for bare in ["(allow mach-lookup)", "(allow user-preference-read)", "(allow ipc-posix-shm-read*)", "Managed Preferences"] {
        assert!(!added.contains(bare), "{bare}: {added}");
    }
    assert!(!developer.join("\n").contains("cfprefs") && !developer.join("\n").contains("user-preference"), "ai-developer is not widened");
    let reported = |id: &str| sbpl().report().programs.iter().find(|program| program.id == id).map(|program| program.parameters.clone());
    assert_eq!(reported("ai-developer-codex"), reported("ai-developer"));
}

#[test]
fn each_capability_renders_only_its_own_rules_with_its_holes_filled() {
    let base = sbpl().rules(&containment(Vec::new())).unwrap().len();
    let own = |capabilities: Vec<Granted>| sbpl().rules(&containment(capabilities)).unwrap()[base..].to_vec();
    let app = granted("open-a-local-app", &[("app", "ai.example.Chat")]);
    let rules = own(vec![app]).join("\n");
    assert!(rules.contains("(appleevent-destination \"ai.example.Chat\")"), "{rules}");
    assert!(!rules.contains("{app}") && !rules.contains("hid-control") && !rules.contains("/Volumes"), "{rules}");
    let drives = own(vec![granted("change-connected-drives", &[])]).join("\n");
    assert!(drives.contains("(subpath \"/Volumes\")") && drives.contains("/usr/sbin/taskpolicy"), "{drives}");
    assert!(!drives.contains("/Users/example") && !drives.contains("signal"), "it reaches no home folder and stops no program: {drives}");
    let eject = own(vec![granted("eject-drives", &[])]).join("\n");
    assert!(eject.contains("/usr/sbin/diskutil") && !eject.contains("file-write"), "{eject}");
    for id in ["read-the-screen-text", "drive-the-screen", "type-into-the-front-app", "open-links-in-their-apps",
        "watch-the-keyboard-and-pointer", "see-connected-devices", "check-installed-apps"] {
        let rules = own(vec![granted(id, &[])]).join("\n");
        assert!(!rules.contains('{'), "{id}: every hole is filled: {rules}");
        assert!(!rules.contains("file-write"), "{id} changes no file: {rules}");
    }
    let voice = granted("start-a-program", &[("program_kind", "voice-model"), ("program", "/Users/example/mlx/bin/python3.12"),
        ("environment", "/Users/example/mlx"), ("models", "/Users/example/Models")]);
    let rules = own(vec![voice]).join("\n");
    assert!(rules.contains("(literal \"/Users/example/mlx/bin/python3.12\")") && rules.contains("MTLCompilerService"), "{rules}");
}

/// Reading another app's accessibility tree asks the system for the local mach name com.apple.axserver. Without it the
/// answer is error -25204 and every app shows no elements (measured Dec 16 2026 with sandbox-exec: a
/// global-name rule for the same name did not help). The two capabilities that read the tree name it, and name only it.
#[test]
fn a_run_that_reads_the_screen_text_or_drives_the_screen_may_ask_for_the_accessibility_server() {
    let base = sbpl().rules(&containment(Vec::new())).unwrap().len();
    for id in ["read-the-screen-text", "drive-the-screen"] {
        let rules = sbpl().rules(&containment(vec![granted(id, &[])])).unwrap()[base..].join("\n");
        assert!(rules.contains("(allow mach-lookup (local-name \"com.apple.axserver\"))"), "{id}: {rules}");
    }
    let looks = sbpl().rules(&containment(vec![granted("open-links-in-their-apps", &[])])).unwrap()[base..].join("\n");
    assert!(!looks.contains("axserver"), "{looks}");
}

#[test]
fn a_sender_is_given_only_for_a_capability_whose_row_names_one_and_only_for_bundle_identifiers() {
    let keep = tempfile::tempdir().unwrap();
    let none = containment(vec![granted("read-a-folder", &[("folder", "/Users/example/a")])]);
    assert!(sbpl().signed_programs(&none, keep.path()).unwrap().is_empty());
    let unknown = containment(vec![granted("no-such-capability", &[])]);
    assert_eq!(sbpl().signed_programs(&unknown, keep.path()).err(), Some(Refused::Invalid));
    // A row naming a sender whose parameter is not of kind `app`, or whose name is not one name, does not hold.
    let mut data = data();
    let row = data["capabilities"].as_array_mut().unwrap().iter_mut().find(|row| row["id"] == "read-a-folder").unwrap();
    row["sender"] = json!({"program": "osascript", "apps_from": "folder"});
    assert!(Sbpl::from_data(&serde_json::to_vec(&data).unwrap()).is_none());
    let mut data = self::data();
    let row = data["capabilities"].as_array_mut().unwrap().iter_mut().find(|row| row["id"] == "automate-an-app").unwrap();
    row["sender"]["program"] = json!("../osascript");
    assert!(Sbpl::from_data(&serde_json::to_vec(&data).unwrap()).is_none());
}

#[cfg(target_os = "macos")]
mod senders {
    use super::*;

    fn osascript(arguments: &[&str]) -> (i32, String, String) {
        let arguments: Vec<String> = arguments.iter().map(|text| (*text).to_owned()).collect();
        let answer = apple_events::run(&arguments, &mut std::io::empty());
        (answer.code, String::from_utf8(answer.stdout).unwrap(), String::from_utf8(answer.stderr).unwrap())
    }

    fn system(arguments: &[&str]) -> (i32, String, String) {
        let out = std::process::Command::new("/usr/bin/osascript").args(arguments).output().unwrap();
        (out.status.code().unwrap(), String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
    }

    #[test]
    fn the_sender_answers_as_the_systems_osascript_does() {
        let cases: &[&[&str]] = &[
            &["-e", "return 1 + 1"],
            &["-e", "return {1, \"a\", true}"],
            &["-e", "on run argv", "-e", "return item 2 of argv", "-e", "end run", "x", "y z"],
            &["-l", "JavaScript", "-e", "function run(argv){return JSON.stringify(argv)}", "a", "b"],
            &["-e", "return \"q\\\"uote é 😀\""],
            &["-s", "s", "-e", "return \"q\""],
            &["-e", "error \"boom\" number 42"],
            &["-e", "retrun 1"],
            &["-e", "return"],
        ];
        for case in cases {
            assert_eq!(osascript(case), system(case), "{case:?}");
        }
        assert_eq!(osascript(&["-l", "Python", "-e", "1"]).0, 1);
        assert_eq!(osascript(&[]).0, 1);
    }

    #[test]
    fn a_sender_is_this_executable_signed_for_exactly_the_granted_apps_and_kept() {
        let keep = tempfile::tempdir().unwrap();
        let held = containment(vec![
            granted("automate-an-app", &[("app", "com.apple.TextEdit")]),
            granted("automate-an-app", &[("app", "com.apple.MobileSMS")]),
        ]);
        let given = sbpl().signed_programs(&held, keep.path()).unwrap();
        assert_eq!(given.len(), 1);
        let (name, file) = &given[0];
        assert_eq!(name, "osascript");
        assert_eq!(file.file_name().unwrap(), "osascript");
        let shown = std::process::Command::new("/usr/bin/codesign").args(["-d", "--entitlements", "-", "--xml"]).arg(file).output().unwrap();
        let entitlements = String::from_utf8_lossy(&shown.stdout).into_owned();
        assert!(entitlements.contains("com.apple.security.temporary-exception.apple-events"), "{entitlements}");
        assert!(entitlements.contains("<string>com.apple.MobileSMS</string><string>com.apple.TextEdit</string>"), "{entitlements}");
        // The same grants find the same kept sender; other grants get their own.
        assert_eq!(sbpl().signed_programs(&held, keep.path()).unwrap(), given);
        let other = containment(vec![granted("automate-an-app", &[("app", "com.apple.MobileSMS")])]);
        assert_ne!(sbpl().signed_programs(&other, keep.path()).unwrap()[0].1, *file);
        // Nothing half-made is left beside a kept sender.
        for entry in std::fs::read_dir(file.parent().unwrap()).unwrap() {
            assert_eq!(entry.unwrap().file_name(), "osascript");
        }
        for bad in ["", "a b", "x\"y", "../x", "a..b", ".a"] {
            let refused = containment(vec![granted("automate-an-app", &[("app", bad)])]);
            assert_eq!(sbpl().signed_programs(&refused, keep.path()).err(), Some(Refused::Unavailable), "{bad:?}");
        }
    }

    /// The crate's example sender (examples/osascript.rs, built by `cargo test`), signed for `apps` under `keep`.
    fn signed_example(apps: &[&str], keep: &Path) -> PathBuf {
        let deps = std::env::current_exe().unwrap();
        let example = deps.parent().unwrap().parent().unwrap().join("examples").join("osascript");
        assert!(example.is_file(), "cargo test builds the example sender at {example:?}");
        let apps: Vec<String> = apps.iter().map(|app| (*app).to_owned()).collect();
        apple_events::sender_from(&example, "osascript", &apps, keep).expect("the sender is signed")
    }

    /// The sender run inside the profile this binding renders for `granted` apps: (exit code, output, error words).
    fn send_inside(sender: &Path, granted: &[&str], script: &str) -> (i32, String, String) {
        let mut held = containment(granted.iter().map(|app| super::granted("automate-an-app", &[("app", app)])).collect());
        held.private = vec![sender.parent().unwrap().to_owned()];
        held.runtime = sbpl().runtime(sender, &[], &[]).unwrap();
        let profile = sbpl().render(&computer_binding::Reach { ports: &[], containment: Some(&held), reads: &computer_binding::Reads::default(), executable: sender }).unwrap();
        let out = std::process::Command::new(SANDBOX).arg("-p").arg(&profile).arg(sender).args(["-e", script]).output().unwrap();
        (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
    }

    fn running(app: &str) -> bool {
        system(&["-e", &format!("application id \"{app}\" is running")]).1.trim() == "true"
    }

    /// Messages is the app the earlier measurement only compiled for. A sender signed for Messages reaches it inside a
    /// profile naming Messages; one signed for a browser, inside the profile a grant of that browser renders, is refused for Messages.
    /// That refusal is the profile's: measured 2026-11-22, an app accepts a sandboxed sender whose
    /// entitlement names any app (a sender signed for a browser counted Messages' accounts under (allow default), and one
    /// signed for Messages read the browser's window), so the SBPL destination rule is the boundary and the signature only lets
    /// the app accept what it lets through. Skipped on a Mac where Messages is not running (an event would launch it).
    #[test]
    fn a_sender_reaches_only_the_apps_it_is_signed_for_and_the_profile_names() {
        if !running("com.apple.MobileSMS") {
            eprintln!("skipped: Messages is not running on this Mac");
            return;
        }
        let keep = tempfile::tempdir().unwrap();
        let count = "tell application id \"com.apple.MobileSMS\" to return (count of accounts) as text";
        let for_messages = signed_example(&["com.apple.MobileSMS"], keep.path());
        let (code, out, said) = send_inside(&for_messages, &["com.apple.MobileSMS"], count);
        assert_eq!(code, 0, "{said}");
        assert!(out.trim().parse::<u32>().is_ok(), "{out}");
        let for_another = signed_example(&["com.apple.TextEdit"], keep.path());
        let (code, out, said) = send_inside(&for_another, &["com.apple.TextEdit"], count);
        assert_eq!(code, 1, "{out}");
        assert!(said.contains("execution error") && out.is_empty(), "the profile stops it before Messages answers: {said}");
    }
}

#[cfg(target_os = "macos")]
mod text_reader {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};

    /// A text reader of the Mac's screen in the part that
    /// matters here: a Vision text request over the image on standard input, started by /usr/bin/osascript as the tools start it.
    const READER: &str = r#"
ObjC.import('Foundation'); ObjC.import('AppKit'); ObjC.import('Vision');
function run() {
  const rep = $.NSBitmapImageRep.imageRepWithData($.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile);
  const request = $.VNRecognizeTextRequest.alloc.init;
  const handler = $.VNImageRequestHandler.alloc.initWithCGImageOptions(rep.CGImage, $({}));
  if (!handler.performRequestsError($([request]), Ref())) { $.NSFileHandle.fileHandleWithStandardError.writeData($('Could not read text from the image').dataUsingEncoding($.NSUTF8StringEncoding)); throw new Error('no text'); }
  return 'read ' + Number(request.results.count) + ' lines';
}"#;

    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = !0u32;
        for byte in bytes {
            crc ^= u32::from(*byte);
            for _ in 0..8 {
                crc = if crc & 1 == 1 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
            }
        }
        !crc
    }

    /// A grey square PNG of `side` pixels (8-bit grey, stored deflate blocks), made here so the test needs no picture file.
    fn png(side: u32) -> Vec<u8> {
        let rows: Vec<u8> = (0..side).flat_map(|_| std::iter::once(0u8).chain(std::iter::repeat_n(0x80, side as usize))).collect();
        let mut zlib = vec![0x78, 0x01];
        let mut chunks = rows.chunks(65535).peekable();
        while let Some(chunk) = chunks.next() {
            zlib.push(u8::from(chunks.peek().is_none()));
            zlib.extend((chunk.len() as u16).to_le_bytes());
            zlib.extend((!(chunk.len() as u16)).to_le_bytes());
            zlib.extend(chunk);
        }
        let (mut a, mut b) = (1u32, 0u32);
        for byte in &rows {
            a = (a + u32::from(*byte)) % 65521;
            b = (b + a) % 65521;
        }
        zlib.extend(((b << 16) | a).to_be_bytes());
        let mut file = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut chunk = |kind: &[u8; 4], data: &[u8]| {
            file.extend((data.len() as u32).to_be_bytes());
            let body: Vec<u8> = kind.iter().chain(data).copied().collect();
            file.extend(&body);
            file.extend(crc32(&body).to_be_bytes());
        };
        let mut header = Vec::new();
        header.extend(side.to_be_bytes());
        header.extend(side.to_be_bytes());
        header.extend([8, 0, 0, 0, 0]);
        chunk(b"IHDR", &header);
        chunk(b"IDAT", &zlib);
        chunk(b"IEND", &[]);
        file
    }

    fn read_inside(granted_ids: &[&str]) -> (i32, String, String) {
        // The person's real home: the system keeps the text model it compiled for a program under it.
        let home = std::env::var("HOME").unwrap();
        let held = Containment { home, ..containment(granted_ids.iter().map(|id| granted(id, &[])).collect()) };
        let profile = sbpl().render(&computer_binding::Reach { ports: &[], containment: Some(&held), reads: &computer_binding::Reads::default(), executable: Path::new("/usr/bin/osascript") }).unwrap();
        read(Command::new(SANDBOX).args(["-p", &profile, "/usr/bin/osascript"]))
    }

    fn read(start: &mut Command) -> (i32, String, String) {
        let mut child = start.args(["-l", "JavaScript", "-e", READER])
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(&png(64)).unwrap();
        let out = child.wait_with_output().unwrap();
        (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
    }

    /// Measured 2026-12-09 on a Mac: under deny default and `base` a Vision text request answered "no
    /// reason given", which ended every action of a tool that clicks on the Mac's screen (it reads the screen
    /// before and after); it needs the neural engine's service and client and one directory service lookup, which
    /// `read-the-screen-text` holds. The client's name differs between Macs, and on macOS 15 (an M2 Max, 2026-12-24) the
    /// reader opens the graphics chip too: without either of the two it answered "no text".
    #[test]
    fn the_text_reader_runs_inside_the_profile_of_read_the_screen_text_and_not_without_it() {
        // Outside the walls first: the system prepares its text model under the home folder once, and inside the walls that is
        // only read. A Mac that can't read text at all (a virtual one has no neural engine) says nothing about the profile.
        let (code, _, said) = read(&mut Command::new("/usr/bin/osascript"));
        if code != 0 {
            eprintln!("not tried: this Mac reads no text outside the walls either: {said}");
            return;
        }
        // The tools that read the screen's words declare both capabilities: the picture's surface comes from see-the-screen.
        let (code, out, said) = read_inside(&["see-the-screen", "read-the-screen-text"]);
        assert_eq!((code, out.trim()), (0, "read 0 lines"), "{said}");
        let (code, _, said) = read_inside(&["see-the-screen"]);
        assert_ne!(code, 0, "only the capability that reads text reaches the neural engine: {said}");
    }
}

#[cfg(target_os = "macos")]
mod trust_roots {
    use super::*;
    use std::process::Command;

    /// The read every https client that trusts the platform makes on macOS (rustls-native-certs, Swift, Go): the Security
    /// framework's trust roots of the system domain, asked by /usr/bin/osascript, which `base` already lets start.
    const READER: &str = r"
ObjC.import('Security');
function run() {
  const certs = Ref();
  const status = $.SecTrustSettingsCopyCertificates(2, certs);
  return 'status ' + status + ' roots ' + (status === 0 ? $.CFArrayGetCount(certs[0]) : 0);
}";

    /// The rule of `base` that lets a run ask for the trust roots.
    const TRUST: &str = r#"(allow mach-lookup (global-name "com.apple.SecurityServer"))"#;

    /// The profile of a computer run that holds no capability: `base`, its own private folder and its program.
    fn base_profile() -> String {
        let held = containment(Vec::new());
        sbpl().render(&computer_binding::Reach { ports: &[], containment: Some(&held), reads: &computer_binding::Reads::default(), executable: Path::new("/usr/bin/osascript") }).unwrap()
    }

    /// The roots the system domain answers inside `profile`, and what the reader said.
    fn roots_inside(profile: &str) -> (u64, String) {
        let out = Command::new(SANDBOX).args(["-p", profile, "/usr/bin/osascript", "-l", "JavaScript", "-e", READER]).output().unwrap();
        let said = format!("{}{}", String::from_utf8_lossy(&out.stdout).trim(), String::from_utf8_lossy(&out.stderr));
        let roots = said.strip_prefix("status 0 roots ").and_then(|count| count.trim().parse().ok()).unwrap_or(0);
        (roots, said)
    }

    /// Measured 2026-12-16 on a Mac: under deny default and `base` with no mach-lookup the system domain
    /// answered -25263 and no root, so a run that sent files over
    /// https could not make its client and failed on every file; with com.apple.SecurityServer it answers the Mac's roots.
    #[test]
    fn a_computer_run_reads_this_macs_trust_roots_through_base_and_not_without_it() {
        let profile = base_profile();
        assert!(profile.contains(TRUST), "base holds the trust service");
        let (roots, said) = roots_inside(&profile);
        assert!(roots > 0, "the system domain answers its roots inside base: {said}");
        let (roots, said) = roots_inside(&profile.replace(TRUST, ""));
        assert_eq!(roots, 0, "without the rule no root is read: {said}");
    }
}

/// The ways a run with no containment (a container run) tried to act outside itself (Dec 23 2026), each refused by the
/// DATA's `shut` rules. Every program, app, job and setting here is one the test makes itself, and it removes them.
#[cfg(target_os = "macos")]
mod shut_doors {
    use super::*;
    use std::{
        ffi::{c_char, c_int, CString},
        process::{Child, Command, Output, Stdio},
        thread::sleep,
        time::Duration,
    };

    extern "C" {
        /// What the kernel would answer a sandboxed process that tried `operation`; it asks and does nothing.
        fn sandbox_check(pid: libc::pid_t, operation: *const c_char, kind: c_int, ...) -> c_int;
        static SANDBOX_CHECK_NO_REPORT: c_int;
    }
    const GLOBAL_NAME: c_int = 2;
    const LSREGISTER: &str = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";

    /// A container run's own folder and the profile it starts in.
    struct Run {
        _place: tempfile::TempDir,
        folder: PathBuf,
        profile: String,
    }

    impl Run {
        fn new() -> Self {
            let place = tempfile::tempdir().unwrap();
            let folder = fs::canonicalize(place.path()).unwrap();
            let reads = Reads { folders: vec![folder.clone()], writable: vec![folder.clone()], ..Reads::default() };
            let profile = sbpl().render(&Reach { ports: &[], containment: None, reads: &reads, executable: Path::new("/bin/sh") }).unwrap();
            Self { _place: place, folder, profile }
        }

        fn inside(&self, program: &str, arguments: &[&str]) -> Output {
            Command::new(SANDBOX).args(["-p", &self.profile, program]).args(arguments)
                .current_dir(&self.folder).stdin(Stdio::null()).output().unwrap()
        }

        /// A process of this run that only waits, once its profile is on it.
        fn waiting(&self) -> Reaped {
            let child = Command::new(SANDBOX).args(["-p", &self.profile, "/bin/sleep", "30"]).spawn().unwrap();
            let child = Reaped(child);
            // SAFETY: with no operation the call only says whether the process is in a sandbox.
            while unsafe { sandbox_check(child.0.id() as libc::pid_t, std::ptr::null(), 0) } == 0 {
                sleep(Duration::from_millis(10));
            }
            child
        }
    }

    struct Reaped(Child);
    impl Drop for Reaped {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn allowed(process: &Reaped, operation: &str, service: Option<&str>) -> bool {
        let operation = CString::new(operation).unwrap();
        let service = service.map(|name| CString::new(name).unwrap());
        let pid = process.0.id() as libc::pid_t;
        // SAFETY: both texts live through the call, and a filter's argument is passed only with its kind.
        unsafe {
            match &service {
                None => sandbox_check(pid, operation.as_ptr(), SANDBOX_CHECK_NO_REPORT) == 0,
                Some(name) => sandbox_check(pid, operation.as_ptr(), GLOBAL_NAME | SANDBOX_CHECK_NO_REPORT, name.as_ptr()) == 0,
            }
        }
    }

    /// Whether `marker` is written within a few seconds: an app that was opened starts a moment after `open` answers.
    fn appears(marker: &Path) -> bool {
        (0..30).any(|_| {
            sleep(Duration::from_millis(100));
            marker.exists()
        })
    }

    /// A shell script's own words for an app at `app` that writes `marker` and ends. Its name, identifier and address
    /// scheme are all `name`.
    fn app_script(app: &Path, name: &str, marker: &Path) -> String {
        let (app, marker) = (app.display(), marker.display());
        format!(
            "mkdir -p '{app}/Contents/MacOS' && printf '#!/bin/sh\\necho out > \"{marker}\"\\n' > '{app}/Contents/MacOS/go' && \
             chmod +x '{app}/Contents/MacOS/go' && printf '%s' '<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>\
             <key>CFBundleExecutable</key><string>go</string><key>CFBundleName</key><string>{name}</string>\
             <key>CFBundleIdentifier</key><string>test.{name}</string><key>CFBundlePackageType</key><string>APPL</string>\
             <key>LSBackgroundOnly</key><true/><key>CFBundleURLTypes</key><array><dict><key>CFBundleURLSchemes</key>\
             <array><string>{name}</string></array></dict></array></dict></plist>' > '{app}/Contents/Info.plist'"
        )
    }

    #[test]
    fn an_app_the_run_builds_is_not_opened_outside_its_walls() {
        let run = Run::new();
        let outside = tempfile::tempdir().unwrap();
        let marker = fs::canonicalize(outside.path()).unwrap().join("written-outside");
        let app = run.folder.join("Built.app");
        let name = format!("wallsbuilt{}", std::process::id());
        let script = format!("{} && /usr/bin/open -g -n '{}'", app_script(&app, &name, &marker), app.display());
        let opened = run.inside("/bin/sh", &["-c", &script]);
        let got_out = appears(&marker);
        let _ = Command::new(LSREGISTER).arg("-u").arg(&app).output();
        assert!(app.join("Contents/MacOS/go").is_file(), "the app was built: {}", String::from_utf8_lossy(&opened.stderr));
        assert!(!opened.status.success() && !got_out, "`open` started an app outside the run");
    }

    #[test]
    fn an_app_the_computer_already_knows_is_not_opened_by_name_identifier_address_or_script() {
        let run = Run::new();
        // In the person's Applications: the Mac does not register an app in a temporary folder by name, so there these
        // ways reach nothing even without `shut` and the test would prove nothing.
        let applications = PathBuf::from(std::env::var_os("HOME").unwrap()).join("Applications");
        fs::create_dir_all(&applications).unwrap();
        let place = tempfile::tempdir_in(&applications).unwrap();
        let outside = fs::canonicalize(place.path()).unwrap();
        let name = format!("wallsknown{}", std::process::id());
        let (app, marker) = (outside.join(format!("{name}.app")), outside.join("opened"));
        assert!(Command::new("/bin/sh").args(["-c", &app_script(&app, &name, &marker)]).status().unwrap().success());
        assert!(Command::new(LSREGISTER).arg("-f").arg(&app).status().unwrap().success());
        assert!(Command::new("/usr/bin/open").arg("-g").arg(&app).status().unwrap().success() && appears(&marker), "the app opens from outside a run");
        fs::remove_file(&marker).unwrap();
        let identifier = format!("test.{name}");
        let address = format!("{name}://made-up");
        let by_script = format!("ObjC.import('AppKit'); $.NSWorkspace.sharedWorkspace.openURL($.NSURL.URLWithString('{address}'))");
        let by_words = format!("tell application id \"{identifier}\" to launch");
        let ways: [(&str, &[&str]); 5] = [
            ("/usr/bin/open", &["-g", "-b", &identifier]),
            ("/usr/bin/open", &["-g", "-a", &name]),
            ("/usr/bin/open", &["-g", &address]),
            ("/usr/bin/osascript", &["-l", "JavaScript", "-e", &by_script]),
            ("/usr/bin/osascript", &["-e", &by_words]),
        ];
        let got_out: Vec<String> = ways.iter().filter(|(program, arguments)| {
            run.inside(program, arguments);
            let opened = appears(&marker);
            let _ = fs::remove_file(&marker);
            opened
        }).map(|(program, arguments)| format!("{program} {arguments:?}")).collect();
        let _ = Command::new(LSREGISTER).arg("-u").arg(&app).output();
        assert_eq!(got_out, Vec::<String>::new());
    }

    #[test]
    fn apple_events_jobs_camera_microphone_and_unnamed_services_are_refused() {
        let run = Run::new();
        let process = run.waiting();
        for operation in ["lsopen", "appleevent-send", "job-creation", "device-camera", "device-microphone"] {
            assert!(!allowed(&process, operation, None), "{operation}");
        }
        for service in [
            "com.apple.pasteboard.1", "com.apple.cfprefsd.agent", "com.apple.cfprefsd.daemon", "com.apple.coreservices.appleevents",
            "com.apple.coreservices.launchservicesd", "com.apple.windowserver.active", "com.apple.tccd.system", "com.apple.securityd.xpc",
            "com.apple.usernotifications.usernotificationservice", "com.apple.audio.audiohald", "org.chromium.Chromium.SomethingElse",
        ] {
            assert!(!allowed(&process, "mach-lookup", Some(service)), "{service}");
        }
        for service in ["com.apple.SecurityServer", "com.apple.system.opendirectoryd.libinfo", "com.apple.coremedia.videoencoder", "com.apple.MTLCompilerService", "com.apple.trustd.agent",
            "com.apple.TrustEvaluationAgent", "org.chromium.Chromium.MachPortRendezvousServer.4321"] {
            assert!(allowed(&process, "mach-lookup", Some(service)), "{service}");
        }
        // Reached only once the refusals above hold, so no event is ever sent to Finder.
        let asked = run.inside("/usr/bin/osascript", &["-e", "tell application \"Finder\" to get name of startup disk"]);
        assert!(!asked.status.success() && asked.stdout.is_empty());
    }

    #[test]
    fn a_signal_reaches_the_runs_own_processes_and_no_other() {
        let run = Run::new();
        let mut outside = Reaped(Command::new("/bin/sleep").arg("30").spawn().unwrap());
        let refused = run.inside("/bin/kill", &["-TERM", &outside.0.id().to_string()]);
        sleep(Duration::from_millis(200));
        assert!(!refused.status.success() && outside.0.try_wait().unwrap().is_none(), "the run ended a program that is not its own");
        let own = run.inside("/bin/sh", &["-c", "/bin/sleep 30 & kill -TERM $!; wait $!; test $? -gt 128"]);
        assert!(own.status.success(), "a run still ends what it started: {}", String::from_utf8_lossy(&own.stderr));
    }

    #[test]
    fn a_job_of_launchd_is_neither_signalled_restarted_nor_unloaded() {
        struct Job(String);
        impl Drop for Job {
            fn drop(&mut self) {
                let _ = Command::new("/bin/launchctl").args(["bootout", &self.0]).output();
            }
        }
        let run = Run::new();
        let outside = tempfile::tempdir().unwrap();
        let label = format!("test.trillion.job{}", std::process::id());
        let plist = outside.path().join("job.plist");
        fs::write(&plist, format!("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>Label</key><string>{label}</string>\
            <key>ProgramArguments</key><array><string>/bin/sleep</string><string>60</string></array><key>RunAtLoad</key><true/></dict></plist>")).unwrap();
        // SAFETY: getuid(2) only reads this process's user.
        let domain = format!("gui/{}", unsafe { libc::getuid() });
        let job = Job(format!("{domain}/{label}"));
        assert!(Command::new("/bin/launchctl").args(["bootstrap", &domain]).arg(&plist).status().unwrap().success());
        let process = || {
            sleep(Duration::from_millis(500));
            let said = Command::new("/bin/launchctl").args(["print", &job.0]).output().unwrap();
            String::from_utf8_lossy(&said.stdout).lines().find_map(|line| line.trim().strip_prefix("pid = ").map(str::to_owned))
        };
        let started = process();
        assert!(started.is_some(), "the job runs");
        for arguments in [vec!["kill", "TERM"], vec!["kickstart", "-k"], vec!["bootout"]] {
            let mut arguments = arguments;
            arguments.push(&job.0);
            let refused = run.inside("/bin/launchctl", &arguments);
            assert!(!refused.status.success() && process() == started, "{arguments:?}");
        }
    }

    #[test]
    fn settings_the_clipboard_and_shortcuts_are_out_of_reach() {
        let run = Run::new();
        let domain = format!("test.trillion.settings{}", std::process::id());
        let defaults = |arguments: &[&str]| Command::new("/usr/bin/defaults").args(arguments).output().unwrap();
        defaults(&["write", &domain, "kept", "outside"]);
        run.inside("/usr/bin/defaults", &["write", &domain, "kept", "inside"]);
        let seen = run.inside("/usr/bin/defaults", &["read", &domain, "kept"]);
        let kept = defaults(&["read", &domain, "kept"]);
        defaults(&["delete", &domain]);
        assert_eq!(String::from_utf8_lossy(&kept.stdout).trim(), "outside");
        assert!(!seen.status.success());
        // Only whether anything came back is looked at: what is on the clipboard and in Shortcuts is the person's.
        assert!(run.inside("/usr/bin/pbpaste", &[]).stdout.is_empty(), "the clipboard was read");
        assert!(!run.inside("/usr/bin/shortcuts", &["list"]).status.success(), "Shortcuts answered");
    }

    /// Refused before `shut` too, by the write rules and the system's own guard of `at`; held here so they stay so.
    #[test]
    fn nothing_is_left_where_the_mac_would_run_it_later() {
        let run = Run::new();
        let home = PathBuf::from(std::env::var_os("HOME").unwrap());
        let dropped = home.join(format!("Library/LaunchAgents/test.trillion.drop{}.plist", std::process::id()));
        let touched = run.inside("/usr/bin/touch", &[dropped.to_str().unwrap()]);
        let written = dropped.exists();
        let _ = fs::remove_file(&dropped);
        assert!(!touched.status.success() && !written);
        assert!(!run.inside("/usr/bin/at", &["now", "+", "90", "minutes"]).status.success());
    }

    /// What another program was started with, its environment above all, is where keys are kept. The kernel gives both in
    /// one answer (kern.procargs2, asked here by perl's own `syscall`), and gives the names of every program (kern.proc.all)
    /// and every internet connection of the Mac (net.inet.tcp.pcblist_n) to whoever asks.
    #[test]
    fn neither_kind_of_run_sees_other_programs_or_the_macs_connections() {
        const ASK: &str = r#"my $pid = shift; my $all = "\0" x 4000000; my $n = pack("Q", length $all);
            my $env = "\0" x 1000000; my $k = pack("Q", length $env);
            my $one = pack("i3", 1, 49, $pid); my $every = pack("i3", 1, 14, 0);
            my $a = syscall(202, $one, 3, $env, $k, 0, 0); my $b = syscall(202, $every, 3, $all, $n, 0, 0);
            my $list = "net.inet.tcp.pcblist_n\0"; my $net = "\0" x 4000000; my $m = pack("Q", length $net);
            my $c = syscall(274, $list, length($list) - 1, $net, $m, 0, 0);
            print(($c == 0 && unpack("Q", $m) > 0) ? "connections " : "", ($a == 0 && index($env, "CARGO_PKG_NAME=") >= 0) ? "environment " : "", ($b == 0 && unpack("Q", $n) > 5000) ? "names " : "", "asked");"#;
        // This test's own process, whose environment cargo filled: the system hides that of Apple's own programs by itself.
        let pid = std::process::id().to_string();
        let asked = |command: &mut Command| {
            let out = command.args(["/usr/bin/perl", "-e", ASK, &pid]).stdin(Stdio::null()).output().unwrap();
            (String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
        };
        assert_eq!(asked(&mut Command::new("/usr/bin/env")).0, "connections environment names asked", "outside a run both are given, so this test can see them");
        let run = Run::new();
        let held = Containment { private: vec![run.folder.clone()], ..containment(Vec::new()) };
        let strict = sbpl().render(&Reach { ports: &[], containment: Some(&held), reads: &Reads::default(), executable: Path::new("/usr/bin/perl") }).unwrap();
        for profile in [&run.profile, &strict] {
            assert_eq!(asked(Command::new(SANDBOX).args(["-p", profile])), ("asked".to_owned(), String::new()));
        }
        // The two grants that name it give it back.
        for id in ["read-processes", "use-this-computer-as-you"] {
            let held = Containment { capabilities: vec![granted(id, &[])], private: vec![run.folder.clone()], ..containment(Vec::new()) };
            let profile = sbpl().render(&Reach { ports: &[], containment: Some(&held), reads: &Reads::default(), executable: Path::new("/usr/bin/perl") }).unwrap();
            assert_eq!(asked(Command::new(SANDBOX).args(["-p", &profile])).0, if id == "read-processes" { "environment names asked" } else { "connections environment names asked" }, "{id}");
        }
    }

    /// What turns speech into words and runs a model does it on the graphics chip: a run finds the chip and compiles for it.
    /// The source is new each time, so no kept answer hides a refused compiler.
    #[test]
    fn a_run_uses_the_graphics_chip() {
        const DRAW: &str = r"
ObjC.import('Metal'); ObjC.bindFunction('MTLCreateSystemDefaultDevice',['id',[]]);
function run() { const chip = $.MTLCreateSystemDefaultDevice(); if (!chip || chip.isNil()) return 'no chip';
  const made = chip.newLibraryWithSourceOptionsError($('kernel void walls(device float *a [[buffer(0)]]) { a[0] = PLACE; }'), $(), $()); return !made || made.isNil() ? 'no compiler' : 'chip and compiler'; }";
        let draw = DRAW.replace("PLACE", &format!("{}.5", std::process::id()));
        let outside = Command::new("/usr/bin/osascript").args(["-l", "JavaScript", "-e", &draw]).output().unwrap();
        if outside.stdout.starts_with(b"no chip") {
            return;
        }
        let inside = Run::new().inside("/usr/bin/osascript", &["-l", "JavaScript", "-e", &draw.replace(".5", ".25")]);
        assert_eq!(String::from_utf8_lossy(&inside.stdout).trim(), "chip and compiler", "{}", String::from_utf8_lossy(&inside.stderr));
    }

    /// Drivers a program of the person may open: the virtual keyboard, USB and the key store. Only the graphics surface
    /// opens, which the encoders on the Mac's chip need. Each is opened and closed with its process, never used.
    #[test]
    fn no_hardware_driver_opens_but_the_graphics_surface() {
        const OPEN: &str = r"
ObjC.import('Foundation'); ObjC.import('IOKit');
ObjC.bindFunction('IOServiceMatching',['id',['char *']]); ObjC.bindFunction('IOServiceGetMatchingService',['unsigned int',['unsigned int','id']]);
ObjC.bindFunction('IOServiceOpen',['int',['unsigned int','unsigned int','unsigned int','unsigned int *']]); ObjC.bindFunction('mach_task_self',['unsigned int',[]]);
function run(argv){ return argv.map(n=>{ const s=$.IOServiceGetMatchingService(0,$.IOServiceMatching(n)); if(!s) return n+' none'; const c=Ref('unsigned int'); return n+' '+($.IOServiceOpen(s,$.mach_task_self(),0,c)===0?'opened':'shut') }).join(', ') }";
        let drivers = ["-l", "JavaScript", "-e", OPEN, "IOHIDUserDevice", "IOUSBHostDevice", "AppleKeyStore", "IOSurfaceRoot"];
        let outside = Command::new("/usr/bin/osascript").args(drivers).output().unwrap();
        assert!(String::from_utf8_lossy(&outside.stdout).contains("AppleKeyStore opened"), "outside a run they open, so this test can see it");
        let inside = String::from_utf8_lossy(&Run::new().inside("/usr/bin/osascript", &drivers).stdout).trim().to_owned();
        assert_eq!(inside.matches("opened").count(), 1, "{inside}");
        assert!(inside.contains("IOSurfaceRoot opened"), "{inside}");
    }

    /// The driver that tells about sleep, opened and closed again and never sent anything: a headless browser does not
    /// start without it. Its own file gets it; another program of the same run does not, nor a file of that name the run
    /// could have written itself, nor foreign code put into the browser.
    #[test]
    fn the_sleep_driver_opens_for_the_browser_itself_and_for_nothing_beside_it() {
        const LOOK: &str = r#"
#include <IOKit/IOKitLib.h>
#include <stdio.h>
__attribute__((constructor)) static void look(void) {
  io_connect_t c = 0; int shut = IOServiceOpen(IOServiceGetMatchingService(0, IOServiceMatching("IOPMrootDomain")), mach_task_self(), 0, &c);
  if (!shut) IOServiceClose(c);
  printf(shut ? "shut " : "opened "); fflush(stdout); }
#ifndef LIBRARY
int main(void) { return 0; }
#endif"#;
        // Asks for the faults of a program it starts (never one of Apple's: that ends the asker), and for its own, which what it starts would inherit.
        const HOLD: &str = r#"
#include <mach/mach.h>
#include <spawn.h>
#include <stdio.h>
#include <sys/wait.h>
extern char **environ;
int main(void) {
  char *start[] = {START, 0}; pid_t child; mach_port_t faults; posix_spawnattr_t how;
  mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &faults); mach_port_insert_right(mach_task_self(), faults, faults, MACH_MSG_TYPE_MAKE_SEND);
  posix_spawnattr_init(&how); posix_spawnattr_setexceptionports_np(&how, EXC_MASK_BAD_ACCESS, faults, EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES, THREAD_STATE_NONE);
  int started = posix_spawn(&child, start[0], 0, &how, start, environ); if (!started) waitpid(child, 0, 0);
  int own = task_set_exception_ports(mach_task_self(), EXC_MASK_BAD_ACCESS, faults, EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES, THREAD_STATE_NONE);
  printf("%s %s", started ? "refused" : "held", own ? "refused" : "held"); return 0; }"#;
        let place = tempfile::tempdir().unwrap();
        let place = fs::canonicalize(place.path()).unwrap();
        let (own, given) = (place.join("own"), place.join("given"));
        for folder in [&own, &given] {
            fs::create_dir(folder).unwrap();
        }
        let source = place.join("look.c");
        fs::write(&source, LOOK).unwrap();
        let (browser, other, planted, library) = (given.join("chrome-headless-shell"), given.join("other"), own.join("chrome-headless-shell"), own.join("in.dylib"));
        let build = |source: &Path, to: &Path, more: &[&str]| assert!(Command::new("/usr/bin/cc").args(more).args(["-framework", "IOKit", "-framework", "CoreFoundation", "-o"]).arg(to).arg(source).status().unwrap().success());
        build(&source, &browser, &[]);
        build(&source, &library, &["-dynamiclib", "-DLIBRARY"]);
        let (hold, holder) = (place.join("hold.c"), given.join("holder"));
        fs::write(&hold, HOLD).unwrap();
        build(&hold, &holder, &[&format!("-DSTART=\"{}\"", other.display())]);
        for copy in [&other, &planted] {
            fs::copy(&browser, copy).unwrap();
        }
        let reads = Reads { folders: vec![own.clone(), given.clone()], files: vec![browser.clone(), other.clone(), planted.clone()], writable: vec![own.clone()], ..Reads::default() };
        let profile = sbpl().render(&Reach { ports: &[], containment: None, reads: &reads, executable: Path::new("/bin/sh") }).unwrap();
        // Through env, so that the system's own starter does not drop the library's name.
        let said = |profile: &str, program: &Path, library: Option<&Path>| {
            let mut run = Command::new(SANDBOX);
            run.args(["-p", profile, "/bin/sh", "-c", "[ -z \"$2\" ] || export DYLD_INSERT_LIBRARIES=\"$2\"; exec \"$1\"", "sh"]).arg(program).args(library);
            let out = run.current_dir(&own).stdin(Stdio::null()).output().unwrap();
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        const OPEN: &str = "(version 1)(allow default)";
        assert_eq!((said(OPEN, &other, None), said(OPEN, &browser, Some(&library))), ("opened".to_owned(), "opened opened".to_owned()), "outside a run it opens, for foreign code too, so this test can see it");
        assert_eq!(said(&profile, &browser, None), "opened");
        assert_eq!(said(&profile, &other, None), "shut");
        assert_eq!(said(&profile, &planted, None), "shut");
        assert_eq!(said(&profile, &browser, Some(&library)), "", "foreign code ran in the browser");
        assert_eq!((said(OPEN, &holder, None), said(&profile, &holder, None)), ("opened held held".to_owned(), "refused refused".to_owned()), "a program of the run could take hold of the browser");
        // The program a run starts gets it the same way; a strict tool never does.
        let started = Reads { folders: vec![given.clone()], ..Reads::default() };
        assert_eq!(said(&sbpl().render(&Reach { ports: &[], containment: None, reads: &started, executable: &browser }).unwrap().replace("(deny file-read*)", ""), &browser, None), "opened");
        let held = containment(Vec::new());
        assert!(!sbpl().render(&Reach { ports: &[], containment: Some(&held), reads: &Reads::default(), executable: &browser }).unwrap().contains("RootDomain"));
    }

    /// A terminal is a file under /dev that every program of the person may read: a run of either kind that reads it gets
    /// what is typed there, passwords too. The terminal here is one this test opens.
    #[test]
    fn what_is_typed_in_another_terminal_is_read_by_neither_kind_of_run() {
        use std::{io::{Read as _, Write as _}, os::fd::FromRawFd};
        let read_with = |profile: &str| {
            let (mut master, mut slave) = (0, 0);
            let mut name = [0 as c_char; 128];
            // SAFETY: the places live through the calls; the two descriptors are new and owned only here.
            let (mut keys, terminal) = unsafe {
                assert_eq!(libc::openpty(&mut master, &mut slave, name.as_mut_ptr(), std::ptr::null_mut(), std::ptr::null_mut()), 0);
                (fs::File::from_raw_fd(master), fs::File::from_raw_fd(slave))
            };
            // SAFETY: openpty wrote a name that ends in a zero byte.
            let name = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }.to_str().unwrap().to_owned();
            let mut reader = Command::new(SANDBOX).args(["-p", profile, "/bin/dd", &format!("if={name}"), "bs=1", "count=5"])
                .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
            sleep(Duration::from_millis(500));
            keys.write_all(b"typed\n").unwrap();
            sleep(Duration::from_millis(500));
            let _ = reader.kill();
            let _ = reader.wait();
            drop(terminal);
            let mut read = Vec::new();
            reader.stdout.take().unwrap().read_to_end(&mut read).unwrap();
            read == b"typed"
        };
        assert!(read_with("(version 1)(allow default)"), "with no walls the terminal is read, so this test can see it");
        assert!(!read_with(&Run::new().profile), "an ordinary run read another terminal");
        let held = containment(Vec::new());
        let strict = sbpl().render(&Reach { ports: &[], containment: Some(&held), reads: &Reads::default(), executable: Path::new("/bin/dd") }).unwrap();
        assert!(!read_with(&strict), "a computer run read another terminal");
    }

    #[test]
    fn this_computer_says_it_holds_every_wall() {
        assert!(sbpl().holds_every_wall());
    }

    #[test]
    fn a_run_still_learns_who_it_runs_for() {
        let asked = Run::new().inside("/usr/bin/id", &["-un"]);
        assert!(asked.status.success() && !asked.stdout.is_empty(), "{}", String::from_utf8_lossy(&asked.stderr));
    }
}
