// The Linux binding's own checks: what it renders and refuses, and, on a Linux computer whose kernel has Landlock's TCP
// rules, real processes: one with no ports makes no socket, one with a port reaches that loopback port and no other.

use super::*;
use computer_binding::{Containment, Reach, Reads};
use std::path::{Path, PathBuf};

fn reach(ports: &[u16]) -> String {
    reaches(ports, &Reads::default())
}

fn reaches(ports: &[u16], reads: &Reads) -> String {
    binding().unwrap().render(&Reach { ports, containment: None, reads, executable: Path::new("/bin/sh") }).unwrap()
}

#[test]
fn it_renders_exactly_the_ports_and_refuses_a_capability_and_a_boundary_it_did_not_write() {
    let landlock = binding().unwrap();
    assert_eq!(landlock.implementation(), "landlock");
    assert!(landlock.report().capabilities.is_empty() && landlock.report().programs.is_empty(), "it offers no capability");
    assert_eq!(reach(&[]), "landlock-v2 ports=\nfile /bin/sh");
    assert_eq!(reach(&[8080, 41000]), "landlock-v2 ports=8080,41000\nfile /bin/sh");
    assert_eq!(parsed(&reach(&[8080, 41000])).map(|(ports, _)| ports), Some(vec![8080, 41000]));
    // A computer run that is granted nothing reads and writes its private folders and reads its program's files; one that holds
    // a capability, or says a second time what it reads, is refused.
    let strict = |containment: &Containment, reads: &Reads| landlock.render(&Reach { ports: &[], containment: Some(containment), reads, executable: Path::new("/bin/sh") });
    let runtime = Runtime { read_files: vec!["/opt/p/bin/b".into()], read_folders: vec!["/opt/p/lib".into()], programs: vec!["/opt/p/bin/b".into()] };
    let nothing = Containment { private: vec!["/private/run".into()], home: "/home/someone".into(), runtime, ..Containment::default() };
    let starts = landlock.holds_every_wall().then(|| "landlock-v2 ports=\nfile /bin/sh\nfile /opt/p/bin/b\nfolder /opt/p/lib\nfolder /private/run\nwrite /private/run".to_owned()).ok_or(Refused::Unavailable);
    assert_eq!(strict(&nothing, &Reads::default()), starts, "none starts where a wall is missing");
    assert_eq!(strict(&nothing, &Reads { files: vec!["/etc/shadow".into()], ..Reads::default() }), Err(Refused::Invalid));
    let holds = Containment { capabilities: vec![computer_binding::Granted { id: "read-a-folder".into(), ..Default::default() }], ..nothing.clone() };
    assert_eq!(strict(&holds, &Reads::default()), Err(Refused::Unavailable));
    assert_eq!(landlock.render(&Reach { ports: &[0], containment: None, reads: &Reads::default(), executable: Path::new("/bin/sh") }), Err(Refused::Invalid));
    for other in ["", "(version 1)(allow default)", "landlock-v2 ports=0", "landlock-v2 ports=080", "landlock-v2 ports=1,,2",
        "landlock-v2 ports= 1", "landlock-v2 ports=70000", "landlock-v2 ports=-1", "landlock-v1 ports="] {
        assert_eq!(ports_of(other), None, "{other:?}");
        assert_eq!(parsed(other), None, "{other:?}");
    }
    assert!(!landlock.admits("read-a-folder"));
}

#[test]
fn the_reads_are_rendered_sorted_without_repeats_and_read_back_exactly() {
    let reads = Reads {
        folders: vec![PathBuf::from("/private/run"), PathBuf::from("/opt/programs/abc"), PathBuf::from("/private/run")],
        files: vec![PathBuf::from("/opt/lib/a.so")],
        listed: vec![PathBuf::from("/proc")],
        writable: vec![PathBuf::from("/private/run"), PathBuf::from("/private/run")],
        unwritable: Vec::new(),
    };
    let boundary = reaches(&[4100], &reads);
    assert_eq!(boundary, "landlock-v2 ports=4100\nfile /bin/sh\nfile /opt/lib/a.so\nfolder /opt/programs/abc\nfolder /private/run\nnames /proc\nwrite /private/run");
    let (ports, allowed) = parsed(&boundary).unwrap();
    assert_eq!(ports, vec![4100]);
    assert_eq!(allowed.folders, vec![PathBuf::from("/opt/programs/abc"), PathBuf::from("/private/run")]);
    assert_eq!(allowed.files, vec![PathBuf::from("/bin/sh"), PathBuf::from("/opt/lib/a.so")]);
    assert_eq!(allowed.listed, vec![PathBuf::from("/proc")]);
    assert_eq!(allowed.writable, vec![PathBuf::from("/private/run")]);
    // The same reads in another order are the same boundary.
    let other = Reads { folders: vec![PathBuf::from("/private/run"), PathBuf::from("/opt/programs/abc")], files: vec![PathBuf::from("/opt/lib/a.so")], listed: vec![PathBuf::from("/proc")], writable: vec![PathBuf::from("/private/run")], unwritable: Vec::new() };
    assert_eq!(reaches(&[4100], &other), boundary);
    // A path a line cannot hold is refused when rendered and when read back; a line this binding never writes is not one.
    for bad in ["/a\nb", "relative", "/a\0b"] {
        for reads in [Reads { folders: vec![PathBuf::from(bad)], ..Reads::default() }, Reads { writable: vec![PathBuf::from(bad)], ..Reads::default() }] {
            assert_eq!(binding().unwrap().render(&Reach { ports: &[], containment: None, reads: &reads, executable: Path::new("/bin/sh") }), Err(Refused::Invalid), "{bad:?}");
        }
    }
    for other in ["landlock-v2 ports=\nfolder relative", "landlock-v2 ports=\nroot /", "landlock-v2 ports=\n\nfile /bin/sh", "landlock-v2 ports=\nfolder ",
        "landlock-v2 ports=\nwrite relative", "landlock-v2 ports=\nwrite "] {
        assert_eq!(parsed(other), None, "{other:?}");
    }
}

#[test]
fn only_a_program_the_data_names_needs_more_of_the_system() {
    // The shipped DATA reads, and a headless browser a row declares lists /proc and reads the font settings.
    assert!(data_of(DATA).is_some_and(|programs| !programs.is_empty()));
    let landlock = binding().unwrap();
    let browser = Reads { folders: vec![PathBuf::from("/etc/fonts"), PathBuf::from("/dev/shm")], files: Vec::new(), listed: vec![PathBuf::from("/proc")], writable: vec![PathBuf::from("/dev/shm")], unwritable: Vec::new() };
    for name in ["chrome-headless-shell", "chromium", "google-chrome"] {
        assert_eq!(landlock.program_reads(name), browser, "{name}");
    }
    // Any other program (the node or python a row runs, a name the DATA does not hold) needs nothing more.
    for name in ["node", "python3", "sh", "", "chrome-headless-shell2", "/usr/bin/chromium"] {
        assert_eq!(landlock.program_reads(name), Reads::default(), "{name}");
    }
    // DATA that names a path that is not absolute, or a row with no name, gives no program anything.
    assert!(data_of(r#"{"programs":[{"names":["x"],"listed":["proc"]}]}"#).is_none());
    assert!(data_of(r#"{"programs":[{"names":[],"listed":["/proc"]}]}"#).is_none());
    assert!(data_of(r#"{"programs":[{"names":["x"],"writable":["shm"]}]}"#).is_none());
}

#[test]
fn a_programs_files_are_the_folders_and_programs_its_card_names() {
    let place = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(place.path()).unwrap().join("program");
    for folder in ["bin", "lib/python3.12", "lib/python3.13", "other"] {
        std::fs::create_dir_all(home.join(folder)).unwrap();
    }
    for file in ["bin/python3.12", "bin/helper"] {
        std::fs::write(home.join(file), "").unwrap();
    }
    std::os::unix::fs::symlink(home.join("bin/python3.12"), home.join("python")).unwrap();
    let landlock = binding().unwrap();
    let found = landlock.runtime(&home.join("python"), &[RuntimeFolder::BesideReal(Path::new("../lib/{executable_name}")), RuntimeFolder::BesideChosen(Path::new("oth*"))], &["helper".into()]).unwrap();
    assert_eq!(found, Runtime { read_folders: vec![home.join("lib/python3.12"), home.join("other")], read_files: vec![home.join("bin/helper")], programs: vec![home.join("bin/helper")] });
    assert_eq!(landlock.runtime(&home.join("python"), &[], &[]), Ok(Runtime::default()));
    assert!(landlock.runtime(&home.join("python"), &[RuntimeFolder::BesideReal(Path::new("../missing"))], &[]).is_err());
    assert!(landlock.runtime(&home.join("python"), &[], &["missing".into()]).is_err());
    assert!(landlock.runtime(&home.join("python"), &[RuntimeFolder::BesideReal(Path::new("../../../../../../../../../../../.."))], &[]).is_err(), "never the whole disk");
}

/// A card may name what is beside its program or beside the program's folder, and nothing further away.
#[test]
fn a_card_names_folders_of_its_programs_installation_only() {
    let place = tempfile::tempdir().unwrap();
    let place = std::fs::canonicalize(place.path()).unwrap();
    for folder in ["app/bin/_internal", "app/lib/python3.12", "app/share", "app/private", "beside"] {
        std::fs::create_dir_all(place.join(folder)).unwrap();
    }
    let program = place.join("app/bin/program");
    std::fs::write(&program, "").unwrap();
    let found = |named: &str| RuntimeFolder::BesideReal(Path::new(named)).found(&program, &program);
    assert_eq!(found("_internal"), Some(vec![place.join("app/bin/_internal")]));
    assert_eq!(found("../lib"), Some(vec![place.join("app/lib")]));
    assert_eq!(found("../lib/{executable_name}"), None);
    assert_eq!(found("../lib/python*"), Some(vec![place.join("app/lib/python3.12")]));
    assert_eq!(found(".."), Some(vec![place.join("app")]));
    for outside in ["../..", "../../beside", "../lib/../../beside", "_internal/../../../beside", "/etc", "../share", "../private", "../*"] {
        assert!(found(outside).is_none(), "{outside}");
    }
    // Where many programs live side by side with what they keep, nobody gets all of it.
    std::fs::create_dir(place.join("app/var")).unwrap();
    assert_eq!((found(".."), found("../lib")), (None, Some(vec![place.join("app/lib")])));
    // A program in the person's home, or in a folder of it, gives nobody that home.
    let home = std::env::home_dir().unwrap();
    for (program, named) in [(home.join("bin/program"), "../.ssh"), (home.join("program"), ".ssh"), ("/bin/program".into(), "../etc")] {
        assert!(RuntimeFolder::BesideReal(Path::new(named)).found(&program, &program).is_none(), "{}", program.display());
    }
}

#[test]
fn only_an_explicit_runtime_glob_selects_an_external_alias_target() {
    use std::os::unix::fs::symlink;
    let home = tempfile::tempdir().unwrap();
    let runtime = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(home.path().join("lib/python3.14")).unwrap();
    std::fs::create_dir_all(runtime.path().join("site-packages")).unwrap();
    std::fs::write(runtime.path().join("site-packages/blake3.py"), "runtime").unwrap();
    std::fs::write(home.path().join("library"), "not a directory").unwrap();
    symlink(home.path().join("library"), home.path().join("lib/library-alias")).unwrap();
    symlink(runtime.path().join("site-packages"), home.path().join("lib/python3.14/site-packages")).unwrap();
    let program = home.path().join("program");
    std::fs::write(&program, "").unwrap();
    let named = || RuntimeFolder::BesideReal(Path::new("lib/*/site-packages")).found(&program, &program).unwrap();
    assert_eq!(named(), vec![std::fs::canonicalize(runtime.path().join("site-packages")).unwrap()]);

    let unrelated = tempfile::tempdir().unwrap();
    symlink(unrelated.path(), home.path().join("lib/private")).unwrap();
    assert_eq!(named().len(), 1);
}

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
mod on_linux {
    use super::*;
    use computer_binding::Launch;
    use std::{fs::File, io::Read as _};

    /// Run `script` under `sh` with `boundary`, and answer its exit code and what it wrote.
    fn run(boundary: &str, script: &str) -> (i32, String) {
        let launch = Launch { boundary, executable: Path::new("/bin/sh"), args: &["-c".to_owned(), script.to_owned()],
            environment: &[("PATH", "/usr/bin:/bin:/usr/local/bin")], cwd: Path::new("/"), input: false, given: &[], run: None };
        let mut started = binding().unwrap().start(&launch).unwrap_or_else(|refused| panic!("{refused:?}"));
        let (mut out, mut err) = (String::new(), String::new());
        started.stdout.read_to_string(&mut out).unwrap();
        started.stderr.read_to_string(&mut err).unwrap();
        let mut status = 0;
        // SAFETY: waits for the child this test started.
        unsafe { libc::waitpid(started.pid as i32, &mut status, 0) };
        (libc::WEXITSTATUS(status), format!("{out}{err}"))
    }

    fn python() -> Option<&'static str> {
        ["/usr/local/bin/python3", "/usr/bin/python3"].into_iter().find(|path| Path::new(path).is_file())
    }

    /// A python3 line that tries `socket(family, type)` and prints `made` or the refusal's errno name.
    fn make(family: &str, kind: &str) -> String {
        format!("{} -c 'import socket,errno\ntry:\n  socket.socket(socket.{family}, socket.{kind}); print(\"made\")\nexcept OSError as e: print(errno.errorcode[e.errno])'",
            python().unwrap())
    }

    #[test]
    fn a_run_with_no_ports_starts_leads_its_own_group_and_makes_no_socket() {
        let (code, said) = run(&reach(&[]), "echo started; ps -o pgid= -p $$ >/dev/null 2>&1; exit 7");
        assert_eq!((code, said.trim()), (7, "started"));
        let Some(_) = python() else { return };
        for (family, kind) in [("AF_INET", "SOCK_STREAM"), ("AF_INET", "SOCK_DGRAM"), ("AF_INET6", "SOCK_STREAM"), ("AF_UNIX", "SOCK_STREAM"),
            ("AF_NETLINK", "SOCK_RAW")] {
            let (_, said) = run(&reach(&[]), &make(family, kind));
            assert_eq!(said.trim(), "EACCES", "{family} {kind}");
        }
        // No other process's descriptor or memory may be taken: pidfd_getfd (438 on both architectures) and ptrace answer
        // ENOSYS before the kernel looks at the target.
        let take = format!("{} -c 'import ctypes,os,errno\nc=ctypes.CDLL(None,use_errno=True)\nfd=os.pidfd_open(os.getppid())\nr=c.syscall(438,fd,1,0)\nprint(errno.errorcode[ctypes.get_errno()] if r<0 else \"took\")\nr=c.ptrace(16,os.getppid(),None,None)\nprint(errno.errorcode[ctypes.get_errno()] if r<0 else \"traced\")'",
            python().unwrap());
        assert_eq!(run(&reach(&[]), &take).1.split_whitespace().collect::<Vec<_>>(), vec!["ENOSYS", "ENOSYS"]);
        // A local pair is not a network.
        let script = format!("{} -c 'import socket; socket.socketpair(); print(\"pair\")'", python().unwrap());
        assert_eq!(run(&reach(&[]), &script).1.trim(), "pair");
    }

    /// When the memory the engine and its runs share runs out, the kernel ends the run, never the engine (linux.rs
    /// `RUN_ENDS_FIRST`). The
    /// started shell reads its own number with its own builtin (`read`): only the started process's own /proc entry is read.
    #[test]
    fn a_run_is_the_first_the_kernel_ends_when_memory_runs_out() {
        let (code, said) = run(&reach(&[]), "read own < /proc/self/oom_score_adj; echo \"$own\"");
        assert_eq!((code, said.trim()), (0, "1000"));
    }

    /// Every call that sends a signal, tried from inside a run with SIGKILL: each reaches a program the run started and
    /// neither a program outside every run (the engine's place) nor another run. What counts is whether the target ended.
    #[test]
    fn a_run_signals_what_it_started_and_neither_the_engine_nor_another_run() {
        let Some(python) = python() else { return };
        assert_eq!(binding().unwrap().holds_every_wall(), linux::landlock_abi() >= linux::ABI_SCOPED);
        if !binding().unwrap().holds_every_wall() {
            return;
        }
        let send = |how: &str, target: &str| {
            let script = format!(r#"{python} -c '
import ctypes, errno, os, struct, time
c = ctypes.CDLL(None, use_errno=True)
how, target = "{how}", "{target}"
pid = 0 if target == "own" else int(target)
if not pid:
    pid = os.fork()
    if not pid:
        os.setpgid(0, 0)
        time.sleep(30)
        os._exit(0)
    while os.getpgid(pid) != pid: time.sleep(0.01)
info = ctypes.create_string_buffer(struct.pack("iii", 9, 0, -1), 128)
r = dict(
    kill=lambda: c.kill(pid, 9),
    group=lambda: c.kill(-pid, 9),
    tkill=lambda: c.syscall({tkill}, pid, 9),
    tgkill=lambda: c.syscall({tgkill}, pid, pid, 9),
    queue=lambda: c.syscall({queue}, pid, 9, info),
    tgqueue=lambda: c.syscall({tgqueue}, pid, pid, 9, info),
    pidfd=lambda: c.syscall({pidfd}, os.pidfd_open(pid), 9, None, 0),
)[how]()
said = "sent" if r == 0 else errno.errorcode[ctypes.get_errno()]
if target == "own" and r == 0:
    said = "ended" if os.WIFSIGNALED(os.waitpid(pid, 0)[1]) else "stayed"
print(said)'"#, tkill = libc::SYS_tkill, tgkill = libc::SYS_tgkill, queue = libc::SYS_rt_sigqueueinfo,
                tgqueue = libc::SYS_rt_tgsigqueueinfo, pidfd = libc::SYS_pidfd_send_signal);
            run(&reach(&[]), &script).1.trim().to_owned()
        };
        let ended = |pid: i32| {
            std::thread::sleep(std::time::Duration::from_millis(100));
            let mut status = 0;
            // SAFETY: asks about a child this test started, without waiting.
            unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) != 0 }
        };
        let end = |pid: i32| {
            // SAFETY: ends and waits for a child this test started that has not been waited for.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
                libc::waitpid(pid, std::ptr::null_mut(), 0);
            }
        };
        let mut got_out = Vec::new();
        for how in ["kill", "group", "tkill", "tgkill", "queue", "tgqueue", "pidfd"] {
            assert_eq!(send(how, "own"), "ended", "{how}: a run still ends what it started");
            let engine = std::os::unix::process::CommandExt::process_group(std::process::Command::new("/bin/sleep").arg("30"), 0).spawn().unwrap().id() as i32;
            let boundary = reach(&[]);
            let other = binding().unwrap().start(&Launch { boundary: &boundary, executable: Path::new("/bin/sh"), args: &["-c".to_owned(), "exec sleep 30".to_owned()],
                environment: &[("PATH", "/usr/bin:/bin")], cwd: Path::new("/"), input: false, given: &[], run: None }).unwrap();
            for (whose, pid) in [("the engine", engine), ("another run", other.pid as i32)] {
                let said = send(how, &pid.to_string());
                if ended(pid) {
                    got_out.push(format!("{how} ended {whose}"));
                } else {
                    end(pid);
                    if said != "EPERM" {
                        got_out.push(format!("{how} to {whose}: {said}"));
                    }
                }
            }
        }
        assert_eq!(got_out, Vec::<String>::new());
    }

    #[test]
    fn a_run_with_a_port_reaches_that_loopback_port_and_no_other_and_no_datagram() {
        let Some(python) = python() else { return };
        if linux::landlock_abi() < 4 {
            // This kernel has no TCP rules: a run that names ports is refused, never started uncontained.
            let launch = Launch { boundary: &reach(&[1234]), executable: Path::new("/bin/sh"), args: &[], environment: &[],
                cwd: Path::new("/"), input: false, given: &[], run: None };
            assert_eq!(binding().unwrap().start(&launch).err(), Some(Refused::Unavailable));
            return;
        }
        let open = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (port, other_port) = (open.local_addr().unwrap().port(), other.local_addr().unwrap().port());
        let connect = |to: u16| format!("{python} -c 'import socket,errno\ntry:\n  socket.create_connection((\"127.0.0.1\", {to}), 5); print(\"reached\")\nexcept OSError as e: print(errno.errorcode[e.errno])'");
        assert_eq!(run(&reach(&[port]), &connect(port)).1.trim(), "reached");
        assert_eq!(run(&reach(&[port]), &connect(other_port)).1.trim(), "EACCES");
        assert_eq!(run(&reach(&[port]), &make("AF_INET", "SOCK_DGRAM")).1.trim(), "EACCES");
        assert_eq!(run(&reach(&[port]), &make("AF_UNIX", "SOCK_STREAM")).1.trim(), "EACCES");
        // No port may be bound, and no Fast Open send connects around the rule.
        let bind = format!("{python} -c 'import socket,errno\ns=socket.socket()\ntry:\n  s.bind((\"127.0.0.1\", 0)); s.listen(); print(\"bound\")\nexcept OSError as e: print(errno.errorcode[e.errno])'");
        assert_eq!(run(&reach(&[port]), &bind).1.trim(), "EACCES");
        let fast = format!("{python} -c 'import socket,errno\ns=socket.socket()\ntry:\n  s.sendto(b\"x\", socket.MSG_FASTOPEN, (\"127.0.0.1\", {other_port})); print(\"sent\")\nexcept OSError as e: print(errno.errorcode[e.errno])'");
        assert_eq!(run(&reach(&[port]), &fast).1.trim(), "EACCES");
    }

    /// A real process on this kernel reads its own folder and what the system starts a program with, and nothing beside them:
    /// a file next to its folder, a folder's list of names, another process's /proc entry, /proc's own list of names.
    #[test]
    fn a_run_reads_its_own_folder_and_the_systems_start_up_files_and_nothing_beside_them() {
        let place = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(place.path()).unwrap();
        let (own, beside) = (root.join("own"), root.join("beside"));
        std::fs::create_dir_all(&own).unwrap();
        std::fs::create_dir_all(&beside).unwrap();
        std::fs::write(own.join("mine.txt"), "mine").unwrap();
        std::fs::write(beside.join("not-mine.txt"), "not mine").unwrap();
        let single = root.join("single.txt");
        std::fs::write(&single, "single").unwrap();
        let reads = Reads { folders: vec![own.clone()], files: vec![single.clone()], ..Reads::default() };
        let boundary = reaches(&[], &reads);
        let cat = |path: &Path| run(&boundary, &format!("cat '{}'", path.display()));
        assert_eq!(cat(&own.join("mine.txt")), (0, "mine".to_owned()));
        assert_eq!(cat(&single), (0, "single".to_owned()));
        let (code, said) = cat(&beside.join("not-mine.txt"));
        assert!(code != 0 && said.contains("Permission denied"), "a file beside its own folder was read: {said}");
        assert!(run(&boundary, &format!("ls '{}'", beside.display())).0 != 0, "a folder beside its own was listed");
        // The system's start-up files and the process's own /proc entry are read; another process's is not.
        // (`: < file` is the started shell's own read: /proc/self names the process the engine started, not a child it forks.)
        assert_eq!(run(&boundary, ": < /proc/self/status && cat /etc/hosts >/dev/null && ls /usr/bin >/dev/null && echo ok"), (0, "ok\n".to_owned()));
        let (code, said) = run(&boundary, "cat /proc/self/status");
        assert!(code != 0 && said.contains("Permission denied"), "a child process read its own entry, which no rule names: {said}");
        let parent = std::process::id();
        for entry in ["cmdline", "environ", "status", "stat", "maps"] {
            let (code, said) = run(&boundary, &format!("cat /proc/{parent}/{entry}"));
            assert!(code != 0 && said.contains("Permission denied"), "another process's {entry} was read: {said}");
            let (code, said) = run(&boundary, &format!("cat /proc/1/{entry}"));
            assert!(code != 0 && said.contains("Permission denied"), "the first process's {entry} was read: {said}");
        }
        // A run whose row declares no browser does not even list /proc.
        let (code, said) = run(&boundary, "ls /proc");
        assert!(code != 0 && said.contains("Permission denied"), "a run that declares no browser listed /proc: {said}");
        // A folder it reads is not one it writes: a write beside its folder, or in a folder it only reads, is refused.
        for folder in [&beside, &own] {
            let (code, said) = run(&boundary, &format!("echo written > '{}'", folder.join("written.txt").display()));
            assert!(code != 0 && said.contains("Permission denied"), "a write in {} landed: {said}", folder.display());
            assert!(!folder.join("written.txt").exists());
        }
    }

    /// A real process writes beneath its own writable folders and nowhere else (Dec 2 2026: before it, a Linux run wrote
    /// anywhere its OS user could). A source tree it reads and starts (here `tree`, read whole) is read and started, and
    /// never written, emptied, renamed into or removed from; a file it reads alone cannot be emptied; the system's empty
    /// devices are written; a folder beside its own is not.
    #[test]
    fn a_run_writes_only_beneath_its_own_folders() {
        if linux::landlock_abi() < linux::ABI_WRITES {
            // This kernel cannot refuse a truncate: every run is refused by name, never started with writes uncontained.
            let launch = Launch { boundary: &reach(&[]), executable: Path::new("/bin/sh"), args: &[], environment: &[],
                cwd: Path::new("/"), input: false, given: &[], run: None };
            assert_eq!(binding().unwrap().start(&launch).err(), Some(Refused::WritesNotContained));
            return;
        }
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
        let reads = Reads {
            folders: vec![own.clone(), kept.clone(), tree.clone()],
            files: vec![single.clone()],
            writable: vec![own.clone(), kept.clone()],
            ..Reads::default()
        };
        let boundary = reaches(&[], &reads.settled());
        let at = |path: &Path| path.display().to_string();
        // Its own folders: make, write, append, make a folder, rename within and across them, remove.
        let script = format!(
            "set -e; echo one > '{o}/a.txt'; echo two >> '{o}/a.txt'; mkdir '{o}/sub'; mv '{o}/a.txt' '{o}/sub/b.txt'; \
             cp '{o}/sub/b.txt' '{k}/c.txt'; : > '{k}/c.txt'; rm '{o}/sub/b.txt'; rmdir '{o}/sub'; echo ok > /dev/null; echo done",
            o = at(&own), k = at(&kept));
        assert_eq!(run(&boundary, &script), (0, "done\n".to_owned()));
        // Its own outputs, reopened by name, are written: they are the pipes it was given, not a place on disk.
        assert_eq!(run(&boundary, "echo out > /dev/stdout; echo err > /dev/stderr; echo fd > /dev/fd/1"), (0, "out\nfd\nerr\n".to_owned()));
        assert_eq!(std::fs::read_to_string(kept.join("c.txt")).unwrap(), "");
        // The tree it reads and starts from: read and started, never written.
        assert_eq!(run(&boundary, &format!("cat '{t}/kept.txt' && /bin/sh '{t}/start.sh'", t = at(&tree))), (0, "keptstarted-from-the-tree\n".to_owned()));
        let refused = |script: String| {
            let (code, said) = run(&boundary, &script);
            assert!(code != 0 && (said.contains("ermission denied") || said.contains("Operation not permitted")), "{script}: {code} {said}");
        };
        for script in [
            format!("echo x > '{}/new.txt'", at(&tree)),
            format!("echo x >> '{}/kept.txt'", at(&tree)),
            format!(": > '{}/kept.txt'", at(&tree)),
            format!("truncate -s 0 '{}/kept.txt'", at(&tree)),
            format!("rm '{}/kept.txt'", at(&tree)),
            format!("mkdir '{}/made'", at(&tree)),
            format!("mv '{}/kept.txt' '{}/moved.txt'", at(&tree), at(&own)),
            format!("echo x > '{}/start.sh'", at(&tree)),
            format!("ln -s /etc/passwd '{}/link'", at(&tree)),
            format!(": > '{}'", at(&single)),
            format!("echo x > '{}/new.txt'", at(&beside)),
            format!("echo x > '{}/escaped.txt'", at(&root)),
            "echo x > /tmp/trillion-landlock-write-check".to_owned(),
        ] {
            refused(script);
        }
        assert_eq!(std::fs::read_to_string(tree.join("kept.txt")).unwrap(), "kept", "the tree is as it was");
        assert_eq!(std::fs::read_to_string(&single).unwrap(), "single");
        for made in [tree.join("new.txt"), tree.join("made"), tree.join("link"), beside.join("new.txt"), root.join("escaped.txt"), own.join("moved.txt")] {
            assert!(!made.exists(), "{} was made", made.display());
        }
        assert!(!Path::new("/tmp/trillion-landlock-write-check").exists());
        // A child the run starts is held to the same domain.
        refused(format!("/bin/sh -c \"echo x > '{}/child.txt'\"", at(&beside)));
    }

    /// A run whose row declares a headless browser (`program_reads`) lists the names in /proc, and that is all: it reads
    /// no file of another process, where another process's links point (its program, its folder, its open files), which
    /// the kernel guards by ptrace access, is not read, and none of its open files is opened through /proc.
    #[test]
    fn a_browser_run_lists_proc_and_reads_nothing_of_another_process() {
        let mut reads = Reads::default();
        reads.add(binding().unwrap().program_reads("chrome-headless-shell"));
        let boundary = reaches(&[], &reads.settled());
        // A browser writes its shared memory in /dev/shm, when the computer has it.
        if Path::new("/dev/shm").is_dir() {
            let made = format!("/dev/shm/trillion-landlock-{}", std::process::id());
            assert_eq!(run(&boundary, &format!("echo x > {made} && rm {made} && echo ok")), (0, "ok\n".to_owned()));
        }
        let parent = std::process::id();
        let (code, said) = run(&boundary, &format!("ls /proc | grep -x {parent}"));
        assert_eq!((code, said.trim()), (0, parent.to_string().as_str()), "/proc was not listed");
        for pid in [parent, 1] {
            for entry in ["cmdline", "environ", "status", "stat", "maps"] {
                let (code, said) = run(&boundary, &format!("cat /proc/{pid}/{entry}"));
                assert!(code != 0 && said.contains("Permission denied"), "process {pid}'s {entry} was read: {said}");
            }
            for link in ["exe", "cwd", "root", "fd/0", "fd/1"] {
                let (code, said) = run(&boundary, &format!("readlink /proc/{pid}/{link}"));
                assert!(code != 0 && said.is_empty(), "where process {pid}'s {link} points was read: {said}");
            }
            let (code, said) = run(&boundary, &format!("cat /proc/{pid}/fd/0 </dev/null"));
            assert!(code != 0 && said.contains("Permission denied"), "process {pid}'s open file was opened: {said}");
        }
        // The font settings are read when the computer has them.
        if Path::new("/etc/fonts").is_dir() {
            assert_eq!(run(&boundary, "ls /etc/fonts >/dev/null && echo ok"), (0, "ok\n".to_owned()));
        }
    }

    #[test]
    fn a_run_starts_with_only_its_given_descriptors() {
        let (read, write) = {
            let mut ends = [0; 2];
            // SAFETY: pipe(2) writes two descriptors this test then owns.
            assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
            // SAFETY: just returned by pipe(2).
            unsafe { (File::from_raw_fd(ends[0]), File::from_raw_fd(ends[1])) }
        };
        use std::{io::Write as _, os::fd::FromRawFd as _};
        let stray = File::open("/dev/null").unwrap();
        let script = "cat <&3; for each in /proc/self/fd/*; do printf '%s ' \"${each##*/}\"; done".to_owned();
        let launch = Launch { boundary: &reach(&[]), executable: Path::new("/bin/sh"), args: &["-c".to_owned(), script],
            environment: &[("PATH", "/usr/bin:/bin")], cwd: Path::new("/"), input: false, given: &[(3, &read)], run: None };
        let mut started = binding().unwrap().start(&launch).unwrap();
        drop(read);
        let mut write = write;
        write.write_all(b"given ").unwrap();
        drop(write);
        let mut out = String::new();
        started.stdout.read_to_string(&mut out).unwrap();
        // SAFETY: waits for the child this test started.
        unsafe { libc::waitpid(started.pid as i32, std::ptr::null_mut(), 0) };
        // 0-2, the given 3, and the one the shell's own glob opens to read the folder.
        assert!(out.starts_with("given 0 1 2 3 "), "{out}");
        assert!(out.split_whitespace().count() <= 6, "{out}");
        drop(stray);
    }

    /// Beats into `file` until it ends, at most a minute, after leaving its group and its parent.
    fn moves_away(python: &str, file: &Path) -> String {
        format!("{python} -c 'import os,time\nif os.fork() == 0:\n  os.setsid()\n  if os.fork(): os._exit(0)\n  os.close(1); os.close(2)\n  for _ in range(1200):\n    open(\"{0}\",\"a\").write(\"x\"); time.sleep(0.05)\n  os._exit(0)\nos.wait()\nwhile not os.path.exists(\"{0}\"): time.sleep(0.01)'", file.display())
    }

    fn beats(file: &Path) -> bool {
        let length = || std::fs::metadata(file).map_or(0, |facts| facts.len());
        let before = length();
        std::thread::sleep(std::time::Duration::from_millis(1500));
        length() > before
    }

    fn run_number(number: u64) -> Runs {
        Runs { engine: (std::process::id(), (1, 1)), only: Some(number) }
    }

    fn start(place: &Path, script: &str, run: Runs) -> Started {
        let place = std::fs::canonicalize(place).unwrap();
        let boundary = reaches(&[], &Reads { folders: vec![place.clone()], writable: vec![place.clone()], ..Reads::default() });
        binding().unwrap().start(&Launch { boundary: &boundary, executable: Path::new("/bin/sh"), args: &["-c".to_owned(), script.to_owned()],
            environment: &[("PATH", "/usr/bin:/bin")], cwd: &place, input: false, given: &[], run: Some(run) }).ok().unwrap()
    }

    fn reap(pid: u32) -> i32 {
        let mut status = 0;
        // SAFETY: waits for a child this test started and has not waited for.
        unsafe { libc::waitpid(pid as i32, &mut status, 0) };
        status
    }

    #[test]
    fn everything_a_run_started_ends_wherever_it_moved_and_nothing_else_does() {
        let Some(python) = python() else { return };
        if linux::landlock_abi() < linux::ABI_SCOPED {
            assert!(!binding().unwrap().ends_what_moved_away());
            return;
        }
        assert!(binding().unwrap().ends_what_moved_away());
        let place = tempfile::tempdir().unwrap();
        let file = |name: &str| place.path().join(name);
        let mut outside = std::process::Command::new("/bin/sh").args(["-c", &moves_away(python, &file("outside"))]).spawn().unwrap();
        outside.wait().unwrap();
        let mut other = start(place.path(), &moves_away(python, &file("other")), run_number(2));
        // What it says ends with it, although its ender still waits.
        let mut run = start(place.path(), &format!("{}; echo answer", moves_away(python, &file("run"))), run_number(1));
        let mut said = String::new();
        run.stdout.read_to_string(&mut said).unwrap();
        assert_eq!(said, "answer\n");
        other.stdout.read_to_string(&mut said).unwrap();
        assert!(beats(&file("run")) && beats(&file("other")) && beats(&file("outside")));
        assert_eq!(binding().unwrap().end(&run_number(1)), Some(true));
        assert_eq!(reap(run.pid), 0, "it had ended by itself before");
        assert!(!beats(&file("run")), "what moved away is ended");
        assert!(beats(&file("other")) && beats(&file("outside")), "nobody else is");
        assert_eq!(binding().unwrap().end(&run_number(1)), None, "a run it no longer knows");
        // An engine that stops ends every run it has.
        assert_eq!(binding().unwrap().end(&Runs { only: None, ..run_number(2) }), Some(true));
        reap(other.pid);
        assert!(!beats(&file("other")) && beats(&file("outside")));
        // The one outside is this test's own; it ends once its folder is gone.
    }

    /// Landlock holds signals, not limits: a processor time limit of none ended a program `kill` was refused. Here a number of
    /// open files, set to what it is, so that nothing happens to this test if it is let through.
    #[test]
    fn a_run_limits_only_itself() {
        let Some(python) = python() else { return };
        let script = format!("{python} -c 'import os,resource as r\nn=r.getrlimit(r.RLIMIT_NOFILE)\nr.setrlimit(r.RLIMIT_NOFILE,(64,64)); print(r.getrlimit(r.RLIMIT_NOFILE)[0])\ntry: r.prlimit({0}, r.RLIMIT_NOFILE, r.prlimit({0}, r.RLIMIT_NOFILE)); print(\"reached\")\nexcept PermissionError: print(\"refused\")\ntry: os.sched_setscheduler({0}, os.SCHED_OTHER, os.sched_param(0)); print(\"reached\")\nexcept PermissionError: print(\"refused\")'", std::process::id());
        assert_eq!(run(&reach(&[]), &script), (0, "64\nrefused\nrefused\n".to_owned()));
    }

    #[test]
    fn a_run_without_an_ender_is_never_said_to_have_ended() {
        let without = Runs { engine: (std::process::id(), (1, 2)), only: Some(1) };
        ender::keep(&without, None);
        assert_eq!(ender::end(&Runs { only: None, ..without }), None);
        ender::keep(&without, None);
        assert_eq!(ender::end(&without), None);
    }

    #[test]
    fn a_run_neither_meets_nor_signals_its_ender() {
        let Some(python) = python() else { return };
        if linux::landlock_abi() < linux::ABI_SCOPED {
            return;
        }
        let place = tempfile::tempdir().unwrap();
        let script = format!("while [ ! -s ender ]; do sleep 0.05; done; {python} -c 'import os,errno\ntry: os.wait(); print(\"a child it did not start\")\nexcept ChildProcessError: print(\"no child\")\nfor s in (0, 9):\n  try: os.kill(int(open(\"ender\").read()), s); print(\"reached\")\n  except PermissionError: print(\"refused\")'");
        let mut run = start(place.path(), &script, run_number(11));
        std::fs::write(place.path().join("ender"), ender::number_of(&run_number(11)).to_string()).unwrap();
        let mut said = String::new();
        run.stdout.read_to_string(&mut said).unwrap();
        run.stderr.read_to_string(&mut said).unwrap();
        assert_eq!(said, "no child\nrefused\nrefused\n");
        assert_eq!(binding().unwrap().end(&run_number(11)), Some(true));
        reap(run.pid);
    }

    /// The other half of the next test: an engine of its own process, which is killed.
    #[test]
    #[ignore = "started by the_runs_of_a_killed_engine_end"]
    fn an_engine_to_kill() {
        let place = PathBuf::from(std::env::var("A_PLACE_FOR_AN_ENGINE").unwrap());
        let _run = start(&place, &format!("{}; sleep 60", moves_away(python().unwrap(), &place.join("run"))), run_number(1));
        std::thread::sleep(std::time::Duration::from_secs(60));
    }

    #[test]
    fn the_runs_of_a_killed_engine_end() {
        if python().is_none() || linux::landlock_abi() < linux::ABI_SCOPED {
            return;
        }
        let place = tempfile::tempdir().unwrap();
        let mut engine = std::process::Command::new(std::env::current_exe().unwrap()).args(["--ignored", "--exact", "tests::on_linux::an_engine_to_kill"])
            .env("A_PLACE_FOR_AN_ENGINE", place.path()).stdout(std::process::Stdio::null()).spawn().unwrap();
        let file = place.path().join("run");
        let since = std::time::Instant::now();
        while !file.exists() {
            assert!(since.elapsed().as_secs() < 60, "the run did not begin");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(beats(&file));
        engine.kill().unwrap();
        engine.wait().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert!(!beats(&file));
    }

    /// A computer run that is granted nothing, as a real process: its private folder and nothing beside it.
    #[test]
    fn a_strict_run_reads_and_writes_its_private_folder_and_nothing_beside_it() {
        let place = tempfile::tempdir().unwrap();
        let place = std::fs::canonicalize(place.path()).unwrap();
        std::fs::create_dir(place.join("private")).unwrap();
        std::fs::write(place.join("secret"), "secret").unwrap();
        let containment = Containment { private: vec![place.join("private")], home: place.display().to_string(), ..Containment::default() };
        let boundary = binding().unwrap().render(&Reach { ports: &[], containment: Some(&containment), reads: &Reads::default(), executable: Path::new("/bin/sh") }).unwrap();
        let script = format!("cd {0}/private && echo own > file && cat file; cat {0}/secret; echo x > {0}/beside; ls {0}", place.display());
        let (_, said) = run(&boundary, &script);
        assert!(said.starts_with("own\n") && !said.contains("secret\n") && said.matches("ermission denied").count() == 3, "{said}");
        assert!(!place.join("beside").exists());
    }
}
