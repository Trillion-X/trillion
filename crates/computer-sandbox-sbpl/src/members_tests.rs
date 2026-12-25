// members.rs with real programs, all started here. Whether one runs is read from its heartbeat, a file it adds to every 50 ms,
// never from a list of processes. Each test first compares how many programs would be ended with how many it started.

use super::*;
use crate::{binding, SANDBOX};
use computer_binding::{ComputerBinding as _, Containment, Granted, Launch, Reach, Reads, Started};
use std::{
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread::sleep,
};

/// Beats into the file `$n` for as long as it runs, at most 60 s. `leave` puts it in a session of its own, its parent gone.
const BEATS: &str = r#"use POSIX; sub beat { my $n = shift; for (1..1200) { open(my $f, ">>", $n); print $f "x"; close $f; select(undef, undef, undef, 0.05) } exit }
    sub leave { my $n = shift; if (!fork) { POSIX::setsid(); exit if fork; close STDOUT; close STDERR; beat($n) } wait }"#;

/// An engine no process is: this process with a start of its own for every test, so tests do not find each other's runs.
fn engine() -> (u32, (u64, u64)) {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    (std::process::id(), (1, NEXT.fetch_add(1, Ordering::Relaxed)))
}

struct Tried {
    engine: (u32, (u64, u64)),
    place: tempfile::TempDir,
    outside: Vec<Child>,
}

impl Tried {
    fn new() -> Self {
        Self { engine: engine(), place: tempfile::tempdir().unwrap(), outside: Vec::new() }
    }

    fn folder(&self) -> PathBuf {
        fs::canonicalize(self.place.path()).unwrap()
    }

    fn runs(&self, number: u64) -> Runs {
        Runs { engine: self.engine, only: Some(number) }
    }

    /// Start `script` (after `BEATS`, in the test's folder) as run `number`, held by nothing, by a containment of the
    /// capabilities `held`, or as a container run (`None`).
    fn start(&self, number: u64, held: Option<&[&str]>, script: &str) -> Started {
        let folder = self.folder();
        let reads = Reads { folders: vec![folder.clone()], writable: vec![folder.clone()], ..Reads::default() };
        let held = held.map(|held| Containment {
            capabilities: held.iter().map(|id| Granted { id: (*id).to_owned(), ..Granted::default() }).collect(),
            private: vec![folder.clone()], home: "/Users/example".into(), ..Containment::default()
        });
        let reads = if held.is_some() { Reads::default() } else { reads };
        let program = Path::new("/usr/bin/perl");
        let boundary = binding().unwrap().render(&Reach { ports: &[], containment: held.as_ref(), reads: &reads, executable: program }).unwrap();
        let args = ["-e".to_owned(), format!("{BEATS} {script}")];
        binding().unwrap().start(&Launch { boundary: &boundary, executable: program, args: &args, environment: &[], cwd: &folder,
            input: false, given: &[], run: Some(self.runs(number)) }).ok().unwrap()
    }

    /// The same program outside every run.
    fn outside(&mut self, script: &str) {
        let child = Command::new("/usr/bin/perl").args(["-e", &format!("{BEATS} {script}")]).current_dir(self.folder()).stdin(Stdio::null()).spawn().unwrap();
        self.outside.push(child);
    }

    fn length(&self, name: &str) -> u64 {
        fs::metadata(self.folder().join(name)).map_or(0, |facts| facts.len())
    }

    /// Wait until every one of `names` has begun to beat.
    fn begun(&self, names: &[&str]) {
        let since = Instant::now();
        while names.iter().any(|name| self.length(name) == 0) {
            assert!(since.elapsed() < Duration::from_secs(60), "not begun: {:?}", names.iter().filter(|name| self.length(name) == 0).collect::<Vec<_>>());
            sleep(Duration::from_millis(20));
        }
    }

    /// Which of `names` still beat.
    fn beating(&self, names: &[&str]) -> Vec<String> {
        self.beating_of(names, Duration::ZERO)
    }

    fn beating_of(&self, names: &[&str], patience: Duration) -> Vec<String> {
        let before: Vec<u64> = names.iter().map(|name| self.length(name)).collect();
        sleep(Duration::from_millis(1500));
        let since = Instant::now();
        names.iter().zip(before).filter(|(name, before)| {
            while self.length(name) <= *before && since.elapsed() < patience {
                sleep(Duration::from_millis(50));
            }
            self.length(name) > *before
        }).map(|(name, _)| (*name).to_owned()).collect()
    }

    /// Every one of `names` still beats. One that is silent has 20 s, for the Mac may be busy; one that was ended never beats again.
    fn all_beat(&self, names: &[&str], when: &str) {
        assert_eq!(self.beating_of(names, Duration::from_secs(20)), names, "{when}");
    }

    /// Would `end` end exactly the `started` programs? Nobody is signalled before this holds.
    fn dry(&self, runs: Runs, started: usize) {
        let would = members(&runs, Duration::ZERO).expect("this computer tells who belongs").len();
        eprintln!("dry run {runs:?}: would end {would}, started {started}");
        assert_eq!(would, started);
    }
}

impl Drop for Tried {
    fn drop(&mut self) {
        for child in &mut self.outside {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = end(&Runs { engine: self.engine, only: None });
    }
}

fn reap(started: &Started) {
    // SAFETY: waits for a child this test started and has not waited for.
    unsafe { libc::waitpid(started.pid as i32, std::ptr::null_mut(), 0) };
}

const CONTAINER: Option<&[&str]> = None;
const STRICT: Option<&[&str]> = Some(&[]);
const AS_YOU: Option<&[&str]> = Some(&["use-this-computer-as-you"]);

#[test]
fn everything_a_run_started_ends_wherever_it_moved_and_nothing_else_does() {
    let mut tried = Tried::new();
    tried.outside("beat('outside')");
    tried.outside("leave('outside-moved'); beat('outside-parent')");
    let kinds = [(1, CONTAINER, "container"), (2, STRICT, "strict"), (3, AS_YOU, "as-you"), (4, CONTAINER, "other")];
    let started: Vec<Started> = kinds.iter().map(|(number, held, name)| {
        tried.start(*number, *held, &format!("leave('{name}-moved'); if (!fork) {{ beat('{name}-child') }} beat('{name}')"))
    }).collect();
    let of = |name: &str| ["", "-child", "-moved"].map(|part| format!("{name}{part}"));
    let mut alive: Vec<String> = kinds.iter().flat_map(|(_, _, name)| of(name)).collect();
    alive.extend(["outside", "outside-moved", "outside-parent"].map(str::to_owned));
    tried.begun(&alive.iter().map(String::as_str).collect::<Vec<_>>());
    tried.dry(Runs { engine: tried.engine, only: None }, 12);
    for ((number, _, name), leader) in kinds.iter().zip(&started).take(3) {
        tried.dry(tried.runs(*number), 3);
        assert_eq!(end(&tried.runs(*number)), Some(true), "{name}");
        reap(leader);
        alive.retain(|each| !of(name).contains(each));
        assert_eq!(tried.beating(&of(name).each_ref().map(String::as_str)), Vec::<String>::new(), "left of {name}");
        tried.all_beat(&alive.iter().map(String::as_str).collect::<Vec<_>>(), &format!("after {name} ended"));
    }
    // What an engine that stops, or the next one after a crash, asks for: every run of that engine, by its process alone.
    let every = Runs { engine: tried.engine, only: None };
    tried.dry(every, 3);
    assert_eq!(end(&every), Some(true));
    reap(&started[3]);
    assert_eq!(tried.beating(&alive.iter().map(String::as_str).collect::<Vec<_>>()), ["outside", "outside-moved", "outside-parent"]);
    assert!(!folder(&every).unwrap().exists(), "its marks are gone too");
    let _ = tried.outside.iter_mut().map(Child::kill).count();
    // The moved one outside every run is this test's own and ends by itself; its folder going ends its beat's file.
}

/// With `no` gone, every sandboxed program that may read the marks looks like a member: nobody may be ended then.
#[test]
fn with_a_mark_gone_or_replaced_nobody_belongs() {
    let tried = Tried::new();
    let runs = tried.runs(1);
    let place = Place::open(&runs).unwrap();
    let innocent = Command::new(SANDBOX).args(["-p", "(version 1)(allow default)", "/bin/sleep", "60"]).spawn().unwrap();
    let mut tried = tried;
    tried.outside.push(innocent);
    let process = || token(tried.outside[0].id() as libc::pid_t).unwrap();
    while !sandboxed(&process()) {
        sleep(Duration::from_millis(20));
    }
    sleep(Duration::from_millis(500));
    let innocent = process();
    assert!(!place.of_the_engine(&innocent));
    for replaced in [false, true] {
        fs::remove_file(&place.no.path).unwrap();
        if replaced {
            fs::write(&place.no.path, "").unwrap();
        } else {
            assert!(place.all.readable_by(&innocent) && !place.no.readable_by(&innocent), "it looks like a member, so this test can see it");
        }
        assert!(!place.holds() && !place.of_the_engine(&innocent), "replaced: {replaced}");
        fs::write(&place.no.path, "").unwrap();
    }
    // The next look makes the marks again and answers.
    assert_eq!(members(&runs, Duration::ZERO), Some(Vec::new()));
}

/// What `Look::whole` rests on: macOS says at once who has launchd for a parent, and who has this process.
#[test]
fn what_moved_away_is_listed_under_launchd_and_what_did_not_under_its_parent() {
    let mut tried = Tried::new();
    tried.outside("if (!fork) { POSIX::setsid(); if (!fork) { open(my $f, '>', 'away'); print $f $$; close $f; sleep 20; exit } exit } wait; beat('stays')");
    tried.begun(&["stays", "away"]);
    sleep(Duration::from_millis(100));
    let away: libc::pid_t = fs::read_to_string(tried.folder().join("away")).unwrap().parse().unwrap();
    let stays = tried.outside[0].id() as libc::pid_t;
    let (launchds, own) = (children(1).unwrap(), children(std::process::id()).unwrap());
    assert!(launchds.contains(&away) && !own.contains(&away) && own.contains(&stays) && !launchds.contains(&stays));
    let everyone = everyone().unwrap();
    assert!(everyone.contains(&away) && everyone.contains(&stays) && launchds.len() < everyone.len());
    eprintln!("{} of {} are launchd's", launchds.len(), everyone.len());
}

/// A zombie keeps its place in the list and answers no token, as one does that hangs while it ends: its children are asked.
#[test]
fn the_children_of_one_that_is_ending_are_asked() {
    let mut tried = Tried::new();
    tried.outside("beat('outside')");
    // The run's first process ends and is not cleared away: this test is its parent and waits only below.
    let run = tried.start(1, CONTAINER, "leave('away'); beat('stays') if !fork; exit");
    tried.begun(&["outside", "away", "stays"]);
    let ending = run.pid as libc::pid_t;
    while token(ending).is_some() {
        sleep(Duration::from_millis(10));
    }
    assert!(children(std::process::id()).unwrap().contains(&ending), "it is still listed");
    tried.dry(tried.runs(1), 2);
    assert_eq!(end(&tried.runs(1)), Some(true));
    assert_eq!(tried.beating(&["outside", "away", "stays"]), ["outside"]);
    reap(&run);
}

#[test]
fn a_signal_for_an_earlier_process_of_the_same_number_reaches_nobody() {
    let mut tried = Tried::new();
    tried.outside("beat('outside')");
    tried.begun(&["outside"]);
    let mut earlier = token(tried.outside[0].id() as libc::pid_t).unwrap();
    earlier.0[7] = earlier.0[7].wrapping_sub(1);
    signal(&earlier, libc::SIGKILL);
    assert_eq!(tried.beating(&["outside"]), ["outside"]);
}

/// A run of either kind may end what it started, moved away or not, and no other run's program nor one outside.
#[test]
fn a_strict_run_ends_its_own_and_no_other() {
    let mut tried = Tried::new();
    tried.outside("beat('outside')");
    let other = tried.start(2, STRICT, "beat('other')");
    tried.begun(&["outside", "other"]);
    let script = format!("my $c = fork; if (!$c) {{ POSIX::setsid(); beat('own') }} sleep 1; print kill('KILL', $c), kill('KILL', {}), kill('KILL', {})", tried.outside[0].id(), other.pid);
    let mut own = tried.start(1, STRICT, &script);
    let mut said = String::new();
    std::io::Read::read_to_string(&mut own.stdout, &mut said).unwrap();
    reap(&own);
    assert_eq!(said, "100");
    assert_eq!(tried.beating(&["outside", "other", "own"]), ["outside", "other"]);
    end(&tried.runs(2));
    reap(&other);
}

#[test]
fn a_run_cannot_change_its_marks_and_reads_only_its_own() {
    let tried = Tried::new();
    let place = folder(&tried.runs(1)).unwrap();
    assert!(Place::open(&tried.runs(1)).is_some() && Place::open(&tried.runs(2)).is_some());
    let at = place.display();
    for held in [CONTAINER, STRICT, AS_YOU] {
        let script = format!("for ('all', '1', '2', 'no') {{ print open(my $f, '<', \"{at}/$_\") ? 1 : 0, open(my $g, '>>', \"{at}/$_\") ? 1 : 0, unlink(\"{at}/$_\") ? 1 : 0, ' ' }} print rename('{at}', '{at}x') ? 1 : 0");
        let mut run = tried.start(1, held, &script);
        let mut said = String::new();
        std::io::Read::read_to_string(&mut run.stdout, &mut said).unwrap();
        reap(&run);
        assert_eq!(said, "100 100 000 000 0", "{held:?}");
    }
    assert!(Place::open(&tried.runs(1)).is_some(), "nothing moved");
}

/// Moving a folder above the marks would take them along. The computer is asked instead of trying it: the folders are the
/// person's own, with every engine's marks in them. The marks of another engine are as closed as this one's.
#[test]
fn a_run_cannot_move_the_folders_above_its_marks_nor_touch_another_engines() {
    let (tried, other) = (Tried::new(), Tried::new());
    let (own, others) = (folder(&tried.runs(1)).unwrap(), folder(&other.runs(1)).unwrap());
    assert!(Place::open(&tried.runs(1)).is_some() && Place::open(&other.runs(1)).is_some());
    let may = |process: &Token, operation: &CStr, path: &Path| {
        let path = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: both texts live through the call; a path is what this kind of filter takes.
        unsafe { sandbox_check_by_audit_token(*process, operation.as_ptr(), FILTER_PATH | SANDBOX_CHECK_NO_REPORT, path.as_ptr()) == 0 }
    };
    let every_engine = own.parent().unwrap();
    let temporary = every_engine.parent().unwrap();
    let ordinary = tempfile::NamedTempFile::new_in(temporary).unwrap();
    for (number, held) in [(1, CONTAINER), (2, STRICT), (3, AS_YOU)] {
        let run = tried.start(number, held, "beat('run')");
        tried.begun(&["run"]);
        let process = token(run.pid as libc::pid_t).unwrap();
        for path in [&own, every_engine, temporary, &others, &others.join("all")] {
            assert!(path.exists(), "what is not there is refused to everyone");
            assert!(!may(&process, c"file-write-unlink", path), "{held:?} may move {}", path.display());
        }
        for name in ["all", "no", "1"] {
            assert!(others.join(name).exists());
            assert!(!may(&process, c"file-read-data", &others.join(name)) && !may(&process, c"file-write-create", &others.join(name)), "{held:?} {name}");
        }
        if held == AS_YOU {
            assert!(may(&process, c"file-write-unlink", ordinary.path()), "the temporary folder is still of use");
        }
        end(&tried.runs(number));
        reap(&run);
        fs::remove_file(tried.folder().join("run")).unwrap();
    }
}

/// A rule is about the real place: through a link, or a second name, the answer would be about another file.
#[test]
fn a_mark_reached_through_a_link_is_no_mark() {
    let place = tempfile::tempdir().unwrap();
    let real = fs::canonicalize(place.path()).unwrap().join("real");
    fs::create_dir(&real).unwrap();
    let mark = Mark::at(real.join("all")).unwrap();
    assert!(mark.there_all_along());
    let (moved, linked) = (real.with_file_name("moved"), real.with_file_name("linked"));
    std::os::unix::fs::symlink(&real, &linked).unwrap();
    assert!(Mark::at(linked.join("all")).is_err(), "a folder on the way is a link");
    std::os::unix::fs::symlink(real.join("all"), real.join("link")).unwrap();
    assert!(Mark::at(real.join("link")).is_err(), "the file is a link");
    fs::rename(&real, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &real).unwrap();
    assert!(!mark.there_all_along(), "the same file, but no longer in its place");
    fs::remove_file(&real).unwrap();
    fs::rename(&moved, &real).unwrap();
    assert!(mark.there_all_along());
    fs::hard_link(real.join("all"), real.join("second")).unwrap();
    assert!(!mark.there_all_along() && Mark::at(real.join("second")).is_err(), "a second name");
}

#[test]
fn a_busy_computer_gets_enough_looks_and_none_goes_on_for_ever() {
    let after = Duration::from_secs;
    assert!(!again(QUIET, 3, after(0)), "nobody was found often enough");
    assert!(again(0, 5_000, after(4)) && !again(0, 5_000, after(5)), "a quick computer stops at the bound");
    assert!(again(2, 8, after(18)) && !again(2, LOOKS, after(18)), "a slow one stops when it looked often enough");
    assert!(!again(0, 1, after(30)), "and never goes on past the longest");
}

#[test]
fn this_computer_says_it_ends_what_moved_away() {
    assert!(binding().unwrap().ends_what_moved_away());
}
