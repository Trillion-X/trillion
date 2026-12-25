// What a run leaves behind, by every way a run ends, with real programs started here. Whether one runs is read from its
// heartbeat, a file it adds to every 50 ms, never from a list of processes.

use super::*;
use crate::tool_runs::execute;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use std::{path::Path, sync::atomic::AtomicBool};

/// Beats into the file `$n` for as long as it runs, about three minutes at most. `leave` puts it in a session of its own, its parent gone.
const BEATS: &str = r#"use POSIX; sub beat { my $n = shift; for (1..3600) { open(my $f, ">>", $n); print $f "x"; close $f; select(undef, undef, undef, 0.05) } exit }
    sub leave { my ($n, $held) = @_; if (!fork) { POSIX::setsid(); exit if fork; close STDOUT; close STDERR; open(my $f, ">>", $n); print $f "x"; close $f; my $keep = "x" x ($held || 1); beat($n) } wait }
    sub begun { for (@_) { select(undef, undef, undef, 0.02) until -s $_ } }"#;

fn command(folder: &Path, script: &str) -> ToolCommand {
    super::super::composition::choose_this_computers();
    let folder = fs::canonicalize(folder).unwrap();
    ToolCommand {
        request_key: "what-is-left".into(),
        executable: "/usr/bin/perl".into(),
        args: vec!["-e".into(), format!("{BEATS} {script}")],
        cwd: folder.clone(),
        deadline_ms: 60_000,
        until_ms: None,
        max_output_bytes: 1024,
        max_memory_bytes: None,
        memory_read_every_ms: None,
        open_ended: false,
        network: NetworkPolicy::Deny,
        containment: None,
        reads: Reads { folders: vec![folder.clone()], writable: vec![folder], ..Reads::default() },
        local_doors: Vec::new(),
        environment: BTreeMap::new(),
        stdin: None,
        held: HeldInputs::default(),
        bound: Bound::default(),
        withhold_input: false,
        asked: None,
    }
}

fn beats(file: &Path) -> bool {
    let length = || fs::metadata(file).map_or(0, |facts| facts.len());
    let before = length();
    thread::sleep(Duration::from_millis(1500));
    length() > before
}

struct Outside(std::process::Child);
impl Drop for Outside {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Another run of this program and a program outside every run, both going on while `during` ends other runs.
fn beside_others(during: impl FnOnce()) {
    let folder = tempfile::tempdir().unwrap();
    let (other, outside) = (folder.path().join("other"), folder.path().join("outside"));
    let _outside = Outside(std::process::Command::new("/usr/bin/perl").args(["-e", &format!("{BEATS} beat('outside')")]).current_dir(folder.path()).spawn().unwrap());
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    // It outlasts `during` on a slow computer too: with one minute, a crowded Linux computer ended it before it was stopped here.
    let (command, flag) = (ToolCommand { deadline_ms: 180_000, ..command(folder.path(), "leave('other'); sleep 180") }, stop.clone());
    let run = thread::spawn(move || {
        super::super::composition::choose_this_computers();
        execute_with_cancel(&command, &*flag).unwrap()
    });
    let since = Instant::now();
    while !(other.exists() && outside.exists()) {
        assert!(!run.is_finished() && since.elapsed() < Duration::from_secs(60), "the other run did not begin");
        thread::sleep(POLL);
    }
    during();
    assert!(beats(&other) && beats(&outside), "a program that was not the ended runs' was ended");
    stop.store(true, Ordering::Release);
    assert_eq!(run.join().unwrap().reason, StopReason::Cancelled);
    assert_eq!(beats(&other), !ends_all(), "where nobody can tell whose a moved program is, it stays");
}

/// Whether this computer ends a program that moved away: a Mac, and Linux from 6.12 on.
fn ends_all() -> bool {
    super::super::binding().unwrap().ends_what_moved_away()
}

/// A program that moved away is ended, or the report says that only the group was.
fn left(report: &ExecutionReport, file: &Path) {
    assert_eq!(report.only_group_ended, !ends_all(), "{report:?}");
    assert!(file.exists(), "it began");
    assert_eq!(beats(file), report.only_group_ended, "{report:?}");
    assert!(report.cleanup_confirmed, "{report:?}");
}

#[test]
fn what_moved_away_ends_with_its_run_however_the_run_ends_and_nothing_else_does() {
    beside_others(|| {
        // Answered: the run keeps its answer.
        let folder = tempfile::tempdir().unwrap();
        let away = folder.path().join("away");
        let report = execute(&command(folder.path(), "leave('away'); begun('away'); print 'answer'")).unwrap();
        assert_eq!((report.outcome, report.reason, report.exit_code), (Outcome::Exited, StopReason::Exited, Some(0)));
        assert_eq!(STANDARD_NO_PAD.decode(&report.stdout_b64).unwrap(), b"answer");
        left(&report, &away);
        // Its time, and a cancel.
        let folder = tempfile::tempdir().unwrap();
        let away = folder.path().join("away");
        let slow = ToolCommand { deadline_ms: 5_000, ..command(folder.path(), "leave('away'); sleep 60") };
        let report = execute(&slow).unwrap();
        assert_eq!(report.reason, StopReason::Deadline);
        left(&report, &away);
        let folder = tempfile::tempdir().unwrap();
        let away = folder.path().join("away");
        struct Begun(PathBuf);
        impl Stop for Begun {
            fn stopped(&self) -> bool {
                self.0.exists()
            }
        }
        let report = execute_with_cancel(&command(folder.path(), "leave('away'); $SIG{TERM} = 'IGNORE'; sleep 60"), &Begun(away.clone())).unwrap();
        assert_eq!(report.reason, StopReason::Cancelled);
        left(&report, &away);
    });
}

/// What moved away counts for the memory bound: before, 705 MB were held under a bound of 300 MB (Dec 23 2026).
#[cfg(tool_sandbox = "sbpl")]
#[test]
fn what_moved_away_counts_for_the_memory_bound() {
    let folder = tempfile::tempdir().unwrap();
    let hungry = ToolCommand { max_memory_bytes: Some(100_000_000), memory_read_every_ms: Some(200),
        ..command(folder.path(), "leave('away', 300_000_000); sleep 60") };
    let report = execute(&hungry).unwrap();
    assert_eq!(report.reason, StopReason::MemoryLimit);
    left(&report, &folder.path().join("away"));
}

/// The run starts at most 1,500 programs that wait and end by themselves, so a failure here takes no computer.
#[test]
fn a_run_that_starts_programs_without_end_is_ended() {
    // A look takes a second while 1,500 programs start and end: no test that measures time runs beside this one.
    let _alone = crate::tool_runs::tests::TIMED.write().unwrap_or_else(std::sync::PoisonError::into_inner);
    let folder = tempfile::tempdir().unwrap();
    let many = format!("for (1..{}) {{ if (!fork) {{ sleep 30; exit }} }} open(my $f, '>', 'all'); sleep 30", MOST_PROCESSES + 500);
    let report = execute(&command(folder.path(), &many)).unwrap();
    assert_eq!(report.reason, StopReason::ProcessLimit, "{report:?}");
    assert!(report.cleanup_confirmed);
    eprintln!("all 1,500 were started before it was ended: {}; ended after {} ms", folder.path().join("all").exists(), report.elapsed_ms);
    let few = "for (1..200) { if (!fork) { select(undef, undef, undef, 0.5); exit } } 1 while wait > 0; print 'answer'";
    assert_eq!(execute(&command(folder.path(), few)).unwrap().outcome, Outcome::Exited, "200 at once are a tool's own business");
}

#[test]
fn only_what_was_written_since_it_began_counts_for_the_disk() {
    let folder = tempfile::tempdir().unwrap();
    let folders = [folder.path().to_path_buf()];
    fs::write(folder.path().join("before"), vec![1u8; 3_000_000]).unwrap();
    thread::sleep(Duration::from_millis(20));
    let began = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
    assert!(!wrote_since(&folders, began, 1));
    // A disk may note times from a clock that is up to 10 ms behind.
    thread::sleep(Duration::from_millis(20));
    fs::create_dir(folder.path().join("in")).unwrap();
    fs::write(folder.path().join("in/after"), vec![1u8; 2_000_000]).unwrap();
    std::os::unix::fs::symlink("/", folder.path().join("link")).unwrap();
    assert!(wrote_since(&folders, began, 1_500_000) && !wrote_since(&folders, began, 2_900_000));
}

/// A program that still runs is never asked about by another: only it may end its runs.
#[test]
fn the_runs_of_an_engine_that_still_runs_are_not_ended_by_another() {
    let other = Outside(std::process::Command::new("/bin/sleep").arg("60").spawn().unwrap());
    assert_eq!(end_runs_of(other.0.id(), process_started(other.0.id()).unwrap()), None);
}

#[test]
fn a_run_is_over_when_nobody_of_it_runs_although_its_first_process_is_still_being_taken_apart() {
    assert!(nothing_goes_on(Some(true), true, false, true), "everyone was asked, and the first process got its end");
    assert!(!nothing_goes_on(Some(true), false, false, true), "nobody gave the first process its end");
    assert!(!nothing_goes_on(Some(false), true, true, false), "somebody is left");
    // Where nobody can say who belongs, only the group is known.
    assert!(nothing_goes_on(None, true, true, false));
    assert!(!nothing_goes_on(None, true, false, true) && !nothing_goes_on(None, true, true, true));
}

/// Other programs start and end all the time; that is never a reason not to know who is in a group.
#[cfg(target_os = "linux")]
#[test]
fn a_program_that_ends_while_everyone_is_listed_spoils_nothing() {
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let others: Vec<_> = (0..4).map(|_| {
        let stop = stop.clone();
        thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                std::process::Command::new("/bin/true").status().unwrap();
            }
        })
    }).collect();
    let unknown = (0..3000).filter(|_| This::other_group_members(std::process::id()).is_none()).count();
    stop.store(true, Ordering::Release);
    others.into_iter().for_each(|other| other.join().unwrap());
    assert_eq!(unknown, 0, "of 3,000");
}
