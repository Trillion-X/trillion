// crates/computer-sandbox-sbpl/src/members.rs: which processes a run started, wherever they went, and ending them.
//
// Leaving the process group (a new session, a double fork) takes a program out of every list macOS keeps, and macOS has no
// cgroup and no subreaper. It cannot leave its sandbox: every descendant inherits it and none can take it off. So each
// run's profile ends with rules (`rules`) about files only the engine makes (`Place`): the run may read `all` and the file
// of its own number, and nothing else there, `no` above all. The kernel answers for any process whether it may read a file
// (sandbox_check), so "may read `all`, may not read `no`" is true of this engine's runs and of nothing else on the computer.
//
// Non-Negotiable Invariants:
// - Only a process proven to belong is ever signalled. A file that is not there reads as refused to everyone, so with `no`
//   gone every sandboxed app that may read the folder would look like a member (well over a hundred on an ordinary Mac). `Place::holds`
//   therefore proves after each answer that the same files were there all along; without that proof nobody belongs.
// - A process is named by its number and its version (an audit token), which the kernel checks as it signals: a number given
//   to another program in between is not that process, and the signal fails.
// - What cannot be told is `None`, never "nobody".
//
// - A look that finds nobody says so only when everyone who could be on top of a run was asked (`Look::whole`). A program that
//   starts another and exits before it is asked leaves a child on no list. But of whoever still lives, one has launchd for its
//   parent, or the engine, or one that is just ending, and macOS lists each one's children of one moment: when none of them is of
//   the run, nobody is. Dec 24 2026: without
//   this 1 of 60 runaways got away, a chain of fork and exec; and when every program of the computer had to be asked, other
//   people's programs that come and go spoiled 9 looks in 10, and 4 endings of 1,000 were not sure within `BOUND`.
//
// Likely, not certain: this rests on how the kernel makes that list, which Apple promises nobody, so `end` looks again until
// `QUIET` whole looks find nobody. What a run asks another program to start (use-this-computer-as-you can) is not
// its descendant and is not found.

use computer_binding::Runs;
use std::{
    collections::HashSet,
    ffi::{c_char, c_int, c_void, CStr, CString},
    fs, io,
    os::unix::{ffi::OsStrExt, fs::{DirBuilderExt, MetadataExt}},
    path::{Path, PathBuf},
    sync::{Condvar, LazyLock, Mutex, PoisonError},
    time::{Duration, Instant},
};

/// A process as the kernel names it: words 5 and 7 are its number and its version, which every start and exec changes.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Token([u32; 8]);

/// `struct proc_uniqidentifierinfo` (xnu bsd/sys/proc_info_private.h), of which only the version is read.
#[repr(C)]
struct Identity {
    _before: [u64; 4],
    version: i32,
    _after: [u32; 5],
}
const PROC_PIDUNIQIDENTIFIERINFO: c_int = 17;
const PROC_PPID_ONLY: u32 = 6;
const FILTER_PATH: c_int = 1;

extern "C" {
    /// What the sandbox would answer the process if it tried `operation`; it asks and does nothing. Private to Apple.
    fn sandbox_check_by_audit_token(token: Token, operation: *const c_char, kind: c_int, ...) -> c_int;
    static SANDBOX_CHECK_NO_REPORT: c_int;
    /// kill(2) for exactly the process the token names. Zero, or an error number.
    fn proc_signal_with_audittoken(token: *const Token, signal: c_int) -> c_int;
}

/// How many looks in a row must find nobody new.
const QUIET: usize = 3;
/// How long stopping, and then killing, goes on. A computer so busy that it got fewer than `LOOKS` in that time goes on until it
/// did, at most for `MOST`. Dec 25 2026: with many runs ending together an ending needed up to 9 looks, for each program that
/// ends spoils one of all the others, and with little time for this process one look took up to 2.1 s.
const BOUND: Duration = Duration::from_secs(5);
const LOOKS: usize = 20;
const MOST: Duration = Duration::from_secs(30);

/// Whether to look again after `looks` looks in `passed`, the last `quiets` of which found nobody new.
fn again(quiets: usize, looks: usize, passed: Duration) -> bool {
    quiets < QUIET && (passed < BOUND || (looks < LOOKS && passed < MOST))
}

fn token(pid: libc::pid_t) -> Option<Token> {
    // SAFETY: all zeroes is a valid Identity.
    let mut identity: Identity = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<Identity>() as c_int;
    // SAFETY: `identity` is writable storage of exactly `size` bytes for the whole call.
    let got = unsafe { libc::proc_pidinfo(pid, PROC_PIDUNIQIDENTIFIERINFO, 0, (&mut identity as *mut Identity).cast::<c_void>(), size) };
    (got == size).then_some(Token([0, 0, 0, 0, 0, pid as u32, 0, identity.version as u32]))
}

/// The numbers one call of macOS lists, all of one moment; `None` when the list may not be whole. `list` fills a buffer of
/// that many bytes and answers how many numbers it holds.
fn listed(list: impl Fn(*mut c_void, c_int) -> Option<usize>) -> Option<Vec<libc::pid_t>> {
    // SAFETY: with no buffer the call only answers how many there are. The rest is room for those started meanwhile.
    let room = usize::try_from(unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) }).ok()? + 4096;
    let mut pids = vec![0 as libc::pid_t; room];
    let count = list(pids.as_mut_ptr().cast(), std::mem::size_of_val(pids.as_slice()) as c_int)?;
    pids.truncate(Some(count).filter(|count| *count < room)?);
    // Never the kernel or launchd, whatever any answer about them would be.
    pids.retain(|pid| *pid > 1);
    Some(pids)
}

/// The number of every process of the computer now.
fn everyone() -> Option<Vec<libc::pid_t>> {
    // SAFETY: the buffer is writable storage of the size given.
    listed(|buffer, size| usize::try_from(unsafe { libc::proc_listallpids(buffer, size) }).ok().filter(|count| *count > 0))
}

/// The number of every process whose parent is `parent` now.
fn children(parent: u32) -> Option<Vec<libc::pid_t>> {
    // SAFETY: the buffer is writable storage of the size given. This call answers bytes, where the one above answers numbers.
    listed(|buffer, size| Some(usize::try_from(unsafe { libc::proc_listpids(PROC_PPID_ONLY, parent, buffer, size) }).ok()? / std::mem::size_of::<libc::pid_t>()))
}

fn sandboxed(process: &Token) -> bool {
    // SAFETY: with no operation the call only answers whether the process is in a sandbox.
    unsafe { sandbox_check_by_audit_token(*process, std::ptr::null(), 0) == 1 }
}

/// A file of a `Place`, and which file it was when the place was opened.
struct Mark {
    path: PathBuf,
    text: CString,
    file: (u64, u64),
}

impl Mark {
    /// The file at `path`, made when it is not there: macOS clears old temporary files away, and an engine runs for weeks.
    fn at(path: PathBuf) -> io::Result<Self> {
        match fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
            _ => {}
        }
        let text = CString::new(path.as_os_str().as_bytes())?;
        let file = Self::itself(&path).ok_or(io::ErrorKind::InvalidData)?;
        Ok(Self { path, text, file })
    }

    /// Which file is at `path`, only when it is a plain file with that one name and no folder on the way is a link: a rule is
    /// about the real place, so a link would make every answer one about another file.
    fn itself(path: &Path) -> Option<(u64, u64)> {
        let found = fs::symlink_metadata(path).ok()?;
        (found.is_file() && found.nlink() == 1 && fs::canonicalize(path).ok()? == path).then(|| (found.dev(), found.ino()))
    }

    fn readable_by(&self, process: &Token) -> bool {
        // SAFETY: both texts live through the call; a path is what this kind of filter takes.
        unsafe { sandbox_check_by_audit_token(*process, c"file-read-data".as_ptr(), FILTER_PATH | SANDBOX_CHECK_NO_REPORT, self.text.as_ptr()) == 0 }
    }

    fn there_all_along(&self) -> bool {
        Self::itself(&self.path) == Some(self.file)
    }
}

/// Where one engine's marks are: a folder of the person's temporary folder named by the engine's process and its start, so
/// the next engine finds it after a crash with nothing written down.
fn folder(runs: &Runs) -> Option<PathBuf> {
    let mut text = [0 as c_char; libc::PATH_MAX as usize];
    // SAFETY: `text` is writable storage of the size given; the call ends what it writes with a zero byte. The folder is the
    // computer's own answer, not TMPDIR, which two engines may hold differently.
    let length = unsafe { libc::confstr(libc::_CS_DARWIN_USER_TEMP_DIR, text.as_mut_ptr(), text.len()) };
    if length == 0 || length > text.len() {
        return None;
    }
    // SAFETY: just written, with its zero byte.
    let temporary = fs::canonicalize(unsafe { CStr::from_ptr(text.as_ptr()) }.to_str().ok()?).ok()?;
    let (pid, (seconds, rest)) = runs.engine;
    Some(temporary.join("trillion-runs").join(format!("{pid}-{seconds}-{rest}")))
}

/// The rules that end a run's profile (last, so they win over every rule before them, `(allow default)` too): no engine's
/// marks may be read or changed, but `all` and the run's own may be read. The person's temporary folder may not be moved away,
/// which would take the marks along. `None` when the rules cannot be written.
pub(super) fn rules(runs: &Runs) -> Option<String> {
    let folder = folder(runs)?;
    let every_engine = folder.parent()?;
    let text = |path: &Path| Some(super::sandbox_text(path.to_str()?)?.to_owned());
    let (temporary, every_engine, folder, number) = (text(every_engine.parent()?)?, text(every_engine)?, text(&folder)?, runs.only?);
    Some(format!("(deny file* (subpath \"{every_engine}\"))(deny file-write-unlink (literal \"{temporary}\"))\
        (allow file-read-data (literal \"{folder}/all\") (literal \"{folder}/{number}\"))"))
}

/// One engine's marks, opened to ask about its runs, or about one of them.
struct Place {
    all: Mark,
    no: Mark,
    one: Option<Mark>,
    own: Token,
}

impl Place {
    fn open(runs: &Runs) -> Option<Self> {
        let folder = folder(runs)?;
        fs::DirBuilder::new().recursive(true).mode(0o700).create(&folder).ok()?;
        let mark = |name: &str| Mark::at(folder.join(name)).ok();
        let one = match runs.only {
            None => None,
            Some(number) => Some(mark(&number.to_string())?),
        };
        let place = Self { all: mark("all")?, no: mark("no")?, one, own: token(std::process::id() as libc::pid_t)? };
        place.holds().then_some(place)
    }

    /// Whether the marks are the same files as when the place was opened, and this process may read every one. It is in no
    /// run, so a refusal here means the answers are not about the rules.
    fn holds(&self) -> bool {
        [Some(&self.all), Some(&self.no), self.one.as_ref()].into_iter().flatten().all(|mark| mark.readable_by(&self.own) && mark.there_all_along())
    }

    /// Whether `process` is of any run of this engine.
    fn of_the_engine(&self, process: &Token) -> bool {
        sandboxed(process) && self.all.readable_by(process) && !self.no.readable_by(process) && self.holds()
    }

    fn of_the_one(&self, process: &Token) -> bool {
        self.one.as_ref().is_none_or(|one| one.readable_by(process) && self.holds())
    }
}

/// What one look found: the processes of the runs asked about, and whether everyone who could be on top of one was asked.
struct Look {
    mine: Vec<Token>,
    whole: bool,
}

/// The last look at one engine's processes: when it began, who belonged, who did not, who of the ones on top was gone when asked
/// (one that was gone before too had already ended when the list was made), and whether all of those were asked. A process that does not belong
/// never will under the same version: a run's first process gets its sandbox before its last exec, which gives it a new one.
/// So each is asked about once, and a look costs the list and its versions (2 ms for 2,240 processes) instead of every answer
/// (20 ms).
#[derive(Default)]
struct Looked {
    engine: (u32, (u64, u64)),
    began: Option<Instant>,
    members: Vec<Token>,
    others: HashSet<Token>,
    gone: HashSet<libc::pid_t>,
    whole: bool,
}

/// The last look, and whether somebody looks now. One look answers everyone who asked before it began. Dec 24 2026: with one
/// look for each run that ends, 40 runs ending together waited on each other, and one that slept a second took 7.
static LOOKED: LazyLock<Mutex<(Looked, bool)>> = LazyLock::new(Mutex::default);
static LOOK_DONE: Condvar = Condvar::new();

/// Lets the next one look, however this one's look ended.
struct Looking;
impl Drop for Looking {
    fn drop(&mut self) {
        LOOKED.lock().unwrap_or_else(PoisonError::into_inner).1 = false;
        LOOK_DONE.notify_all();
    }
}

/// Every process of `runs`, from a look that began at most `within` before now; each found is handed to `found` at once.
fn look(runs: &Runs, within: Duration, mut found: impl FnMut(&Token)) -> Option<Look> {
    let asked = Instant::now();
    let place = Place::open(runs)?;
    let mut mine = Vec::new();
    // Whether everyone of the engine's runs was still there to say whether it is of this one.
    let mut asked_all = true;
    let mut belongs = |process: &Token| {
        if place.of_the_one(process) {
            found(process);
            mine.push(*process);
        } else {
            asked_all &= token(process.0[5] as libc::pid_t) == Some(*process);
        }
    };
    let mut looked = LOOKED.lock().unwrap_or_else(PoisonError::into_inner);
    let before = loop {
        if looked.0.engine == runs.engine && looked.0.began.is_some_and(|began| began + within >= asked) {
            let (members, whole) = (looked.0.members.clone(), looked.0.whole);
            drop(looked);
            members.iter().for_each(&mut belongs);
            return place.holds().then_some(Look { mine, whole: whole && asked_all });
        }
        if !looked.1 {
            looked.1 = true;
            break std::mem::take(&mut looked.0);
        }
        looked = LOOK_DONE.wait(looked).unwrap_or_else(PoisonError::into_inner);
    };
    drop(looked);
    let _looking = Looking;
    // Who is gone is gone whichever engine is asked about; who belongs is not.
    let before = if before.engine == runs.engine { before } else { Looked { gone: before.gone, ..Looked::default() } };
    let mut now = Looked { engine: runs.engine, began: Some(Instant::now()), ..Looked::default() };
    // Whoever of a run lives, one of them is on top: its parent is launchd, or the engine for the run's first process, or one that
    // is ending and has not handed its children over yet (Dec 24 2026: one whose words nobody read hung there). They are asked
    // first, right after they are listed; the engine's before launchd's, for what the engine's leave goes to launchd.
    let mut ask = children(runs.engine.0)?;
    ask.extend(children(1).filter(|launchds| !launchds.is_empty())?);
    let mut top: HashSet<libc::pid_t> = ask.iter().copied().collect();
    let (mut at, mut all_listed) = (0, false);
    loop {
        let Some(pid) = ask.get(at).copied() else {
            if all_listed {
                break;
            }
            all_listed = true;
            ask.extend(everyone()?.into_iter().filter(|pid| !top.contains(pid)));
            continue;
        };
        at += 1;
        loop {
            let Some(process) = token(pid) else {
                if !all_listed {
                    now.gone.insert(pid);
                    ask.extend(children(pid as u32)?.into_iter().filter(|child| top.insert(*child)));
                }
                break;
            };
            if !before.others.contains(&process) && place.of_the_engine(&process) {
                belongs(&process);
                now.members.push(process);
                break;
            }
            // "No" is an answer about this process only if it was still this one: an exec in between gave it a new version.
            if before.others.contains(&process) || token(pid) == Some(process) {
                now.others.insert(process);
                break;
            }
        }
    }
    now.whole = now.gone.is_subset(&before.gone);
    // Only now are the ones left out proven left out.
    place.holds().then(|| {
        let whole = now.whole && asked_all;
        LOOKED.lock().unwrap_or_else(PoisonError::into_inner).0 = now;
        Look { mine, whole }
    })
}

/// The numbers of the processes of `runs`, from a look at most `within` old.
pub(super) fn members(runs: &Runs, within: Duration) -> Option<Vec<u32>> {
    Some(look(runs, within, |_| {})?.mine.iter().map(|process| process.0[5]).collect())
}

fn signal(process: &Token, signal: c_int) {
    // SAFETY: the token lives through the call. A process that is gone, or is another by now, is refused by the kernel.
    let _gone = unsafe { proc_signal_with_audittoken(process, signal) };
}

/// Send `number` to every process of `runs` at once as it is found, and look again until `QUIET` whole looks have found nobody
/// `quiet` does not allow, given everyone seen before, since the last look that did. One that was not whole proves nothing
/// either way: a computer this busy makes 4 in 10 of them (Dec 24 2026, load 85). Everyone seen, and whether it got quiet
/// in time (`again`); `None` when no look could tell.
fn everyone_gets(runs: &Runs, number: c_int, quiet: impl Fn(&Token, &HashSet<Token>) -> bool) -> Option<(HashSet<Token>, bool)> {
    let (began, mut seen, mut quiets, mut looks, mut told) = (Instant::now(), HashSet::new(), 0, 0, false);
    while again(quiets, looks, began.elapsed()) {
        looks += 1;
        let mut all_quiet = true;
        let look = look(runs, Duration::ZERO, |process| {
            signal(process, number);
            all_quiet &= quiet(process, &seen);
            seen.insert(*process);
        });
        told |= look.is_some();
        // Without marks no look can tell, and trying for five seconds would not make them.
        if !told && seen.is_empty() {
            return None;
        }
        quiets = if all_quiet { quiets + usize::from(look.is_some_and(|look| look.whole)) } else { 0 };
    }
    (told || !seen.is_empty()).then_some((seen, quiets == QUIET))
}

/// End every process of `runs`: stop each, so nobody starts another in answer to an end, until nobody new is found, then
/// kill until nobody is found at all. Whether nobody is left; `None` when it cannot be told who belongs, and then nobody was
/// signalled.
pub(super) fn end(runs: &Runs) -> Option<bool> {
    let (stopped, mut ended) = everyone_gets(runs, libc::SIGSTOP, |process, seen| seen.contains(process))?;
    if stopped.is_empty() {
        // Nobody was found, but on a computer this busy no look was whole: that is not telling, not somebody left.
        if !ended {
            return None;
        }
    } else {
        // Everyone stopped was proven to belong: none is left stopped, whatever the looks after this one can tell.
        stopped.iter().for_each(|process| signal(process, libc::SIGKILL));
        ended = everyone_gets(runs, libc::SIGKILL, |_, _| false).is_some_and(|(_, ended)| ended);
    }
    if ended {
        if let Some(folder) = folder(runs) {
            let _gone = match runs.only {
                Some(number) => fs::remove_file(folder.join(number.to_string())),
                None => fs::remove_dir_all(folder),
            };
        }
    }
    Some(ended)
}

/// Tried once, not assumed: a program of a made-up run that leaves for a session of its own is found, and ended.
pub(super) fn ends_what_moved_away(sandbox: &Path) -> bool {
    use std::process::{Command, Stdio};
    // A start no engine has: this process's own runs are not touched.
    let runs = Runs { engine: (std::process::id(), (0, 0)), only: Some(0) };
    let Some(rules) = rules(&runs) else { return false };
    let away = "use POSIX; exit if fork; POSIX::setsid(); exit if fork; sleep 60";
    let started = Command::new(sandbox).args(["-p", &format!("(version 1)(allow default){rules}"), "/usr/bin/perl", "-e", away]).env_clear()
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
    let found = started.is_ok_and(|status| status.success()) && members(&runs, Duration::ZERO).is_some_and(|found| !found.is_empty());
    let ended = end(&runs) == Some(true);
    let _gone = end(&Runs { only: None, ..runs });
    found && ended
}

#[cfg(test)]
#[path = "members_tests.rs"]
mod tests;
