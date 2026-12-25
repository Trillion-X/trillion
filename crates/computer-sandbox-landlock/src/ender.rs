// crates/computer-sandbox-landlock/src/ender.rs: ending everything a run started, wherever it moved.
//
// A program that leaves its process group (a new session, a double fork) is on no list Linux keeps of a run. It cannot leave
// its Landlock domain. So each run has an ender: a small program beside it, in a domain that holds only the two of them (the
// run then enters its own domain inside that one). Told to, it sends SIGKILL to every process it may signal (`kill -1`), which
// is the whole run and nothing else on the computer. The kernel does that in one go, holding off every fork, so a program
// that is just starting another does not slip through.
//
// - It is told by the end of a pipe only this process holds, so an engine that crashes or is killed ends its runs too.
// - The run may not signal it: it stands in the outer domain. The run's `wait` never meets it either: it is started with
//   CLONE_PARENT, so it is this process's child, as the run is.
// - It becomes /bin/sh at once, so it keeps no copy of this process's memory, and it holds neither the run's output (whose end
//   would never come) nor what the run is given.
//
// Dec 24 2026: a probe of this ended 200 of 200 runaways. Making setsid and setpgid answer success and do nothing was measured
// first and dropped: `timeout 1 sleep 5` ends its own group, which was then the run's.

use crate::linux::{landlock_abi, scope_of_signals, ABI_SCOPED};
use computer_binding::Runs;
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::{Mutex, PoisonError},
    thread::sleep,
    time::{Duration, Instant},
};

/// The longest an ender is waited for: it gives up by itself before.
const BOUND: Duration = Duration::from_secs(8);
const SHELL: &std::ffi::CStr = c"/bin/sh";
/// Told, it kills, then looks who it may still signal and is not a zombie (`State: Z`: ended, and only waiting for its parent).
/// A program takes a while to give back much memory, and one stuck in the kernel stays. 0: nobody is left; 1: somebody is.
/// `kill 0 -1` would not do: it answers yes when it reached nobody. 2: it cannot tell, because /proc is not there or hides
/// processes (`hidepid`); they have got their end all the same.
const ENDS: &std::ffi::CStr = c"read -r _
kill -s KILL -- -1 2>/dev/null
[ -r /proc/$$/status ] && [ -r /proc/self/mounts ] || exit 2
while read -r _ at _ options _; do
  [ \"$at\" = /proc ] || continue
  case ,$options, in *,hidepid=0,*|*,hidepid=off,*) ;; *,hidepid=*) exit 2 ;; esac
done </proc/self/mounts
n=0
while [ $n -lt 200 ]; do
  n=$((n+1)); kill -s KILL -- -1 2>/dev/null; left=
  for p in /proc/[0-9]*; do
    p=${p#/proc/}
    [ $p != $$ ] && kill -s 0 $p 2>/dev/null || continue
    while read -r name state _; do
      [ \"$name\" = State: ] || continue
      case $state in Z|X) ;; *) left=1 ;; esac
      break
    done 2>/dev/null </proc/$p/status
  done
  [ $left ] || exit 0
  sleep 0.02
done
exit 1";

/// What the new process needs to start the ender, made before the fork.
pub(crate) struct Prepared {
    scope: OwnedFd,
    nothing: File,
    told: (OwnedFd, OwnedFd),
    born: (OwnedFd, OwnedFd),
}

fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut ends = [0; 2];
    // SAFETY: `ends` holds the two descriptors pipe2 writes, owned by nothing else.
    unsafe {
        if libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])))
    }
}

impl Prepared {
    /// None when this kernel cannot hold signals to a domain: the run then starts without an ender, and `end` says so.
    pub(crate) fn new() -> Option<Self> {
        if landlock_abi() < ABI_SCOPED {
            return None;
        }
        let nothing = File::options().read(true).write(true).open("/dev/null").ok()?;
        Some(Self { scope: scope_of_signals()?, nothing, told: pipe().ok()?, born: pipe().ok()? })
    }

    /// The numbers `start_ender` needs in the new process.
    pub(crate) fn numbers(&self) -> [i32; 4] {
        [self.scope.as_raw_fd(), self.nothing.as_raw_fd(), self.told.0.as_raw_fd(), self.born.1.as_raw_fd()]
    }

    /// The ender the new process started; None when it started none.
    pub(crate) fn started(self) -> Option<Ender> {
        let Self { told: (_, told), born: (born, theirs), .. } = self;
        drop(theirs);
        let mut pid = [0; 4];
        File::from(born).read_exact(&mut pid).ok()?;
        Some(Ender { pid: i32::from_ne_bytes(pid), told })
    }
}

/// Enter the outer domain and start the ender there.
///
/// # Safety
/// Only between a fork and an exec, with every descriptor from 3 up already close-on-exec, and `numbers` from `Prepared`. Only
/// async-signal-safe calls are made.
pub(crate) unsafe fn start_ender([scope, nothing, told, born]: [i32; 4]) -> io::Result<()> {
    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 || libc::syscall(libc::SYS_landlock_restrict_self, scope, 0u32) != 0 {
        return Err(io::Error::last_os_error());
    }
    let pid = libc::syscall(libc::SYS_clone, (libc::CLONE_PARENT | libc::SIGCHLD) as libc::c_ulong, 0usize, 0usize, 0usize, 0usize);
    if pid == 0 {
        libc::setsid();
        if libc::dup2(told, 0) == 0 && libc::dup2(nothing, 1) == 1 && libc::dup2(nothing, 2) == 2 {
            let words = [SHELL.as_ptr(), c"-c".as_ptr(), ENDS.as_ptr(), std::ptr::null()];
            libc::execve(SHELL.as_ptr(), words.as_ptr(), [std::ptr::null()].as_ptr());
        }
        libc::_exit(127);
    }
    let pid = (pid as i32).to_ne_bytes();
    if i32::from_ne_bytes(pid) < 0 || libc::write(born, pid.as_ptr().cast(), pid.len()) != pid.len() as isize {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// One run's ender. Letting go of it tells it.
pub(crate) struct Ender {
    pid: i32,
    #[expect(dead_code, reason = "held: its end is what the ender waits for")]
    told: OwnedFd,
}

impl Ender {
    pub(crate) fn end(self) -> Option<bool> {
        let pid = self.pid;
        drop(self);
        wait(pid)
    }
}

/// Whether nobody is left of the run whose ender, told before, is the process `ender`; None when it could not do its work.
fn wait(ender: i32) -> Option<bool> {
    let began = Instant::now();
    let mut status = 0;
    loop {
        // SAFETY: a child of this process that only this waits for.
        match unsafe { libc::waitpid(ender, &mut status, libc::WNOHANG) } {
            0 if began.elapsed() < BOUND => sleep(Duration::from_millis(1)),
            0 => {
                // SAFETY: as above; whenever it ends, it is cleared away.
                std::thread::spawn(move || unsafe { libc::waitpid(ender, std::ptr::null_mut(), 0) });
                return Some(false);
            }
            pid if pid == ender => return match (libc::WIFEXITED(status), libc::WEXITSTATUS(status)) {
                (true, 0) => Some(true),
                (true, 1) => Some(false),
                _ => None,
            },
            _ if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
            _ => return None,
        }
    }
}

type Run = ((u32, (u64, u64)), u64);
/// The ender of every run that has not been ended, or none when it started without one.
static ENDERS: Mutex<BTreeMap<Run, Option<Ender>>> = Mutex::new(BTreeMap::new());

pub(crate) fn keep(run: &Runs, ender: Option<Ender>) {
    if let Some(number) = run.only {
        ENDERS.lock().unwrap_or_else(PoisonError::into_inner).insert((run.engine, number), ender);
    }
}

/// `ComputerBinding::end`. The runs of an engine that is gone were ended by their enders as it went, which nobody saw.
pub(crate) fn end(runs: &Runs) -> Option<bool> {
    if runs.engine.0 != std::process::id() {
        return None;
    }
    let mine: Vec<Option<Ender>> = {
        let mut enders = ENDERS.lock().unwrap_or_else(PoisonError::into_inner);
        let which: Vec<Run> = enders.keys().filter(|(engine, number)| *engine == runs.engine && runs.only.is_none_or(|only| only == *number)).copied().collect();
        which.iter().filter_map(|run| enders.remove(run)).collect()
    };
    if mine.is_empty() && runs.only.is_some() {
        return None;
    }
    // Every one is told before any is waited for, and every one is waited for.
    let told: Vec<Option<i32>> = mine.into_iter().map(|ender| ender.map(|ender| ender.pid)).collect();
    let answers: Vec<Option<bool>> = told.into_iter().map(|ender| wait(ender?)).collect();
    answers.into_iter().try_fold(true, |all, one| Some(all & one?))
}

#[cfg(test)]
pub(crate) fn number_of(run: &Runs) -> i32 {
    ENDERS.lock().unwrap()[&(run.engine, run.only.unwrap())].as_ref().unwrap().pid
}
