//! Test-only observation of real execution boundaries. No syscall or containment is replaced.
use super::Stop;
// Per-thread observation of the actual production-path syscall boundaries.
// This neither substitutes syscalls nor changes process ownership/cleanup.
#[derive(Debug)]
pub enum LifetimeEvent {
    Spawn(u32),
    Signal(u32, i32, Option<i32>),
    Reap(u32, bool),
}
thread_local! {
    pub static LIFETIME_EVENTS: std::cell::RefCell<Option<Vec<LifetimeEvent>>> =
        const { std::cell::RefCell::new(None) };
}
pub fn observe_spawn(pid: u32) {
    LIFETIME_EVENTS.with(|events| {
        if let Some(events) = events.borrow_mut().as_mut() {
            events.push(LifetimeEvent::Spawn(pid));
        }
    });
}
pub fn observe_signal(pid: u32, signal: i32, result: i32) {
    // Capture errno before any observer work can change it.
    let error = (result < 0)
        .then(|| crate::refusal_cause::raw_os_error(&(std::io::Error::last_os_error())))
        .flatten();
    LIFETIME_EVENTS.with(|events| {
        if let Some(events) = events.borrow_mut().as_mut() {
            events.push(LifetimeEvent::Signal(pid, signal, error));
        }
    });
}
thread_local! {
    /// How many times this thread's run waited for output or its leader's end (tool_processes_posix.rs `await_output`).
    pub static WAITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
pub fn observe_wait() {
    WAITS.with(|waits| waits.set(waits.get() + 1));
}

pub fn observe_reap(pid: u32, reaped: bool) {
    LIFETIME_EVENTS.with(|events| {
        if let Some(events) = events.borrow_mut().as_mut() {
            events.push(LifetimeEvent::Reap(pid, reaped));
        }
    });
}
/// Stops a run once its process has started on this thread (`observe_spawn`), never before: a cut mid-run.
pub struct CutAfterStart;
impl Stop for CutAfterStart {
    fn stopped(&self) -> bool {
        LIFETIME_EVENTS.with(|events| {
            events.borrow().as_ref().is_some_and(|events| events.iter().any(|event| matches!(event, LifetimeEvent::Spawn(_))))
        })
    }
}

/// A stop raised for good, which a started process does not heed (a run whose caller went away).
pub struct CallerGone;
impl Stop for CallerGone {
    fn stopped(&self) -> bool {
        true
    }
    fn stopped_once_started(&self) -> bool {
        false
    }
}

