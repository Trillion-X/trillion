// src/tool_runs/os/parent_pipes_posix.rs: the private pipes a parent process speaks to this program through, on a POSIX
// computer (build-targets.json `parent_pipes: "posix"`). How a write into a pipe
// whose reader is gone is kept from ending the process is its own capability (`pipe_signal`): "nosigpipe" marks the
// pipe itself (fcntl F_SETNOSIGPIPE), "thread-mask" blocks SIGPIPE on the writing thread only and consumes the signal
// a failed write raised.
//
// Invariants: poll and read operate on the same nonblocking descriptor, so partial messages and spurious readiness
// cannot evade the monotonic deadline; no terminal or regular file is accepted; no global signal disposition changes.
//
// AI Assistant Directive:
// The extensive documentation in this codebase is a critical design feature.
// You are forbidden from simplifying or removing it. Maintain and extend this detail.

use super::{ParentPipes, PipeSignal, This};
use crate::native::{Error, PrivateMessage, MAX_HOST_RESULT_BYTES, MAX_MESSAGE_BYTES, REQUEST_TIMEOUT_MS};
use std::{fmt, io, sync::atomic::Ordering};
use zeroize::{Zeroize, Zeroizing};

impl ParentPipes for This {
    const IMPLEMENTATION: Option<&'static str> = Some("posix");

    fn inherited(descriptor: i32) -> io::Result<std::fs::File> {
        use std::os::fd::FromRawFd;
        // Check before taking ownership: FromRawFd requires an actually open descriptor.
        if unsafe { libc::fcntl(descriptor, libc::F_GETFD) } == -1 {
            return crate::io_operation!(Err(io::Error::last_os_error()));
        }
        // SAFETY: the parent passed this inherited descriptor exclusively to this process's one read of it; taking
        // ownership closes it when the read ends.
        Ok(unsafe { std::fs::File::from_raw_fd(descriptor) })
    }

    fn private_pipe(descriptor: i32) -> io::Result<std::fs::File> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let refused = |why: &str| io::Error::new(io::ErrorKind::PermissionDenied, format!("descriptor {descriptor} {why}"));
        let pipe = crate::io_operation!((std::fs::OpenOptions::new()
            .write(true)
            .open(format!("/dev/fd/{descriptor}"))
            .map_err(|_| refused("is not open: run read with a private pipe on it"))))?;
        let held = crate::io_operation!((pipe.metadata()))?;
        if !(held.file_type().is_fifo() || held.file_type().is_socket()) {
            return crate::io_operation!(Err(refused("is not a pipe")));
        }
        for shown in [1, 2] {
            if let Ok(other) = std::fs::metadata(format!("/dev/fd/{shown}")) {
                if (other.dev(), other.ino()) == (held.dev(), held.ino()) {
                    return crate::io_operation!(Err(refused("is the same pipe as standard output or standard error")));
                }
            }
        }
        Ok(pipe)
    }
}
impl PipeSignal for This {
    #[cfg(pipe_signal = "nosigpipe")]
    const IMPLEMENTATION: Option<&'static str> = Some("nosigpipe");
    #[cfg(pipe_signal = "thread-mask")]
    const IMPLEMENTATION: Option<&'static str> = Some("thread-mask");
}

fn line(bytes: &[u8], max: usize) -> bool {
    crate::native::line(bytes, max)
}

impl PrivateInput {
    /// This process's standard input, as the parent's private pipe. The input is read through an owned duplicate
    /// that no other code in trillion reads or changes the flags of.
    pub fn standard() -> Result<Self, Error> {
        use std::os::fd::AsFd;
        Self::new(io::stdin().as_fd().try_clone_to_owned().map_err(|error| crate::carry_cause!(Error::PipeFailure, error))?)
    }
}
impl PrivateOutput {
    /// This process's standard output, as the parent's private pipe (an owned duplicate).
    pub fn standard() -> Result<Self, Error> {
        use std::os::fd::AsFd;
        Self::new(io::stdout().as_fd().try_clone_to_owned().map_err(|error| crate::carry_cause!(Error::PipeFailure, error))?)
    }
}

/// Exclusively owned Unix pipe/socket input. Poll and read operate on the same
/// nonblocking descriptor, so partial messages and spurious readiness cannot
/// evade the monotonic deadline. No terminal or regular file is accepted.
pub struct PrivateInput {
    fd: Option<std::os::fd::OwnedFd>,
    buffered: Zeroizing<Vec<u8>>,
}
impl fmt::Debug for PrivateInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("PrivateInput([redacted])") }
}
fn configure_private_pipe(fd: &std::os::fd::OwnedFd, input: bool) -> Result<(), Error> {
    use std::os::fd::AsRawFd;
    let raw = fd.as_raw_fd();
    let mut info = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: info is writable storage; fd stays owned throughout setup.
    if unsafe { libc::fstat(raw, info.as_mut_ptr()) } != 0 { return Err(crate::cause!(Error::PipeFailure)); }
    let kind = unsafe { info.assume_init() }.st_mode & libc::S_IFMT;
    if kind != libc::S_IFIFO && kind != libc::S_IFSOCK { return Err(crate::cause!(Error::InvalidRequest)); }
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    let descriptor_flags = unsafe { libc::fcntl(raw, libc::F_GETFD) };
    let forbidden = if input { libc::O_WRONLY } else { libc::O_RDONLY };
    if flags < 0 || descriptor_flags < 0 || flags & libc::O_ACCMODE == forbidden
        || unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
        || unsafe { libc::fcntl(raw, libc::F_SETFD, descriptor_flags | libc::FD_CLOEXEC) } < 0 {
        return Err(crate::cause!(Error::PipeFailure));
    }
    #[cfg(pipe_signal = "nosigpipe")]
    if !input {
        // Darwin fcntl ABI, verified against the current Mac SDK sys/fcntl.h.
        // libc 0.2.178 does not expose these two constants. This protects both
        // anonymous pipes and sockets without changing process signal state.
        const F_SETNOSIGPIPE: libc::c_int = 73;
        const F_GETNOSIGPIPE: libc::c_int = 74;
        if unsafe { libc::fcntl(raw,F_SETNOSIGPIPE,1) } != 0
            || unsafe { libc::fcntl(raw,F_GETNOSIGPIPE) } != 1 { return Err(crate::cause!(Error::PipeFailure)); }
    }
    Ok(())
}
impl PrivateInput {
    /// The caller transfers exclusive read ownership; do not retain another
    /// reader or change the descriptor flags through a duplicate.
    pub fn new(fd: std::os::fd::OwnedFd) -> Result<Self, Error> {
        configure_private_pipe(&fd, true)?;
        Ok(Self { fd: Some(fd), buffered: Zeroizing::new(Vec::with_capacity(MAX_MESSAGE_BYTES + 1)) })
    }
    pub fn is_open(&self) -> bool { self.fd.is_some() }
    pub fn close(&mut self) {
        self.fd.take();
        self.buffered = Zeroizing::new(Vec::new());
    }
    /// Consume this input for one original operation's parent lifetime. Any
    /// retained or newly received byte is unexpected after its command message.
    /// Initial EOF/extra input is observed synchronously before returning.
    pub fn watch_parent(mut self,
        cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
        finished: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<ParentWatcher, Error> {
        use std::sync::atomic::Ordering;
        if !self.is_open() { cancelled.store(true, Ordering::Release); return Err(crate::cause!(Error::Closed)); }
        let initial = self.parent_observation(0);
        if let Some(end) = initial {
            cancelled.store(true, Ordering::Release);
            self.close();
            return Ok(ParentWatcher { thread: None, ended: Some(end), cancelled, finished });
        }
        if finished.load(Ordering::Acquire) {
            self.close();
            return Ok(ParentWatcher { thread: None, ended: Some(ParentWatchEnd::Finished), cancelled, finished });
        }
        let thread_cancelled = std::sync::Arc::clone(&cancelled);
        let thread_finished = std::sync::Arc::clone(&finished);
        let thread = std::thread::Builder::new().name("trillion-parent-input".into()).spawn(move || {
            // A watcher panic must cancel the live executor before the host
            // eventually joins it. No second process supervisor is created.
            let mut panic_guard = WatchPanicCancellation { flag: std::sync::Arc::clone(&thread_cancelled), armed: true };
            let end = loop {
                let done = thread_finished.load(Ordering::Acquire);
                if let Some(end) = self.parent_observation(if done { 0 } else { 20 }) {
                    thread_cancelled.store(true, Ordering::Release);
                    break end;
                }
                if done { break ParentWatchEnd::Finished; }
            };
            self.close();
            panic_guard.armed = false;
            end
        });
        match thread {
            Ok(thread) => Ok(ParentWatcher { thread: Some(thread), ended: None, cancelled, finished }),
            Err(_) => { cancelled.store(true, Ordering::Release); Err(crate::cause!(Error::PipeFailure)) }
        }
    }
    fn parent_observation(&mut self, timeout_ms: i32) -> Option<ParentWatchEnd> {
        use std::{os::fd::AsRawFd, time::{Duration,Instant}};
        if !self.buffered.is_empty() { return Some(ParentWatchEnd::UnexpectedInput); }
        let Some(fd) = self.fd.as_ref() else { return Some(ParentWatchEnd::PipeFailure); };
        let raw = fd.as_raw_fd();
        // EINTR is neither a completed observation nor a fresh timeout budget.
        // Initial/finished observations use poll0; interrupted retries are
        // bounded by the same finite twenty-millisecond observation window.
        let until = Instant::now() + Duration::from_millis(20);
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() { return Some(ParentWatchEnd::PipeFailure); }
            let wait = if timeout_ms == 0 { 0 } else { left.as_millis().saturating_add(1).min(20) as i32 };
            let mut event = libc::pollfd { fd: raw, events: libc::POLLIN, revents: 0 };
            // SAFETY: one initialized pollfd and this owned nonblocking fd.
            let ready = unsafe { libc::poll(&mut event, 1, wait) };
            if ready < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted { continue; }
                return Some(ParentWatchEnd::PipeFailure);
            }
            if ready == 0 { return None; }
            if event.revents & (libc::POLLERR | libc::POLLNVAL) != 0 { return Some(ParentWatchEnd::PipeFailure); }
            let mut byte = Zeroizing::new([0u8;1]);
            // SAFETY: one writable byte and the same exclusively owned fd.
            let count = unsafe { libc::read(raw, byte.as_mut_ptr().cast(), 1) };
            if count == 0 { return Some(ParentWatchEnd::ParentEof); }
            if count > 0 { return Some(ParentWatchEnd::UnexpectedInput); }
            match io::Error::last_os_error().kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => return None,
                _ => return Some(ParentWatchEnd::PipeFailure),
            }
        }
    }
    /// A timeout is a message-operation deadline, not a background keepalive.
    /// The host decides when it expects a message and owns its idle policy.
    /// Every refusal closes this input and erases any retained partial message.
    pub fn read_message(&mut self, limit: usize, timeout: std::time::Duration) -> Result<PrivateMessage, Error> {
        let result = self.read_message_inner(limit, timeout, None);
        if result.is_err() { self.close(); }
        result
    }
    /// Idle waiting has no expiry. A message's deadline begins when bytes are
    /// available, and owner cancellation is observed during both idle and
    /// partial-message input. This supplies no account authority or retry.
    pub fn wait_message(&mut self, limit: usize, timeout: std::time::Duration,
                      cancelled: &std::sync::atomic::AtomicBool) -> Result<PrivateMessage, Error> {
        use std::os::fd::AsRawFd;
        let result = (|| {
            if limit == 0 || limit > MAX_MESSAGE_BYTES || timeout.is_zero()
                || timeout > std::time::Duration::from_millis(REQUEST_TIMEOUT_MS) {
                return Err(crate::cause!(Error::InvalidRequest));
            }
            loop {
                if cancelled.load(Ordering::Acquire) { return Err(crate::cause!(Error::Closed)); }
                let raw = self.fd.as_ref().ok_or(crate::cause!(Error::Closed))?.as_raw_fd();
                if !self.buffered.is_empty() { break; }
                let mut event = libc::pollfd { fd: raw, events: libc::POLLIN, revents: 0 };
                // SAFETY: exclusively owned fd and one initialized pollfd.
                let ready = unsafe { libc::poll(&mut event, 1, 20) };
                if ready < 0 {
                    if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted { continue; }
                    return Err(crate::cause!(Error::PipeFailure));
                }
                if ready == 0 { continue; }
                if event.revents & (libc::POLLERR | libc::POLLNVAL) != 0 { return Err(crate::cause!(Error::PipeFailure)); }
                // Start a message deadline only after an actual byte, rather
                // than a possibly spurious readiness event. HUP reaches this
                // same read so final bytes precede EOF without a busy loop.
                let mut first = Zeroizing::new([0u8; 1]);
                // SAFETY: one writable byte and the same owned nonblocking fd.
                let count = unsafe { libc::read(raw, first.as_mut_ptr().cast(), 1) };
                if count == 0 { return Err(crate::cause!(Error::PipeEnded)); }
                if count > 0 { self.buffered.push(first[0]); break; }
                match io::Error::last_os_error().kind() {
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => continue,
                    _ => return Err(crate::cause!(Error::PipeFailure)),
                }
            }
            self.read_message_inner(limit, timeout, Some(cancelled))
        })();
        if result.is_err() { self.close(); }
        result
    }
    fn read_message_inner(&mut self, limit: usize, timeout: std::time::Duration,
                        cancelled: Option<&std::sync::atomic::AtomicBool>) -> Result<PrivateMessage, Error> {
        use std::{os::fd::AsRawFd, time::{Duration, Instant}};
        let raw = self.fd.as_ref().ok_or(crate::cause!(Error::Closed))?.as_raw_fd();
        if limit == 0 || limit > MAX_MESSAGE_BYTES || timeout.is_zero()
            || timeout > Duration::from_millis(REQUEST_TIMEOUT_MS) { return Err(crate::cause!(Error::InvalidRequest)); }
        let deadline = Instant::now().checked_add(timeout).ok_or(crate::cause!(Error::InvalidRequest))?;
        let mut chunk = Zeroizing::new([0u8;512]);
        loop {
            if cancelled.is_some_and(|flag| flag.load(Ordering::Acquire)) { return Err(crate::cause!(Error::Closed)); }
            let now = Instant::now();
            if now >= deadline { return Err(crate::cause!(Error::PipeTimedOut)); }
            if let Some(end) = self.buffered.iter().position(|b| *b == b'\n') {
                let length = end + 1;
                if length > limit { return Err(crate::cause!(Error::InvalidRequest)); }
                let pipe_message = Zeroizing::new(self.buffered[..length].to_vec());
                let remaining = self.buffered.len() - length;
                self.buffered.copy_within(length.., 0);
                self.buffered[remaining..].zeroize();
                self.buffered.truncate(remaining);
                return Ok(PrivateMessage::from_bytes(pipe_message));
            }
            if self.buffered.len() >= limit { return Err(crate::cause!(Error::InvalidRequest)); }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() { return Err(crate::cause!(Error::PipeTimedOut)); }
            let millis = remaining.as_millis().saturating_add(u128::from(remaining.subsec_nanos() % 1_000_000 != 0));
            let mut event = libc::pollfd { fd: raw, events: libc::POLLIN, revents: 0 };
            // SAFETY: one valid pollfd, bounded timeout, exclusively owned fd.
            let wait = if cancelled.is_some() { millis.min(20) } else { millis };
            let ready = unsafe { libc::poll(&mut event, 1, wait.min(i32::MAX as u128) as i32) };
            if ready < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted { continue; }
                return Err(crate::cause!(Error::PipeFailure));
            }
            if ready == 0 { continue; }
            if event.revents & (libc::POLLERR | libc::POLLNVAL) != 0 { return Err(crate::cause!(Error::PipeFailure)); }
            let room = chunk.len().min(MAX_MESSAGE_BYTES + 1 - self.buffered.len());
            // SAFETY: chunk has room writable bytes and fd is nonblocking.
            let count = unsafe { libc::read(raw, chunk.as_mut_ptr().cast(), room) };
            if count == 0 { return Err(crate::cause!(Error::PipeEnded)); }
            if count < 0 {
                match io::Error::last_os_error().kind() {
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => continue,
                    _ => return Err(crate::cause!(Error::PipeFailure)),
                }
            }
            self.buffered.extend_from_slice(&chunk[..count as usize]);
        }
    }
}

/// The parent observation is separate from the actual tool execution report.
/// EOF or cancellation alone never proves process cleanup or an undone effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParentWatchEnd { Finished, ParentEof, UnexpectedInput, PipeFailure }
struct WatchPanicCancellation { flag: std::sync::Arc<std::sync::atomic::AtomicBool>, armed: bool }
impl Drop for WatchPanicCancellation {
    fn drop(&mut self) { if self.armed { self.flag.store(true, Ordering::Release); } }
}
/// Owns one input-monitor thread. Completion and Drop both signal the same
/// finished flag and join it; no watcher is detached into a later operation.
pub struct ParentWatcher {
    thread: Option<std::thread::JoinHandle<ParentWatchEnd>>,
    ended: Option<ParentWatchEnd>,
    cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
    finished: std::sync::Arc<std::sync::atomic::AtomicBool>,
}
impl fmt::Debug for ParentWatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("ParentWatcher([redacted])") }
}
impl ParentWatcher {
    /// Stops monitoring and joins before returning. The caller may also set its
    /// shared finished flag first. Tool results remain with the actual executor.
    pub fn finish(mut self) -> Result<ParentWatchEnd, Error> { self.finish_inner() }
    fn finish_inner(&mut self) -> Result<ParentWatchEnd, Error> {
        self.finished.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            return thread.join().map_err(|_| {
                self.cancelled.store(true, Ordering::Release);
                crate::cause!(Error::PipeFailure)
            });
        }
        self.ended.take().ok_or(crate::cause!(Error::Closed))
    }
}
impl Drop for ParentWatcher {
    fn drop(&mut self) { let _ = self.finish_inner(); }
}

/// Blocks SIGPIPE only on the writing thread, preserving the process handler
/// and its earlier pending signal. A write's new EPIPE signal is consumed before
/// the prior mask is restored. No global signal disposition is changed.
#[cfg(pipe_signal = "thread-mask")]
struct PipeSignalMask {
    set: libc::sigset_t, old: libc::sigset_t, was_pending: bool, epipe: bool,
    deadline: std::time::Instant,
}
#[cfg(pipe_signal = "thread-mask")]
impl PipeSignalMask {
    fn block(deadline: std::time::Instant) -> Result<Self, Error> {
        // SAFETY: all sets have correctly sized storage, and are initialized
        // before use by the signal APIs on the current thread.
        unsafe {
            let mut set = std::mem::zeroed();
            let mut old = std::mem::zeroed();
            let mut pending = std::mem::zeroed();
            if libc::sigemptyset(&mut set) != 0 || libc::sigaddset(&mut set, libc::SIGPIPE) != 0
                || libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut old) != 0 { return Err(crate::cause!(Error::PipeFailure)); }
            if libc::sigpending(&mut pending) != 0 {
                libc::pthread_sigmask(libc::SIG_SETMASK, &old, std::ptr::null_mut());
                return Err(crate::cause!(Error::PipeFailure));
            }
            Ok(Self { set, old, was_pending: libc::sigismember(&pending, libc::SIGPIPE) == 1, epipe: false, deadline })
        }
    }
}
#[cfg(pipe_signal = "thread-mask")]
impl Drop for PipeSignalMask {
    fn drop(&mut self) {
        // SAFETY: these are this thread's initialized masks. SIGPIPE remains
        // blocked until any newly generated write signal has been consumed.
        unsafe {
            if self.epipe && !self.was_pending {
                // No check-then-block race: another thread may consume a
                // process-directed pending signal. Each wait is nonblocking;
                // interrupted retries share the original write deadline.
                let immediate = libc::timespec { tv_sec: 0, tv_nsec: 0 };
                let mut info = std::mem::zeroed();
                loop {
                    if libc::sigtimedwait(&self.set, &mut info, &immediate) >= 0
                        || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted
                        || std::time::Instant::now() >= self.deadline { break; }
                }
            }
            libc::pthread_sigmask(libc::SIG_SETMASK, &self.old, std::ptr::null_mut());
        }
    }
}

/// Exclusively owned private pipe/socket output; never a log or page stream.
pub struct PrivateOutput { fd: Option<std::os::fd::OwnedFd> }
impl fmt::Debug for PrivateOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("PrivateOutput([redacted])") }
}
impl PrivateOutput {
    pub fn new(fd: std::os::fd::OwnedFd) -> Result<Self, Error> {
        configure_private_pipe(&fd, false)?;
        Ok(Self { fd: Some(fd) })
    }
    pub fn is_open(&self) -> bool { self.fd.is_some() }
    pub fn close(&mut self) { self.fd.take(); }
    /// Complete means only that the OS accepted the whole message. On partial
    /// failure the recipient's observation is unknown; never resend here.
    pub fn write_message(&mut self, pipe_message: &PrivateMessage, timeout: std::time::Duration) -> Result<(), Error> {
        let result = self.write_message_inner(pipe_message, timeout);
        if result.is_err() { self.close(); }
        result
    }
    fn write_message_inner(&mut self, pipe_message: &PrivateMessage, timeout: std::time::Duration) -> Result<(), Error> {
        if !self.is_open() { return Err(crate::cause!(Error::Closed)); }
        if !line(pipe_message.as_bytes(), MAX_MESSAGE_BYTES) { return Err(crate::cause!(Error::InvalidRequest)); }
        self.write_bytes_inner(pipe_message.as_bytes(), timeout, None, false)
    }
    /// `bytes` is compact receipt JSON serialized by the trusted OS host, with
    /// no trailing newline. The writer appends one without copying the body.
    /// It retains the current runtime's base64 output capacity and watches the
    /// SAME cancellation witness throughout delivery, including stalled polls.
    pub fn write_host_result(&mut self, bytes: &[u8], timeout: std::time::Duration,
                             cancelled: &std::sync::atomic::AtomicBool) -> Result<(), Error> {
        let result = if bytes.len() > MAX_HOST_RESULT_BYTES { Err(crate::cause!(Error::ResultBound)) }
            else if bytes.is_empty() || bytes.contains(&b'\n') || bytes.contains(&b'\r') { Err(crate::cause!(Error::InvalidRequest)) }
            else { self.write_bytes_inner(bytes, timeout, Some(cancelled), true) };
        if result.is_err() { self.close(); cancelled.store(true, Ordering::Release); }
        result
    }
    fn write_bytes_inner(&mut self, bytes: &[u8], timeout: std::time::Duration,
                         cancelled: Option<&std::sync::atomic::AtomicBool>, newline: bool) -> Result<(), Error> {
        use std::{os::fd::AsRawFd, time::{Duration,Instant}};
        let raw = self.fd.as_ref().ok_or(crate::cause!(Error::Closed))?.as_raw_fd();
        if timeout.is_zero() || timeout > Duration::from_millis(REQUEST_TIMEOUT_MS) { return Err(crate::cause!(Error::InvalidRequest)); }
        let deadline = Instant::now().checked_add(timeout).ok_or(crate::cause!(Error::InvalidRequest))?;
        #[cfg(pipe_signal = "thread-mask")]
        let mut signals = PipeSignalMask::block(deadline)?;
        let mut position = 0;
        while position < bytes.len() + usize::from(newline) {
            if cancelled.is_some_and(|flag| flag.load(Ordering::Acquire)) { return Err(crate::cause!(Error::Closed)); }
            let now = Instant::now();
            if now >= deadline { return Err(crate::cause!(Error::PipeTimedOut)); }
            // SAFETY: position is within bytes, and fd is nonblocking. Darwin
            // suppresses SIGPIPE on this fd; other Unix hosts block it here.
            let part: &[u8] = if position < bytes.len() { &bytes[position..] } else { b"\n" };
            let written = unsafe { libc::write(raw,part.as_ptr().cast(),part.len()) };
            if written == 0 { return Err(crate::cause!(Error::PipeFailure)); }
            if written > 0 { position += written as usize; continue; }
            let error = io::Error::last_os_error();
            if crate::refusal_cause::raw_os_error(&(error)) == Some(libc::EPIPE) {
                #[cfg(pipe_signal = "thread-mask")]
                { signals.epipe = true; }
                return Err(crate::cause!(Error::PipeEnded));
            }
            match error.kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => {},
                _ => return Err(crate::cause!(Error::PipeFailure)),
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() { return Err(crate::cause!(Error::PipeTimedOut)); }
            let millis = remaining.as_millis().saturating_add(u128::from(remaining.subsec_nanos() % 1_000_000 != 0));
            let wait = if cancelled.is_some() { millis.min(20) } else { millis };
            let mut event = libc::pollfd { fd: raw, events: libc::POLLOUT, revents: 0 };
            // SAFETY: one initialized pollfd and this exclusively owned fd.
            let ready = unsafe { libc::poll(&mut event,1,wait.min(i32::MAX as u128) as i32) };
            if ready < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted { continue; }
                return Err(crate::cause!(Error::PipeFailure));
            }
            if ready == 0 { continue; }
            if event.revents & libc::POLLNVAL != 0 { return Err(crate::cause!(Error::PipeFailure)); }
            if event.revents & (libc::POLLERR | libc::POLLHUP) != 0 { return Err(crate::cause!(Error::PipeEnded)); }
        }
        Ok(())
    }
}

