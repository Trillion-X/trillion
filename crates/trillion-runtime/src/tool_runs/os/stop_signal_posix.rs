// src/tool_runs/os/stop_signal_posix.rs: a stop asked of this process on a POSIX computer, SIGTERM or SIGINT
// (build-targets.json `stop_signal: "posix"`). The handler only stores to the caller's atomic flag, which is
// async-signal-safe; nothing else runs in it.

use super::{StopSignal, This};
use std::{
    io,
    sync::atomic::{AtomicBool, AtomicPtr, Ordering},
};

/// The flag the handler sets: the last one asked for.
static FLAG: AtomicPtr<AtomicBool> = AtomicPtr::new(std::ptr::null_mut());

extern "C" fn on_stop_signal(_signal: libc::c_int) {
    let flag = FLAG.load(Ordering::Acquire);
    if !flag.is_null() {
        // SAFETY: FLAG only ever holds a `&'static AtomicBool`.
        unsafe { &*flag }.store(true, Ordering::Release);
    }
}

impl StopSignal for This {
    const IMPLEMENTATION: Option<&'static str> = Some("posix");
    fn on_stop(flag: &'static AtomicBool) -> io::Result<()> {
        FLAG.store(flag as *const AtomicBool as *mut AtomicBool, Ordering::Release);
        for signal in [libc::SIGTERM, libc::SIGINT] {
            // SAFETY: the handler only loads a pointer and stores to an atomic flag, both async-signal-safe.
            let previous = unsafe { libc::signal(signal, on_stop_signal as *const () as libc::sighandler_t) };
            if previous == libc::SIG_ERR {
                return crate::io_operation!(Err(io::Error::last_os_error()));
            }
        }
        Ok(())
    }
}
