// src/tool_runs/os/listener_revoke_shutdown.rs: revoke a listening socket with shutdown(2)
// (build-targets.json `listener_revoke: "shutdown"`).
//
// Closing one descriptor does not stop a socket whose duplicate was retained or inherited, so trillion revokes the
// exact socket it owns before dropping it. shutdown(2) of both directions stops the shared listening socket and never
// closes another descriptor.

use super::{ListenerRevoke, This};
use std::{io, net::TcpListener, os::unix::io::AsRawFd};

impl ListenerRevoke for This {
    const IMPLEMENTATION: Option<&'static str> = Some("shutdown");
    fn revoke(listener: &TcpListener) -> io::Result<()> {
        // SAFETY: listener owns this valid socket for the whole synchronous call; only its borrowed descriptor is used.
        let result = unsafe { libc::shutdown(listener.as_raw_fd(), libc::SHUT_RDWR) };
        if result != 0 { return crate::io_operation!(Err(io::Error::last_os_error())); }
        Ok(())
    }
}
