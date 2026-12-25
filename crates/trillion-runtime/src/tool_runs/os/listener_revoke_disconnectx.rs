// src/tool_runs/os/listener_revoke_disconnectx.rs: revoke a listening socket with disconnectx(2)
// (build-targets.json `listener_revoke: "disconnectx"`).
//
// Closing one descriptor does not stop a socket whose duplicate was retained or inherited, so trillion revokes the
// exact socket it owns before dropping it. shutdown(2) answers ENOTCONN for a listening TCP socket on these computers;
// disconnectx(2) reaches its TCP disconnect operation without that connected-only check and closes the listening
// protocol endpoint. It affects the shared socket and never closes another descriptor.

use super::{ListenerRevoke, This};
use std::{io, net::TcpListener, os::unix::io::AsRawFd};

impl ListenerRevoke for This {
    const IMPLEMENTATION: Option<&'static str> = Some("disconnectx");
    fn revoke(listener: &TcpListener) -> io::Result<()> {
        // SAFETY: listener owns this valid socket for the whole synchronous call; only its borrowed descriptor is used.
        let result = unsafe { libc::disconnectx(listener.as_raw_fd(), libc::SAE_ASSOCID_ANY, libc::SAE_CONNID_ANY) };
        if result != 0 { return crate::io_operation!(Err(io::Error::last_os_error())); }
        Ok(())
    }
}
