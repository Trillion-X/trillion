// src/tool_runs/os/peer_code_code_signature.rs: the program at the other end of a local socket, checked against a code
// requirement by the system's code-signing services (build-targets.json `peer_code: "code-signature"`, macOS).
//
// The peer is named by the audit token the system keeps for the connection (`LOCAL_PEERTOKEN`), never by anything the peer
// says: the token becomes a code object (`SecCodeCopyGuestWithAttributes`, guest attribute audit), and that code is checked
// against the requirement (`SecCodeCheckValidity`). A peer that is unsigned, signed to something else, or whose code the system
// cannot name does not satisfy it. A requirement that does not read is an error, never a pass.

use super::{PeerCode, This};
use std::{
    ffi::{c_char, c_void, CString},
    io,
};

type CFTypeRef = *const c_void;
type OSStatus = i32;

const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
/// `SOL_LOCAL` and `LOCAL_PEERTOKEN` (sys/un.h).
const SOL_LOCAL: libc::c_int = 0;
const LOCAL_PEERTOKEN: libc::c_int = 0x006;
/// `audit_token_t`: eight 32-bit words.
const AUDIT_TOKEN_BYTES: usize = 32;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFTypeDictionaryKeyCallBacks: u8;
    static kCFTypeDictionaryValueCallBacks: u8;
    fn CFRelease(value: CFTypeRef);
    fn CFDataCreate(allocator: CFTypeRef, bytes: *const u8, length: isize) -> CFTypeRef;
    fn CFStringCreateWithCString(allocator: CFTypeRef, text: *const c_char, encoding: u32) -> CFTypeRef;
    fn CFDictionaryCreate(allocator: CFTypeRef, keys: *const CFTypeRef, values: *const CFTypeRef, count: isize,
        key_callbacks: *const u8, value_callbacks: *const u8) -> CFTypeRef;
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecGuestAttributeAudit: CFTypeRef;
    fn SecCodeCopyGuestWithAttributes(host: CFTypeRef, attributes: CFTypeRef, flags: u32, guest: *mut CFTypeRef) -> OSStatus;
    fn SecRequirementCreateWithString(text: CFTypeRef, flags: u32, requirement: *mut CFTypeRef) -> OSStatus;
    fn SecCodeCheckValidity(code: CFTypeRef, flags: u32, requirement: CFTypeRef) -> OSStatus;
}

/// A Core Foundation object released when it goes out of scope.
struct Owned(CFTypeRef);
impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a Create or Copy call that returned a retained object, and is released once.
        unsafe { CFRelease(self.0) };
    }
}

/// The requirement `text` as the system reads it.
fn requirement(text: &str) -> io::Result<Owned> {
    let text = CString::new(text).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a requirement holds no NUL"))?;
    // SAFETY: `text` is a NUL-terminated C string that outlives the call; the result is checked before use.
    let string = unsafe { CFStringCreateWithCString(std::ptr::null(), text.as_ptr(), CF_STRING_ENCODING_UTF8) };
    if string.is_null() {
        return crate::io_operation!(Err(io::Error::other("the requirement is not text")));
    }
    let string = Owned(string);
    let mut made: CFTypeRef = std::ptr::null();
    // SAFETY: `string` is a live CFString, `made` is a valid out pointer.
    let status = unsafe { SecRequirementCreateWithString(string.0, 0, &mut made) };
    if status != 0 || made.is_null() {
        return crate::io_operation!(Err(io::Error::new(io::ErrorKind::InvalidInput, "the code requirement does not read")));
    }
    Ok(Owned(made))
}

impl PeerCode for This {
    const IMPLEMENTATION: Option<&'static str> = Some("code-signature");

    fn requirement_reads(text: &str) -> io::Result<()> {
        requirement(text).map(drop)
    }

    fn peer_satisfies(fd: i32, text: &str) -> io::Result<bool> {
        let requirement = requirement(text)?;
        let mut token = [0u8; AUDIT_TOKEN_BYTES];
        let mut length = AUDIT_TOKEN_BYTES as libc::socklen_t;
        // SAFETY: `token` is AUDIT_TOKEN_BYTES long and `length` says so; the system fills at most that.
        let got = unsafe { libc::getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, token.as_mut_ptr().cast(), &mut length) };
        if got != 0 || length as usize != AUDIT_TOKEN_BYTES {
            return crate::io_operation!(Err(io::Error::last_os_error()));
        }
        // SAFETY: `token` is a live buffer of the length given; the data is copied.
        let data = unsafe { CFDataCreate(std::ptr::null(), token.as_ptr(), AUDIT_TOKEN_BYTES as isize) };
        if data.is_null() {
            return crate::io_operation!(Err(io::Error::other("the peer's audit token could not be kept")));
        }
        let data = Owned(data);
        // SAFETY: the key is the system's constant, the value a live CFData; both callbacks tables are the system's own.
        let attributes = unsafe {
            let keys = [kSecGuestAttributeAudit];
            let values = [data.0];
            CFDictionaryCreate(std::ptr::null(), keys.as_ptr(), values.as_ptr(), 1,
                std::ptr::addr_of!(kCFTypeDictionaryKeyCallBacks), std::ptr::addr_of!(kCFTypeDictionaryValueCallBacks))
        };
        if attributes.is_null() {
            return crate::io_operation!(Err(io::Error::other("the peer's code could not be asked for")));
        }
        let attributes = Owned(attributes);
        let mut code: CFTypeRef = std::ptr::null();
        // SAFETY: `attributes` is a live dictionary, `code` a valid out pointer.
        let status = unsafe { SecCodeCopyGuestWithAttributes(std::ptr::null(), attributes.0, 0, &mut code) };
        if status != 0 || code.is_null() {
            // The system could not name the peer's code: it satisfies nothing.
            return Ok(false);
        }
        let code = Owned(code);
        // SAFETY: both objects are live; the status is the whole answer (0: valid and satisfies, else not).
        let status = unsafe { SecCodeCheckValidity(code.0, 0, requirement.0) };
        Ok(status == 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd as _;
    use std::os::unix::net::{UnixListener, UnixStream};

    #[test]
    fn a_peer_is_judged_by_its_code_and_a_requirement_that_does_not_read_is_an_error() {
        // A tool's private TMPDIR can exceed the system's Unix socket path limit. Keep this test's
        // socket in a unique private directory under the system's short temporary root instead.
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let path = dir.path().join("peer.sock");
        let listener = UnixListener::bind(&path).unwrap();
        // The peer is a program the system itself signed, which connects and waits.
        let mut signed = std::process::Command::new("/usr/bin/nc").arg("-U").arg(&path)
            .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap();
        let (peer, _) = listener.accept().unwrap();
        let fd = peer.as_raw_fd();
        assert!(<This as PeerCode>::peer_satisfies(fd, "anchor apple").is_ok_and(|satisfied| satisfied), "a program signed by the system's own anchor satisfies it");
        assert!(<This as PeerCode>::peer_satisfies(fd, "!anchor apple").is_ok_and(|satisfied| !satisfied));
        assert!(<This as PeerCode>::peer_satisfies(fd, "anchor apple generic and certificate leaf[subject.OU] = \"ABCDE12345\"").is_ok_and(|satisfied| !satisfied),
            "signed, but not by that team");
        assert!(<This as PeerCode>::peer_satisfies(fd, "this is not a requirement").is_err());
        let _ = signed.kill();
        let _ = signed.wait();
        // This test program (the other end of a pair) is signed only by the linker, which does not satisfy the system's anchor.
        let (near, _far) = UnixStream::pair().unwrap();
        assert!(<This as PeerCode>::peer_satisfies(near.as_raw_fd(), "anchor apple").is_ok_and(|satisfied| !satisfied), "a program not signed to the system's anchor is refused");
        assert!(<This as PeerCode>::requirement_reads("anchor apple generic and certificate leaf[subject.OU] = \"ABCDE12345\"").is_ok());
        assert!(<This as PeerCode>::requirement_reads("").is_err());
    }
}
