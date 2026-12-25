// src/native.rs
//
// Purpose: Provide private Mac launch/readiness, the parent's boot-bound event messages and parent-pipe lifetime
// primitives.
//
// Non-Negotiable Invariants:
// - Bind launch and readiness to the expected process, boot and challenge.
// - Retire channels on stale state, deadline or pipe failure and bound private input/output.
// - Listening-process authentication does not issue account, resource or tool authority.
// - No account request or answer crosses the parent pipe. The parent only stores what this program hands it: one
//   opaque kept blob, sent back in the
//   next launch message (`kept`) and replaced by each `keep` message this program writes on the private stdout. The
//   parent never reads inside it, and nothing this program runs writes a Keychain or a secret file of its own.
// - The launch message's `owner_binding` (32 random bytes per launch, hex) is the parent's own credential at the door
//   for this launch only (`OwnerBinding`); it is compared in constant time and never logged or written back.
//
// Key Concepts:
// - Zeroized private messages, authenticated readiness and the parent's host-event messages.
// - `ParentWriter`: the one private stdout, shared by whoever writes a message to the parent (the kept blob's `keep`).
// - ParentWatcher cancellation and bounded private output.
//
// Security Considerations:
// - Keep the readiness key within its owned private channel.
// - This framing is not installed-app integration proof.
//
// AI Assistant Directive:
// The extensive documentation in this codebase is a critical design feature.
// You are forbidden from simplifying or removing it. Maintain and extend this detail.

//! Private Mac-owned launch and readiness framing. This authenticates a listening
//! process, not an account, resource, tool, or completed workload; this module
//! cannot issue credentials.
use hmac::{Hmac, Mac};
use serde::{de, Deserialize, Deserializer, Serialize};
use serde_json::Value;
use sha2::Sha256;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use std::{fmt, io::{self, BufRead, Write}, net::{Ipv4Addr, TcpListener}, sync::{Arc, Mutex}};
use zeroize::Zeroizing;

pub const LAUNCH_VERSION: &str = "trillion.local-runtime-launch/v1";
pub const READINESS_VERSION: &str = "trillion.local-runtime-readiness/v1";
pub const READINESS_PATH: &str = "/__trillion-runtime-ready";
pub const CHALLENGE_HEADER: &str = "x-trillion-runtime-challenge";
/// The path the hosting app opens its page through: with its owner binding as the bearer, this program sets the
/// workspace's own session cookie and sends the browser on to the page. The parent
/// app names the same path.
pub const OWNER_PAGE_PATH: &str = "/__runtime-owner-page";
/// The launch message holds the owner binding and the kept blob's base64 text beside the readiness key, so it may be
/// as big as the largest message the parent app reads.
pub const MAX_LAUNCH_BYTES: usize = 4096;
/// The most bytes the opaque kept blob holds (before its base64 text in a message).
pub const MAX_KEPT_BYTES: usize = 2048;
/// The message version of a `keep` this program writes to the parent.
pub const KEPT_VERSION: &str = "native-kept-v1";
const KEEP_OPERATION: &str = "keep";
pub const MAX_MESSAGE_BYTES: usize = 8192;
/// Trusted OS-host receipt JSON; separate from the private launch channel.
pub const MAX_HOST_RESULT_BYTES: usize = 1024 * 1024;
/// How long one message may take to arrive once its first byte has (idle waiting has no expiry).
pub const REQUEST_TIMEOUT_MS: u64 = 30000;
const MAX_SAFE_TIME: u64 = 9_007_199_254_740_991;

#[derive(Debug, Clone)]
pub enum Error { InvalidLaunch(crate::refusal_cause::Cause), ForeignProcess(crate::refusal_cause::Cause), StateChanged(crate::refusal_cause::Cause), InvalidRequest(crate::refusal_cause::Cause), Closed(crate::refusal_cause::Cause), ResultBound(crate::refusal_cause::Cause), ListenerMismatch(crate::refusal_cause::Cause), PipeEnded(crate::refusal_cause::Cause), PipeFailure(crate::refusal_cause::Cause), PipeTimedOut(crate::refusal_cause::Cause) }
impl Error {
    pub fn cause(&self) -> crate::refusal_cause::Cause { self.cause_ref().clone() }
    /// The same original cause, borrowed for standard error-source chains.
    pub fn cause_ref(&self) -> &crate::refusal_cause::Cause {
        match self {
            Self::InvalidLaunch(cause) => cause,
            Self::ForeignProcess(cause) => cause,
            Self::StateChanged(cause) => cause,
            Self::InvalidRequest(cause) => cause,
            Self::Closed(cause) => cause,
            Self::ResultBound(cause) => cause,
            Self::ListenerMismatch(cause) => cause,
            Self::PipeEnded(cause) => cause,
            Self::PipeFailure(cause) => cause,
            Self::PipeTimedOut(cause) => cause,
        }
    }
}
crate::impl_caused!(Error);

impl PartialEq for Error { fn eq(&self, other: &Self) -> bool { std::mem::discriminant(self) == std::mem::discriminant(other) } }
impl Eq for Error {}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let result: std::fmt::Result = {
        // Never retain or format serde, I/O, request, or credential contents.
        f.write_str(match self {
            Self::InvalidLaunch(_) => "private native launch refused", Self::ForeignProcess(_) => "native process binding refused",
            Self::StateChanged(_) => "native state binding refused", Self::InvalidRequest(_) => "private native request refused",
            Self::Closed(_) => "private native channel closed",
            Self::ResultBound(_) => "private native result exceeds its contract", Self::ListenerMismatch(_) => "native listener binding refused",
            Self::PipeEnded(_) => "private native pipe ended", Self::PipeFailure(_) => "private native pipe failed",
            Self::PipeTimedOut(_) => "private native message deadline expired",
        })

        };
        result?;
        write!(f, " cause={}", self.cause())
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(self.cause_ref()) }
}

/// Its Debug implementation is deliberately redacted. Only write `as_bytes()`
/// to the owned private pipe; never put it in argv, env, a page, file or log.
pub struct PrivateMessage(Zeroizing<Vec<u8>>);
impl PrivateMessage {
    /// One message the parent pipes read (src/tool_runs/os/parent_pipes_posix.rs).
    pub fn from_bytes(bytes: Zeroizing<Vec<u8>>) -> Self { Self(bytes) }
    pub fn as_bytes(&self) -> &[u8] { &self.0 }
    /// Reads at most one bounded line, leaving a following message in the reader.
    /// The process owner independently bounds time and closes on EOF/error.
    pub fn read(reader: &mut impl BufRead, limit: usize) -> Result<Self, Error> {
        if limit == 0 || limit > MAX_MESSAGE_BYTES { return Err(crate::cause!(Error::InvalidRequest)); }
        let mut out = Zeroizing::new(Vec::new());
        loop {
            let available = reader.fill_buf().map_err(|error| crate::carry_cause!(Error::PipeFailure, error))?;
            if available.is_empty() { return Err(crate::cause!(Error::PipeEnded)); }
            let window = &available[..available.len().min(limit - out.len() + 1)];
            let count = window.iter().position(|b| *b == b'\n').map_or(window.len(), |n| n + 1);
            if count > limit - out.len() { return Err(crate::cause!(Error::InvalidRequest)); }
            let ended = available[count - 1] == b'\n';
            out.extend_from_slice(&available[..count]); reader.consume(count);
            if ended { return Ok(Self(out)); }
            if out.len() == limit { return Err(crate::cause!(Error::InvalidRequest)); }
        }
    }
}
impl fmt::Debug for PrivateMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("PrivateFrame([redacted])") }
}

/// The private pipes a parent process speaks to this program through (src/tool_runs/os.rs `ParentPipes`): exclusively
/// owned pipe or socket input and output, bounded by deadlines. A computer without them has the types but never makes
/// one, so every caller meets the refusal at its constructor.
pub use crate::tool_runs::os::parent_pipes::{ParentWatchEnd, ParentWatcher, PrivateInput, PrivateOutput};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub boot_id: String, pub state_identity: String, pub origin: String,
    pub owner_pid: u32, pub server_pid: u32,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireLaunch {
    version: String, boot_id: String, state_identity: String, origin: String,
    owner_pid: u32, readiness_key: RequiredKey, owner_binding: RequiredKey,
    #[serde(default)]
    kept: RequiredKey,
}
#[derive(Deserialize)]
struct WireMessageProbe { operation: String }

/// The message version of an event the computer sends on this private transport.
pub const HOST_EVENT_VERSION: &str = "native-host-event-v1";
/// The operation word of a host-event message.
const HOST_EVENT_OPERATION: &str = "host_event";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireHostEventMessage { version: String, operation: String, boot_id: String, host_event: WireHostEvent }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireHostEvent { kind: String, event_id: String, at_ms: u64, payload: serde_json::Map<String, Value> }

/// An event delivered by the private parent for this launch. The transport checks
/// its framing and boot identity; the supplied receiver decides which kinds and
/// payloads it uses. No scheduler, store or event queue is required by this type.
#[derive(Debug, PartialEq)]
pub struct HostEvent {
    pub kind: String,
    pub event_id: String,
    pub at_ms: u64,
    pub payload: serde_json::Map<String, Value>,
}

/// Whether a message on the private stdin is an event the computer sent. It never produces a reply.
pub fn is_host_event(pipe_message: &[u8]) -> bool {
    serde_json::from_slice::<WireMessageProbe>(pipe_message).ok().is_some_and(|wire| wire.operation == HOST_EVENT_OPERATION)
}
/// One host-event message for this launch: `{version, boot_id, operation: "host_event", host_event: {kind, event_id,
/// at_ms, payload}}`. Whether its kind and fields are declared is the host-events owner's check.
pub fn parse_host_event(pipe_message: &[u8], boot_id: &str) -> Result<HostEvent, Error> {
    if !line(pipe_message, MAX_MESSAGE_BYTES) { return Err(crate::cause!(Error::InvalidRequest)); }
    let wire: WireHostEventMessage = serde_json::from_slice(pipe_message).map_err(|error| crate::carry_cause!(Error::InvalidRequest, error))?;
    if wire.version != HOST_EVENT_VERSION || wire.operation != HOST_EVENT_OPERATION || wire.boot_id != boot_id
        || wire.host_event.at_ms == 0 {
        return Err(crate::cause!(Error::InvalidRequest));
    }
    let WireHostEvent { kind, event_id, at_ms, payload } = wire.host_event;
    Ok(HostEvent { kind, event_id, at_ms, payload })
}

#[cfg(test)]
mod parent_messages {
    use super::*;
    use serde_json::{json, Value};

    const BOOT: &str = "synthetic-native-host-boot";
    #[test]
    fn a_launch_message_carries_no_device_key() {
        let mut value = json!({"version":LAUNCH_VERSION,"boot_id":"synthetic-outbound-launch",
            "state_identity":"a".repeat(64),"origin":"http://127.0.0.1:8080",
            "owner_pid":std::process::id(),"readiness_key":"b".repeat(64),"owner_binding":"d".repeat(64)});
        let pipe_message = |value: &Value| { let mut bytes = serde_json::to_vec(value).unwrap(); bytes.push(b'\n'); bytes };
        Launch::parse(&pipe_message(&value)).unwrap().into_channel(&"a".repeat(64),"http://127.0.0.1:8080").unwrap();
        value["resource_connection"] = json!({"key":"c".repeat(64),"retry_delays_ms":[1000],
            "connect_timeout_ms":1000,"io_timeout_ms":5000});
        assert_eq!(Launch::parse(&pipe_message(&value)).unwrap_err(), crate::cause!(Error::InvalidLaunch));
    }

    #[test]
    fn a_host_event_message_is_bound_to_its_launch_and_exact_in_shape() {
        let event = |version: &str, boot: &str, extra: Option<(&str, Value)>| {
            let mut wire = json!({"version": version, "boot_id": boot, "operation": "host_event",
                "host_event": {"kind": "app-opened", "event_id": "e1", "at_ms": 1_800_000_000_000u64,
                    "payload": {"bundle_id": "com.apple.Photos"}}});
            if let Some((field, value)) = extra { wire["host_event"][field] = value; }
            let mut bytes = serde_json::to_vec(&wire).unwrap(); bytes.push(b'\n'); bytes
        };
        let good = event(HOST_EVENT_VERSION, BOOT, None);
        assert!(is_host_event(&good));
        let parsed = parse_host_event(&good, BOOT).unwrap();
        assert_eq!((parsed.kind.as_str(), parsed.event_id.as_str()), ("app-opened", "e1"));
        assert_eq!(parsed.at_ms, 1_800_000_000_000);
        assert_eq!(parsed.payload["bundle_id"], "com.apple.Photos");
        for bad in [event("native-host-event-v0", BOOT, None), event(HOST_EVENT_VERSION, "another-boot", None),
            event(HOST_EVENT_VERSION, BOOT, Some(("title", json!("x")))), event(HOST_EVENT_VERSION, BOOT, Some(("at_ms", json!(0))))] {
            assert_eq!(parse_host_event(&bad, BOOT).err(), Some(crate::cause!(Error::InvalidRequest)));
        }
    }
}
pub struct Launch { binding: Binding, key: Zeroizing<[u8; 32]>, owner: Option<OwnerBinding>, kept: Option<Zeroizing<Vec<u8>>> }

/// The parent's own credential at the door for one launch: the launch message's `owner_binding`. No getter, Debug
/// redacted; `admits` compares in constant time.
pub struct OwnerBinding(Zeroizing<String>);
impl fmt::Debug for OwnerBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("OwnerBinding([redacted])") }
}
impl OwnerBinding {
    pub fn admits(&self, bearer: &[u8]) -> bool {
        use subtle::ConstantTimeEq as _;
        bearer.len() == self.0.len() && bool::from(bearer.ct_eq(self.0.as_bytes()))
    }
}

/// The one private stdout to the parent, shared by every writer of a message to it. A message that cannot be written in
/// time closes it (`PrivateOutput::write_message`), and every later message answers closed.
#[derive(Clone)]
pub struct ParentWriter(Arc<Mutex<PrivateOutput>>);
impl ParentWriter {
    pub fn new(output: PrivateOutput) -> Self { Self(Arc::new(Mutex::new(output))) }
    pub fn send(&self, pipe_message: &PrivateMessage) -> Result<(), Error> {
        self.0.lock().map_err(|error| crate::carry_cause!(Error::Closed, error))?.write_message(pipe_message, std::time::Duration::from_secs(5))
    }
    pub fn close(&self) {
        if let Ok(mut output) = self.0.lock() { output.close(); }
    }
}

/// The `keep` message that hands the parent the whole opaque kept blob of this launch: `{version, operation: "keep",
/// boot_id, kept}`, `kept` its base64 (URL alphabet, no padding). The parent stores it as it is and sends it back as
/// the next launch message's `kept`.
pub fn keep_message(boot_id: &str, kept: &[u8]) -> Result<PrivateMessage, Error> {
    if kept.is_empty() || kept.len() > MAX_KEPT_BYTES { return Err(crate::cause!(Error::ResultBound)); }
    let text = Zeroizing::new(URL_SAFE_NO_PAD.encode(kept));
    let mut bytes = Zeroizing::new(serde_json::to_vec(&serde_json::json!({"version": KEPT_VERSION,
        "operation": KEEP_OPERATION, "boot_id": boot_id, "kept": text.as_str()})).map_err(|error| crate::carry_cause!(Error::ResultBound, error))?);
    bytes.push(b'\n');
    if !line(&bytes, MAX_MESSAGE_BYTES) { return Err(crate::cause!(Error::ResultBound)); }
    Ok(PrivateMessage(bytes))
}
impl fmt::Debug for Launch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("Launch([redacted])") }
}
fn hex32(text: &str) -> bool { text.len() == 64 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) }
fn valid_boot(text: &str) -> bool { (16..=128).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') }
fn port_of(origin: &str) -> Option<u16> {
    let port: u16 = origin.strip_prefix("http://127.0.0.1:")?.parse().ok()?;
    (port >= 1024 && origin == format!("http://127.0.0.1:{port}")).then_some(port)
}
pub fn line(bytes: &[u8], max: usize) -> bool {
    !bytes.is_empty() && bytes.len() <= max && bytes.last() == Some(&b'\n')
        && !bytes[..bytes.len()-1].contains(&b'\n') && !bytes.contains(&b'\r')
}
fn safe_time(now: u64) -> bool { now > 0 && now <= MAX_SAFE_TIME }
impl Launch {
    pub fn boot_id(&self) -> &str { &self.binding.boot_id }
    pub fn read(reader: &mut impl BufRead) -> Result<Self, Error> {
        let pipe_message = PrivateMessage::read(reader, MAX_LAUNCH_BYTES)?;
        Self::parse(pipe_message.as_bytes())
    }
    pub fn parse(pipe_message: &[u8]) -> Result<Self, Error> {
        if !line(pipe_message, MAX_LAUNCH_BYTES) { return Err(crate::cause!(Error::InvalidLaunch)); }
        let mut wire: WireLaunch = serde_json::from_slice(pipe_message).map_err(|error| crate::carry_cause!(Error::InvalidLaunch, error))?;
        let secret = wire.readiness_key.0.as_ref().ok_or(crate::cause!(Error::InvalidLaunch))?;
        if wire.version != LAUNCH_VERSION || !valid_boot(&wire.boot_id) || !hex32(&wire.state_identity)
            || port_of(&wire.origin).is_none() || wire.owner_pid == 0 || wire.owner_pid > i32::MAX as u32
            || !hex32(secret) { return Err(crate::cause!(Error::InvalidLaunch)); }
        let owner = wire.owner_binding.0.take().filter(|owner| hex32(owner)).ok_or(crate::cause!(Error::InvalidLaunch))?;
        let kept = match wire.kept.0.take() {
            None => None,
            Some(text) => {
                let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(text.as_bytes()).map_err(|error| crate::carry_cause!(Error::InvalidLaunch, error))?);
                if bytes.is_empty() || bytes.len() > MAX_KEPT_BYTES { return Err(crate::cause!(Error::InvalidLaunch)); }
                Some(bytes)
            }
        };
        let mut key = Zeroizing::new([0u8;32]);
        for (n, pair) in secret.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
            key[n] = digit(pair[0]) * 16 + digit(pair[1]);
        }
        let binding = Binding { boot_id: std::mem::take(&mut wire.boot_id), state_identity: std::mem::take(&mut wire.state_identity),
            origin: std::mem::take(&mut wire.origin), owner_pid: wire.owner_pid, server_pid: std::process::id() };
        Ok(Self { binding, key, owner: Some(OwnerBinding(owner)), kept })
    }
    /// The parent's door credential and the kept blob it sent back, each taken once (the channel keeps neither).
    pub fn take_owner_and_kept(&mut self) -> (Option<OwnerBinding>, Option<Zeroizing<Vec<u8>>>) {
        (self.owner.take(), self.kept.take())
    }
    /// Direct Rust launch: the app's actual child is also the server. No caller
    /// may assert another PID. The state owner supplies its measured identity.
    pub fn into_channel(self, actual_state_identity: &str, actual_origin: &str) -> Result<Channel, Error> {
        self.assert_selection(actual_state_identity, actual_origin)?;
        Ok(Channel { binding: self.binding, key: Some(self.key) })
    }
    /// Check the independently selected host before acquiring its state lock.
    /// This is the same binding check used by into_channel, without consuming
    /// the private key or creating a channel/readiness answer.
    pub fn assert_selection(&self, actual_state_identity: &str, actual_origin: &str) -> Result<(), Error> {
        if self.binding.owner_pid != std::process::id() { return Err(crate::cause!(Error::ForeignProcess)); }
        if self.binding.state_identity != actual_state_identity || self.binding.origin != actual_origin { return Err(crate::cause!(Error::StateChanged)); }
        Ok(())
    }
}

#[derive(Default)]
struct RequiredKey(Option<Zeroizing<String>>);
impl<'de> Deserialize<'de> for RequiredKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KeyVisitor;
        impl<'de> de::Visitor<'de> for KeyVisitor {
            type Value = RequiredKey;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("a private native key or null") }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value,E> { Ok(RequiredKey(None)) }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value,E> { Ok(RequiredKey(Some(Zeroizing::new(value.to_owned())))) }
            fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value,E> { Ok(RequiredKey(Some(Zeroizing::new(value)))) }
        }
        deserializer.deserialize_any(KeyVisitor)
    }
}
pub struct Channel { binding: Binding, key: Option<Zeroizing<[u8;32]>> }
impl fmt::Debug for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.debug_struct("Channel").field("active", &self.key.is_some()).finish() }
}
fn mac(key: &[u8], message: &[u8]) -> String {
    let mut signer = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts this fixed-size private key");
    signer.update(message);
    signer.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect()
}
struct BoundedOutput { bytes: Zeroizing<Vec<u8>>, limit: usize }
impl Write for BoundedOutput {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > self.limit.saturating_sub(self.bytes.len()) { return crate::io_operation!(Err(io::Error::from(io::ErrorKind::InvalidData))); }
        self.bytes.extend_from_slice(buf); Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}
fn encoded(value: &impl Serialize, limit: usize, newline: bool) -> Result<PrivateMessage, Error> {
    let mut output = BoundedOutput { bytes: Zeroizing::new(Vec::new()), limit };
    serde_json::to_writer(&mut output, value).map_err(|error| crate::carry_cause!(Error::ResultBound, error))?;
    if newline { output.write_all(b"\n").map_err(|error| crate::carry_cause!(Error::ResultBound, error))?; }
    Ok(PrivateMessage(output.bytes))
}
#[derive(Serialize)]
struct Readiness<'a> {
    version: &'static str, state: &'static str, #[serde(flatten)] binding: &'a Binding,
    challenge: &'a str, checked_at_ms: u64, workspace_qualified: bool, signature: String,
}
impl Channel {
    pub fn binding(&self) -> &Binding { &self.binding }
    pub fn is_active(&self) -> bool { self.key.is_some() }
    pub fn close(&mut self) { self.key.take(); }
    pub fn readiness(&self, listener: &TcpListener, challenge: &str, now_ms: u64) -> Result<PrivateMessage, Error> {
        let key = self.key.as_ref().ok_or(crate::cause!(Error::Closed))?;
        let address = listener.local_addr().map_err(|error| crate::carry_cause!(Error::ListenerMismatch, error))?;
        if address.ip() != std::net::IpAddr::V4(Ipv4Addr::LOCALHOST) || Some(address.port()) != port_of(&self.binding.origin) { return Err(crate::cause!(Error::ListenerMismatch)); }
        if !hex32(challenge) || !safe_time(now_ms) { return Err(crate::cause!(Error::InvalidRequest)); }
        let b = &self.binding;
        let message = format!("{READINESS_VERSION}\nlistening\n{}\n{}\n{}\n{}\n{}\n{challenge}\n{now_ms}\n0\n", b.boot_id,b.state_identity,b.origin,b.owner_pid,b.server_pid);
        encoded(&Readiness { version: READINESS_VERSION, state: "listening", binding: b, challenge,
            checked_at_ms: now_ms, workspace_qualified: false, signature: mac(&key[..],message.as_bytes()) }, MAX_MESSAGE_BYTES, true)
    }
}

#[cfg(test)]
mod refusal_source_tests {
    use super::*;

    #[test]
    fn different_frame_refusals_keep_exact_origins_without_frame_values() {
        let marker = "personal-frame-value-must-never-be-a-cause";
        let first = PrivateMessage::read(&mut std::io::Cursor::new(marker.as_bytes()), 0).unwrap_err();
        let second = PrivateMessage::read(&mut std::io::Cursor::new(marker.as_bytes()), 1).unwrap_err();
        assert_eq!(first, second, "the existing public category is unchanged");
        assert_ne!(first.cause(), second.cause(), "the two actual frame conditions stay distinct");
        for error in [&first, &second] {
            assert_eq!(error.cause().file(), "crates/trillion-runtime/src/native.rs");
            assert_eq!(error.cause().condition(), "Error::InvalidRequest");
            assert!(error.to_string().contains(&error.cause().id()));
            assert!(!error.to_string().contains(marker));
            assert!(!format!("{error:?}").contains(marker));
        }
    }
}
