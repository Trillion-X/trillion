# Native private connection

`crates/trillion-runtime/src/native.rs` provides a private channel between a parent and the engine it starts. It authenticates a
listening process to its parent; it issues no account, resource or tool authority. It has no account request or answer:
the parent only stores what the engine hands it. A host supplies the listener.

## Launch

The parent writes ONE JSON line, at most `MAX_LAUNCH_BYTES` (4096), to the child's standard input
(`trillion.local-runtime-launch/v1`). Its fields are exactly `version`, `boot_id`, `state_identity`, `origin`,
`owner_pid`, `readiness_key`, `owner_binding` and, when the parent has one, `kept`; any other field is refused.
The two keys are 32 bytes in lowercase hex. The launch is bound to the process, the boot and the state the host measures
for itself: a `state_identity` or `origin` that is not what the host measured retires the channel
(`Launch::into_channel`, `assert_selection`). The launch carries no device key.

- `owner_binding` is the parent's own credential for this one launch (`OwnerBinding`). It is compared in
  constant time and is never logged, never written back and has no getter. The parent opens its page at
  `OWNER_PAGE_PATH` with it as the bearer.
- `kept` is one opaque blob, at most `MAX_KEPT_BYTES` (2048). The parent never reads inside it. The engine replaces it
  with a `keep` message (`native-kept-v1`) on the private standard output, and the parent sends the latest one back in the
  next launch. Nothing the engine runs writes a Keychain item or a secret file of its own.

## Readiness

The listener answers `READINESS_PATH` (`/__trillion-runtime-ready`) for a request carrying the parent's challenge in
`x-trillion-runtime-challenge`. The reply is signed with the readiness key (HMAC-SHA256) over the actual listener, process,
boot and state (`Channel::readiness`). A stale state, a foreign process, an elapsed deadline or a pipe failure retires the
channel, and a retired channel answers nothing. A readiness proof says only that this process listens; it does not
qualify any workload.

## Messages after launch

The parent's standard input then carries only host events (`native-host-event-v1`, operation `host_event`): one JSON line
`{version, boot_id, operation, host_event: {kind, event_id, at_ms, payload}}` for this boot, at most `MAX_MESSAGE_BYTES`
(8192). The channel checks the exact shape, version, nonzero timestamp and launch identity, then hands a `native::HostEvent`
to the function the host supplied. That receiver decides which kinds and payloads it uses. A host
with no receiver drops the event. The channel itself keeps no inbox, opens no records and starts nothing by itself.
Any other message is let go and never answered.

`PrivateMessage::read` is a blocking reader with a limit. `PrivateInput` is the owned nonblocking input: idle time does
not use up the deadline of a message that has started (`REQUEST_TIMEOUT_MS`, 30 s from its first byte), and partial
messages are bounded. `PrivateOutput` owns a nonblocking, close-on-exec pipe: one bounded newline message and one
monotonic deadline, which partial writes cannot renew; on refusal it closes and never retries a partial send. A returned
write means only that the operating system took the message, not that the program accepted it. Darwin uses
`F_SETNOSIGPIPE`; other systems use a scoped thread signal mask (`crates/trillion-runtime/src/tool_runs/os/parent_pipes_posix.rs`;
`parent_pipes_absent.rs` is the answer of a computer without them). `ParentWriter` is the one shared writer of that
standard output.

## The parent's lifetime

`PrivateInput::watch_parent` takes the input and one operation's cancellation flag, and sets the flag the moment it sees
parent EOF, extra bytes or a failure, or if the watcher itself panics. `ParentWatcher::finish` (and drop) joins the
monitor and closes the input. A host keeps it alive through delivery of the result
(`write_host_result`, up to `MAX_HOST_RESULT_BYTES`, 1 MiB, and cancelled by the same flag) and then finishes it. When
the flag is set the host also closes its listener and the channel. A set flag alone does not prove a running tool stopped
(`docs/tool-processes.md`).

## Checks

The tests in `crates/trillion-runtime/src/native.rs` cover the messages, their limits and what is refused.
