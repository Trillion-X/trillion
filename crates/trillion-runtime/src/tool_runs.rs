// src/tool_runs.rs
//
// Purpose: Run bounded local tool processes using the caller's command and granted rights.
//
// Non-Negotiable Invariants:
// - Keep command identity stable for callers that choose to record or retry a run.
// - Bound execution time and output; stop only the owned process tree and confirm cleanup.
// - Do not signal after reap or interpret permission failure as proof of process absence.
//
// Key Concepts:
// - Network policy, execution outcomes and parent-owned cancellation.
// - Process-group lifetime and caller-supplied output observations.
//
// Security Considerations:
// - Use declared executable/arguments and enforce the chosen network boundary.
// - Process exit alone does not prove an external effect; preserve unknown outcomes instead of rerunning.
//
// AI Assistant Directive:
// The extensive documentation in this codebase is a critical design feature.
// You are forbidden from simplifying or removing it. Maintain and extend this detail.

//! Bounded local process execution. Account admission and the durable operation
//! journal belong to the caller; process exit is not proof of a tool's effect.

use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fmt,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
};
use zeroize::Zeroizing;

pub mod os;
#[cfg(any(test, feature = "test-support"))]
pub mod observation;

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NetworkPolicy {
    #[default]
    Deny,
    /// No network except TCP to the caller's chosen loopback listener, at the port bound when the process runs
    /// (`Bound::door`). The caller owns the listener and its purpose.
    Door,
    /// No network except TCP to the caller's public-egress proxy on loopback, and its additional loopback listener when
    /// `door`; both at the ports bound when the process runs (`Bound`). The caller supplies and governs those listeners.
    Public { door: bool },
}

/// Where a command's network policy reaches on this computer now: the caller's loopback listener and public-egress proxy,
/// and the settings that tell the process that proxy. They can change with every program start, so they are bound when
/// the command runs and excluded from its identity. A caller can recognize the same command after a restart without
/// requiring this foundation to keep a journal or implement either listener.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bound {
    pub door: Option<u16>,
    pub proxy: Option<u16>,
    pub environment: BTreeMap<String, String>,
}
impl Bound {
    /// Whether these are exactly the ports `network` needs, and settings no other part of the command names.
    fn fits(
        &self,
        network: NetworkPolicy,
        environment: &BTreeMap<String, String>,
        held: &HeldInputs,
    ) -> bool {
        let ports = match network {
            NetworkPolicy::Deny => self.door.is_none() && self.proxy.is_none(),
            NetworkPolicy::Door => self.door.is_some() && self.proxy.is_none(),
            NetworkPolicy::Public { door } => self.proxy.is_some() && self.door.is_some() == door,
        };
        ports
            && (self.proxy.is_some() || self.environment.is_empty())
            && self.environment.len() <= 16
            && self.environment.iter().all(|(name, value)| {
                !name.is_empty()
                    && name.len() <= 128
                    && !name.contains('=')
                    && !name.contains('\0')
                    && !value.contains('\0')
                    && value.len() <= 1024
                    && !environment.contains_key(name)
                    && !held.environment.iter().any(|(held, _)| held == name)
            })
    }
}

/// What a process may reach on this computer beyond its network, as content (crates/computer-binding `Containment`):
/// the capability ids the person granted the run with their filled parameters, the run's private folders, the person's
/// home folder and its program's read-only files it needs to run. With a containment the process starts from nothing and
/// gets only these, the right to start and read its own executable, and its network policy; without one only its
/// network is contained. The computer's platform binding (os.rs `binding`) renders it into its own boundary; this file
/// never writes one. The containment is part of the command's identity, so a run with other grants is another command.
pub use computer_binding::{Containment, Granted, Reads, Runtime};
/// Whether a containment can be written into a boundary: every path is text and nothing holds a NUL. How many bytes it may
/// take is not a number of its own: the boundary is part of the command the computer supplies to start the process,
/// so it is bounded with the command's arguments and environment by what this computer starts a program with
/// (`execute`, the operating system's ARG_MAX). The 64 KiB and 256 entries this replaced had no recorded basis; on Nov 26
/// 2026 one tool's declared read folder passed them and was refused as "cannot run on this computer".
fn containment_valid(containment: &Containment) -> bool {
    let paths = containment
        .private
        .iter()
        .chain(&containment.runtime.read_files)
        .chain(&containment.runtime.read_folders)
        .chain(&containment.runtime.programs);
    let mut texts: Vec<&str> = vec![containment.home.as_str()];
    for granted in &containment.capabilities {
        texts.push(&granted.id);
        texts.extend(
            granted
                .parameters
                .iter()
                .flat_map(|(name, value)| [name.as_str(), value.as_str()]),
        );
    }
    for path in paths {
        let Some(path) = path.to_str() else {
            return false;
        };
        texts.push(path);
    }
    !texts.iter().any(|text| text.contains('\0'))
        && containment.environment.iter().all(|(name, value)| !name.is_empty() && !name.contains(['=', '\0']) && !value.contains('\0'))
}

/// Whether reads can be written into a boundary: every path is text and holds no NUL. How many bytes they take is bounded
/// with the whole start, as a containment's are (`containment_valid`).
fn reads_valid(reads: &Reads) -> bool {
    reads.folders.iter().chain(&reads.files).chain(&reads.writable).all(|path| path.to_str().is_some_and(|text| !text.contains('\0')))
}

/// The loopback ports a command's process may reach: exactly the ones its network policy names now (`Bound::fits`,
/// checked before the start) and the local ports it declares.
fn reachable_ports(bound: &Bound, local_doors: &[u16]) -> Vec<u16> {
    [bound.proxy, bound.door]
        .into_iter()
        .flatten()
        .chain(local_doors.iter().copied())
        .collect()
}

/// The boundary the computer's platform binding builds for a process, in its own text, opaque here. `executable` is
/// the file it starts, already resolved. A computer with no binding starts nothing: no process, contained or not.
fn boundary(
    bound: &Bound,
    local_doors: &[u16],
    containment: Option<&Containment>,
    reads: &Reads,
    executable: &std::path::Path,
) -> Result<String, StartError> {
    let binding = os::binding().ok_or(crate::cause!(reported: StartError::NetworkContainmentUnavailable))?;
    let ports = reachable_ports(bound, local_doors);
    binding
        .render(&computer_binding::Reach {
            ports: &ports,
            containment,
            reads,
            executable,
        })
        .map_err(|error| start_error(error))
}

/// A binding's refusal as the start error a caller reads.
#[track_caller]
fn start_error(refused: computer_binding::Refused) -> StartError {
    match refused {
        computer_binding::Refused::Unavailable => crate::cause!(caller: StartError::NetworkContainmentUnavailable),
        computer_binding::Refused::Invalid => crate::cause!(caller: StartError::InvalidSpecification),
        computer_binding::Refused::DidNotStart => crate::cause!(caller: StartError::SpawnFailed),
        computer_binding::Refused::WritesNotContained => crate::cause!(caller: StartError::WritesContainmentUnavailable),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCommand {
    pub request_key: String,
    pub executable: PathBuf,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub deadline_ms: u64,
    /// The time past which the command must not run (UTC milliseconds), from the request's `until`. Not part of the
    /// identity (`input_identity`): it bounds one attempt, not what is run, so a retry that asks another end is the same
    /// command and answers its first run. Before, re-runs of the same key with a new `until` were refused as "this
    /// request key already names a run of another tool or input". The command ends at the earlier of `deadline_ms` after
    /// its start and this; one already past is not started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_ms: Option<u64>,
    /// Combined captured stdout and stderr, not a separate allowance per pipe.
    pub max_output_bytes: usize,
    /// The most memory the command's processes may hold: the physical footprint of every process it started, wherever it
    /// moved (only of its group where the computer cannot tell, `ExecutionReport::only_group_ended`),
    /// summed and read every `memory_read_every_ms` while it runs; past it the command ends (`StopReason::MemoryLimit`)
    /// and its group is killed like a command past its time. Absent means no memory bound. Absent is not serialized, so
    /// a command without one keeps the identity it had before this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_memory_bytes: Option<u64>,
    /// How often the group's memory is read for `max_memory_bytes`: the caller gives it, never a number of this file. A command with a memory bound and no reading
    /// interval does not validate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_read_every_ms: Option<u64>,
    /// The command has no time limit of its own: `deadline_ms` is unused. Its `until`, cancellation, caller's deadline
    /// or own exit can still end it. For a process kept open on purpose (a session that stays open). False is not serialized, so a command without it keeps its earlier identity.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub open_ended: bool,
    #[serde(default)]
    pub network: NetworkPolicy,
    /// What the process may reach on this computer besides its network (`Containment`); absent means its network and its
    /// reads are contained (`reads`). Absent is not serialized, so a command without one keeps the identity it had before this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub containment: Option<Containment>,
    /// What a process with no containment (a container run) may read on this computer (`Reads`): its own folders, the
    /// install folder of each program it fetched and the runtime closure of one it did not. Beside a containment it must
    /// be empty (the containment's own rules say what it reads). Fixed when the command is made, so it is part of the
    /// identity: a run with other reads is another command. Empty is not serialized, so a command without reads keeps the
    /// identity it had before this field.
    #[serde(default, skip_serializing_if = "Reads::is_empty")]
    pub reads: Reads,
    /// Additional loopback ports the caller grants, each reachable by this process alone besides its network policy's
    /// ports. Fixed when the command is made, so they
    /// are part of the identity: a run with other local ports is another command. Empty is not serialized, so a command
    /// without them keeps the identity it had before this field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_doors: Vec<u16>,
    /// No parent environment is inherited. This map is explicit caller input.
    #[serde(default)]
    pub environment: BTreeMap<String, String>,
    /// Bytes written to the process's standard input, which is then closed; absent means no input (`/dev/null`).
    /// Absent is not serialized, so a command without input keeps the identity it had before this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin: Option<String>,
    /// Secrets handed to this one process only: never serialized, so they are in no identity, journal or
    /// kept run record, and never shown by Debug.
    #[serde(skip)]
    pub held: HeldInputs,
    /// The ports and proxy settings the network policy reaches now (`Bound`): never serialized, so a retry after
    /// trillion restarts has the same identity.
    #[serde(skip)]
    pub bound: Bound,
    /// Leave the input out of the identity (`input_identity`) when the caller must keep no digest of what was sent.
    /// Never serialized. The caller owns the policy and any records it keeps.
    #[serde(skip)]
    pub withhold_input: bool,
    /// What the caller asked of this run (`asked_identity`: the tool it names and the input it gives), when the kind that
    /// made the command knows it. Then it is the run's identity (`input_identity`), not the command's bytes: the command
    /// is how this engine renders the request today (its PATH, the folders and programs a containment reads, the caller's settings), which a new engine or a changed DATA renders again otherwise, so the same request
    /// asked again under its key after trillion restarted was refused as "this request key already names a run of
    /// another tool or input": a run left `started` by an engine that was replaced mid-run could not be asked again with
    /// the same tool and the same input. Never serialized.
    #[serde(skip)]
    pub asked: Option<String>,
}

/// The version an asked identity is made under (`asked_identity`), so it never equals a command's own digest.
const ASKED_VERSION: &str = "trillion.tool-run-asked/v1";

/// The identity of what a caller asked: the tool `tool` names, and its `input` unless the run's authority keeps no digest
/// of what was sent (`withhold_input`). serde_json keeps an object's keys sorted (no `preserve_order` in this build), so
/// two inputs that differ only in the order of their keys are one request.
pub fn asked_identity(tool: &serde_json::Value, input: &serde_json::Value, withhold_input: bool) -> Result<String, StartError> {
    let asked = if withhold_input {
        serde_json::json!({"version": ASKED_VERSION, "tool": tool})
    } else {
        serde_json::json!({"version": ASKED_VERSION, "tool": tool, "input": input})
    };
    let encoded = serde_json::to_vec(&asked).map_err(|_| crate::cause!(reported: StartError::InvalidSpecification))?;
    Ok(blake3::hash(&encoded).to_hex().to_string())
}

/// The longest any one command may run, whatever its row declares (this program's own backstop; the tools' DATA
/// keeps a lower `run_ceiling_ms`).
pub const MAX_DEADLINE_MS: u64 = 24 * 60 * 60 * 1000;

/// What ends a running command now: a caller's flag, or two flags (the host stopping, the person's cancel of this run).
pub trait Stop: Sync {
    fn stopped(&self) -> bool;
    /// Whether a command whose process has started stops now (tool_processes_posix.rs `execute`). The same as `stopped`,
    /// unless the owner keeps a started process running past one of its stops: a door run's caller going away stops a run only before its process starts.
    fn stopped_once_started(&self) -> bool {
        self.stopped()
    }
    /// A transient caller deadline, independent of the command's serialized
    /// identity and the kept run record. It can only shorten execution.
    fn deadline(&self) -> Option<std::time::Instant> {
        None
    }
}

/// The same cancellation owner with an earlier, request-local deadline. No
/// timer, extra scheduler or serialized command field is created.
pub struct Before<'a> {
    pub stop: &'a dyn Stop,
    pub deadline: std::time::Instant,
}
impl Stop for Before<'_> {
    fn stopped(&self) -> bool {
        self.stop.stopped()
    }
    fn stopped_once_started(&self) -> bool {
        self.stop.stopped_once_started()
    }
    fn deadline(&self) -> Option<std::time::Instant> {
        Some(
            self.stop
                .deadline()
                .map_or(self.deadline, |other| other.min(self.deadline)),
        )
    }
}

/// Join existing stop owners without spawning a timer or dropping the earlier
/// deadline. Network adapters use it when another bound is added to a request.
pub struct Together<'a> {
    pub first: &'a dyn Stop,
    pub second: &'a dyn Stop,
}
impl Stop for Together<'_> {
    fn stopped(&self) -> bool {
        self.first.stopped() || self.second.stopped()
    }
    fn stopped_once_started(&self) -> bool {
        self.first.stopped_once_started() || self.second.stopped_once_started()
    }
    fn deadline(&self) -> Option<std::time::Instant> {
        match (self.first.deadline(), self.second.deadline()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
}
impl Stop for AtomicBool {
    fn stopped(&self) -> bool {
        self.load(Ordering::Acquire)
    }
}
impl Stop for std::sync::Arc<AtomicBool> {
    fn stopped(&self) -> bool {
        self.load(Ordering::Acquire)
    }
}
impl Stop for (&AtomicBool, &AtomicBool) {
    fn stopped(&self) -> bool {
        self.0.stopped() || self.1.stopped()
    }
}

/// The most named local ports one command may reach.
pub const MAX_LOCAL_DOORS: usize = 8;
/// The most bytes one secret may carry.
pub const MAX_HELD_BYTES: usize = 64 * 1024;
/// The open file numbers a secret may arrive on: above the standard three, below the parent's staging range.
pub const HELD_DESCRIPTORS: std::ops::RangeInclusive<i32> = 3..=63;

/// Values for one process: environment entries of that process alone, and private pipes the process reads on the
/// open file number named (the pipe holds the value and then ends). A file is not one of the ways.
#[derive(Clone, Default)]
pub struct HeldInputs {
    pub environment: Vec<(String, Zeroizing<String>)>,
    pub descriptors: Vec<(i32, Zeroizing<Vec<u8>>)>,
}
impl fmt::Debug for HeldInputs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeldInputs")
            .field("environment", &self.environment.len())
            .field("descriptors", &self.descriptors.len())
            .finish()
    }
}
impl HeldInputs {
    fn valid(&self, environment: &BTreeMap<String, String>) -> bool {
        let mut names = std::collections::BTreeSet::new();
        let mut descriptors = std::collections::BTreeSet::new();
        self.environment.len() + self.descriptors.len() <= 32
            && self.environment.iter().all(|(name, value)| {
                !name.is_empty()
                    && name.len() <= 128
                    && !name.contains('=')
                    && !name.contains('\0')
                    && !value.contains('\0')
                    && value.len() <= MAX_HELD_BYTES
                    && !environment.contains_key(name)
                    && names.insert(name.clone())
            })
            && self.descriptors.iter().all(|(descriptor, value)| {
                HELD_DESCRIPTORS.contains(descriptor)
                    && value.len() <= MAX_HELD_BYTES
                    && descriptors.insert(*descriptor)
            })
    }
}

/// Whether the process's termination was observed. An exit is not proof that the requested external effect happened.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Exited,
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    Exited,
    Deadline,
    Cancelled,
    OutputLimit,
    /// Its processes held more memory than the command's `max_memory_bytes`.
    MemoryLimit,
    /// It ran more processes at once than any run may (tool_processes_posix.rs `MOST_PROCESSES`).
    ProcessLimit,
    /// The disk it writes to was almost full, and it had written much of it (tool_processes_posix.rs `KEEP_FREE`).
    DiskLimit,
    PipeFailure,
    WaitFailure,
    DescendantsRemain,
}

/// Where a running command's output goes as it is read: kept whole up to the command's bound for a run that answers
/// once (`execute_with_cancel`), or delivered incrementally to the caller's implementation.
pub trait Output {
    /// The command's process is about to start, after every check that may refuse it: false refuses the start
    /// (`StartError::SpawnFailed`). A caller that requires a durable started record can keep it here before allowing
    /// execution; this interface does not require or choose a record store.
    fn starting(&mut self) -> bool {
        true
    }
    /// The command's process started, the leader of its own group `pid`.
    fn started(&mut self, _pid: u32) {}
    /// Bytes the process wrote (on its standard error when `error`). False when no more can be kept: the command ends
    /// (`StopReason::OutputLimit`).
    fn take(&mut self, bytes: &[u8], error: bool) -> bool;
    /// Whether this output writes the process's standard input itself while it runs (a session that takes calls): then the process's input is a pipe handed to `input` once it starts, and the command carries
    /// no input of its own.
    fn takes_input(&self) -> bool {
        false
    }
    /// The process's standard input, held open by this output until it drops it (only when `takes_input`).
    fn input(&mut self, _pipe: std::fs::File) {}
}

/// `inner`, with `mark` kept just before the process starts (`Output::starting`): a mark that cannot be kept refuses
/// the start.
struct MarkedStart<'a> {
    inner: &'a mut dyn Output,
    mark: &'a mut dyn FnMut() -> bool,
}
impl Output for MarkedStart<'_> {
    fn starting(&mut self) -> bool {
        self.inner.starting() && (self.mark)()
    }
    fn started(&mut self, pid: u32) {
        self.inner.started(pid);
    }
    fn take(&mut self, bytes: &[u8], error: bool) -> bool {
        self.inner.take(bytes, error)
    }
    fn takes_input(&self) -> bool {
        self.inner.takes_input()
    }
    fn input(&mut self, pipe: std::fs::File) {
        self.inner.input(pipe);
    }
}

/// How many bytes of a run's standard output its file holds, and their BLAKE3 (`ExecutionReport::stdout_kept`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeptStdout {
    pub total: u64,
    pub blake3: String,
}

/// A run's output with its standard output written to a file as it is read and its standard error held: the two together at most `limit` bytes, so no output is held whole in
/// memory while the process runs. A write that fails stops the process, and the run's outcome is unknown.
struct FileCapture {
    file: std::fs::File,
    hasher: blake3::Hasher,
    total: u64,
    stderr: Vec<u8>,
    limit: usize,
    failed: bool,
}
impl Output for FileCapture {
    fn take(&mut self, bytes: &[u8], error: bool) -> bool {
        use std::io::Write as _;
        let held = (self.total as usize).saturating_add(self.stderr.len());
        let keep = &bytes[..bytes.len().min(self.limit.saturating_sub(held))];
        if error {
            self.stderr.extend_from_slice(keep);
        } else if self.file.write_all(keep).is_ok() {
            self.hasher.update(keep);
            self.total += keep.len() as u64;
        } else {
            self.failed = true;
            return false;
        }
        keep.len() == bytes.len()
    }
}

/// Temporary bytes belong to their writer until synced and renamed. An ordinary failure releases that writer's
/// staging file, never a previous answer or another writer's still-open staging file.
pub struct StagedRunFile(std::path::PathBuf);

impl StagedRunFile {
    pub fn open(path: &std::path::Path) -> std::io::Result<(Self, std::fs::File)> {
        use os::OwnerFiles as _;
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let next = path.with_extension(format!("{pid}.{serial}.next"));
        let file = os::This::open(std::fs::OpenOptions::new().write(true).create_new(true), &next, os::Open::owner_only(0o600))?;
        Ok((Self(next), file))
    }

    pub fn publish(self, file: &std::fs::File, path: &std::path::Path) -> std::io::Result<()> {
        file.sync_all()?;
        std::fs::rename(&self.0, path)
    }
}

impl Drop for StagedRunFile {
    fn drop(&mut self) {
        let _removed = std::fs::remove_file(&self.0);
    }
}

/// Run `command` once with its standard output written to `path` (owner only, synced, given its name only for an
/// exited run). The report names the file's bytes (`stdout_kept`) in place of `stdout_b64`. `mark` is kept just before
/// the process starts (`MarkedStart`).
pub fn execute_to_file(
    command: &ToolCommand,
    cancelled: &dyn Stop,
    path: &std::path::Path,
    mark: &mut dyn FnMut() -> bool,
) -> Result<ExecutionReport, StartError> {
    use os::OwnerFiles as _;
    let unavailable = || crate::cause!(reported: StartError::WorkingDirectoryUnavailable);
    let folder = path.parent().ok_or_else(unavailable)?;
    os::This::make_folder(folder, 0o700, true).map_err(|_| unavailable())?;
    let (next, file) = StagedRunFile::open(path).map_err(|_| unavailable())?;
    let mut capture = FileCapture { file, hasher: blake3::Hasher::new(), total: 0, stderr: Vec::new(), limit: command.max_output_bytes, failed: false };
    let mut report = execute_into(command, cancelled, &mut MarkedStart { inner: &mut capture, mark })?;
    report.stderr_b64 = STANDARD_NO_PAD.encode(&capture.stderr);
    if report.outcome == Outcome::Unknown {
        return Ok(report);
    }
    if capture.failed || next.publish(&capture.file, path).is_err() {
        report.outcome = Outcome::Unknown;
        return Ok(report);
    }
    report.stdout_kept = Some(KeptStdout { total: capture.total, blake3: capture.hasher.finalize().to_hex().to_string() });
    Ok(report)
}

/// A run's whole output, its two streams together kept to at most `limit` bytes.
pub(crate) struct Capture {
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    limit: usize,
}
impl Output for Capture {
    fn take(&mut self, bytes: &[u8], error: bool) -> bool {
        let keep = bytes.len().min(
            self.limit
                .saturating_sub(self.stdout.len() + self.stderr.len()),
        );
        if error {
            &mut self.stderr
        } else {
            &mut self.stdout
        }
        .extend_from_slice(&bytes[..keep]);
        keep == bytes.len()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionReport {
    pub request_key: String,
    pub input_identity: String,
    pub process_id: u32,
    pub executable: PathBuf,
    pub cwd: PathBuf,
    pub network: NetworkPolicy,
    pub outcome: Outcome,
    pub reason: StopReason,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub elapsed_ms: u64,
    pub cleanup_confirmed: bool,
    /// Only the process group was ended: this computer could not tell which processes that left it were the run's, so one
    /// may still run. False is not serialized, so a report without it reads as it did before this field.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub only_group_ended: bool,
    pub stdout_b64: String,
    pub stderr_b64: String,
    /// The standard output kept as its own file instead of in `stdout_b64`: then `stdout_b64` is empty and the file holds the bytes these name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout_kept: Option<KeptStdout>,
    pub observed_output_bytes: u64,
    pub output_truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StartError {
    InvalidSpecification(crate::refusal_cause::ReportedCause),
    ExecutableUnavailable(crate::refusal_cause::ReportedCause),
    WorkingDirectoryUnavailable(crate::refusal_cause::ReportedCause),
    UnsupportedPlatform(crate::refusal_cause::ReportedCause),
    NetworkContainmentUnavailable(crate::refusal_cause::ReportedCause),
    /// This computer cannot contain what a run writes (a Linux kernel whose Landlock is older than ABI 3): nothing started.
    WritesContainmentUnavailable(crate::refusal_cause::ReportedCause),
    SpawnFailed(crate::refusal_cause::ReportedCause),
    CancelledBeforeStart(crate::refusal_cause::ReportedCause),
    /// The request's `until` was already past when the command was to start.
    UntilPast(crate::refusal_cause::ReportedCause),
    /// The program's start (its file, arguments, environment and boundary) holds more bytes than this computer starts a
    /// program with (the operating system's ARG_MAX, read when it starts): nothing started.
    CommandTooLarge(crate::refusal_cause::ReportedCause),
}
impl StartError {
    /// The original source survives durable receipts and later decoding.
    pub fn cause(&self) -> crate::refusal_cause::ReportedCause { self.cause_ref().clone() }
    /// The same original cause, borrowed for standard error-source chains.
    pub fn cause_ref(&self) -> &crate::refusal_cause::ReportedCause {
        match self {
            Self::InvalidSpecification(cause) => cause,
            Self::ExecutableUnavailable(cause) => cause,
            Self::WorkingDirectoryUnavailable(cause) => cause,
            Self::UnsupportedPlatform(cause) => cause,
            Self::NetworkContainmentUnavailable(cause) => cause,
            Self::WritesContainmentUnavailable(cause) => cause,
            Self::SpawnFailed(cause) => cause,
            Self::CancelledBeforeStart(cause) => cause,
            Self::UntilPast(cause) => cause,
            Self::CommandTooLarge(cause) => cause,
        }
    }
}
crate::impl_caused!(StartError);


impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidSpecification(_) => "the tool command is invalid or exceeds its bounds",
            Self::ExecutableUnavailable(_) => "the declared executable is unavailable",
            Self::WorkingDirectoryUnavailable(_) => "the declared working directory is unavailable",
            Self::UnsupportedPlatform(_) => {
                "bounded process ownership is unavailable on this platform"
            }
            Self::NetworkContainmentUnavailable(_) => {
                "the requested network or computer boundary is unavailable"
            }
            Self::WritesContainmentUnavailable(_) => {
                "this computer's kernel cannot contain what the run writes (Landlock older than ABI 3), so nothing started"
            }
            Self::SpawnFailed(_) => "the declared process did not start",
            Self::CancelledBeforeStart(_) => {
                "the original operation was cancelled before process start"
            }
            Self::UntilPast(_) => "the time the run was asked to end by had already passed",
            Self::CommandTooLarge(_) => {
                "its arguments, environment and boundary are more bytes than this computer starts a program with (ARG_MAX)"
            }
        })
    }
}
impl std::error::Error for StartError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(self.cause_ref()) }
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}
impl ToolCommand {
    /// The BLAKE3 of the command as serialized; with `withhold_input`, of the command without its standard input and
    /// arguments (the arguments may be filled from the input), so the journal keeps nothing derived from what was sent
    /// and a retry by the same request key answers the first run whatever it sends. A command whose kind knows what was
    /// asked (`asked`) is that instead, so a request asked again is the same run whatever this engine renders it as now.
    pub fn input_identity(&self) -> Result<String, StartError> {
        if let Some(asked) = &self.asked {
            return Ok(asked.clone());
        }
        let encoded = if self.withhold_input {
            serde_json::to_vec(&ToolCommand {
                args: Vec::new(),
                stdin: None,
                until_ms: None,
                ..self.clone()
            })
        } else {
            serde_json::to_vec(&ToolCommand { until_ms: None, ..self.clone() })
        }
        .map_err(|_| crate::cause!(reported: StartError::InvalidSpecification))?;
        Ok(blake3::hash(&encoded).to_hex().to_string())
    }

    pub fn validate(&self) -> Result<(), StartError> {
        // How many arguments and how much environment a command may have is what this computer starts a program with
        // (its ARG_MAX, checked on the whole start once its boundary is written: os `tool_processes_posix` `execute`), not
        // a number of its own. The 256 arguments, 64 KiB of them, 128 variables and 64 KiB of them this replaced had no
        // recorded basis.
        if self.request_key.is_empty()
            || self.request_key.len() > 256
            || self.request_key.contains('\0')
            || !self.executable.is_absolute()
            || !self.cwd.is_absolute()
            || (!self.open_ended && (self.deadline_ms == 0 || self.deadline_ms > MAX_DEADLINE_MS))
            || self.max_output_bytes == 0
            || self.max_memory_bytes == Some(0)
            || (self.max_memory_bytes.is_some()
                && self.memory_read_every_ms.is_none_or(|every| every == 0))
            || self.args.iter().any(|v| v.contains('\0'))
            || self
                .containment
                .as_ref()
                .is_some_and(|containment| !containment_valid(containment))
            || !reads_valid(&self.reads)
            || self.local_doors.len() > MAX_LOCAL_DOORS
            || self.local_doors.contains(&0)
            || !self.held.valid(&self.environment)
            || !self.bound.fits(self.network, &self.environment, &self.held)
            || self.environment.iter().any(|(k, v)| {
                k.is_empty()
                    || k.contains('=')
                    || k.contains('\0')
                    || v.contains('\0')
            })
        {
            return Err(crate::cause!(reported: StartError::InvalidSpecification));
        }
        Ok(())
    }
}

/// This function never retries a process. Persist the original request and its
/// input identity before calling it; an Unknown report must stay unknown.
pub fn execute(command: &ToolCommand) -> Result<ExecutionReport, StartError> {
    execute_with_cancel(command, &AtomicBool::new(false))
}

pub fn execute_with_cancel(
    command: &ToolCommand,
    cancelled: &dyn Stop,
) -> Result<ExecutionReport, StartError> {
    execute_held(command, cancelled, &mut || true)
}

/// `execute_with_cancel`, with `mark` kept just before the process starts (`MarkedStart`).
pub fn execute_held(
    command: &ToolCommand,
    cancelled: &dyn Stop,
    mark: &mut dyn FnMut() -> bool,
) -> Result<ExecutionReport, StartError> {
    let mut capture = Capture {
        stdout: Vec::new(),
        stderr: Vec::new(),
        limit: command.max_output_bytes,
    };
    let mut report = execute_into(command, cancelled, &mut MarkedStart { inner: &mut capture, mark })?;
    report.stdout_b64 = STANDARD_NO_PAD.encode(capture.stdout);
    report.stderr_b64 = STANDARD_NO_PAD.encode(capture.stderr);
    Ok(report)
}


/// Run `command` once with its output handed to `output` as it is read (its report keeps none of it). Every bound,
/// the group's cleanup and the report are the same as `execute_with_cancel`'s; only where the bytes go differs.
pub fn execute_into(
    command: &ToolCommand,
    cancelled: &dyn Stop,
    output: &mut dyn Output,
) -> Result<ExecutionReport, StartError> {
    command.validate()?;
    <os::This as os::ToolProcesses>::execute(command, cancelled, output)
}

/// When process `pid` started, as this computer counts it (`os::ProcessTable::started`: compared for equality only,
/// the same for one process for its whole life); None when there is no such process or it cannot be read.
pub fn process_started(pid: u32) -> Option<(u64, u64)> {
    <os::This as os::ProcessTable>::started(pid).ok().flatten()
}

/// Kill the group a command of an earlier run of trillion left (one that stopped without its cleanup: its
/// commands' groups outlive it), but only when its leader `pid` is still the very process that started at `started`
/// (`process_started`), so a later process given the same id is never signalled. Whether it was signalled.
pub fn stop_left_group(pid: u32, started: (u64, u64)) -> bool {
    process_started(pid) == Some(started) && <os::This as os::ToolProcesses>::kill_group(pid)
}

/// End everything the runs of one engine left, wherever it moved: trillion process `engine` that started at `started`
/// (`process_started`). An engine that stops asks it of itself, and the next engine asks it of one that crashed. Whether
/// nothing is left; `None` when this computer cannot tell what was theirs, or when that engine still runs and is not this
/// one, and then nothing was signalled.
pub fn end_runs_of(engine: u32, started: (u64, u64)) -> Option<bool> {
    // An engine that cannot be looked at may still run.
    if engine != std::process::id() && <os::This as os::ProcessTable>::started(engine).ok()? == Some(started) {
        return None;
    }
    os::binding()?.end(&computer_binding::Runs { engine: (engine, started), only: None })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(tool_sandbox = "sbpl")]
    use super::observation::*;

    /// Held to read by a test that measures time, to write by the one that keeps the whole computer busy.
    pub(super) static TIMED: std::sync::RwLock<()> = std::sync::RwLock::new(());

    /// A run of a second-long quiet process waits on its leader's end, not on a tick: it wakes a few times, not once
    /// every 5 ms (~200 times), and still sees the end at once and its own limit on time.
    #[cfg(tool_sandbox = "sbpl")]
    #[test]
    fn a_quiet_run_waits_on_its_leaders_end_instead_of_a_tick() {
        let _timed = TIMED.read().unwrap_or_else(std::sync::PoisonError::into_inner);
        // Tried up to ten times: a busy computer makes some of them slow, a run that waits on a tick would make every one slow.
        let on_time = |command: &ToolCommand, reason: StopReason, most_ms: u64, most_waits: usize| {
            let mut tries = Vec::new();
            while tries.len() < 10 {
                WAITS.with(|waits| waits.set(0));
                let report = execute(command).unwrap();
                assert_eq!(report.reason, reason, "{report:?}");
                assert!(report.cleanup_confirmed, "{report:?}");
                let waits = WAITS.with(std::cell::Cell::get);
                if report.elapsed_ms < most_ms && waits <= most_waits {
                    return;
                }
                tries.push((report.elapsed_ms, waits));
            }
            panic!("never within {most_ms} ms and {most_waits} waits: {tries:?}");
        };
        // The end is seen when it comes. Before: one wait per 5 ms tick (`POLL`), about 200 for a second. Now: one per `STOP_LOOK`
        // (100 ms) at most, plus the one the end ends.
        let quiet = ToolCommand { executable: "/bin/sleep".into(), args: vec!["1".into()], ..spec() };
        on_time(&quiet, StopReason::Exited, 1_400, 14);
        // A limit shorter than the longest wait still ends the run on time.
        let bounded = ToolCommand { executable: "/bin/sleep".into(), args: vec!["30".into()], deadline_ms: 150, ..spec() };
        on_time(&bounded, StopReason::Deadline, 400, 4);
        // A memory bound's reads come on their own interval, not on the longest wait.
        let hungry = ToolCommand {
            executable: "/bin/sh".into(),
            args: vec!["-c".into(), "x=$(head -c 40000000 /dev/zero | tr '\\0' a); sleep 60".into()],
            max_memory_bytes: Some(10_000_000),
            memory_read_every_ms: Some(100),
            ..spec()
        };
        assert_eq!(execute(&hungry).unwrap().reason, StopReason::MemoryLimit);
    }



    #[cfg(tool_sandbox = "sbpl")]
    fn observed_execution(command: &ToolCommand) -> (ExecutionReport, Vec<LifetimeEvent>) {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                LIFETIME_EVENTS.with(|events| *events.borrow_mut() = None);
            }
        }
        LIFETIME_EVENTS.with(|events| {
            assert!(events.borrow().is_none());
            *events.borrow_mut() = Some(Vec::new());
        });
        let _reset = Reset;
        let report = execute(command).unwrap();
        let events = LIFETIME_EVENTS.with(|events| events.borrow_mut().take().unwrap());
        (report, events)
    }

    #[cfg(tool_sandbox = "sbpl")]
    struct UnrelatedFixture(std::process::Child);
    #[cfg(tool_sandbox = "sbpl")]
    impl UnrelatedFixture {
        fn new() -> Self {
            use std::{
                os::unix::process::CommandExt,
                process::{Command, Stdio},
            };
            Self(
                Command::new("/bin/sleep")
                    .arg("30")
                    .env_clear()
                    .process_group(0)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap(),
            )
        }
        fn assert_alive(&mut self) {
            assert!(self.0.try_wait().unwrap().is_none());
        }
    }
    #[cfg(tool_sandbox = "sbpl")]
    impl Drop for UnrelatedFixture {
        fn drop(&mut self) {
            // Keep this direct child's incarnation held until its only signal.
            if matches!(self.0.try_wait(), Ok(None)) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }

    #[cfg(tool_sandbox = "sbpl")]
    fn assert_owned_cleanup(
        report: &ExecutionReport,
        events: &[LifetimeEvent],
        unrelated: &mut UnrelatedFixture,
    ) {
        assert!(report.cleanup_confirmed, "{report:?}");
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, LifetimeEvent::Spawn(_)))
                .count(),
            1
        );
        assert!(
            matches!(events.first(), Some(LifetimeEvent::Spawn(pid)) if *pid == report.process_id)
        );
        let reaped = events.iter().position(|event| matches!(event, LifetimeEvent::Reap(pid, true) if *pid == report.process_id)).expect("actual child reap");
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, LifetimeEvent::Reap(_, _)))
                .count(),
            1
        );
        let mut final_kill = false;
        for (index, event) in events.iter().enumerate() {
            if let LifetimeEvent::Signal(pid, signal, error) = event {
                assert!(index < reaped, "signal after reap: {events:?}");
                assert_eq!(*pid, report.process_id, "signal to another group");
                assert_ne!(*pid, unrelated.0.id());
                assert_ne!(*pid, unsafe { libc::getpgrp() } as u32);
                assert!(
                    matches!(error, None | Some(libc::ESRCH) | Some(libc::EPERM)),
                    "unexpected signal error: {events:?}"
                );
                final_kill |= *signal == libc::SIGKILL;
            }
        }
        assert!(final_kill, "final group signal was not observed");
        assert_eq!(unsafe { libc::kill(-(report.process_id as i32), 0) }, -1);
        assert_eq!(
            crate::refusal_cause::raw_os_error(&std::io::Error::last_os_error()),
            Some(libc::ESRCH)
        );
        unrelated.assert_alive();
    }

    #[cfg(tool_sandbox = "sbpl")]
    #[test]
    fn owned_lifetime_self_sigkill_reaps_before_confirming_absence_and_never_signals_after_reap() {
        let mut unrelated = UnrelatedFixture::new();
        let mut command = spec();
        command.executable = "/bin/sh".into();
        // Explicit fixture executable/argv; this program performs no interpolation.
        command.args = vec!["-c".into(), "kill -KILL $$".into()];
        let (report, events) = observed_execution(&command);
        assert_owned_cleanup(&report, &events, &mut unrelated);
        assert_eq!(report.outcome, Outcome::Exited);
        assert_eq!(report.reason, StopReason::Exited);
        assert_eq!(report.signal, Some(libc::SIGKILL));
        assert_eq!(report.exit_code, None);
    }

    #[cfg(tool_sandbox = "sbpl")]
    #[test]
    fn owned_lifetime_nested_descendants_stop_without_signalling_an_unrelated_group() {
        let mut unrelated = UnrelatedFixture::new();
        let mut command = spec();
        command.executable = "/bin/sh".into();
        // Both shells reap their own children after the same group TERM. This
        // checks an actual two-generation tree without leaving orphan zombies.
        command.args = vec!["-c".into(),
            "trap 'wait; exit 0' TERM; /bin/sh -c 'trap \"wait; exit 0\" TERM; /bin/sleep 30 & printf \"%s %s\\n\" \"$$\" \"$!\"; wait' & wait".into()];
        // The deadline is the stop under test, so it must outlast two shell starts when the Mac checks every new binary (0.6 to 3.4 s each, 2026-10-31).
        command.deadline_ms = 8000;
        let (report, events) = observed_execution(&command);
        assert_owned_cleanup(&report, &events, &mut unrelated);
        assert_eq!(report.outcome, Outcome::Unknown);
        assert_eq!(report.reason, StopReason::Deadline);
        let bytes = STANDARD_NO_PAD.decode(&report.stdout_b64).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        let descendants: Vec<i32> = text
            .split_whitespace()
            .map(|pid| pid.parse().unwrap())
            .collect();
        assert_eq!(descendants.len(), 2, "nested fixture did not start");
        assert_ne!(descendants[0], descendants[1]);
        for pid in descendants {
            assert!(pid > 1);
            assert_ne!(pid as u32, report.process_id);
            assert_eq!(unsafe { libc::kill(pid, 0) }, -1, "descendant remains");
            assert_eq!(
                crate::refusal_cause::raw_os_error(&std::io::Error::last_os_error()),
                Some(libc::ESRCH)
            );
        }
    }

    fn spec() -> ToolCommand {
        ToolCommand {
            request_key: "fixture-original".into(),
            executable: "/usr/bin/printf".into(),
            args: vec!["%s".into(), "$(must-remain-literal)".into()],
            cwd: "/tmp".into(),
            // A bound against a hung child, never the thing under test: a wall-clock limit this tight
            // kills a healthy child that is only slow to start on a loaded machine. Tests that exercise
            // the deadline set their own.
            deadline_ms: 60_000,
            until_ms: None,
            max_output_bytes: 1024,
            max_memory_bytes: None,
            memory_read_every_ms: None,
            open_ended: false,
            network: NetworkPolicy::Deny,
            containment: None,
            reads: Reads::default(),
            local_doors: Vec::new(),
            environment: BTreeMap::new(),
            stdin: None,
            held: HeldInputs::default(),
            bound: Bound::default(),
            withhold_input: false,
            asked: None,
        }
    }

    /// Reading one more folder is a capability, and only the Mac's walls offer any.
    #[cfg(tool_sandbox = "sbpl")]
    #[test]
    fn a_contained_process_reaches_only_its_rules_and_is_never_run_uncontained() {
        let run_account = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(run_account.path()).unwrap();
        let (granted, outside) = (root.join("granted"), root.join("outside"));
        std::fs::create_dir_all(&granted).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(granted.join("a.txt"), "in").unwrap();
        std::fs::write(outside.join("b.txt"), "out").unwrap();
        // The computer's binding gives a contained process its own base (what a system program needs to start) and the
        // capabilities the containment holds: here one folder, read.
        let mut command = spec();
        command.executable = "/bin/ls".into();
        command.containment = Some(Containment {
            capabilities: vec![Granted {
                id: "read-a-folder".into(),
                parameters: BTreeMap::from([(
                    "folder".to_owned(),
                    granted.to_string_lossy().into_owned(),
                )]),
            }],
            private: Vec::new(),
            home: root.to_string_lossy().into_owned(),
            runtime: Runtime::default(),
            environment: BTreeMap::new(),
        });
        let listing = |command: &ToolCommand, folder: &std::path::Path| {
            let mut command = command.clone();
            command.args = vec!["-1".into(), folder.to_string_lossy().into_owned()];
            let report = execute(&command).unwrap();
            (
                report.exit_code,
                String::from_utf8(STANDARD_NO_PAD.decode(report.stdout_b64).unwrap()).unwrap(),
            )
        };
        assert_eq!(listing(&command, &granted), (Some(0), "a.txt\n".to_owned()));
        let (code, said) = listing(&command, &outside);
        assert_ne!(
            code,
            Some(0),
            "a folder no capability names is not readable"
        );
        assert!(!said.contains("b.txt"));
        // A program the containment does not name is not started under it.
        let mut shell = command.clone();
        shell.executable = "/bin/sh".into();
        shell.args = vec!["-c".into(), "/usr/sbin/sysctl -n kern.ostype".into()];
        let report = execute(&shell).unwrap();
        assert_ne!(report.exit_code, Some(0));
        // The containment is the command's identity; no containment keeps the identity it had before.
        assert_ne!(
            command.input_identity().unwrap(),
            ToolCommand { containment: None, ..command.clone() }.input_identity().unwrap()
        );
        assert!(!serde_json::to_string(&spec())
            .unwrap()
            .contains("containment"));
        // A capability the binding does not hold, or an executable the boundary cannot name, is refused before start.
        let mut malformed = command.clone();
        malformed.containment.as_mut().unwrap().capabilities[0].id = "use-a-teleporter".into();
        assert!(matches!(
            execute(&malformed),
            Err(StartError::InvalidSpecification(_))
        ));
        let mut nul = command.clone();
        nul.containment.as_mut().unwrap().home.push('\0');
        assert!(matches!(
            execute(&nul),
            Err(StartError::InvalidSpecification(_))
        ));
        let quoted = root.join("a\"b");
        std::fs::copy("/bin/ls", &quoted).unwrap();
        let mut unnamed = command.clone();
        unnamed.executable = quoted;
        assert!(matches!(
            execute(&unnamed),
            Err(StartError::NetworkContainmentUnavailable(_))
        ));
    }

    #[test]
    fn a_computer_with_no_binding_starts_nothing_contained_or_not() {
        os::composition::choose(None);
        let mut command = spec();
        assert!(matches!(
            execute(&command),
            Err(StartError::NetworkContainmentUnavailable(_))
        ));
        command.containment = Some(Containment::default());
        assert!(matches!(
            execute(&command),
            Err(StartError::NetworkContainmentUnavailable(_))
        ));
        assert_eq!(
            os::report()
                .iter()
                .find(|(name, _)| *name == "tool_sandbox")
                .unwrap()
                .1,
            None
        );
    }

    #[test]
    fn secrets_reach_only_the_process_on_its_pipe_and_environment_and_never_the_identity() {
        os::composition::choose_this_computers();
        let mut command = spec();
        command.executable = "/bin/sh".into();
        command.args = vec!["-c".into(), "cat <&3; printf '|%s' \"$HELD_PROBE\"".into()];
        let plain = command.input_identity().unwrap();
        command.held = HeldInputs {
            environment: vec![(
                "HELD_PROBE".into(),
                Zeroizing::new("from-environment".into()),
            )],
            descriptors: vec![(3, Zeroizing::new(b"from-pipe".to_vec()))],
        };
        assert_eq!(
            command.input_identity().unwrap(),
            plain,
            "a secret is never part of the identity"
        );
        assert!(!serde_json::to_string(&command).unwrap().contains("from-"));
        assert!(!format!("{command:?}").contains("from-"));
        let report = execute(&command).unwrap();
        assert_eq!(report.exit_code, Some(0));
        assert_eq!(
            STANDARD_NO_PAD.decode(&report.stdout_b64).unwrap(),
            b"from-pipe|from-environment"
        );
        let mut clash = command.clone();
        clash
            .environment
            .insert("HELD_PROBE".into(), "plain".into());
        assert!(matches!(
            execute(&clash),
            Err(StartError::InvalidSpecification(_))
        ));
        let mut standard = command.clone();
        standard.held.descriptors = vec![(1, Zeroizing::new(b"x".to_vec()))];
        assert!(matches!(
            execute(&standard),
            Err(StartError::InvalidSpecification(_))
        ));
    }

    #[cfg(tool_sandbox = "sbpl")]
    #[test]
    fn a_descriptor_this_process_has_not_yet_closed_on_exec_never_reaches_a_tool() {
        use std::{
            io::Write,
            os::fd::{AsRawFd, FromRawFd, IntoRawFd},
        };
        // Another run's secret on a pipe in the moment between pipe(2) and close-on-exec: the open file number is open
        // in this process and not marked. Before the start owned every open file number, any tool started then inherited it.
        let mut ends = [0; 2];
        assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
        let (read, mut write) = unsafe {
            (
                std::fs::File::from_raw_fd(ends[0]),
                std::fs::File::from_raw_fd(ends[1]),
            )
        };
        assert_eq!(
            unsafe { libc::fcntl(read.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        write.write_all(b"another-account-secret").unwrap();
        drop(write);
        let leaked = read.into_raw_fd();
        let mut command = spec();
        command.executable = "/bin/sh".into();
        command.args = vec!["-c".into(), format!("cat <&{leaked}")];
        let report = execute(&command).unwrap();
        let said = STANDARD_NO_PAD.decode(&report.stdout_b64).unwrap();
        // SAFETY: the test owns this open file number and nothing else closes it.
        unsafe { libc::close(leaked) };
        assert_ne!(
            report.exit_code,
            Some(0),
            "the descriptor was open in the tool"
        );
        assert!(
            !String::from_utf8_lossy(&said).contains("another-account"),
            "the tool read another run's value"
        );
        // The tool still has exactly what it is given: its own secret on its own open file number, and its input.
        command.args = vec!["-c".into(), "cat <&5; cat".into()];
        command.held.descriptors = vec![(5, Zeroizing::new(b"its-own|".to_vec()))];
        command.stdin = Some("its-input".into());
        let report = execute(&command).unwrap();
        assert_eq!(report.exit_code, Some(0));
        assert_eq!(
            STANDARD_NO_PAD.decode(&report.stdout_b64).unwrap(),
            b"its-own|its-input"
        );
        // Without input the tool reads the end of /dev/null at once, as before.
        command.args = vec!["-c".into(), "cat; printf done".into()];
        command.held = HeldInputs::default();
        command.stdin = None;
        let report = execute(&command).unwrap();
        assert_eq!(STANDARD_NO_PAD.decode(&report.stdout_b64).unwrap(), b"done");
    }

    #[test]
    fn standard_input_reaches_the_process_and_absent_input_keeps_the_old_identity() {
        os::composition::choose_this_computers();
        let without = spec();
        let before = blake3::hash(&serde_json::to_vec(&json_without_stdin(&without)).unwrap())
            .to_hex()
            .to_string();
        assert_eq!(without.input_identity().unwrap(), before);
        let mut with = spec();
        with.executable = "/bin/cat".into();
        with.args = Vec::new();
        with.stdin = Some("{\"from\":\"stdin\"}".into());
        assert_ne!(with.input_identity().unwrap(), {
            let mut no_input = with.clone();
            no_input.stdin = None;
            no_input.input_identity().unwrap()
        });
        let report = execute(&with).unwrap();
        assert_eq!(report.exit_code, Some(0));
        assert_eq!(
            STANDARD_NO_PAD.decode(&report.stdout_b64).unwrap(),
            b"{\"from\":\"stdin\"}"
        );
    }

    /// The command as it serialized before standard input existed: the same fields in the same order.
    #[derive(Serialize)]
    struct BeforeStdin<'a> {
        request_key: &'a str,
        executable: &'a PathBuf,
        args: &'a [String],
        cwd: &'a PathBuf,
        deadline_ms: u64,
        max_output_bytes: usize,
        network: NetworkPolicy,
        environment: &'a BTreeMap<String, String>,
    }
    fn json_without_stdin(command: &ToolCommand) -> BeforeStdin<'_> {
        BeforeStdin {
            request_key: &command.request_key,
            executable: &command.executable,
            args: &command.args,
            cwd: &command.cwd,
            deadline_ms: command.deadline_ms,
            max_output_bytes: command.max_output_bytes,
            network: command.network,
            environment: &command.environment,
        }
    }

    #[test]
    fn validates_before_start_and_keeps_input_identity_sensitive_to_every_argument() {
        let a = spec();
        assert!(a.validate().is_ok());
        let mut b = a.clone();
        b.args.push("changed".into());
        assert_ne!(a.input_identity().unwrap(), b.input_identity().unwrap());
        b.deadline_ms = 0;
        assert!(matches!(execute(&b).unwrap_err(), StartError::InvalidSpecification(_)));
        b = a.clone();
        b.max_output_bytes = 0;
        assert!(matches!(execute(&b).unwrap_err(), StartError::InvalidSpecification(_)));
        b = a;
        b.executable = "printf".into();
        assert!(matches!(execute(&b).unwrap_err(), StartError::InvalidSpecification(_)));
        assert!(matches!(execute_with_cancel(&spec(), &AtomicBool::new(true)).unwrap_err(), StartError::CancelledBeforeStart(_)));
    }

    #[test]
    fn an_open_ended_command_ignores_only_its_unused_deadline() {
        for deadline_ms in [MAX_DEADLINE_MS + 1, u64::MAX, 0] {
            let command = ToolCommand { open_ended: true, deadline_ms, ..spec() };
            assert!(command.validate().is_ok(), "unused deadline {deadline_ms}");
            let bounded = ToolCommand { open_ended: false, ..command.clone() };
            assert!(matches!(bounded.validate(), Err(StartError::InvalidSpecification(_))),
                    "a requested deadline still has to be valid: {deadline_ms}");
            let invalid_output = ToolCommand { max_output_bytes: 0, ..command };
            assert!(matches!(invalid_output.validate(), Err(StartError::InvalidSpecification(_))),
                    "an open-ended command still needs a valid output bound");
        }
        for deadline_ms in [1, MAX_DEADLINE_MS] {
            assert!(ToolCommand { deadline_ms, ..spec() }.validate().is_ok());
        }
    }

    #[cfg(tool_sandbox = "sbpl")]
    #[test]
    fn a_group_past_its_memory_bound_is_ended_and_one_within_it_runs_to_its_end() {
        let within = ToolCommand {
            max_memory_bytes: Some(1 << 30),
            memory_read_every_ms: Some(100),
            ..spec()
        };
        assert_eq!(execute(&within).unwrap().reason, StopReason::Exited);
        let hungry = ToolCommand {
            executable: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                "x=$(head -c 40000000 /dev/zero | tr '\\0' a); sleep 60".into(),
            ],
            max_memory_bytes: Some(10_000_000),
            memory_read_every_ms: Some(100),
            ..spec()
        };
        let began = std::time::Instant::now();
        let report = execute(&hungry).unwrap();
        assert_eq!(report.reason, StopReason::MemoryLimit);
        assert!(report.cleanup_confirmed);
        assert!(
            began.elapsed() < std::time::Duration::from_secs(50),
            "{:?}",
            began.elapsed()
        );
        // A bound of nothing, or a bound with no reading interval, is not a command.
        assert!(matches!(ToolCommand {
                max_memory_bytes: Some(0),
                memory_read_every_ms: Some(100),
                ..spec()
            }
            .validate(), Err(StartError::InvalidSpecification(_) )));
        assert!(matches!(ToolCommand {
                max_memory_bytes: Some(1 << 30),
                ..spec()
            }
            .validate(), Err(StartError::InvalidSpecification(_) )));
        assert!(matches!(ToolCommand {
                max_memory_bytes: Some(1 << 30),
                memory_read_every_ms: Some(0),
                ..spec()
            }
            .validate(), Err(StartError::InvalidSpecification(_) )));
    }

    #[cfg(tool_sandbox = "sbpl")]
    #[test]
    fn an_open_ended_command_ignores_an_unused_deadline_and_ends_at_its_cancel() {
        let sleeper = ToolCommand {
            executable: "/bin/sleep".into(),
            args: vec!["30".into()],
            deadline_ms: 100,
            ..spec()
        };
        assert_eq!(execute(&sleeper).unwrap().reason, StopReason::Deadline);
        let open = ToolCommand {
            open_ended: true,
            deadline_ms: u64::MAX,
            ..sleeper
        };
        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        let later = cancel.clone();
        let setter = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(600));
            later.store(true, std::sync::atomic::Ordering::Release);
        });
        let report = execute_with_cancel(&open, &*cancel).unwrap();
        setter.join().unwrap();
        assert_eq!(report.reason, StopReason::Cancelled);
        assert!(report.elapsed_ms >= 500, "{}", report.elapsed_ms);
        assert!(report.cleanup_confirmed);
    }

    #[cfg(tool_sandbox = "sbpl")]
    #[test]
    fn actual_argvec_has_no_shell_expansion_and_a_combined_output_bound() {
        let mut command = spec();
        let report = execute(&command).unwrap();
        assert_eq!(report.outcome, Outcome::Exited);
        assert_eq!(report.exit_code, Some(0));
        assert!(report.cleanup_confirmed);
        assert_eq!(
            STANDARD_NO_PAD.decode(report.stdout_b64).unwrap(),
            b"$(must-remain-literal)"
        );
        command.max_output_bytes = 4;
        let bounded = execute(&command).unwrap();
        assert_eq!(bounded.outcome, Outcome::Unknown);
        assert_eq!(bounded.reason, StopReason::OutputLimit);
        assert!(bounded.output_truncated);
        assert!(
            STANDARD_NO_PAD.decode(bounded.stdout_b64).unwrap().len()
                + STANDARD_NO_PAD.decode(bounded.stderr_b64).unwrap().len()
                <= 4
        );
    }

    #[cfg(tool_sandbox = "sbpl")]
    #[test]
    fn kept_stdout_has_no_staging_after_a_failed_start_or_output_limit() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("stdout");
        let stop = AtomicBool::new(false);
        let mut missing = spec();
        missing.executable = folder.path().join("not-installed");
        assert!(execute_to_file(&missing, &stop, &path, &mut || true).is_err());
        // A mark that cannot be kept before the start starts nothing.
        assert!(matches!(execute_to_file(&spec(), &stop, &path, &mut || false), Err(StartError::SpawnFailed(_))));
        assert_eq!(folder.path().read_dir().unwrap().count(), 0);

        let mut command = spec();
        let limit = command.max_output_bytes;
        command.max_output_bytes = 4;
        let stopped = execute_to_file(&command, &stop, &path, &mut || true).unwrap();
        assert_eq!(stopped.reason, StopReason::OutputLimit);
        assert_eq!(stopped.outcome, Outcome::Unknown);
        assert!(stopped.stdout_kept.is_none());
        assert_eq!(folder.path().read_dir().unwrap().count(), 0);

        command.max_output_bytes = limit;
        let exited = execute_to_file(&command, &stop, &path, &mut || true).unwrap();
        assert_eq!(exited.outcome, Outcome::Exited);
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(bytes, b"$(must-remain-literal)");
        assert_eq!(exited.stdout_kept.unwrap().blake3, blake3::hash(&bytes).to_hex().to_string());
        assert_eq!(folder.path().read_dir().unwrap().count(), 1);
    }

    #[cfg(tool_sandbox = "sbpl")]
    #[test]
    fn a_real_timed_out_child_stays_unknown_even_after_confirmed_cleanup() {
        let _timed = TIMED.read().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut command = spec();
        command.executable = "/bin/sleep".into();
        command.args = vec!["2".into()];
        command.deadline_ms = 30;
        let report = execute(&command).unwrap();
        assert_eq!(report.outcome, Outcome::Unknown);
        assert_eq!(report.reason, StopReason::Deadline);
        assert!(report.cleanup_confirmed);
        assert!(report.elapsed_ms < 2000);
        assert_eq!(report.request_key, command.request_key);
    }

    #[cfg(tool_sandbox = "sbpl")]
    #[test]
    fn a_transient_request_deadline_shortens_the_process_and_keeps_its_identity() {
        let _timed = TIMED.read().unwrap_or_else(std::sync::PoisonError::into_inner);
        use std::time::{Duration, Instant};
        let mut command = spec();
        command.executable = "/bin/sleep".into();
        command.args = vec!["30".into()];
        let identity = command.input_identity().unwrap();
        let flag = AtomicBool::new(false);
        let deadline = Instant::now() + Duration::from_secs(1);
        let stop = Before {
            stop: &flag,
            deadline,
        };
        let began = Instant::now();
        let report = execute_with_cancel(&command, &stop).unwrap();
        assert_eq!(report.reason, StopReason::Deadline);
        assert_eq!(report.outcome, Outcome::Unknown);
        assert!(report.cleanup_confirmed);
        assert!(
            began.elapsed() < Duration::from_secs(8),
            "{:?}",
            began.elapsed()
        );
        assert_eq!(report.input_identity, identity);
        assert_eq!(command.input_identity().unwrap(), identity);
        let wider = Before {
            stop: &stop,
            deadline: Instant::now() + Duration::from_secs(60),
        };
        assert_eq!(
            wider.deadline(),
            Some(deadline),
            "another wrapper cannot lengthen the admitted deadline"
        );
    }

    #[cfg(tool_sandbox = "sbpl")]
    #[test]
    fn live_cancellation_uses_the_same_cleanup_and_retains_an_unknown_outcome() {
        use std::{sync::Arc, thread, time::Duration};
        let flag = Arc::new(AtomicBool::new(false));
        let requested = flag.clone();
        let cancelling = thread::spawn(move || {
            thread::sleep(Duration::from_millis(30));
            requested.store(true, Ordering::Release);
        });
        let mut command = spec();
        command.executable = "/bin/sleep".into();
        command.args = vec!["4".into()];
        command.deadline_ms = 5000;
        let result = execute_with_cancel(&command, &flag);
        cancelling.join().unwrap();
        let report = result.unwrap();
        assert_eq!(report.reason, StopReason::Cancelled);
        assert_eq!(report.outcome, Outcome::Unknown);
        assert!(report.cleanup_confirmed);
    }

    #[cfg(tool_sandbox = "sbpl")]
    #[test]
    fn actual_child_receives_only_the_declared_environment() {
        let mut command = spec();
        command.executable = "/usr/bin/env".into();
        command.args.clear();
        command
            .environment
            .insert("ONLY_VISIBLE".into(), "fixture".into());
        let report = execute(&command).unwrap();
        assert_eq!(report.outcome, Outcome::Exited);
        assert_eq!(report.exit_code, Some(0));
        let bytes = STANDARD_NO_PAD.decode(report.stdout_b64).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.lines().any(|line| line == "ONLY_VISIBLE=fixture"));
        assert!(!text
            .lines()
            .any(|line| line.starts_with("PATH=") || line.starts_with("HOME=")));
    }

    #[cfg(tool_sandbox = "sbpl")]
    #[test]
    fn actual_default_network_boundary_refuses_and_loopback_and_public_reach_only_the_ports_they_name(
    ) {
        use std::{
            io::{Read, Write},
            net::TcpListener,
            sync::{atomic::AtomicUsize, Arc},
            thread,
            time::Duration,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let server_stop = stop.clone();
        let server_calls = calls.clone();
        let server = thread::spawn(move || {
            while !server_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut socket, _)) => {
                        socket
                            .set_read_timeout(Some(Duration::from_millis(200)))
                            .unwrap();
                        let mut input = [0u8; 1024];
                        let _ = socket.read(&mut input);
                        server_calls.fetch_add(1, Ordering::AcqRel);
                        let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nfixture");
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(_) => break,
                }
            }
        });
        let mut command = spec();
        command.executable = "/usr/bin/curl".into();
        command.deadline_ms = 30_000;
        command.args = vec![
            "--silent".into(),
            "--show-error".into(),
            "--max-time".into(),
            "20".into(),
            format!("http://{address}/"),
        ];
        let denied = execute(&command);
        // A public run reaches its proxy port (the fixture stands for the proxy) and the one loopback port it was given, nothing else.
        let other = address.port().wrapping_add(1).max(1);
        let bound = |proxy: Option<u16>, door: Option<u16>| Bound {
            door,
            proxy,
            environment: BTreeMap::new(),
        };
        command.network = NetworkPolicy::Public { door: false };
        command.bound = bound(Some(address.port()), None);
        let allowed = execute(&command);
        command.network = NetworkPolicy::Public { door: true };
        command.bound = bound(Some(other), Some(address.port()));
        let public_door = execute(&command);
        command.network = NetworkPolicy::Public { door: false };
        command.bound = bound(Some(other), None);
        let public_other = execute(&command);
        // Ports that are not the ones the policy names refuse the start.
        command.bound = bound(Some(other), Some(address.port()));
        assert!(matches!(execute(&command).unwrap_err(), StartError::InvalidSpecification(_)));
        // A run given one loopback port: only that port is reachable.
        command.network = NetworkPolicy::Door;
        command.bound = bound(None, Some(address.port()));
        let door = execute(&command);
        command.bound = bound(None, Some(other));
        let other_port = execute(&command);
        stop.store(true, Ordering::Release);
        server.join().unwrap();
        let denied = denied.unwrap();
        let allowed = allowed.unwrap();
        let door = door.unwrap();
        let other_port = other_port.unwrap();
        let public_door = public_door.unwrap();
        let public_other = public_other.unwrap();
        assert_eq!(denied.outcome, Outcome::Exited);
        assert_ne!(denied.exit_code, Some(0));
        assert_eq!(allowed.outcome, Outcome::Exited);
        assert_eq!(allowed.exit_code, Some(0));
        assert_eq!(
            STANDARD_NO_PAD.decode(allowed.stdout_b64).unwrap(),
            b"fixture"
        );
        assert_eq!(door.exit_code, Some(0));
        assert_eq!(STANDARD_NO_PAD.decode(door.stdout_b64).unwrap(), b"fixture");
        assert_eq!(other_port.outcome, Outcome::Exited);
        assert_ne!(other_port.exit_code, Some(0));
        assert_eq!(
            STANDARD_NO_PAD.decode(public_door.stdout_b64).unwrap(),
            b"fixture"
        );
        assert_eq!(public_other.outcome, Outcome::Exited);
        assert_ne!(public_other.exit_code, Some(0));
        assert_eq!(calls.load(Ordering::Acquire), 3);
    }

    #[cfg(tool_sandbox = "sbpl")]
    #[test]
    fn a_local_door_is_reachable_by_the_command_that_names_it_and_no_other_loopback_port_is() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
            sync::{atomic::AtomicUsize, Arc},
            thread,
            time::Duration,
        };
        let serve = |listener: TcpListener, stop: Arc<AtomicBool>, calls: Arc<AtomicUsize>| {
            listener.set_nonblocking(true).unwrap();
            thread::spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut socket, _)) => {
                            socket
                                .set_read_timeout(Some(Duration::from_millis(200)))
                                .unwrap();
                            let _ = socket.read(&mut [0u8; 1024]);
                            calls.fetch_add(1, Ordering::AcqRel);
                            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nfixture");
                        }
                        Err(_) => thread::sleep(Duration::from_millis(5)),
                    }
                }
            })
        };
        let (door, neighbour) = (
            TcpListener::bind("127.0.0.1:0").unwrap(),
            TcpListener::bind("127.0.0.1:0").unwrap(),
        );
        let (door_port, neighbour_port) = (
            door.local_addr().unwrap().port(),
            neighbour.local_addr().unwrap().port(),
        );
        let (stop, door_calls, neighbour_calls) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
        );
        let servers = [
            serve(door, stop.clone(), door_calls.clone()),
            serve(neighbour, stop.clone(), neighbour_calls.clone()),
        ];
        let mut command = spec();
        command.executable = "/usr/bin/curl".into();
        command.deadline_ms = 30_000;
        let ask = |command: &mut ToolCommand, port: u16| {
            command.args = vec![
                "--silent".into(),
                "--show-error".into(),
                "--max-time".into(),
                "20".into(),
                format!("http://127.0.0.1:{port}/"),
            ];
            execute(command).unwrap()
        };
        let without = ask(&mut command, door_port);
        command.local_doors = vec![door_port];
        let named = ask(&mut command, door_port);
        let next_door = ask(&mut command, neighbour_port);
        command.local_doors = vec![0];
        assert!(matches!(execute(&command).unwrap_err(), StartError::InvalidSpecification(_)));
        command.local_doors = vec![door_port; MAX_LOCAL_DOORS + 1];
        assert!(matches!(execute(&command).unwrap_err(), StartError::InvalidSpecification(_)));
        stop.store(true, Ordering::Release);
        for server in servers {
            server.join().unwrap();
        }
        assert_ne!(without.exit_code, Some(0), "no door named, no loopback");
        assert_eq!(named.exit_code, Some(0));
        assert_eq!(
            STANDARD_NO_PAD.decode(named.stdout_b64).unwrap(),
            b"fixture"
        );
        assert_ne!(
            next_door.exit_code,
            Some(0),
            "a loopback port the command does not name stays closed"
        );
        assert_eq!(
            (
                door_calls.load(Ordering::Acquire),
                neighbour_calls.load(Ordering::Acquire)
            ),
            (1, 0)
        );
    }

}
