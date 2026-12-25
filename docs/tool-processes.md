# Tool processes

`crates/trillion-runtime/src/tool_runs.rs` is the engine's one generic process operation. A caller supplies a `ToolCommand`: a request key, an
absolute executable, an argument vector, an absolute working directory, a deadline, a combined output limit, an explicit
environment, a network policy and, when the row declares them, a containment, a memory bound and held secrets. It does
not interpolate a shell command or name any tool. It starts no process during module loading. The caller decides
which tool may start.

## What one run gets

- An empty parent environment: only the map the caller gives. Standard input is `/dev/null`, or the bytes in `stdin`,
  which are then closed. Secrets go to the one process by file number, never by argument or environment
  (`HeldInputs`); they are in no identity and no report.
- Its own process group (`crates/trillion-runtime/src/tool_runs/os/tool_processes_posix.rs`). `waitid(WNOWAIT)` keeps the leader's incarnation
  until the final group signal, nothing is signalled after reap, and a group-signal `EPERM` is never taken for an absent
  group: only `ESRCH` is.
- Bounds: the deadline (`MAX_DEADLINE_MS` is the engine's own backstop; a caller may set a lower one), the
  request's `until`, the combined output limit, and `max_memory_bytes` read every `memory_read_every_ms`.
- A network policy that starts at deny (`NetworkPolicy::Deny`). The other policies name the loopback
  ports a caller opened for this run, and nothing beyond them. The ports are bound when the run starts (`Bound`) and are never part of its identity.

## Contained runs

The platform binding (`crates/computer-binding`) starts the process inside a boundary that starts from nothing:
sandbox-exec on a Mac (`crates/computer-sandbox-sbpl`), Landlock on Linux (`crates/computer-sandbox-landlock`). With no
binding registered, no contained or network-contained process starts (`docs/build-targets.md`).

Some programs need more than their libraries to start, such as an interpreter's own library. The caller names those folders, relative to the
folder of the real program (a `*` stands for one folder name), and any companion programs, each of which may be read and started. On a
Mac the binding reads the Mach-O load commands of the executable and of every runtime file and permits only the exact
linked libraries, including loader-relative paths and inherited rpaths (`crates/computer-sandbox-sbpl/src/program_files.rs`).
It runs no probe, inherits no library search variable, grants no execution of dependencies and no parent directories.
A missing dependency, malformed header, unsafe path text or bounded-work overflow refuses the start.

## What a run reports

`execute` returns an `ExecutionReport` or a fixed `StartError` before launch; `execute_with_cancel` also takes a `Stop`
(a flag, optionally a deadline). The outcome is `exited` only when the exit was seen and the group's cleanup was
confirmed. A deadline, cancellation, output overflow, memory limit, pipe or wait failure, or descendants that remain end
`unknown`, even when cleanup then stops the group. Cleanup has its own bound. Binary stdout and stderr are unpadded
base64 and share one capture allowance. Arguments, environment values and output are never logged by the process owner.

A zero exit code does not prove an external effect. No timeout or nonzero exit authorizes a repeat. The report does not
confine children that deliberately leave the group.

## Once

The program starts what it is asked to start, once, and keeps no record of it. Whoever calls the library decides whether to
ask again, and keeps its own list of what ran.
