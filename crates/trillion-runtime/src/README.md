# The library's parts

The package is `trillion-runtime`, and code uses it as `trillion`. It opens no database, account or server, and reads no settings
file. Whoever uses it hands it the tools, the limits and the folders.

| File | What it does |
|---|---|
| `registry.rs` | Keeps the tools you register, finds them by words (BM25 ranking) and runs the one you name |
| `tool_runs.rs` | Runs a separate program as a tool: its time limit, its output limit, stopping it, and cleaning up after it |
| `tool_runs/os.rs` | Asks the operating system for what a run needs. The walls themselves are in the `computer-sandbox-*` crates, and the program that uses the library registers them. With none registered, a run that needs walls is refused before it starts |
| `installed_artefact.rs` | Keeps read-only copies of tool folders, each in a folder named by the BLAKE3 hash of its files |
| `native.rs` | Private messages between an app and the program it starts |
| `refusal_cause` | Keeps the place and the first reason of every error |

## Wide permissions

On a Mac the library knows 29 wide permissions, such as the camera, your messages and watching the keyboard. They are for apps that ask a person
first. The `trillion` command never gives one to a tool, and [a test](../../../hosts/trillion/tests/command.rs) tries all 29.

## Read-only copies of tools

A copy has a record beside it: `{tool_id, source_commit, artefact_hash, store_path, read_only, pinned_by}`. A run takes hold of its copy before
its first step (`hold`), and a copy that is held is never removed. A copy that isn't there is refused by its hash. From the command line these are
`trillion install-an-artefact` and `trillion read-an-artefact`.

## Optional features

None is on by default. `extended-errors` keeps the first reason of errors from some outside packages too. `test-support` opens the library's own test
helpers to other crates' tests, and isn't meant for a program people use.
