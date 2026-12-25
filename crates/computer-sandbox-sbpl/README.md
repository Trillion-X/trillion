# computer-sandbox-sbpl: the Mac's platform binding

The walls every tool run on a Mac starts behind, and the list of what a run may be allowed. The library (`crates/trillion-runtime`)
names none of this. It asks through `crates/computer-binding` (`ComputerBinding`), and the program that uses the library registers this crate,
as `hosts/trillion/src/main.rs` does. A program that registers none starts no tool.

## The list (`computer-capabilities.json`)

The file is built into this crate (`include_bytes!`), so what a tool may reach changes only with a new release, never while it runs.

The 29 capabilities are for apps built with the library that ask a person first. The `trillion` command gives none of them to a tool:
`hosts/trillion/tests/command.rs` tries every one.

- `base`: the SBPL rules every contained run gets after `(deny default)`
  (`{private}` is each private folder of the run). A run signals what it
  started and nothing else (`same-sandbox`: two runs are two sandboxes, also
  when their profiles are the same text).
- `reads` and `writes`: what a run with no containment (a container run)
  reads and writes besides its own `Reads`. Its profile refuses every read and
  every write, then gives back these rules, its own folders and files to read,
  and the folders its `Reads` name `writable` (its run folder and kept folder)
  to write beneath; nothing else is readable or writable.
- `shut`: what that same run is refused besides: `open`, Apple events, jobs,
  camera, microphone, hardware drivers, signals to programs outside the run, and every system
  service it does not name. Add a service by its exact name, with the reason,
  and only after checking it does not let a run act or reach outside itself. A
  tool that must open a page or an app needs a containment that holds that capability.
- `shut_but`: what one program of that run gets back of `shut`, because it does
  not start without it. Every rule names the program's own file (`{program}`
  in `process-path`), so nothing else the run starts gets it, and a file the run
  can write never counts. Say in `_why` what stays open by it.
- `capabilities`: one row per capability an app may give a run: its `id`, the words the person reads (`grants`),
  the parameters the person chooses when granting it (`parameters`: name ->
  `folder`, `app` or `program`), the macOS permission it needs (`macos`: the
  privacy service and, when macOS needs one, the Info.plist `usage_key` the
  responsible app must declare), and its SBPL rules (`sandbox`, holes `{name}`
  filled from the grant's parameters, `{home}` the person's home folder). The
  one capability that starts programs names `program_by`.
- `programs`: what `start-a-program` may start; a row with `finds` is found by
  this crate among a list's places and accepted only when its signed
  bundle satisfies one of the row's `signed` code-signing requirements. A row
  with `adds_to` is the row it names with more rules: it takes that row's
  parameters, finding and signers, names none of its own, and its rules come
  after that row's (`src/programs.rs` `resolve`; the row it names adds to
  none). A row that does not find its program may
  name `{program_dir}`, the folder of the real program file the person named.
  `ai-developer-codex` is `ai-developer` plus the four rules Codex needs to
  read its own settings from the Mac's preferences service and start the
  code-mode host it ships beside itself, so `ai-developer` is not widened for
  every program. A row's `_why` says what
  its rules were measured to do; no code reads it.

What the library sees of it is the report (`Report`): each capability's id,
words, parameter kinds, `program_by` and permission words, and each program's
id, words, parameter kinds and whether it is found. The rules, services, usage
keys and signing requirements stay here.

## Adding a capability

1. Add one row to `capabilities`. Measure its rules on a Mac under `deny default`: take each rule away and see whether the job still
   works. Say in the row's `_why` what you measured.
2. Add its id to the Mac rows' `computer_capabilities` in `.cargo/build-targets.json`.
3. Add a test to `src/tests.rs`: a run that holds the capability can do the job, and a run without it can't.

## What else is here

- `src/lib.rs`: reads the DATA, reports it, renders a command's OS-neutral
  `Containment` (granted ids and parameters, private folders, home folder,
  runtime closure) and its loopback ports into one SBPL profile, bounded to
  `MOST_RULES` rules and `MOST_RULE_BYTES`; admits a capability only when the
  responsible app declares its usage key.
- `src/programs.rs`: finding a program among listed places by its code
  signature (`/usr/bin/codesign --verify --strict --deep -R`).
- `src/program_files.rs`: a program's read-only runtime closure
  (`ComputerBinding::runtime`) from its Mach-O load commands
  (`@loader_path`, `@executable_path`, `@rpath`), skipping Apple's shared-cache
  folders. Nothing is run to find a dependency.
- `src/spawn.rs`: starting the process under `/usr/bin/sandbox-exec -p` with
  `posix_spawn(2)`, leading its own process group, with exactly its given
  descriptors.
- `src/members.rs`: which processes a run started, wherever they moved
  (`ComputerBinding::members`), and ending them (`end`). A run's profile ends
  with rules about marks only the program that started it makes, in the person's temporary
  folder under `trillion-runs/<that program's process>-<its start>/`: the run may read
  `all` and the file of its own number, and not `no`. The kernel answers that
  for any process, and no descendant can take its sandbox off. A process that is
  not proven to belong is never signalled; when nothing can be proven the answer
  is `None`, and the library ends the process group only and says so.
- `src/responsible_app.rs`: the app macOS asks a privacy permission for.

Tests that need Calculator or `codesign` run on a Mac only.
