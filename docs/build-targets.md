# Build targets

The engine runs on whatever computer it is given, and knows no machine kind. What only some computers have is asked
of one seam, `crates/trillion-runtime/src/tool_runs/os.rs`, with one trait per capability. The list of targets, and which implementation of
each capability a target compiles (or `null`: absent), is DATA: `.cargo/build-targets.json`. `build.rs` turns the
building target's row into one cfg per capability. That is the only place the choice is made. A target the file does
not list compiles with every capability absent.

Check a row by hand with `cargo check --locked --target <target> -p <package>`. A target listed `builds` must build. A
target listed `blocked` must still fail, with no more errors than its `most_errors`; when it starts to build, its row
changes to `builds`, so the list only moves forward.

## The targets today

| Target | Checked | Binding for contained tool runs |
| --- | --- | --- |
| x86_64-unknown-linux-gnu, aarch64-unknown-linux-gnu | the engine builds | Landlock (`crates/computer-sandbox-landlock`) |
| x86_64-unknown-linux-musl, aarch64-unknown-linux-musl | the engine builds | Landlock |
| aarch64-apple-darwin, x86_64-apple-darwin | the engine builds | sandbox-exec profile (`crates/computer-sandbox-sbpl`) |
| x86_64-pc-windows-gnu | the engine builds | none: contained runs do not start |
| wasm32-wasip2 | the computer-binding package builds | none |

The program itself is not built for `wasm32-wasip2`; only `computer-binding` is checked there.

## What a computer has: the seams

Each capability is one trait in `crates/trillion-runtime/src/tool_runs/os.rs`. Its default methods are the absent answer, which imitates
nothing. The file's `capabilities` object lists them and says what each one is. No other file names a system for them.

A contained tool run needs a platform binding (`crates/computer-binding` is the trait). A target links one only when its
row names it, and `hosts/trillion/src/main.rs` registers it once. With none registered the engine reports no computer capability and
starts no contained run: nothing starts uncontained.

## Toolchain for checking other targets

A check of another target needs:

- that target's Rust standard library (`rustup target add <target>`);
- a C and C++ compiler for it, named as cc-rs reads them (`CC_<target>`, `CXX_<target>`, `AR_<target>`, with `-` as
  `_`).

One way to get every compiler on any computer is Zig's `zig cc -target <zig target>`, through a small wrapper that drops
cc-rs's own `--target=` argument, one per zig target and tool (`cc`, `c++`), for example for
`CC_x86_64_pc_windows_gnu`:

```sh
#!/bin/bash
a=()
for x in "$@"; do case "$x" in --target=*) ;; *) a+=("$x");; esac; done
exec zig cc -target x86_64-windows-gnu "${a[@]}"
```

and `AR_<target>` as `zig ar`. A `cargo check` compiles C dependencies but links nothing. 

Linking another target (`cargo build --target <t>`) also needs its linker: `CARGO_TARGET_<TARGET>_LINKER` (the same zig
wrapper). For musl with zig's C library add `CARGO_TARGET_<TARGET>_RUSTFLAGS="-C link-self-contained=no"`.
