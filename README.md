# Trillion

Trillion finds and runs small tools on your own computer. Each tool can read the one file you give it and its own folder. It can't read
your other files, change them or use the network.

It's a single program, free under Apache 2.0. There is no account, no key and no server.

## Install

```sh
curl -LsSf https://github.com/Trillion-X/trillion/releases/latest/download/trillion-installer.sh | sh
```

It works on a Mac, and on Linux with kernel 6.2 or newer (`uname -r` shows yours). On older Linux the walls around a tool can't be built, so
Trillion refuses to run it.

With Rust you can build it yourself:

```sh
cargo install --locked --git https://github.com/Trillion-X/trillion trillion
```

## Use it

This adds up a table of shop sales that comes with the program:

```sh
trillion run add-up-a-table --example
```

```
shop-sales.csv: 10 rows.
Sum of "Amount": 2,140.15
In: 2,198.15. Out: -58.00.
Largest: 1,137.40 (2026-03-12, Harbour Café)

By month:
        430.50  2026-01
        605.75  2026-02
      1,103.90  2026-03

By customer, largest first:
      1,453.40  Harbour Café
        452.75  Field, Rowe & Daughters
        234.00  Nadia Okafor
          0.00  Tomas Lind

Allowed: read shop-sales.csv, read its own files and the system's programs. Refused: read your other files, change your files, use the network.
On your own file:  trillion run add-up-a-table YOUR-FILE.csv
```

The last lines say what the tool was allowed to reach and what was refused. You get them after every run.

Now try it on a table of your own. Your bank or shop calls the export CSV:

```sh
trillion run add-up-a-table ~/Downloads/statement.csv
```

The second one worth trying finds the private details in a text before you send it to a person or an AI:

```sh
trillion run check-before-you-share --example
```

```
6 things to look at in 9 lines:

  line 4    email address    n...@example.com
  line 4    phone number     ends in 58
  line 5    card number      ends in 4242
  line 6    bank account     GB... ends in 5432
  line 8    email address    s...@example.com
  line 8    password or key  after "password"
```

Type `trillion` to see every tool and which are ready on your computer. `trillion find spreadsheet` finds one by what it does, and
`trillion show` with a tool's name says what it takes and what it may reach.

## The tools that come with it

| Tool | What it does | Needs |
|---|---|---|
| `add-up-a-table` | Adds up a table from a bank or a shop (CSV) | nothing |
| `check-before-you-share` | Finds private details in a text | nothing |
| `tidy-a-list` | Sorts a list and takes out repeats | nothing |
| `read-an-office-file` | Reads an Excel, Word or PowerPoint file | Python 3.8 |

## Make your own

A tool is a folder with your code and a `card.json` that says what it does and how to start it. This one counts the lines of a file. Save it as
`hello/card.json`:

```json
{
  "id": "hello",
  "job": "Count the lines of a file",
  "takes": "file",
  "takes_what": "a text file",
  "program": "awk",
  "args": ["END { print NR \" lines\" }", "{file}"]
}
```

```sh
trillion run hello notes.txt --from hello
```

[Everything a card can say](starters/README.md#make-your-own).

## What the walls stop

The operating system holds the walls, so a tool can't talk its way out of them. A Mac uses `sandbox-exec` and Linux uses Landlock and seccomp.
Before each run Trillion works out what the tool needs, and the system refuses the rest.

They have limits:

- A tool can read the programs and libraries of your system, because it needs them to start.
- On Linux before 6.12, a tool can end other programs of yours.
- This is not a virtual machine. A flaw in the operating system itself could let a tool out.

[How a run works](docs/tool-processes.md). [How to report a security problem](SECURITY.md).

## Use it in your own Rust program

The command is a thin layer over a library, `trillion-runtime`. You register tools, find them by words and run them:

```rust
use std::sync::{atomic::AtomicBool, Arc};
use serde_json::{json, Value};
use trillion::{registry::Registry, refusal_cause::CodedError};

let mut tools = Registry::default();
tools.register(
    "echo".to_owned(),
    json!({"job": "Return the supplied input"}),
    Arc::new(|input: &Value| -> Result<Value, CodedError<String>> { Ok(input.clone()) }),
)?;
assert_eq!(tools.find("supplied input")[0].id, "echo");
let stop = AtomicBool::new(false); // set it to true to end a run early
assert_eq!(tools.run("echo", &json!({"message": "hello"}), &stop)?, json!({"message": "hello"}));
```

A tool you register this way is ordinary code in your program and has no walls around it. `CommandTool` runs a separate program behind them.

On a Mac the library also knows 29 wide permissions, such as the camera, your messages and watching the keyboard. They are for apps that ask a person
first. The `trillion` command never gives one to a tool, and [a test](hosts/trillion/tests/command.rs) tries all 29.

[The library's parts](crates/trillion-runtime/src/README.md).

## Help

The most useful thing you can send is a tool that does one job people have every week.
[CONTRIBUTING.md](CONTRIBUTING.md) says how to build, test and send it.

## Licence

[Apache 2.0](LICENSE). Copyright 2026 Trillion X Pursuits. Each ready-made program comes with a list of the outside packages in it, `THIRD-PARTY-NOTICES.txt`.
