# Trillion

Trillion checks a text for emails, phone numbers, card numbers and passwords before you paste it into an AI or send it to somebody. It names the
lines to look at again.

The check runs on your own computer, with no account. It sees only the file you give it. Your operating system keeps it away from your other files
and from the internet.

Three more tools come with it, and each is held back the same way. One adds up the table you export from your bank. You can add your own.

![A terminal checks a text of nine lines. It lists two email addresses, a phone number, a card number, a bank account and a password, each with its line and shown only in part.](pictures/first-run.svg)

## Install

It works on a Mac, and on Linux with kernel 6.2 or newer (`uname -r` shows yours).

```sh
curl -LsSf https://github.com/Trillion-X/trillion/releases/latest/download/trillion-installer.sh | sh
```

Then open a new terminal window, so that it finds `trillion`.

You can [read the installer](https://github.com/Trillion-X/trillion/releases/latest/download/trillion-installer.sh) before you run it. It checks
what it downloads, puts one program into `~/.trillion/bin` and adds that folder to your terminal's search path.
[How to remove it](#remove-it).

With Rust you can build it yourself:

```sh
cargo install --locked --git https://github.com/Trillion-X/trillion trillion
```

## Use it

Try the check from the picture on the text that comes with it:

```sh
trillion run check-before-you-share --example
```

Then save an email, a chat or a log you want to share as a text file, and check that:

```sh
trillion run check-before-you-share ~/Downloads/email.txt
```

It knows the common shapes of private details and can miss some, so still read the text yourself. It doesn't look for names or street addresses.

Most banks let you download your payments as a CSV file. This tool adds up what came in and what went out, month by month, and shows where most
of it went:

```sh
trillion run add-up-a-table ~/Downloads/statement.csv
```

After every run, the last lines say what the tool was allowed to read and what was refused.

Type `trillion` to see every tool and which are ready on your computer. `trillion find spreadsheet` finds one by what it does, and
`trillion show` with a tool's name says what it takes and what it may reach.

## The tools that come with it

| Tool | What it does | Needs |
|---|---|---|
| `check-before-you-share` | Finds private details in a text | nothing |
| `add-up-a-table` | Adds up a table from a bank or a shop (CSV) | nothing |
| `tidy-a-list` | Sorts a list and takes out repeats | nothing |
| `read-an-office-file` | Prints what is in an Excel, Word or PowerPoint file, as JSON | Python 3.8 or newer |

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

`--from` names the folder the tool is in.

[Everything a card can say](starters/README.md#make-your-own).

## What the walls stop

Every tool the `trillion` command runs is behind walls, the ones that come with it and the ones you add. The operating system holds the walls, so
nothing in a tool's code can switch them off. A Mac uses `sandbox-exec` and Linux uses Landlock and seccomp. Before each run Trillion works out what
the tool needs, and the system refuses the rest. Where the system can't hold a tool back, as on Linux before 6.2, Trillion refuses to run it.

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

[The library's parts](crates/trillion-runtime/src/README.md).

## Help

The most useful thing you can send is a tool that does one job people have every week.
[CONTRIBUTING.md](CONTRIBUTING.md) says how to build, test and send it.

## Remove it

Delete the program and its settings:

```sh
rm -rf ~/.trillion/bin/trillion ~/.config/trillion ~/.config/fish/conf.d/trillion.env.fish
```

Then take out the line the installer added to your terminal's settings. This names the files that have it:

```sh
grep -ls .config/trillion/env.sh ~/.profile ~/.bashrc ~/.bash_profile ~/.bash_login ~/.zshrc ~/.zshenv
```

## Licence

[Apache 2.0](LICENSE). Copyright 2026 Trillion X Pursuits. Each ready-made program comes with a list of the outside packages in it, `THIRD-PARTY-NOTICES.txt`.
