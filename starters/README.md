# The starters

These tools come inside the `trillion` program, so there is something to run before you write anything. `trillion` lists them and says
which are ready on your computer.

| Tool | What it does | Needs |
|---|---|---|
| `add-up-a-table` | Adds up a table from a bank or a shop (CSV) | nothing |
| `check-before-you-share` | Finds private details in a text | nothing |
| `tidy-a-list` | Sorts a list and takes out repeats | nothing |
| `read-an-office-file` | Reads an Excel, Word or PowerPoint file | Python 3.8 |

"Nothing" means `awk`, which every Mac and every ordinary Linux has. Python may be 3.8 or newer.

## Make your own

A tool is a folder with a `card.json` and its code. Put this in `hello/card.json`:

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

```
trillion check --from hello
trillion run hello notes.txt --from hello
```

`--from` also takes a folder that holds many tool folders.

| In the card | Meaning |
|---|---|
| `id`, `job` | Its name, and what it does in the words somebody would search for |
| `label`, `description` | A short line for the list, and more for `trillion show` |
| `takes` | `file`: one file, its path filled into `{file}`. `json`: a JSON file, given to the tool on standard input. `nothing` |
| `takes_what` | What that file is, in a few words |
| `program` | A program of the computer by its name (`awk`, `sh`, `python3`, `node`), or a file in the tool's own folder by its path (`./greet`) |
| `least` | The oldest version of that program the tool runs on, such as `20.10` |
| `args` | The program's arguments. It runs in the tool's own folder |
| `example` | A sample file in the folder, for `--example` |
| `sandbox_policy` | `allowWrite`: folders in the tool's own folder it may write in. `denyRead`: folders in your home it must never read |

A tool reads its own folder and the one file you name. It writes nothing unless its card says where, and it has no network. A card
with a word that isn't in this table is refused.
