//! Every starter is run for real, contained, through the built command, on its own example.
//!
//! The first three need nothing added to a computer, so they must work wherever these tests run. The office reader needs
//! Python: without it here it is named and left out, and the command must say so itself.

#[path = "support/command.rs"]
mod command;

use command::{json, trillion};
use serde_json::Value;
use std::{collections::BTreeSet, fs, path::Path};

const NEED_NOTHING: [&str; 3] = ["add-up-a-table", "check-before-you-share", "tidy-a-list"];

/// Whether this computer has what the starter needs, by the command's own word.
fn ready(name: &str) -> bool {
    let shown = json(&["show", name, "--json"]);
    let ready = shown["ready"] == true;
    if !ready {
        eprintln!("left out: {name} {}", shown["needs"]);
        assert!(!NEED_NOTHING.contains(&name), "{name} needs nothing added: {shown}");
        let said = trillion(&["run", name, "--example"]);
        assert!(!said.good && said.err.contains("Nothing ran."), "{}", said.err);
    }
    ready
}

/// The answer to a starter's example, with the walls it ran behind checked.
fn example(name: &str, walls: &str) -> Option<String> {
    if !ready(name) {
        return None;
    }
    let said = trillion(&["run", name, "--example"]);
    assert!(said.good, "{name}: {}{}", said.out, said.err);
    assert!(said.err.contains(walls), "{name}: {}", said.err);
    assert!(said.err.contains(&format!("On your own file:  trillion run {name} YOUR-FILE.")), "{}", said.err);
    Some(said.out)
}

fn read(file: &str) -> String {
    format!("Allowed: read {file}, read its own files and the system's programs. Refused: read your other files, change your files, use the network.")
}

#[test]
fn the_program_holds_exactly_the_files_of_the_starters_folder() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../starters");
    let mut there = BTreeSet::new();
    let mut pending = vec![folder.clone()];
    while let Some(next) = pending.pop() {
        for entry in fs::read_dir(next).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if path.file_name().unwrap() != ".DS_Store" {
                there.insert(path.strip_prefix(&folder).unwrap().to_str().unwrap().to_owned());
            }
        }
    }
    let source = include_str!("../src/starters.rs");
    let listed = source.split_once("starter_files! {\n").unwrap().1.split_once("\n};").unwrap().0;
    let listed: BTreeSet<String> = listed.lines().map(|line| line.trim().trim_matches('"').to_owned()).filter(|path| path != "README.md").collect();
    there.remove("README.md");
    assert_eq!(listed, there);
}

#[test]
fn a_table_is_added_up_in_plain_words() {
    let said = example("add-up-a-table", &read("shop-sales.csv")).unwrap();
    assert_eq!(said, "\
shop-sales.csv: 10 rows.
Sum of \"Amount\": 2,140.15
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
");
}

#[test]
fn the_picture_in_the_readme_shows_what_the_program_prints() {
    let picture = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../pictures/first-run.svg")).unwrap();
    let shown: Vec<&str> = picture.split("<text ").skip(1).filter_map(|text| text.split_once('>')?.1.split_once("</text>")).map(|(words, _)| words).collect();
    let said = trillion(&["run", "check-before-you-share", "--example"]);
    let one_line = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let printed = format!("$ trillion run check-before-you-share --example {} {}", said.out, said.err).replace('&', "&amp;").replace('"', "&quot;").replace('\'', "&#x27;");
    assert_eq!(one_line(&shown.join(" ")), one_line(&printed));
}

/// What `add-up-a-table` says about a person's own file.
fn added_up(table: &str) -> String {
    let folder = tempfile::tempdir().unwrap();
    let file = folder.path().join("a table.csv");
    fs::write(&file, table).unwrap();
    let said = trillion(&["run", "add-up-a-table", file.to_str().unwrap()]);
    assert_eq!(fs::read_to_string(&file).unwrap(), table, "the person's file is as it was");
    said.out
}

#[test]
fn a_table_of_another_country_or_shape_is_read_rightly_or_said_to_be_unsure() {
    let german = added_up("\u{feff}Buchungstag;Name;Betrag\r\n13.04.2026;\"Müller; Söhne\";-1.234,50\r\n04.05.2026;Café;12,00 €\r\n");
    assert!(german.contains("Sum of \"Betrag\": -1,222.50") && german.contains("-1,234.50  Müller; Söhne"), "{german}");
    assert!(german.contains("2026-04") && german.contains("2026-05"), "one day past 12 settles the order of all: {german}");
    let unsure = added_up("Date,Payee,Amount\n03/04/2026,A,5\n05/06/2026,B,(7.50)\n");
    assert!(unsure.contains("-2.50") && unsure.contains("day first or month first") && !unsure.contains("By month"), "{unsure}");
    let mixed = added_up("Name,Amount,Currency\nA,5,USD\nB,7,EUR\n");
    assert!(mixed.contains("more than one currency") && mixed.contains("5.00  USD") && !mixed.contains("12.00"), "{mixed}");
    let lines = added_up("Name,Note,Amount\n\"A \"\"x\"\"\",\"two\nlines, here\",\"1,000\"\nTotal,,1000\n");
    assert!(lines.contains("1 row.") && lines.contains("1,000.00  A \"x\"") && lines.contains("a total already"), "{lines}");
    let unread = added_up("Name,Amount\nA,5\nB,6\nC,soon\n");
    assert!(unread.contains("11.00") && unread.contains("1 row has no amount"), "{unread}");
    assert!(added_up("Name,Town\nA,B\n").contains("nothing to add up"));
}

#[test]
fn private_details_are_found_and_shown_only_in_part() {
    let said = example("check-before-you-share", &read("note-to-a-helper.txt")).unwrap();
    assert!(said.starts_with("6 things to look at in 9 lines:"), "{said}");
    for found in ["line 4    email address    n...@example.com", "line 4    phone number     ends in 58", "line 5    card number      ends in 4242",
        "line 6    bank account     GB... ends in 5432", "line 8    password or key  after \"password\""] {
        assert!(said.contains(found), "{found}: {said}");
    }
    for private in ["okafor", "4242 4242", "WEST", "blue kettle", "20260312000417", "2026-03-12"] {
        assert!(!said.contains(private), "{private}: {said}");
    }
}

#[test]
fn a_list_is_sorted_without_repeats_and_its_summary_stays_out_of_the_answer() {
    let said = example("tidy-a-list", "11 lines read, 6 kept. 4 repeats taken out. 1 empty.").unwrap();
    assert_eq!(said, "Bea Rowe\nharbour café\nIris Field\nNadia Okafor\nTomas Lind\nÅsa Nilsson\n");
}

#[test]
fn an_office_file_is_read() {
    let Some(said) = example("read-an-office-file", &read("budget.xlsx")) else { return };
    let book: Value = serde_json::from_str(&said).unwrap();
    assert_eq!(book["sheets"][1]["name"], "Spring");
    assert_eq!(book["sheets"][1]["rows"][1]["cells"]["C"]["value"], 412.5);
}
