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
Plus: 2,198.15. Minus: -58.00.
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
fn a_bank_statement_counts_what_went_out_however_the_bank_writes_it() {
    let two = added_up("Date,Description,Debit,Credit,Balance\n2026-12-02,Corner Bakery,7.10,,92.90\n2026-12-11,Climbing gym,38.00,0.00,54.90\n2026-12-15,Salary,,2900.00,2954.90\n");
    assert!(two.contains("Sum of \"Credit\" less \"Debit\": 2,854.90") && two.contains("In: 2,900.00. Out: -45.10."), "{two}");
    assert!(two.contains("-38.00  Climbing gym") && !two.contains("can be read"), "{two}");
    let only_out = added_up("Datum;Empf\u{e4}nger;Soll;Haben\n03.11.2026;Miete;1.200,00;\n02.12.2026;Caf\u{e9};7,10;\n");
    assert!(only_out.contains("less \"Soll\": -1,207.10") && only_out.contains("-1,200.00  2026-11") && only_out.contains("-7.10  2026-12"), "{only_out}");
    let minus_already = added_up("Date,Payee,Paid out,Paid in\n2026-12-02,A,-5.00,\n2026-12-03,B,,8.00\n");
    assert!(minus_already.contains(": 3.00"), "{minus_already}");
    let kinds = added_up("Date,Payee,Type,Amount\n2026-12-02,A,Debit,5.00\n2026-12-03,B,Credit,8.00\n");
    assert!(kinds.contains("Sum of \"Amount\", less where \"Type\" says Debit: 3.00"), "{kinds}");
    let french = added_up("Date;Libell\u{e9};D\u{e9}bit euros;Cr\u{e9}dit euros\n03/11/2026;Boulangerie;6,40;\n15/12/2026;Salaire;;2\u{a0}900,00\n");
    assert!(french.contains("Out: -6.40.") && french.contains("-6.40  Boulangerie"), "{french}");
    let both_filled = added_up("Name,Debit,Credit\nA,5,8\nB,6,9\n");
    assert!(!both_filled.contains("less"), "two amounts in one row aren't two sides of one: {both_filled}");
}

#[test]
fn dates_are_read_the_way_people_write_them_and_never_guessed() {
    let months = |table: &str| added_up(table).contains("2026-11");
    assert!(months("Date,Payee,Amount\n03.11.2026,A,5\n04.11.2026,B,6\n"), "with dots the day comes first");
    assert!(months("Date,Payee,Amount\n03.11.26,A,5\n04.11.26,B,6\n") && months("Date,Payee,Amount\n11/03/26,A,5\n11/23/26,B,6\n"));
    assert!(months("Date,Payee,Amount\n20261103,A,5\n20261104,B,6\n"));
    let unsure = added_up("Date,Payee,Amount\n26/03/04,A,5\n26/03/05,B,6\n");
    assert!(unsure.contains("day first or month first") && !unsure.contains("By month"), "{unsure}");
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

#[test]
fn lines_above_the_table_are_not_part_of_it() {
    let totals_first = added_up("Description,,Summary Amt.\nBeginning balance,,\"100.00\"\nTotal credits,,\"2900.00\"\n\nDate,Description,Amount,Running Bal.\n11/03/2026,BAKERY,\"-6.40\",\"93.60\"\n11/23/2026,GYM,\"-38.00\",\"55.60\"\n12/15/2026,SALARY,\"2,900.00\",\"2,955.60\"\n");
    assert!(totals_first.contains("3 rows.") && totals_first.contains("Sum of \"Amount\": 2,855.60") && totals_first.contains("more than one table"), "{totals_first}");
    let account_first = added_up("\"Girokonto\";\"DE00\"\n\"\"\n\"Kontostand vom 24.12.2026:\";\"1.234,56 \u{20ac}\"\n\"\"\n\"Buchungsdatum\";\"Zahlungsempf\u{e4}nger*in\";\"Betrag (\u{20ac})\"\n\"03.11.26\";\"B\u{e4}ckerei\";\"-6,40\"\n\"15.12.26\";\"Ich\";\"2.900\"\n");
    assert!(account_first.contains("2 rows.") && account_first.contains(": 2,893.60") && account_first.contains("-6.40  2026-11") && !account_first.contains("more than one"), "{account_first}");
    let empty_line_inside = added_up("Name,Amount\nA,5\n\nB,6\n");
    assert!(empty_line_inside.contains("2 rows.") && empty_line_inside.contains("11.00"), "{empty_line_inside}");
}

#[test]
fn payments_are_told_by_who_got_them_not_by_the_persons_own_account() {
    let own_account = added_up("Type,Product,Date,Description,Amount\nCARD,Current,2026-11-03,Bakery,-6.40\nCARD,Current,2026-11-04,Bakery,-7.10\nTOPUP,Current,2026-12-03,Top-up,50.00\n");
    assert!(own_account.contains("By description") && own_account.contains("-13.50  Bakery"), "{own_account}");
}
