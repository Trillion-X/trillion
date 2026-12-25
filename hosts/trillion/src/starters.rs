//! The starters: the tools that come inside this program, so a person has something to run before they write anything.
//!
//! Their files are the repository's `starters/` folder, one folder for each tool with its card (`card.json`), its code and one
//! example. A run gets them in a folder of its own in the computer's temporary folder, readable by this person alone, and the
//! folder is removed when the run is over: nothing is installed, and no copy is kept that could go stale or be changed.

use crate::words::{refuse, why, Refusal};
use std::{
    fs,
    io::{ErrorKind, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

macro_rules! starter_files {
    ($($path:literal)*) => { &[$(($path, include_bytes!(concat!("../../../starters/", $path)) as &[u8])),*] };
}

/// Every file of `starters/`, in the order the tools are listed. tests/starters.rs holds it equal to the folder.
const FILES: &[(&str, &[u8])] = starter_files! {
    "add-up-a-table/card.json"
    "add-up-a-table/do-work/add-up.awk"
    "add-up-a-table/example/shop-sales.csv"
    "check-before-you-share/card.json"
    "check-before-you-share/do-work/find-private-details.awk"
    "check-before-you-share/example/note-to-a-helper.txt"
    "tidy-a-list/card.json"
    "tidy-a-list/do-work/tidy.awk"
    "tidy-a-list/example/guest-list.txt"
    "read-an-office-file/card.json"
    "read-an-office-file/example/budget.xlsx"
    "read-an-office-file/office-files/do-work/decode-office-open-xml.py"
};

/// Each starter's folder name and its card.
pub fn cards() -> impl Iterator<Item = (&'static str, &'static [u8])> {
    FILES.iter().filter_map(|(path, bytes)| {
        let (tool, file) = path.split_once('/')?;
        (file == "card.json").then_some((tool, *bytes))
    })
}

/// A starter's files, unpacked for one run and removed with this value.
pub struct Unpacked(PathBuf);

impl Unpacked {
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Unpacked {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn unpack(tool: &str) -> Result<Unpacked, Refusal> {
    let failed = |error: std::io::Error| refuse("unpack_failed", &[("why", &why(&error))]);
    let unpacked = Unpacked(own_folder().map_err(failed)?);
    for (path, bytes) in FILES {
        let Some(path) = path.strip_prefix(tool).and_then(|rest| rest.strip_prefix('/')) else { continue };
        let file = unpacked.0.join(path);
        if let Some(folder) = file.parent() {
            fs::DirBuilder::new().recursive(true).mode(0o700).create(folder).map_err(failed)?;
        }
        fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&file).and_then(|mut file| file.write_all(bytes)).map_err(failed)?;
    }
    Ok(unpacked)
}

/// A new folder nobody else can open. A name that is taken, by anybody, is never used.
fn own_folder() -> std::io::Result<PathBuf> {
    let temporary = trillion::io_operation!(fs::canonicalize(std::env::temp_dir()))?;
    let mut number = 0u32;
    loop {
        let folder = temporary.join(format!("trillion-{}-{number}", std::process::id()));
        match fs::DirBuilder::new().mode(0o700).create(&folder) {
            Err(error) if error.kind() == ErrorKind::AlreadyExists && number < 1000 => number += 1,
            made => return trillion::io_operation!(made).map(|()| folder),
        }
    }
}
