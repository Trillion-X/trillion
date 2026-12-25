use std::path::{Path, PathBuf};

pub fn repository() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2).expect("repository root")
}

pub fn source_roots() -> [PathBuf; 2] {
    [repository().join("crates/trillion-runtime/src"), Path::new(env!("CARGO_MANIFEST_DIR")).join("src")]
}

#[allow(dead_code)] // The platform guard reads the foundation's own binding declarations.
pub fn foundation() -> &'static Path { repository() }
