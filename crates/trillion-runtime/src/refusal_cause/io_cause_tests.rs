//! Real I/O failures retain the first program expression, including through
//! standard Read/Write-compatible errors and serialized source identities.
use crate::refusal_cause::{self, Caused, Cause};
use std::{io, path::Path};

fn open_missing(path: &Path) -> io::Result<()> {
    let _ = crate::io_operation!((std::fs::File::open(path)))?;
    Ok(())
}

fn read_missing(path: &Path) -> io::Result<Vec<u8>> {
    crate::io_operation!(std::fs::read(path))
}

fn through_an_adapter(path: &Path) -> io::Result<()> {
    let _ = crate::io_operation!((read_missing(path)))?;
    Ok(())
}

#[test]
fn same_kind_real_io_errors_keep_distinct_exact_private_sources_and_errno() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("private-input-value-that-must-not-enter-an-identity");
    let opened = open_missing(&path).unwrap_err();
    let read = read_missing(&path).unwrap_err();
    assert_eq!(opened.kind(), io::ErrorKind::NotFound);
    assert_eq!(read.kind(), io::ErrorKind::NotFound);
    let open_cause = opened.cause();
    let read_cause = read.cause();
    assert_ne!(open_cause, read_cause);
    assert_eq!(open_cause, open_missing(&path).unwrap_err().cause());
    assert_eq!(read_cause, through_an_adapter(&path).unwrap_err().cause());
    let source = include_str!("io_cause_tests.rs");
    for (cause, needle) in [
        (&open_cause, "std::fs::File::open(path)"),
        (&read_cause, "std::fs::read(path)"),
    ] {
        let (index, line) = source.lines().enumerate().find(|(_, line)| line.contains(needle)).unwrap();
        assert_eq!(cause.file(), "crates/trillion-runtime/src/refusal_cause/io_cause_tests.rs");
        assert_eq!(cause.line() as usize, index + 1);
        assert_eq!(cause.column() as usize, line.find("crate::io_operation!").unwrap() + 1);
        assert!(!cause.id().contains("private-input-value"));
        assert!(!cause.id().contains(dir.path().to_str().unwrap()));
        let encoded = serde_json::to_string(cause).unwrap();
        let decoded: Cause = serde_json::from_str(&encoded).unwrap();
        assert_eq!(&decoded, cause);
    }
    let raw = std::fs::File::open(&path).unwrap_err();
    let expected_errno = refusal_cause::raw_os_error(&raw).unwrap();
    assert_eq!(refusal_cause::raw_os_error(&opened), Some(expected_errno));
    assert_eq!(refusal_cause::raw_os_error(&read), Some(expected_errno));
    let decoded: Cause = serde_json::from_str(&serde_json::to_string(&open_cause).unwrap()).unwrap();
    let reconstructed = refusal_cause::locate_io(io::Error::from_raw_os_error(expected_errno), decoded);
    assert_eq!(reconstructed.kind(), opened.kind());
    assert_eq!(reconstructed.cause(), open_cause);
    assert_eq!(refusal_cause::raw_os_error(&reconstructed), Some(expected_errno));
}
