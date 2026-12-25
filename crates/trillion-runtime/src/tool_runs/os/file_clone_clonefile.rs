// src/tool_runs/os/file_clone_clonefile.rs: clonefile(2) shares blocks until either side is written (build-targets.json
// `file_clone: "clonefile"`).

use super::{Absent, FileClone, This};
use std::{ffi::CString, os::unix::ffi::OsStrExt, path::Path};

impl FileClone for This {
    const IMPLEMENTATION: Option<&'static str> = Some("clonefile");
    fn clone_path(from: &Path, to: &Path) -> Result<bool, Absent> {
        let (Ok(source), Ok(target)) = (CString::new(from.as_os_str().as_bytes()), CString::new(to.as_os_str().as_bytes())) else {
            return Ok(false);
        };
        // SAFETY: both are valid NUL-terminated paths that outlive the call; clonefile(2) only reads them.
        Ok(unsafe { libc::clonefile(source.as_ptr(), target.as_ptr(), 0) } == 0)
    }
}
