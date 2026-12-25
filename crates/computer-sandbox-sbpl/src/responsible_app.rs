// crates/computer-sandbox-sbpl/src/responsible_app.rs: the app bundle holding the process responsible for this one,
// looked up when asked so a system without the call only loses this answer. macOS asks for a privacy permission on
// behalf of the app responsible for the process, and a child inherits its parent's: a run started by trillion
// inside an app is that app's (measured 2026-10-30 with responsibility_get_pid_responsible_for_pid). A
// capability whose DATA names a `usage_key` runs only when that app's Info.plist declares it (lib.rs `admits`);
// otherwise macOS would stop the process.

use std::path::{Path, PathBuf};

pub(super) fn responsible_app() -> Option<PathBuf> {
    type Responsible = unsafe extern "C" fn(libc::pid_t) -> libc::pid_t;
    // SAFETY: dlsym with RTLD_DEFAULT and a NUL-terminated name only looks a symbol up.
    let symbol = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"responsibility_get_pid_responsible_for_pid".as_ptr()) };
    if symbol.is_null() {
        return None;
    }
    // SAFETY: the symbol is libquarantine's `pid_t responsibility_get_pid_responsible_for_pid(pid_t)`.
    let responsible: Responsible = unsafe { std::mem::transmute::<*mut libc::c_void, Responsible>(symbol) };
    let pid = unsafe { responsible(libc::getpid()) };
    let mut path = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: proc_pidpath writes at most `path.len()` bytes into `path`.
    let written = unsafe { libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) };
    if pid <= 0 || written <= 0 {
        return None;
    }
    path.truncate(written as usize);
    let executable = PathBuf::from(String::from_utf8(path).ok()?);
    executable.ancestors().find(|folder| folder.extension().is_some_and(|ext| ext == "app")).map(Path::to_path_buf)
}
