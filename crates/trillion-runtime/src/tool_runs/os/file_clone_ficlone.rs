// src/tool_runs/os/file_clone_ficlone.rs: a file that shares another's blocks on Linux (build-targets.json
// `file_clone: "ficlone"`): ioctl(2) FICLONE on a new file, on a filesystem that shares blocks until either side is written
// (btrfs, XFS with reflink, bcachefs). A folder is never cloned whole (`Ok(false)`: the caller copies it file by file).
//
// A filesystem that cannot share blocks (ext4, overlayfs, a clone across two volumes) refuses every clone: the first
// refusal on a volume is kept, and no clone is tried on that volume again, so a computer whose files cannot share blocks
// pays one refused clone, not one per file. Without this, every run would try, and be refused, for each of its files.

use super::{Absent, FileClone, This};
use std::{
    collections::HashSet,
    fs,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    sync::Mutex,
};

/// The volumes (`st_dev`) where a clone was refused as not supported.
static REFUSED: Mutex<Option<HashSet<u64>>> = Mutex::new(None);

impl FileClone for This {
    const IMPLEMENTATION: Option<&'static str> = Some("ficlone");
    fn clone_path(from: &Path, to: &Path) -> Result<bool, Absent> {
        let Ok(source) = fs::File::open(from) else { return Ok(false) };
        let Ok(metadata) = source.metadata() else { return Ok(false) };
        let volume = metadata.dev();
        let refused = |volume: u64| REFUSED.lock().is_ok_and(|refused| refused.as_ref().is_some_and(|refused| refused.contains(&volume)));
        if !metadata.is_file() || refused(volume) {
            return Ok(false);
        }
        let Ok(target) = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(to) else { return Ok(false) };
        // SAFETY: two valid open files that live through the call; FICLONE makes `target` share `source`'s blocks.
        let cloned = unsafe { libc::ioctl(target.as_raw_fd(), libc::FICLONE, source.as_raw_fd()) } == 0;
        let error = std::io::Error::last_os_error();
        if cloned && target.set_permissions(metadata.permissions()).is_ok() {
            return Ok(true);
        }
        drop(target);
        let _removed = fs::remove_file(to);
        let unsupported = [libc::EOPNOTSUPP, libc::ENOTTY, libc::EXDEV, libc::EINVAL, libc::ENOSYS];
        if !cloned && crate::refusal_cause::raw_os_error(&error).is_some_and(|code| unsupported.contains(&code)) {
            if let Ok(mut refused) = REFUSED.lock() {
                refused.get_or_insert_with(HashSet::new).insert(volume);
            }
        }
        Ok(false)
    }
}
