// src/tool_runs/os/folder_watch_inotify.rs: folder watches on Linux (build-targets.json `folder_watch: "inotify"`):
// inotify(7). The kernel queues each change to a watched folder in the same call that makes it, so one read that does not
// wait answers every change made before it; with nothing queued it answers at once (EAGAIN). One watch is one inotify
// file with one inotify watch per folder added; each folder is watched alone, never the folders inside it.

use super::{FolderWatch, This};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    ffi::{CString, OsStr},
    fs, io,
    io::Read,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::OsStrExt,
    },
    path::{Path, PathBuf},
};

/// One watch: its inotify file, and each watched folder by the number inotify gave it.
pub struct Watched {
    file: fs::File,
    folders: HashMap<i32, PathBuf>,
}

/// A name in the folder was added, removed or renamed.
const NAMES: u32 = libc::IN_CREATE | libc::IN_DELETE | libc::IN_MOVED_FROM | libc::IN_MOVED_TO;
/// A file in the folder (or the folder) was written or touched.
const CONTENTS: u32 = libc::IN_MODIFY | libc::IN_ATTRIB | libc::IN_CLOSE_WRITE;
/// The watched folder itself was removed or moved, or its watch ended: a change at the folder's own path (what was read
/// under it can no longer be trusted), and the end of its watch.
const GONE: u32 = libc::IN_DELETE_SELF | libc::IN_MOVE_SELF | libc::IN_IGNORED | libc::IN_UNMOUNT;

impl FolderWatch for This {
    const IMPLEMENTATION: Option<&'static str> = Some("inotify");
    type Watched = Watched;

    fn start() -> Option<Watched> {
        // SAFETY: inotify_init1(2) returns a new open file number or -1.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return None;
        }
        // SAFETY: inotify_init1(2) just returned this open file number, owned by nothing else.
        Some(Watched { file: unsafe { fs::File::from_raw_fd(fd) }, folders: HashMap::new() })
    }

    fn add(watched: &mut Watched, folder: &Path) -> bool {
        let Ok(name) = CString::new(folder.as_os_str().as_bytes()) else { return false };
        // SAFETY: a valid inotify file and a NUL-terminated path that lives through the call. A folder watched already
        // answers the number it has.
        let number = unsafe {
            libc::inotify_add_watch(watched.file.as_raw_fd(), name.as_ptr(), NAMES | CONTENTS | GONE | libc::IN_ONLYDIR)
        };
        if number < 0 {
            return false;
        }
        watched.folders.insert(number, folder.to_owned());
        true
    }

    fn covers(watched: &Watched, folders: &BTreeSet<PathBuf>) -> bool {
        let registered: HashSet<_> = watched.folders.values().collect();
        folders.iter().all(|folder| registered.contains(folder))
    }

    fn changes(watched: &mut Watched) -> Option<Vec<PathBuf>> {
        let mut changed = Vec::new();
        // Room for many events at once; each is aligned to the event header, so the buffer is too.
        let mut buffer = vec![0u64; 8192];
        loop {
            // SAFETY: `buffer` is valid writable memory of its length in bytes for the whole read.
            let bytes = unsafe { std::slice::from_raw_parts_mut(buffer.as_mut_ptr().cast::<u8>(), buffer.len() * 8) };
            let read = match watched.file.read(bytes) {
                Ok(read) => read,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Some(changed),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return None,
            };
            let header = std::mem::size_of::<libc::inotify_event>();
            let mut at = 0;
            while at + header <= read {
                // SAFETY: the kernel wrote a whole event header at `at`, which is aligned (every event's length keeps
                // the next aligned); read_unaligned does not rely on it.
                let event: libc::inotify_event = unsafe { std::ptr::read_unaligned(bytes[at..].as_ptr().cast()) };
                let length = event.len as usize;
                let name = bytes.get(at + header..at + header + length)?;
                at += header + length;
                // The kernel's own queue overflowed: changes were dropped.
                if event.mask & libc::IN_Q_OVERFLOW != 0 {
                    return None;
                }
                let folder = watched.folders.get(&event.wd)?.clone();
                if event.mask & GONE != 0 {
                    if event.mask & libc::IN_IGNORED != 0 {
                        watched.folders.remove(&event.wd);
                    }
                    changed.push(folder);
                    continue;
                }
                let name = &name[..name.iter().position(|byte| *byte == 0).unwrap_or(name.len())];
                if name.is_empty() {
                    changed.push(folder);
                    continue;
                }
                changed.push(folder.join(OsStr::from_bytes(name)));
                if event.mask & NAMES != 0 {
                    changed.push(folder);
                }
            }
        }
    }
}
