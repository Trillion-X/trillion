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

/// Watch `folder` and answer the number the kernel gave it; one watched already answers the number it has.
fn number_of(watched: &mut Watched, folder: &Path) -> Option<i32> {
    let name = CString::new(folder.as_os_str().as_bytes()).ok()?;
    // SAFETY: a valid inotify file and a NUL-terminated path that lives through the call.
    let number = unsafe {
        libc::inotify_add_watch(watched.file.as_raw_fd(), name.as_ptr(), NAMES | CONTENTS | GONE | libc::IN_ONLYDIR)
    };
    (number >= 0).then(|| {
        watched.folders.insert(number, folder.to_owned());
        number
    })
}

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
        number_of(watched, folder).is_some()
    }

    /// Every kept folder is added again first: one the kernel watches already answers its own number, which then stands for
    /// the spelling that is kept. Every other number goes, also one whose spelling is a link that leads elsewhere now, except
    /// that of a kept folder that went away: its end is still to be told. A folder given back keeps its number until the
    /// kernel tells that its watch ended, so nothing queued is misread; a number it no longer knows is forgotten here.
    fn keep_only(watched: &mut Watched, folders: &BTreeSet<PathBuf>) {
        let mut numbers = HashSet::new();
        let mut gone = HashSet::new();
        for folder in folders {
            match number_of(watched, folder) {
                Some(number) => _ = numbers.insert(number),
                None => _ = gone.insert(folder),
            }
        }
        let file = watched.file.as_raw_fd();
        // SAFETY: a valid inotify file; a number whose watch ended already is refused and changes nothing.
        watched.folders.retain(|number, folder| numbers.contains(number) || gone.contains(folder) || unsafe { libc::inotify_rm_watch(file, *number) } == 0);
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
                let folder = match watched.folders.get(&event.wd) {
                    Some(folder) => folder.clone(),
                    // The end of a watch given back and forgotten since: it tells of nothing anybody reads.
                    None if event.mask & libc::IN_IGNORED != 0 => continue,
                    None => return None,
                };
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Twenty installs of the tools, each watched in its turn: only the current copy and the one in use stay watched, and
    /// a folder given back is watched again once it is added again.
    #[test]
    fn a_folder_given_back_is_let_go() {
        let root = tempfile::tempdir().unwrap();
        let install = |at: usize| {
            let copy = root.path().join(format!("copy-{at}"));
            fs::create_dir(&copy).unwrap();
            copy
        };
        let mut watched = <This as FolderWatch>::start().unwrap();
        let in_use = install(0);
        assert!(<This as FolderWatch>::add(&mut watched, &in_use));
        let mut current = in_use.clone();
        for at in 1..=20 {
            current = install(at);
            <This as FolderWatch>::keep_only(&mut watched, &BTreeSet::from([in_use.clone(), current.clone()]));
            assert!(<This as FolderWatch>::add(&mut watched, &current));
            <This as FolderWatch>::changes(&mut watched).expect("nothing lost");
            assert!(watched.folders.len() <= 2, "{:?}", watched.folders);
        }
        let old = root.path().join("copy-7");
        for folder in [&current, &in_use, &old] {
            fs::write(folder.join("changed"), b"new").unwrap();
        }
        let told = <This as FolderWatch>::changes(&mut watched).unwrap();
        assert!(told.contains(&current.join("changed")) && told.contains(&in_use.join("changed")), "{told:?}");
        assert!(!told.iter().any(|path| path.starts_with(&old)), "{told:?}");
        // Named by a link too, and the link's reader ends: the first reader's spelling is told again, even once the link is gone.
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&in_use, &link).unwrap();
        assert!(<This as FolderWatch>::add(&mut watched, &link));
        fs::remove_file(&link).unwrap();
        <This as FolderWatch>::keep_only(&mut watched, &BTreeSet::from([in_use.clone(), current.clone()]));
        fs::write(in_use.join("changed"), b"newer").unwrap();
        assert!(<This as FolderWatch>::changes(&mut watched).unwrap().contains(&in_use.join("changed")));
        // A link that leads elsewhere now lets go of the folder it led to.
        std::os::unix::fs::symlink(&in_use, &link).unwrap();
        assert!(<This as FolderWatch>::add(&mut watched, &link));
        fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&current, &link).unwrap();
        <This as FolderWatch>::keep_only(&mut watched, &BTreeSet::from([link.clone()]));
        <This as FolderWatch>::changes(&mut watched).expect("nothing lost");
        assert_eq!(watched.folders.values().collect::<Vec<_>>(), [&link]);
        // Given back twice and added again before the next look: watched, by the new number, and nothing counts as lost.
        <This as FolderWatch>::keep_only(&mut watched, &BTreeSet::new());
        <This as FolderWatch>::keep_only(&mut watched, &BTreeSet::new());
        assert!(<This as FolderWatch>::add(&mut watched, &current));
        <This as FolderWatch>::changes(&mut watched).expect("nothing lost");
        assert_eq!(watched.folders.values().collect::<Vec<_>>(), [&current]);
        fs::write(current.join("later"), b"new").unwrap();
        assert!(<This as FolderWatch>::changes(&mut watched).unwrap().contains(&current.join("later")));
    }
}
