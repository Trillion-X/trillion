// src/tool_runs/os/folder_watch_notify.rs: folder watches on macOS (build-targets.json `folder_watch: "notify"`): the
// `notify` crate over FSEvents.
//
// Purpose: Answer `FolderWatch::changes` with every change made before it was asked, as the Linux binding does with
// inotify. FSEvents tells of a change a moment after it, not in the call that makes it, so each `changes` first makes a
// change of its own in a private folder it watches too (a file named for this process and this look) and waits for the
// computer to tell of that one. One stream tells its changes in the order they were made, so when the file's change comes,
// every change made before it has come.
//
// Non-Negotiable Invariants:
// - Never "nothing changed" on a guess: an error from the computer, a stream that asks to be scanned again (events it
//   dropped), a barrier file that cannot be made or is not told within `BARRIER_WAIT`, or a folder that cannot be
//   watched all answer `None` (changes may have been lost), and the readers look at every stamp again.
// - Folders are watched in one batch, when the first `changes` after they were added is asked: asking for each folder
//   alone makes the computer's stream again each time (several hundred folders took over a minute of one core).
// - A folder can disappear between being queued and registering the batch. A failed path is removed from the watch,
//   and the rest of the batch is still registered, so it cannot block later looks at unrelated folders.
// - At the system's watch limit, keep the registered roots and decline new ones until a root retires. Retrying
//   every remaining root would rebuild the stream for each refusal. Readers without a watch use their stamps.
// - A removed or moved root is taken out of the stream on its next batch. FSEvents keeps several directory descriptors
//   for each registered root, even when it no longer exists. Any replacement at the same path gets a fresh watch.
// - A folder nobody reads any more is taken out of the stream too (`keep_only`), on its next batch. Until Dec 25 2026 only
//   a folder that ended was: an engine that had moved through 152 installed tool copies held 1,390 folders open, and the
//   clean-up, which rightly leaves an open folder alone, could take none of the copies away (72 GB). One that went away
//   while it is still kept stays registered until its end is told.
// - A path replaced with a link can make notify unregister its target instead. Check the native registrations after
//   retirement, and reopen the intended roots with a loss report if the native paths differ.
// - FSEvents may replay the creation and extended metadata of an already registered root. Those exact-root events
//   are skipped only while the folder still has the registration's identity and timestamps. A new root is a change.
// - Paths told are in the form the folder was added in, not the form FSEvents names them in (a link followed).
// - What is told is only what was asked for: a change at a watched folder, or at a name directly in one, never deeper.
// - The stream is given each folder with the folders inside it (recursive), so a folder inside another watched folder on
//   the same volume is covered by that one and is never a root of the stream itself. FSEvents keeps a folder open for
//   each root and for every folder above it (notify sets `kFSEventStreamCreateFlagWatchRoot`): about ten for each root, so a few hundred roots come
//   close to the limit at which Darwin refuses to open a file. Folders under one watched place cost its
//   one root.
// - The stream's callback drops every event that tells of nothing asked for before it is queued, so the folders deeper
//   inside a root (a checkout's .git or node_modules) are never kept in memory waiting for the next look.
// - A watched folder that ends (removed, moved, its root changed) ends each watched folder inside it too: it was covered
//   by that folder's root only. Each is told at its own path and retired, as when it was a root of its own.
//
// AI Assistant Directive:
// The extensive documentation in this codebase is a critical design feature.
// You are forbidden from simplifying or removing it. Maintain and extend this detail.

use super::{FolderWatch, This};
use notify::{event::{CreateKind, MetadataKind, ModifyKind}, Event, EventKind, PathOp, RecommendedWatcher, RecursiveMode, Watcher};
use std::{
    collections::{BTreeSet, HashMap},
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc::{channel, Receiver},
        Arc, Mutex, MutexGuard, PoisonError,
    },
    time::{Duration, Instant},
};

/// How long a look waits for the computer to tell of its barrier file before it answers that changes may have been lost.
const BARRIER_WAIT: Duration = Duration::from_secs(2);

/// The folder the barrier files are made in, under the computer's temporary folder.
const BARRIER_FOLDER: &str = "trillion-folder-watch";

/// How many barrier files this process has made: one name is never made by two looks, so a look never takes another's for its own.
static LOOKS: AtomicU64 = AtomicU64::new(0);

/// One watch: the stream, what it told, and the folders it covers.
pub struct Watched {
    watcher: RecommendedWatcher,
    told: Receiver<notify::Result<Event>>,
    /// The barrier folder, as the computer names it.
    barrier: PathBuf,
    /// Each watched folder as the computer names it, with its spelling and facts when registered; shared with the
    /// stream's callback, which queues only the events that tell of these folders.
    folders: Folders,
    /// Folders added and not yet handed to the stream.
    pending: BTreeSet<PathBuf>,
    /// Roots that moved or went away. They still hold a slot in the stream until its next batch.
    retired: BTreeSet<PathBuf>,
    /// The stream refused additional roots at its watch limit.
    limited: bool,
    /// The stream lost a registration and has not yet reopened all the intended roots.
    reopen: bool,
}

/// The watched folders, shared by the watch and its stream's callback. Never held while the stream is changed or
/// dropped: the callback takes it, and notify waits for the callback to end before a stream ends.
type Folders = Arc<Mutex<HashMap<PathBuf, Root>>>;

/// The watched folders, taken even after a holder panicked (the map is whole after every single change to it).
fn held(folders: &Mutex<HashMap<PathBuf, Root>>) -> MutexGuard<'_, HashMap<PathBuf, Root>> {
    folders.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Root {
    given: PathBuf,
    facts: FolderFacts,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FolderFacts {
    identity: (u64, u64),
    modified: (i64, i64),
    changed: (i64, i64),
}

impl FolderFacts {
    fn read(path: &Path) -> Option<Self> {
        let metadata = fs::symlink_metadata(path).ok()?;
        metadata.is_dir().then(|| Self {
            identity: (metadata.dev(), metadata.ino()),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        })
    }
}

/// Every path a change was made at, in the form its folder was added in; `lost` when the computer says changes were dropped.
#[derive(Default)]
struct Told {
    paths: Vec<PathBuf>,
    retired: BTreeSet<PathBuf>,
    lost: bool,
}

impl Told {
    /// Take what one event tells: the path it names, and for a name added, removed or renamed the folder as well; an event
    /// that is an error or asks for a new scan is a loss. A file's reading only (an access) changes nothing.
    fn take(&mut self, result: notify::Result<Event>, folders: &HashMap<PathBuf, Root>) {
        let Ok(event) = result else {
            self.lost = true;
            return;
        };
        if event.need_rescan() {
            self.lost = true;
            return;
        }
        if matches!(event.kind, EventKind::Access(_)) {
            return;
        }
        let names = matches!(event.kind, EventKind::Create(_) | EventKind::Remove(_) | EventKind::Modify(ModifyKind::Name(_)) | EventKind::Any | EventKind::Other);
        // The ordinary removal or rename may arrive before FSEvents emits its separate root-changed event.
        let root_ended = event.info() == Some("root changed")
            || matches!(event.kind, EventKind::Remove(_) | EventKind::Modify(ModifyKind::Name(_)));
        let can_repeat_at_registration = matches!(event.kind, EventKind::Create(CreateKind::Folder)
            | EventKind::Modify(ModifyKind::Metadata(MetadataKind::Extended)));
        for path in &event.paths {
            let Some(given) = given_form(path, folders) else { continue };
            if let Some(root) = folders.get(path) {
                let current = FolderFacts::read(path);
                if root_ended || current.map(|facts| facts.identity) != Some(root.facts.identity) {
                    self.retired.insert(path.clone());
                    // The watched folders inside it were covered by its root only: each ends with it.
                    for (inside, root) in folders.iter().filter(|(inside, _)| inside.starts_with(path) && *inside != path) {
                        self.retired.insert(inside.clone());
                        self.paths.push(root.given.clone());
                    }
                } else if can_repeat_at_registration && current == Some(root.facts) {
                    continue;
                }
            }
            if names {
                if let Some(folder) = given.parent() {
                    self.paths.push(folder.to_owned());
                }
            }
            self.paths.push(given);
        }
    }
}

/// `path` in the form its folder was added in, when it is a watched folder or a name directly in one; `None` for any
/// other path (one deeper inside a watched folder, which only its root's stream tells of).
fn given_form(path: &Path, folders: &HashMap<PathBuf, Root>) -> Option<PathBuf> {
    if let Some(root) = folders.get(path) {
        return Some(root.given.clone());
    }
    let folder = folders.get(path.parent()?)?;
    Some(folder.given.join(path.file_name()?))
}

/// Whether the stream's `result` is one a look takes: an error or a request to scan again (changes lost), a barrier
/// file, or a change `given_form` tells.
fn asked_for(result: &notify::Result<Event>, barrier: &Path, folders: &HashMap<PathBuf, Root>) -> bool {
    let Ok(event) = result else { return true };
    event.need_rescan()
        || event.paths.iter().any(|path| path.parent() == Some(barrier) || given_form(path, folders).is_some())
}

fn open_stream(barrier: &Path, folders: &Folders) -> Option<(RecommendedWatcher, Receiver<notify::Result<Event>>)> {
    let (sender, told) = channel();
    let (seen_barrier, seen_folders) = (barrier.to_owned(), Arc::clone(folders));
    let mut watcher = notify::recommended_watcher(move |result: notify::Result<Event>| {
        if asked_for(&result, &seen_barrier, &held(&seen_folders)) {
            let _ = sender.send(result);
        }
    }).ok()?;
    watcher.watch(barrier, RecursiveMode::NonRecursive).ok()?;
    Some((watcher, told))
}

impl Watched {
    /// Hand the roots that ended and those added since the last look to the stream, in one batch. A path the stream
    /// could not register is reported as changed, since only its own readers need to look at their stamps again.
    fn watch_pending(&mut self) -> Option<Vec<PathBuf>> {
        if self.reopen {
            self.reopen_stream();
            return None;
        }
        let retiring = !self.retired.is_empty();
        if retiring {
            self.limited = false;
        }
        // The deepest first: a folder above others, taken out while they are in, makes each of them a root for a moment.
        let batch = std::mem::take(&mut self.retired).into_iter().rev().map(PathOp::unwatch)
            .chain(std::mem::take(&mut self.pending).into_iter().map(PathOp::watch_recursive))
            .collect();
        let changed = self.update(batch)?;
        if retiring && !self.registrations_match() {
            self.reopen = true;
            self.reopen_stream();
            // Reopening cannot prove anything about the interval between the streams.
            return None;
        }
        Some(changed)
    }

    fn registrations_match(&self) -> bool {
        let Ok(paths) = self.watcher.watched_paths() else { return false };
        let folders = held(&self.folders);
        let expected = folders.len() + usize::from(!folders.contains_key(&self.barrier));
        paths.len() == expected && paths.iter().all(|watch| watch.path == self.barrier || folders.contains_key(&watch.path))
    }

    fn reopen_stream(&mut self) {
        // The old stream ends first: the roots of every stream of this process count against one limit, and at it the new
        // stream would be refused for as long as the old one lives.
        if let Ok(idle) = notify::recommended_watcher(|_: notify::Result<Event>| {}) {
            self.watcher = idle;
        }
        let Some(stream) = open_stream(&self.barrier, &self.folders) else { return };
        (self.watcher, self.told) = stream;
        self.retired.clear();
        self.pending.clear();
        self.limited = false;
        let roots = held(&self.folders).keys().cloned().map(PathOp::watch_recursive).collect();
        self.reopen = self.update(roots).is_none() || !self.registrations_match();
    }

    fn update(&mut self, mut batch: Vec<PathOp>) -> Option<Vec<PathBuf>> {
        let mut changed = Vec::new();
        while !batch.is_empty() {
            match self.watcher.update_paths(batch) {
                Ok(()) => break,
                Err(error) => {
                    match error.origin {
                        Some(PathOp::Watch(folder, _)) if matches!(error.source.kind, notify::ErrorKind::MaxFilesWatch) => {
                            self.limited = true;
                            // Unwatches come first. None of the remaining watches were registered.
                            let rejected = std::iter::once(folder).chain(error.remaining.into_iter().filter_map(|op| {
                                match op {
                                    PathOp::Watch(path, _) => Some(path),
                                    _ => None,
                                }
                            }));
                            for folder in rejected {
                                changed.extend(held(&self.folders).remove(&folder).map(|root| root.given));
                            }
                            break;
                        }
                        Some(PathOp::Watch(folder, _)) => {
                            changed.extend(held(&self.folders).remove(&folder).map(|root| root.given));
                        }
                        Some(PathOp::Unwatch(_)) if matches!(error.source.kind, notify::ErrorKind::WatchNotFound) => {}
                        Some(PathOp::Unwatch(folder)) => {
                            self.retired.insert(folder);
                        }
                        _ => {
                            // No single operation failed: the stream itself could not start. Reapply the known
                            // roots next time so a failed restart does not leave the watch without a stream.
                            self.pending.extend(held(&self.folders).keys().cloned());
                            return None;
                        }
                    }
                    batch = error.remaining;
                }
            }
        }
        Some(changed)
    }

    /// Make a file in the barrier folder and take every event up to the one that tells of it; false when the file cannot
    /// be made or is not told in time. The file is taken away again; the events of that are told later and name no watched folder.
    fn take_through_barrier(&mut self, told: &mut Told) -> bool {
        let file = self.barrier.join(format!("{}-{}", std::process::id(), LOOKS.fetch_add(1, Ordering::Relaxed)));
        if fs::write(&file, b"").is_err() {
            return false;
        }
        let deadline = Instant::now() + BARRIER_WAIT;
        let mut reached = false;
        while !reached {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else { break };
            let Ok(result) = self.told.recv_timeout(left) else { break };
            reached = matches!(&result, Ok(event) if event.paths.contains(&file));
            told.take(result, &held(&self.folders));
        }
        let _ = fs::remove_file(&file);
        reached
    }
}

impl FolderWatch for This {
    const IMPLEMENTATION: Option<&'static str> = Some("notify");
    type Watched = Watched;

    fn start() -> Option<Watched> {
        let barrier = std::env::temp_dir().join(BARRIER_FOLDER);
        fs::create_dir_all(&barrier).ok()?;
        let barrier = fs::canonicalize(barrier).ok()?;
        let folders = Folders::default();
        let (watcher, told) = open_stream(&barrier, &folders)?;
        Some(Watched { watcher, told, barrier, folders, pending: BTreeSet::new(), retired: BTreeSet::new(),
            limited: false, reopen: false })
    }

    fn add(watched: &mut Watched, folder: &Path) -> bool {
        let Ok(followed) = fs::canonicalize(folder) else { return false };
        let Some(facts) = FolderFacts::read(&followed) else { return false };
        let mut folders = held(&watched.folders);
        if let Some(root) = folders.get_mut(&followed) {
            root.given = folder.to_owned();
            if root.facts.identity != facts.identity {
                root.facts = facts;
                watched.retired.insert(followed.clone());
                watched.pending.insert(followed);
            }
        } else {
            if watched.limited && watched.retired.is_empty() {
                return false;
            }
            folders.insert(followed.clone(), Root { given: folder.to_owned(), facts });
            watched.pending.insert(followed);
        }
        true
    }

    fn keep_only(watched: &mut Watched, folders: &BTreeSet<PathBuf>) {
        // Each kept folder as the computer names it now, with the spelling that is kept: that one is told from here on.
        let followed: HashMap<_, _> = folders.iter().filter_map(|folder| Some((fs::canonicalize(folder).ok()?, folder))).collect();
        let (pending, retired) = (&mut watched.pending, &mut watched.retired);
        let (mut given_back, mut away, mut led_elsewhere) = (BTreeSet::new(), Vec::new(), false);
        held(&watched.folders).retain(|folder, root| {
            if let Some(given) = followed.get(folder) {
                root.given = (*given).clone();
            } else {
                // Kept by its spelling only: it went away, or that spelling is a link that leads elsewhere now. The first stays
                // until its end is told; the second goes, and what was read through the link has to be looked at again.
                let spelled = folders.contains(&root.given);
                if !spelled || fs::canonicalize(&root.given).is_ok() {
                    led_elsewhere |= spelled;
                    pending.remove(folder);
                    retired.insert(folder.clone());
                    given_back.insert(folder.clone());
                    return false;
                }
            }
            if FolderFacts::read(folder).is_none_or(|current| current.identity != root.facts.identity) {
                away.push(folder.clone());
            }
            true
        });
        // A kept folder is not where it was, and a folder above it is given back here: its end may be queued under that one
        // and would then not be told. Open the stream again, which tells that changes may have been lost.
        watched.reopen |= led_elsewhere || away.iter().any(|kept| kept.ancestors().any(|above| given_back.contains(above)));
    }

    fn covers(watched: &Watched, folders: &BTreeSet<PathBuf>) -> bool {
        !watched.reopen && folders.iter().all(|folder| fs::canonicalize(folder).is_ok_and(|root| {
            !watched.pending.contains(&root) && held(&watched.folders).get(&root).is_some_and(|registered| {
                FolderFacts::read(&root).is_some_and(|current| current.identity == registered.facts.identity)
            })
        }))
    }

    fn changes(watched: &mut Watched) -> Option<Vec<PathBuf>> {
        let mut told = Told { paths: watched.watch_pending()?, ..Told::default() };
        let reached = watched.take_through_barrier(&mut told);
        while let Ok(result) = watched.told.try_recv() {
            told.take(result, &held(&watched.folders));
        }
        let mut folders = held(&watched.folders);
        for folder in told.retired {
            watched.retired.insert(folder.clone());
            if let Some(facts) = FolderFacts::read(&folder) {
                if let Some(root) = folders.get_mut(&folder) {
                    root.facts = facts;
                }
                watched.pending.insert(folder);
            } else {
                folders.remove(&folder);
            }
        }
        (reached && !told.lost).then_some(told.paths)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use notify::event::Flag;

    fn watch(folder: &Path) -> Watched {
        let mut watched = <This as FolderWatch>::start().expect("a watch starts");
        assert!(<This as FolderWatch>::add(&mut watched, folder));
        <This as FolderWatch>::changes(&mut watched).expect("the first look is whole");
        watched
    }

    #[test]
    fn a_change_made_before_the_look_is_in_its_answer() {
        let root = tempfile::tempdir().unwrap();
        let mut watched = watch(root.path());
        for round in 0..20 {
            let file = root.path().join(format!("card-{round}.json"));
            fs::write(&file, b"{}").unwrap();
            let told = <This as FolderWatch>::changes(&mut watched).expect("nothing lost");
            assert!(told.contains(&file), "round {round}: {told:?}");
            assert!(told.contains(&root.path().to_owned()), "a name added tells the folder: {told:?}");
        }
    }

    #[test]
    fn nothing_changed_is_nothing_told() {
        let root = tempfile::tempdir().unwrap();
        let mut watched = watch(root.path());
        assert_eq!(<This as FolderWatch>::changes(&mut watched), Some(Vec::new()));
        assert_eq!(<This as FolderWatch>::changes(&mut watched), Some(Vec::new()));
    }

    #[test]
    fn delayed_registration_events_do_not_hide_a_replaced_root() {
        let root = tempfile::tempdir().unwrap();
        let inner = root.path().join("inner");
        fs::create_dir(&inner).unwrap();
        let path = fs::canonicalize(&inner).unwrap();
        let facts = FolderFacts::read(&path).unwrap();
        let folders = HashMap::from([(path.clone(), Root { given: inner.clone(), facts })]);
        let created = || Ok(Event::new(EventKind::Create(CreateKind::Folder)).add_path(path.clone()));
        let metadata = || Ok(Event::new(EventKind::Modify(ModifyKind::Metadata(MetadataKind::Extended)))
            .add_path(path.clone()));
        let mut told = Told::default();
        told.take(created(), &folders);
        told.take(metadata(), &folders);
        assert!(told.paths.is_empty() && told.retired.is_empty());

        fs::rename(&inner, root.path().join("moved")).unwrap();
        fs::create_dir(&inner).unwrap();
        told.take(created(), &folders);
        assert!(told.paths.contains(&inner) && told.retired.contains(&path));
    }

    #[test]
    fn a_folder_taken_away_is_told_at_its_own_path() {
        let root = tempfile::tempdir().unwrap();
        let inner = root.path().join("inner");
        fs::create_dir(&inner).unwrap();
        let mut watched = watch(&inner);
        fs::remove_dir_all(&inner).unwrap();
        let told = <This as FolderWatch>::changes(&mut watched).expect("nothing lost");
        assert!(told.contains(&inner), "{told:?}");
    }

    #[test]
    fn a_removed_root_leaves_the_stream_and_can_be_watched_again() {
        let root = tempfile::tempdir().unwrap();
        let inner = root.path().join("inner");
        fs::create_dir(&inner).unwrap();
        let mut watched = watch(&inner);
        let roots = BTreeSet::from([inner.clone()]);
        assert!(<This as FolderWatch>::covers(&watched, &roots));

        fs::remove_dir(&inner).unwrap();
        assert!(<This as FolderWatch>::changes(&mut watched).unwrap().contains(&inner));
        fs::create_dir(&inner).unwrap();
        assert!(!<This as FolderWatch>::covers(&watched, &roots), "the old root watch has ended");
        <This as FolderWatch>::changes(&mut watched).unwrap();
        assert_eq!(watched.watcher.watched_paths().unwrap().len(), 1, "only the barrier remains watched");

        assert!(<This as FolderWatch>::add(&mut watched, &inner));
        <This as FolderWatch>::changes(&mut watched).unwrap();
        assert!(<This as FolderWatch>::covers(&watched, &roots));
        let file = inner.join("changed");
        fs::write(&file, b"new").unwrap();
        assert!(<This as FolderWatch>::changes(&mut watched).unwrap().contains(&file));
    }

    #[test]
    fn a_retired_root_replaced_by_a_link_cannot_take_away_the_targets_watch() {
        let root = tempfile::tempdir().unwrap();
        let retired = root.path().join("retired");
        let live = root.path().join("live");
        fs::create_dir(&retired).unwrap();
        fs::create_dir(&live).unwrap();
        let mut watched = watch(&retired);
        assert!(<This as FolderWatch>::add(&mut watched, &live));
        <This as FolderWatch>::changes(&mut watched).unwrap();

        fs::rename(&retired, root.path().join("moved")).unwrap();
        std::os::unix::fs::symlink(&live, &retired).unwrap();
        let changed = <This as FolderWatch>::changes(&mut watched).unwrap();
        assert!(changed.contains(&retired), "{changed:?}");
        let _ = <This as FolderWatch>::changes(&mut watched);

        let file = live.join("changed");
        fs::write(&file, b"new").unwrap();
        let changed = <This as FolderWatch>::changes(&mut watched).unwrap();
        assert!(changed.contains(&file), "{changed:?}");
    }

    #[test]
    fn the_folders_inside_a_watched_folder_are_not_watched() {
        let root = tempfile::tempdir().unwrap();
        let inner = root.path().join("inner");
        fs::create_dir(&inner).unwrap();
        let mut watched = watch(root.path());
        fs::write(inner.join("deep.json"), b"{}").unwrap();
        let told = <This as FolderWatch>::changes(&mut watched).expect("nothing lost");
        assert!(!told.contains(&inner.join("deep.json")), "{told:?}");
    }

    #[test]
    fn an_error_or_a_request_to_scan_again_is_changes_lost() {
        let folders = HashMap::new();
        let mut told = Told::default();
        told.take(Err(notify::Error::generic("dropped")), &folders);
        assert!(told.lost);
        let mut told = Told::default();
        told.take(Ok(Event::new(EventKind::Other).set_flag(Flag::Rescan)), &folders);
        assert!(told.lost);
        let mut told = Told::default();
        told.take(Ok(Event::new(EventKind::Create(CreateKind::File))), &folders);
        assert!(!told.lost && told.paths.is_empty());
    }

    #[test]
    fn a_folder_that_is_not_there_cannot_be_added() {
        let root = tempfile::tempdir().unwrap();
        let mut watched = <This as FolderWatch>::start().unwrap();
        assert!(!<This as FolderWatch>::add(&mut watched, &root.path().join("missing")));
        assert!(!<This as FolderWatch>::add(&mut watched, &{
            let file = root.path().join("file");
            fs::write(&file, b"").unwrap();
            file
        }));
    }

    #[test]
    fn a_folder_removed_before_registration_does_not_block_the_rest_of_the_batch() {
        let root = tempfile::tempdir().unwrap();
        let gone = root.path().join("gone");
        let kept = root.path().join("kept");
        fs::create_dir(&gone).unwrap();
        fs::create_dir(&kept).unwrap();
        let mut watched = <This as FolderWatch>::start().unwrap();
        assert!(<This as FolderWatch>::add(&mut watched, &gone));
        assert!(<This as FolderWatch>::add(&mut watched, &kept));
        fs::remove_dir(&gone).unwrap();
        let changes = <This as FolderWatch>::changes(&mut watched).expect("only the missing root lost coverage");
        assert!(changes.contains(&gone), "{changes:?}");
        assert!(<This as FolderWatch>::covers(&watched, &BTreeSet::from([kept.clone()])));

        let file = kept.join("changed");
        fs::write(&file, b"new").unwrap();
        let changes = <This as FolderWatch>::changes(&mut watched).expect("the surviving folder is watched");
        assert!(changes.contains(&file), "{changes:?}");
    }

    #[test]
    fn the_watch_limit_keeps_existing_roots_and_declines_new_roots_until_one_retires() {
        let root = tempfile::tempdir().unwrap();
        let old = root.path().join("old");
        let new = root.path().join("new");
        fs::create_dir(&old).unwrap();
        fs::create_dir(&new).unwrap();
        let mut watched = watch(&old);
        watched.limited = true;
        assert!(!<This as FolderWatch>::add(&mut watched, &new));
        assert!(watched.pending.is_empty());
        assert!(<This as FolderWatch>::covers(&watched, &BTreeSet::from([old.clone()])));

        let file = old.join("changed");
        fs::write(&file, b"new").unwrap();
        assert!(<This as FolderWatch>::changes(&mut watched).unwrap().contains(&file));
        fs::remove_dir_all(&old).unwrap();
        assert!(<This as FolderWatch>::changes(&mut watched).unwrap().contains(&old));
        assert!(<This as FolderWatch>::add(&mut watched, &new));
        <This as FolderWatch>::changes(&mut watched).unwrap();
        assert!(<This as FolderWatch>::covers(&watched, &BTreeSet::from([new])));
    }

    /// The open files of this process: the entries of `/dev/fd`, less the one the listing itself holds.
    fn open_files() -> usize {
        fs::read_dir("/dev/fd").unwrap().count() - 1
    }

    /// The child side of `watching_more_folders_holds_no_more_open_files`, run alone in its own process so no other
    /// test's files are counted; outside that process it does nothing.
    #[test]
    fn watching_more_folders_holds_no_more_open_files_in_this_process() {
        const FOLDERS: usize = 1000;
        if std::env::var_os(OPEN_FILES_CHILD).is_none() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let tools = root.path().join("sources").join("one-source").join("tools");
        let folders: Vec<PathBuf> = (0..FOLDERS).map(|at| tools.join(format!("tool-{at}"))).collect();
        for folder in &folders {
            fs::create_dir_all(folder.join("do-work")).unwrap();
        }
        // As a catalog marks a source: its tools folder, then each tool folder and the folders inside it it read.
        let mut watched = watch(&tools);
        let before = open_files();
        for folder in &folders {
            for marked in [&tools, folder, &folder.join("do-work")] {
                assert!(<This as FolderWatch>::add(&mut watched, marked));
            }
            <This as FolderWatch>::changes(&mut watched).expect("nothing lost");
        }
        let after = open_files();
        println!("open files: {before} before {FOLDERS} looks, {after} after");
        assert!(after <= before + 2, "{FOLDERS} looks left {} more open files", after - before);
        let file = folders[FOLDERS - 1].join("changed");
        fs::write(&file, b"new").unwrap();
        assert!(<This as FolderWatch>::changes(&mut watched).unwrap().contains(&file), "a folder under the stream's root is still told");
        drop(watched);

        // FSEvents opens this root's ancestors too. Their count depends on the actual temporary
        // path, so compare with the same root watched alone instead of assuming a path depth.
        let single = watch(&tools);
        let one_root = open_files();
        drop(single);

        // Folders marked before the folder above them (a session's tool folders before the catalog's read): the stream's
        // roots fold into the one above when it comes.
        let mut watched = <This as FolderWatch>::start().unwrap();
        let alone = open_files();
        for folder in &folders[..100] {
            assert!(<This as FolderWatch>::add(&mut watched, folder));
        }
        <This as FolderWatch>::changes(&mut watched).expect("nothing lost");
        let apart = open_files();
        assert!(<This as FolderWatch>::add(&mut watched, &tools));
        <This as FolderWatch>::changes(&mut watched).expect("nothing lost");
        let folded = open_files();
        println!("open files: {alone} with no folder, {one_root} with one root, {apart} with 100 folders apart, {folded} once their folder is watched");
        assert!(folded <= one_root, "100 folders under one watched folder hold {folded} open files; that root alone holds {one_root}");
    }

    /// The child side of `a_folder_given_back_is_let_go`, run alone in its own process; outside it, it does nothing.
    #[test]
    fn a_folder_given_back_is_let_go_in_this_process() {
        if std::env::var_os(OPEN_FILES_CHILD).is_none() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let install = |at: usize| {
            let tools = root.path().join("installed").join(format!("copy-{at}")).join("tools");
            fs::create_dir_all(tools.join("one")).unwrap();
            tools
        };
        let in_use = install(0);
        let mut watched = watch(&in_use.join("one"));
        let mut open = Vec::new();
        let mut current = in_use.clone();
        for at in 1..=20 {
            current = install(at);
            <This as FolderWatch>::keep_only(&mut watched, &BTreeSet::from([in_use.join("one"), current.clone()]));
            assert!(<This as FolderWatch>::add(&mut watched, &current));
            <This as FolderWatch>::changes(&mut watched).expect("nothing lost");
            open.push(open_files());
        }
        println!("open files after each of 20 installs: {open:?}");
        assert!(open.iter().all(|now| *now <= open[0]), "an install left folders open: {open:?}");
        // The current copy and the one in use are still told; one given back is not.
        for folder in [&current, &in_use.join("one")] {
            fs::write(folder.join("changed"), b"new").unwrap();
        }
        fs::write(root.path().join("installed/copy-7/tools/changed"), b"new").unwrap();
        let told = <This as FolderWatch>::changes(&mut watched).unwrap();
        assert!(told.contains(&current.join("changed")) && told.contains(&in_use.join("one/changed")), "{told:?}");
        assert!(!told.iter().any(|path| path.to_string_lossy().contains("copy-7")), "{told:?}");
        // The folder above one still kept is given back: the one inside it is told as before.
        assert!(<This as FolderWatch>::add(&mut watched, &in_use));
        <This as FolderWatch>::changes(&mut watched).expect("nothing lost");
        <This as FolderWatch>::keep_only(&mut watched, &BTreeSet::from([in_use.join("one")]));
        <This as FolderWatch>::changes(&mut watched).expect("nothing lost");
        fs::write(in_use.join("one/again"), b"new").unwrap();
        assert!(<This as FolderWatch>::changes(&mut watched).unwrap().contains(&in_use.join("one/again")));
        // Named by a link too, and the link's reader ends: the first reader's spelling is told again.
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&current, &link).unwrap();
        assert!(<This as FolderWatch>::add(&mut watched, &current) && <This as FolderWatch>::add(&mut watched, &link));
        <This as FolderWatch>::keep_only(&mut watched, &BTreeSet::from([in_use.join("one"), current.clone()]));
        <This as FolderWatch>::changes(&mut watched).expect("nothing lost");
        fs::write(current.join("by-name"), b"new").unwrap();
        assert!(<This as FolderWatch>::changes(&mut watched).unwrap().contains(&current.join("by-name")));
        // The folder above one still kept is moved away and given back before the next look: never "nothing changed".
        assert!(<This as FolderWatch>::add(&mut watched, &in_use));
        <This as FolderWatch>::changes(&mut watched).expect("nothing lost");
        fs::rename(&in_use, root.path().join("elsewhere")).unwrap();
        <This as FolderWatch>::keep_only(&mut watched, &BTreeSet::from([in_use.join("one"), current.clone()]));
        assert!(<This as FolderWatch>::changes(&mut watched).is_none_or(|told| told.contains(&in_use.join("one"))));
        fs::rename(root.path().join("elsewhere"), &in_use).unwrap();
        assert!(<This as FolderWatch>::add(&mut watched, &in_use.join("one")));
        <This as FolderWatch>::changes(&mut watched);
        <This as FolderWatch>::changes(&mut watched).expect("nothing lost");
        // One that went away while it is kept is still told, although its path can no longer be followed.
        fs::remove_dir_all(in_use.join("one")).unwrap();
        <This as FolderWatch>::keep_only(&mut watched, &BTreeSet::from([in_use.join("one")]));
        assert!(<This as FolderWatch>::changes(&mut watched).is_none_or(|told| told.contains(&in_use.join("one"))));
        // Given back and added again before the next look: watched.
        <This as FolderWatch>::changes(&mut watched);
        assert!(<This as FolderWatch>::add(&mut watched, &current));
        <This as FolderWatch>::changes(&mut watched).expect("nothing lost");
        <This as FolderWatch>::keep_only(&mut watched, &BTreeSet::new());
        assert!(<This as FolderWatch>::add(&mut watched, &current));
        <This as FolderWatch>::changes(&mut watched).expect("nothing lost");
        assert!(<This as FolderWatch>::covers(&watched, &BTreeSet::from([current.clone()])));
        fs::write(current.join("later"), b"new").unwrap();
        assert!(<This as FolderWatch>::changes(&mut watched).unwrap().contains(&current.join("later")));
        // A link that leads elsewhere now lets go of the folder it led to, and the new one is watched once it is added.
        assert!(<This as FolderWatch>::add(&mut watched, &link));
        <This as FolderWatch>::changes(&mut watched).expect("nothing lost");
        let other = install(21);
        fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&other, &link).unwrap();
        let kept = BTreeSet::from([link.clone()]);
        <This as FolderWatch>::keep_only(&mut watched, &kept);
        assert!(<This as FolderWatch>::changes(&mut watched).is_none(), "what was read through the link is looked at again");
        assert!(<This as FolderWatch>::add(&mut watched, &link));
        <This as FolderWatch>::changes(&mut watched).expect("nothing lost");
        assert!(<This as FolderWatch>::covers(&watched, &kept));
        let roots: Vec<_> = held(&watched.folders).keys().cloned().collect();
        assert_eq!(roots, [fs::canonicalize(&other).unwrap()]);
        fs::write(other.join("new"), b"new").unwrap();
        assert!(<This as FolderWatch>::changes(&mut watched).unwrap().contains(&link.join("new")));
    }

    /// Twenty installs of the tools, each watched in its turn: only the current copy and the one in use stay open.
    #[test]
    fn a_folder_given_back_is_let_go() {
        alone("a_folder_given_back_is_let_go_in_this_process");
    }

    /// Watching a thousand folders under one folder, a look at a time, as the catalog does for a folder of tools, holds
    /// no more open files than watching the one: FSEvents keeps a folder open for every folder above each root it is
    /// given, so the folders under a watched folder are never their own roots (measured on a Mac
    /// before this: about ten open folders for each folder watched).
    #[test]
    fn watching_more_folders_holds_no_more_open_files() {
        alone("watching_more_folders_holds_no_more_open_files_in_this_process");
    }

    /// The test `name` of this module, run alone in a process of its own.
    fn alone(name: &str) {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("tool_runs::os::folder_watch::tests::{name}"), "--test-threads=1", "--nocapture"])
            .env(OPEN_FILES_CHILD, "1")
            .output()
            .unwrap();
        let said = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
        assert!(output.status.success() && said.contains("1 passed"), "the child process: {said}");
    }

    /// Set in the child process `alone` starts.
    const OPEN_FILES_CHILD: &str = "TRILLION_FOLDER_WATCH_OPEN_FILES_CHILD";
}
