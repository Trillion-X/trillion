// crates/computer-sandbox-sbpl/src/trash_source.rs
//
// Purpose: perform one narrow native recoverable Trash move in the parent process, outside the contained child's SBPL
// boundary. Scope, source generation and current parent authority are all checked before the native operation.

use computer_binding::{TrashOutcome, TrashSource};
use std::{
    cmp::Ordering,
    fs, io,
    path::{Component, Path, PathBuf},
    process::Command,
    process::Stdio,
    thread,
    time::{Duration, Instant},
};

const MAX_GENERATION_BYTES: usize = 16 * 1024 * 1024;
const MAX_GENERATION_ENTRIES: usize = 100_000;
const TRASH_TIMEOUT: Duration = Duration::from_secs(60);
const TRASH_POLL: Duration = Duration::from_millis(20);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Effect {
    Succeeded,
    Failed,
    Uncertain,
    NotStarted,
}

/// Ask the native Trash command to move one strict descendant of the granted folder. The caller check happens after
/// scope and generation revalidation, immediately before the OS effect.
pub(crate) fn move_source(
    scope: &Path,
    source: TrashSource<'_>,
    current: &dyn Fn() -> bool,
) -> TrashOutcome {
    move_source_with(scope, source, current, |path| trash_process(path, current))
}

fn move_source_with(
    scope: &Path,
    source: TrashSource<'_>,
    current: &dyn Fn() -> bool,
    effect: impl FnOnce(&Path) -> Effect,
) -> TrashOutcome {
    if source.expected_generation.len() > MAX_GENERATION_BYTES {
        return TrashOutcome::Refused;
    }
    let Ok(expected) = serde_json::from_str::<Vec<Vec<String>>>(source.expected_generation) else {
        return TrashOutcome::Refused;
    };
    if expected.is_empty() || expected.len() > MAX_GENERATION_ENTRIES {
        return TrashOutcome::Refused;
    }
    let Some((real_scope, real_source)) = strict_child(scope, source.path) else {
        return TrashOutcome::Refused;
    };
    let before = match observe_checked(&real_source, current) {
        Ok(rows) => rows,
        Err(_) => return TrashOutcome::Refused,
    };
    if before != expected {
        return TrashOutcome::Refused;
    }

    // Recheck both canonical scope and source parent directly before the effect; a parent authority check cannot make
    // a stale path or a substituted grant folder current.
    let Some((scope_now, source_now)) = strict_child(scope, source.path) else {
        return TrashOutcome::Refused;
    };
    if scope_now != real_scope || source_now != real_source {
        return TrashOutcome::Refused;
    }
    if observe_checked(&source_now, current).ok().as_ref() != Some(&expected) {
        return TrashOutcome::Refused;
    }
    if !current() {
        return TrashOutcome::Refused;
    }

    let Some(source_parent) = source_now.parent() else {
        return TrashOutcome::Refused;
    };
    let Some(parent_identity) = directory_identity(source_parent) else {
        return TrashOutcome::Refused;
    };

    // `current` is deliberately adjacent to the native effect. It rechecks the authenticated parent action's live
    // caller grant/cancellation; no caller or authority value is accepted from the child request.
    let action = effect(&source_now);
    let same_parent =
        directory_identity(source_now.parent().unwrap_or(Path::new(""))) == Some(parent_identity);
    let absent = same_parent && source_absent(&source_now);
    let after = if action == Effect::Failed && current() {
        observe_checked(&source_now, current).ok()
    } else {
        None
    };
    if action == Effect::Succeeded && absent {
        TrashOutcome::Moved
    } else if action == Effect::NotStarted || (action == Effect::Failed && after.as_ref() == Some(&expected)) {
        TrashOutcome::Refused
    } else {
        TrashOutcome::Unknown
    }
}

/// Start only the native recoverable Trash command. A launched process that times out or loses current authority has
/// an uncertain effect and is never reported as a refusal or retried here.
fn trash_process(path: &Path, current: &dyn Fn() -> bool) -> Effect {
    if !current() {
        return Effect::NotStarted;
    }
    let mut child = match Command::new("/usr/bin/trash")
        .arg("-s")
        .arg(path)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(_) => return Effect::NotStarted,
    };
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    Effect::Succeeded
                } else {
                    Effect::Failed
                }
            }
            Ok(None) => {}
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Effect::Uncertain;
            }
        }
        if !current() {
            let _ = child.kill();
            let _ = child.wait();
            return Effect::Uncertain;
        }
        if start.elapsed() >= TRASH_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            return Effect::Uncertain;
        }
        thread::sleep(TRASH_POLL);
    }
}

fn source_absent(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(_) => false,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // A missing parent cannot prove that the native Trash operation moved the source.
            path.parent()
                .and_then(|parent| fs::metadata(parent).ok())
                .is_some_and(|metadata| metadata.is_dir())
        }
        Err(_) => false,
    }
}

fn directory_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let metadata = fs::metadata(path).ok()?;
    metadata
        .is_dir()
        .then_some((metadata.dev(), metadata.ino()))
}

/// Canonicalize the granted folder and source parent without following the source itself. The source must be a strict
/// descendant, not the grant root; its final component must be a regular file or folder, never a symlink or special node.
fn strict_child(scope: &Path, source: &Path) -> Option<(PathBuf, PathBuf)> {
    if !scope.is_absolute()
        || !source.is_absolute()
        || source
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return None;
    }
    let real_scope = fs::canonicalize(scope).ok()?;
    if !fs::metadata(&real_scope).ok()?.is_dir() {
        return None;
    }
    let parent = fs::canonicalize(source.parent()?).ok()?;
    let name = source.file_name()?;
    let real_source = parent.join(name);
    if !real_source.starts_with(&real_scope) || real_source == real_scope {
        return None;
    }
    let metadata = fs::symlink_metadata(&real_source).ok()?;
    if metadata.file_type().is_symlink() || !(metadata.is_file() || metadata.is_dir()) {
        return None;
    }
    Some((real_scope, real_source))
}

/// The shape a caller observes a file or folder in: preorder rows of
/// [relative path, dev, ino, mode, size, mtimeNs, ctimeNs, nlink], with decimal strings and JS UTF-16 name ordering.
/// Symlink descendants are recorded but never followed; special nodes refuse the whole observation.
#[cfg(test)]
fn observe(root: &Path) -> Option<Vec<Vec<String>>> {
    observe_checked(root, &|| true).ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ObservationFailure {
    ChangedAuthority,
    Unavailable,
    TooLarge,
}

fn observe_checked(
    root: &Path,
    current: &dyn Fn() -> bool,
) -> Result<Vec<Vec<String>>, ObservationFailure> {
    let mut rows = Vec::new();
    let mut pending = vec![(root.to_path_buf(), String::new())];
    while let Some((path, relative)) = pending.pop() {
        if !current() {
            return Err(ObservationFailure::ChangedAuthority);
        }
        if rows.len() >= MAX_GENERATION_ENTRIES {
            return Err(ObservationFailure::TooLarge);
        }
        let metadata = fs::symlink_metadata(&path).map_err(|_| ObservationFailure::Unavailable)?;
        let kind = metadata.file_type();
        if !kind.is_file() && !kind.is_dir() && !kind.is_symlink() {
            return Err(ObservationFailure::Unavailable);
        }
        use std::os::unix::fs::MetadataExt;
        let mtime_ns =
            i128::from(metadata.mtime()) * 1_000_000_000 + i128::from(metadata.mtime_nsec());
        let ctime_ns =
            i128::from(metadata.ctime()) * 1_000_000_000 + i128::from(metadata.ctime_nsec());
        rows.push(vec![
            relative.clone(),
            metadata.dev().to_string(),
            metadata.ino().to_string(),
            metadata.mode().to_string(),
            metadata.size().to_string(),
            mtime_ns.to_string(),
            ctime_ns.to_string(),
            metadata.nlink().to_string(),
        ]);
        if kind.is_dir() {
            if !current() {
                return Err(ObservationFailure::ChangedAuthority);
            }
            let entries = fs::read_dir(&path)
                .map_err(|_| ObservationFailure::Unavailable)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| ObservationFailure::Unavailable)?;
            let mut children = entries
                .into_iter()
                .map(|entry| {
                    let name = entry.file_name().into_string().ok()?;
                    let next = if relative.is_empty() {
                        name.clone()
                    } else {
                        format!("{relative}/{name}")
                    };
                    Some((entry.path(), next, name))
                })
                .collect::<Option<Vec<_>>>()
                .ok_or(ObservationFailure::Unavailable)?;
            children.sort_by(|left, right| js_utf16_cmp(&left.2, &right.2));
            for (child, next, _) in children.into_iter().rev() {
                pending.push((child, next));
            }
        }
    }
    if !current() {
        return Err(ObservationFailure::ChangedAuthority);
    }
    Ok(rows)
}

fn js_utf16_cmp(left: &str, right: &str) -> Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

#[cfg(test)]
mod tests {
    use super::*;
    use computer_binding::ComputerBinding;
    use std::os::unix::fs::{symlink, FileTypeExt};
    use std::{
        fs::{create_dir, create_dir_all, read, remove_file, rename, write},
        path::Path,
        sync::atomic::{AtomicUsize, Ordering as AtomicOrdering},
    };
    use tempfile::tempdir;

    fn request(path: &Path) -> String {
        serde_json::to_string(&observe(path).expect("fixture generation is observable")).unwrap()
    }

    #[test]
    fn binding_reports_its_actual_folder_capability_for_parent_validation() {
        assert_eq!(
            crate::binding().unwrap().trash_source_capability(),
            Some(("change-a-folder", "folder"))
        );
    }

    #[test]
    fn binding_does_not_promote_a_missing_or_mistyped_trash_capability() {
        let mut data: serde_json::Value = serde_json::from_slice(crate::DATA).unwrap();
        data["capabilities"]
            .as_array_mut()
            .unwrap()
            .retain(|capability| capability["id"] != "change-a-folder");
        let binding = crate::Sbpl::from_data(&serde_json::to_vec(&data).unwrap()).unwrap();
        assert_eq!(binding.trash_source_capability(), None);

        let mut data: serde_json::Value = serde_json::from_slice(crate::DATA).unwrap();
        let capability = data["capabilities"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|capability| capability["id"] == "change-a-folder")
            .unwrap();
        capability["parameters"]["folder"] = serde_json::Value::String("app".to_owned());
        let binding = crate::Sbpl::from_data(&serde_json::to_vec(&data).unwrap()).unwrap();
        assert_eq!(binding.trash_source_capability(), None);
    }

    #[test]
    #[ignore = "needs a file made by the program that asks, named in TRASH_GENERATION_FIXTURE"]
    fn an_observation_made_by_another_program_matches_and_reaches_the_fake_effect() {
        let fixture = std::env::var_os("TRASH_GENERATION_FIXTURE")
            .expect("host-only fixture path is required");
        let fixture: serde_json::Value = serde_json::from_slice(&read(fixture).unwrap()).unwrap();
        assert_eq!(fixture["accepted_free"], true);
        let scope = Path::new(fixture["scope"].as_str().unwrap());
        let path = Path::new(fixture["path"].as_str().unwrap());
        let expected = fixture["expected_generation"].as_str().unwrap();
        let expected_rows: Vec<Vec<String>> = serde_json::from_str(expected).unwrap();
        assert_eq!(observe(path).as_ref(), Some(&expected_rows));

        let calls = AtomicUsize::new(0);
        let result = move_source_with(scope, source(path, expected), &|| true, |_| {
            calls.fetch_add(1, AtomicOrdering::SeqCst);
            Effect::Failed
        });
        assert_eq!(
            calls.load(AtomicOrdering::SeqCst),
            1,
            "a generation mismatch would refuse before the fake effect"
        );
        assert_eq!(result, TrashOutcome::Refused);
        assert_eq!(observe(path).as_ref(), Some(&expected_rows));
    }

    fn source<'a>(path: &'a Path, generation: &'a str) -> TrashSource<'a> {
        TrashSource {
            path,
            expected_generation: generation,
        }
    }

    #[test]
    fn matching_generation_and_live_scope_move_synthetically_and_keep_bytes_recoverable() {
        let root = tempdir().unwrap();
        let scope = root.path().join("scope");
        let source_path = scope.join("scratch");
        let trash = root.path().join("synthetic-trash");
        create_dir(&scope).unwrap();
        create_dir(&trash).unwrap();
        create_dir(&source_path).unwrap();
        write(source_path.join("piece.bin"), b"recoverable bytes").unwrap();
        let expected = request(&source_path);
        let moved =
            move_source_with(
                &scope,
                source(&source_path, &expected),
                &|| true,
                |path| match rename(path, trash.join("scratch")) {
                    Ok(()) => Effect::Succeeded,
                    Err(_) => Effect::Failed,
                },
            );
        assert_eq!(moved, TrashOutcome::Moved);
        assert!(!source_path.exists());
        assert_eq!(
            read(trash.join("scratch/piece.bin")).unwrap(),
            b"recoverable bytes"
        );
    }

    #[test]
    fn stale_generation_or_revoked_authority_never_starts_the_effect() {
        let root = tempdir().unwrap();
        let scope = root.path().join("scope");
        create_dir(&scope).unwrap();
        let path = scope.join("source.txt");
        write(&path, b"before").unwrap();
        let expected = request(&path);
        write(&path, b"changed").unwrap();
        let calls = AtomicUsize::new(0);
        let stale = move_source_with(&scope, source(&path, &expected), &|| true, |_| {
            calls.fetch_add(1, AtomicOrdering::SeqCst);
            Effect::Succeeded
        });
        assert_eq!(stale, TrashOutcome::Refused);
        assert_eq!(calls.load(AtomicOrdering::SeqCst), 0);

        let current_generation = request(&path);
        let revoked = move_source_with(
            &scope,
            source(&path, &current_generation),
            &|| false,
            |_| {
                calls.fetch_add(1, AtomicOrdering::SeqCst);
                Effect::Succeeded
            },
        );
        assert_eq!(revoked, TrashOutcome::Refused);
        assert_eq!(calls.load(AtomicOrdering::SeqCst), 0);
        assert_eq!(read(&path).unwrap(), b"changed");
    }

    #[test]
    fn grant_root_outside_source_and_top_level_symlink_are_refused() {
        let root = tempdir().unwrap();
        let scope = root.path().join("scope");
        let outside = root.path().join("outside");
        create_dir(&scope).unwrap();
        create_dir(&outside).unwrap();
        write(scope.join("child"), b"child").unwrap();
        write(outside.join("source"), b"outside").unwrap();
        let root_generation = request(&scope);
        let outside_source = outside.join("source");
        let outside_generation = request(&outside_source);
        let calls = AtomicUsize::new(0);
        for (path, generation) in [
            (&scope, root_generation.as_str()),
            (&outside_source, outside_generation.as_str()),
        ] {
            let refused = move_source_with(&scope, source(path, generation), &|| true, |_| {
                calls.fetch_add(1, AtomicOrdering::SeqCst);
                Effect::Succeeded
            });
            assert_eq!(refused, TrashOutcome::Refused);
        }
        let link = scope.join("link");
        symlink(outside.join("source"), &link).unwrap();
        let link_generation = request(&link);
        assert_eq!(
            move_source_with(&scope, source(&link, &link_generation), &|| true, |_| {
                calls.fetch_add(1, AtomicOrdering::SeqCst);
                Effect::Succeeded
            }),
            TrashOutcome::Refused
        );
        assert_eq!(calls.load(AtomicOrdering::SeqCst), 0);
        assert!(outside.join("source").exists());
    }

    #[test]
    fn failed_or_uncertain_native_effects_are_never_reported_as_moved() {
        let root = tempdir().unwrap();
        let scope = root.path().join("scope");
        create_dir(&scope).unwrap();
        let path = scope.join("source.txt");
        write(&path, b"source").unwrap();
        let expected = request(&path);
        let refused = move_source_with(&scope, source(&path, &expected), &|| true, |_| {
            Effect::Failed
        });
        assert_eq!(refused, TrashOutcome::Refused);
        assert_eq!(read(&path).unwrap(), b"source");

        let expected = request(&path);
        let unknown = move_source_with(&scope, source(&path, &expected), &|| true, |path| {
            remove_file(path).unwrap();
            Effect::Uncertain
        });
        assert_eq!(unknown, TrashOutcome::Unknown);
        assert!(!path.exists());
    }

    #[test]
    fn generation_rows_match_the_caller_metadata_tuple_shape_and_utf16_name_order() {
        let root = tempdir().unwrap();
        let scope = root.path().join("scope");
        create_dir_all(&scope).unwrap();
        write(scope.join("a"), b"a").unwrap();
        write(scope.join("😀"), b"emoji").unwrap();
        write(scope.join("z"), b"z").unwrap();
        let rows = observe(&scope).unwrap();
        assert_eq!(rows[0][0], "");
        assert_eq!(rows[1][0], "a");
        assert_eq!(rows[2][0], "z");
        assert_eq!(rows[3][0], "😀");
        assert_eq!(rows[0].len(), 8);
        assert!(rows.iter().all(
            |row| row.len() == 8 && row[1..].iter().all(|value| value.parse::<i128>().is_ok())
        ));
        assert_eq!(
            serde_json::from_str::<Vec<Vec<String>>>(&serde_json::to_string(&rows).unwrap())
                .unwrap(),
            rows
        );
    }

    #[test]
    fn successful_command_with_replaced_parent_is_unknown() {
        let root = tempdir().unwrap();
        let scope = root.path().join("scope");
        let parent = scope.join("parent");
        create_dir_all(&parent).unwrap();
        let path = parent.join("source.txt");
        write(&path, b"source").unwrap();
        let expected = request(&path);
        let parked = scope.join("parked-parent");
        let result = move_source_with(&scope, source(&path, &expected), &|| true, |_| {
            rename(&parent, &parked).unwrap();
            create_dir(&parent).unwrap();
            Effect::Succeeded
        });
        assert_eq!(result, TrashOutcome::Unknown);
        assert_eq!(read(parked.join("source.txt")).unwrap(), b"source");
    }

    #[test]
    fn authority_is_checked_while_walking_large_sources() {
        let root = tempdir().unwrap();
        let scope = root.path().join("scope");
        let source_path = scope.join("source");
        create_dir_all(&source_path).unwrap();
        for index in 0..20 {
            write(source_path.join(format!("{index:02}.txt")), b"source").unwrap();
        }
        let expected = request(&source_path);
        let checks = AtomicUsize::new(0);
        let effect_calls = AtomicUsize::new(0);
        let result = move_source_with(
            &scope,
            source(&source_path, &expected),
            &|| checks.fetch_add(1, AtomicOrdering::SeqCst) + 1 < 4,
            |_| {
                effect_calls.fetch_add(1, AtomicOrdering::SeqCst);
                Effect::Succeeded
            },
        );
        assert_eq!(result, TrashOutcome::Refused);
        assert_eq!(
            checks.load(AtomicOrdering::SeqCst),
            4,
            "the current callback was polled while descending the source tree"
        );
        assert_eq!(effect_calls.load(AtomicOrdering::SeqCst), 0);
    }

    #[test]
    fn an_unobservable_source_after_a_successful_effect_is_unknown_not_moved() {
        let root = tempdir().unwrap();
        let scope = root.path().join("scope");
        create_dir(&scope).unwrap();
        let path = scope.join("source.txt");
        write(&path, b"source").unwrap();
        let expected = request(&path);
        let result = move_source_with(&scope, source(&path, &expected), &|| true, |path| {
            remove_file(path).unwrap();
            use std::os::unix::ffi::OsStrExt;
            let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
            let status = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
            assert_eq!(status, 0);
            Effect::Succeeded
        });
        assert_eq!(result, TrashOutcome::Unknown);
        assert!(fs::symlink_metadata(&path).unwrap().file_type().is_fifo());
    }
}
