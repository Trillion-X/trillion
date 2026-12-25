//! Walk only directories selected by the program's explicit DATA read-only roots. Never follow symlinks encountered
//! below a selected root; external aliases must be named explicitly in DATA. Each entry counts against the limit.

use std::{collections::BTreeSet, fs, path::{Path, PathBuf}};

use super::{Failed, MAX_FILES};

pub(super) fn walk(root: &Path) -> Result<(Vec<PathBuf>, usize), Failed> {
    let mut directories = vec![root.to_path_buf()];
    let mut visited = BTreeSet::new();
    let mut files = Vec::new();
    let mut count = 0usize;

    while let Some(path) = directories.pop() {
        let directory = fs::canonicalize(path).map_err(|_| ())?;
        if !directory.is_dir() { return Err(()) }
        if !visited.insert(directory.clone()) { continue }
        if visited.len() > MAX_FILES { return Err(()) }

        for entry in fs::read_dir(directory).map_err(|_| ())? {
            count = count.checked_add(1).ok_or(())?;
            if count > MAX_FILES { return Err(()) }
            let entry = entry.map_err(|_| ())?;
            let kind = entry.file_type().map_err(|_| ())?;
            let path = entry.path();
            if kind.is_dir() {
                directories.push(path);
            } else if kind.is_file() {
                files.push(path);
            }
        }
    }

    Ok((files, count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn declared_runtime_root_does_not_follow_its_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let linked = tempfile::tempdir().unwrap();
        let unrelated = tempfile::tempdir().unwrap();
        fs::write(linked.path().join("module.py"), "runtime").unwrap();
        fs::write(unrelated.path().join("private.txt"), "private").unwrap();
        symlink(linked.path(), root.path().join("site-packages")).unwrap();
        symlink(root.path(), linked.path().join("back-to-runtime-root")).unwrap();
        let executable = root.path().join("python");
        fs::write(&executable, "interpreter placeholder").unwrap();

        let (files, count) = walk(root.path()).unwrap();
        assert_eq!(files, vec![fs::canonicalize(executable).unwrap()]);
        assert!(count < MAX_FILES);
    }

    #[test]
    fn symlinks_inside_declared_runtime_trees_are_not_followed() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("resource.dat");
        fs::write(&target, "resource").unwrap();
        symlink(&target, root.path().join("resource.dat")).unwrap();

        let (files, _) = walk(root.path()).unwrap();
        assert!(files.is_empty());
    }
}
