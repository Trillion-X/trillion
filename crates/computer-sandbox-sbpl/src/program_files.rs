//! Read-only program runtime closure for contained runs, as the Mac finds it: the macOS binding's answer to
//! crates/computer-binding `ComputerBinding::runtime` (reading Mach-O load commands, `@loader_path`/`@executable_path`/`@rpath` and Apple's shared-cache
//! folders is this computer's own way of finding a program's files). Engine DATA may declare directories relative to
//! the *real* executable (for an interpreter's standard library). Mach-O load commands contribute only exact library
//! files, recursively, never their parent folders, executable rights, network rights, or inherited search paths.
//! Only DATA's exact companion-program list adds execute rights, with each companion's own executable-path context.
//! The program's folders are selected by bounded DATA patterns; only an explicitly named alias is canonicalized, and
//! directory symlinks encountered below selected roots are never followed. Nothing is executed to discover
//! dependencies; malformed binaries and unresolved non-system dependencies refuse the run before start.

use computer_binding::{Runtime, RuntimeFolder};
use std::{collections::BTreeSet, fs, io::{Read, Seek, SeekFrom}, os::unix::fs::PermissionsExt, path::{Path, PathBuf}};

mod directories;

type Failed = ();
const MAX_FILES: usize = 20_000;
const MAX_HEADER: usize = 1024 * 1024;

/// The read-only runtime closure of `executable` as content this binding renders (`Runtime`): the exact files it may
/// read, the whole folders, and the companion programs it may also start, each by its real path. The computer bounds the
/// closure's size: the profile is part of the command it starts a program with (ARG_MAX).
pub(crate) fn closure(executable: &Path, directories: &[RuntimeFolder<'_>], companions: &[PathBuf]) -> Result<Runtime, Failed> {
    let selected = executable.to_path_buf();
    let executable = fs::canonicalize(executable).map_err(|_| ())?;
    let mut pending = vec![executable.clone()];
    let mut executables = vec![executable.clone()];
    let mut runtime = Runtime::default();
    let mut count: usize = 0;
    for relative in companions {
        let companion = fs::canonicalize(executable.parent().ok_or(())?.join(relative)).map_err(|_| ())?;
        let metadata = fs::metadata(&companion).map_err(|_| ())?;
        if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 { return Err(()) }
        runtime.read_files.push(plain(&companion)?);
        runtime.programs.push(plain(&companion)?);
        executables.push(companion.clone());
        pending.push(companion);
    }
    for entry in directories {
        for directory in entry.found(&selected, &executable).ok_or(())? {
            runtime.read_folders.push(plain(&directory)?);
            let (files, visited) = directories::walk(&directory)?;
            pending.extend(files);
            count = count.checked_add(visited).ok_or(())?;
            if count > MAX_FILES { return Err(()) }
        }
    }
    // The names of the images the walked program folders hold: those folders are read-granted whole.
    let held: BTreeSet<&str> = pending.iter().filter_map(|file| file.file_name()?.to_str()).collect();
    let mut seen = BTreeSet::new();
    let mut queue = Vec::new();
    for executable in &executables {
        let (_, paths) = loads(executable)?;
        let inherited: Vec<PathBuf> = paths.iter().filter_map(|r| expand(r, executable, executable)).collect();
        for file in &pending {
            if !executables.contains(file) || file == executable {
                queue.push((file.clone(), executable.clone(), inherited.clone()));
            }
        }
    }
    while let Some((file, executable, inherited)) = queue.pop() {
        if !seen.insert((file.clone(), executable.clone())) { continue }
        if seen.len() > MAX_FILES { return Err(()) }
        let (libraries, rpaths) = loads(&file)?;
        let search: Vec<PathBuf> = rpaths.iter().filter_map(|r| expand(r, &file, &executable)).chain(inherited).collect();
        for library in libraries {
            // Apple's shared-cache libraries need not have files on disk. The base rules already allow them.
            if system(Path::new(&library)) { continue }
            let candidates = if let Some(tail) = library.strip_prefix("@rpath/") {
                search.iter().map(|p| p.join(tail)).collect()
            } else { vec![expand(&library, &file, &executable).ok_or(())?] };
            let real = match candidates.into_iter().find_map(|path| fs::canonicalize(path).ok()) {
                Some(real) => real,
                // The loader finds an image by its install name once another image has loaded it (a JVM's libraries
                // name @rpath/libjvm.dylib, which sits in its server folder): a name a walked program folder holds
                // needs no grant of its own, and any other unresolved name refuses the run.
                None if library.strip_prefix("@rpath/").is_some_and(|tail| held.contains(tail)) => continue,
                None => return Err(()),
            };
            if !system(&real) {
                // A load-command string alone must never turn an arbitrary data file into an allowed read.
                let mut magic = [0; 4];
                fs::File::open(&real).map_err(|_| ())?.read_exact(&mut magic).map_err(|_| ())?;
                if !matches!(u32::from_be_bytes(magic), 0xcefaedfe | 0xcffaedfe | 0xfeedface | 0xfeedfacf | 0xcafebabe | 0xcafebabf) {
                    return Err(())
                }
                loads(&real)?;
                runtime.read_files.push(plain(&real)?);
                queue.push((real, executable.clone(), search.clone()));
            }
        }
    }
    for list in [&mut runtime.read_files, &mut runtime.read_folders, &mut runtime.programs] {
        list.sort();
        list.dedup();
    }
    Ok(runtime)
}

fn system(path: &Path) -> bool { path.starts_with(Path::new("/usr/lib")) || path.starts_with(Path::new("/System")) }

/// A path a containment may carry: text with no quote, backslash or control character, so no boundary language needs
/// to escape it (a path holding one refuses the run).
fn plain(path: &Path) -> Result<PathBuf, Failed> {
    let text = path.to_str().filter(|s| !s.chars().any(|c| c == '"' || c == '\\' || c.is_control())).ok_or(())?;
    Ok(PathBuf::from(text))
}

fn expand(text: &str, loader: &Path, executable: &Path) -> Option<PathBuf> {
    if let Some(tail) = text.strip_prefix("@loader_path/") { Some(loader.parent()?.join(tail)) }
    else if let Some(tail) = text.strip_prefix("@executable_path/") { Some(executable.parent()?.join(tail)) }
    else if Path::new(text).is_absolute() { Some(text.into()) }
    else { None }
}

/// Mach-O 32/64-bit headers and universal wrappers. Read just load commands, never a whole executable or stdlib.
/// Universal files are scanned in all slices, so the profile does not depend on trillion's own CPU architecture.
fn loads(path: &Path) -> Result<(Vec<String>, Vec<String>), Failed> {
    let mut file = fs::File::open(path).map_err(|_| ())?;
    let mut result = (Vec::new(), Vec::new());
    header(&mut file, 0, &mut result, false)?;
    Ok(result)
}

fn header(file: &mut fs::File, offset: u64, result: &mut (Vec<String>, Vec<String>), nested: bool) -> Result<(), Failed> {
    file.seek(SeekFrom::Start(offset)).map_err(|_| ())?;
    let mut head = [0; 32];
    let bytes = file.read(&mut head).map_err(|_| ())?;
    if bytes < 4 { return Ok(()) }
    let magic = u32::from_be_bytes(head[..4].try_into().unwrap());
    if matches!(magic, 0xcafebabe | 0xcafebabf) {
        if nested || bytes < 8 { return Err(()) }
        let count = u32::from_be_bytes(head[4..8].try_into().unwrap()) as usize;
        if count > 16 { return Err(()) }
        let width = if magic == 0xcafebabf { 32 } else { 20 };
        let mut entries = vec![0; count * width];
        file.seek(SeekFrom::Start(offset + 8)).map_err(|_| ())?;
        file.read_exact(&mut entries).map_err(|_| ())?;
        for entry in entries.chunks_exact(width) {
            let start = if width == 32 { u64::from_be_bytes(entry[8..16].try_into().unwrap()) }
                else { u32::from_be_bytes(entry[8..12].try_into().unwrap()) as u64 };
            header(file, start, result, true)?;
        }
        return Ok(())
    }
    let (little, width) = match magic {
        0xcefaedfe => (true, 28), 0xcffaedfe => (true, 32),
        0xfeedface => (false, 28), 0xfeedfacf => (false, 32),
        _ => return Ok(()),
    };
    if bytes < width { return Err(()) }
    let number = |b: &[u8]| { let b = b.try_into().unwrap(); if little { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) } };
    let count = number(&head[16..20]) as usize;
    let size = number(&head[20..24]) as usize;
    if size > MAX_HEADER || count > size / 8 { return Err(()) }
    let mut commands = vec![0; size];
    file.seek(SeekFrom::Start(offset + width as u64)).map_err(|_| ())?;
    file.read_exact(&mut commands).map_err(|_| ())?;
    let mut at = 0;
    for _ in 0..count {
        let command = commands.get(at..at + 8).ok_or(())?;
        let kind = number(&command[..4]) & 0x7fffffff;
        let length = number(&command[4..]) as usize;
        if length < 8 { return Err(()) }
        let command = commands.get(at..at.checked_add(length).ok_or(())?).ok_or(())?;
        // LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB, LC_RPATH.
        if matches!(kind, 0xc | 0x18 | 0x1f | 0x20 | 0x23 | 0x1c) {
            let start = number(command.get(8..12).ok_or(())?) as usize;
            if start < 12 { return Err(()) }
            let text = command.get(start..).ok_or(())?;
            let end = text.iter().position(|b| *b == 0).ok_or(())?;
            let text = std::str::from_utf8(&text[..end]).map_err(|_| ())?.to_owned();
            if kind == 0x1c { result.1.push(text) } else { result.0.push(text) }
        }
        at += length;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image(library: &str) -> Vec<u8> {
        let size = (24 + library.len() + 1 + 7) & !7;
        let mut bytes = vec![0; 32 + size];
        bytes[..4].copy_from_slice(&0xfeedfacfu32.to_le_bytes());
        bytes[16..20].copy_from_slice(&1u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&(size as u32).to_le_bytes());
        bytes[32..36].copy_from_slice(&0xcu32.to_le_bytes());
        bytes[36..40].copy_from_slice(&(size as u32).to_le_bytes());
        bytes[40..44].copy_from_slice(&24u32.to_le_bytes());
        bytes[56..56 + library.len()].copy_from_slice(library.as_bytes());
        bytes
    }

    #[test]
    fn runtime_dependencies_grant_exact_files_and_refuse_data_disguised_as_a_library() {
        let root = tempfile::tempdir().unwrap();
        let program = root.path().join("program");
        let library = root.path().join("library");
        fs::write(&program, image("@loader_path/library")).unwrap();
        fs::write(&library, image("/usr/lib/libSystem.B.dylib")).unwrap();
        let granted = closure(&program, &[], &[]).unwrap();
        assert_eq!(granted.read_files, vec![fs::canonicalize(&library).unwrap()]);
        assert!(granted.programs.is_empty() && granted.read_folders.is_empty());
        fs::write(&library, "private data").unwrap();
        assert!(closure(&program, &[], &[]).is_err());
        let mut malformed = image("@loader_path/library");
        malformed[36..40].copy_from_slice(&u32::MAX.to_le_bytes());
        fs::write(&program, malformed).unwrap();
        assert!(closure(&program, &[], &[]).is_err());
    }

    #[test]
    fn a_library_named_by_rpath_that_a_walked_runtime_folder_holds_needs_no_grant_and_any_other_refuses() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("home/bin")).unwrap();
        fs::create_dir_all(root.path().join("home/lib/server")).unwrap();
        let program = root.path().join("home/bin/program");
        fs::write(root.path().join("home/lib/libmain"), image("/usr/lib/libSystem.B.dylib")).unwrap();
        fs::write(root.path().join("home/lib/libplugin"), image("@rpath/libengine")).unwrap();
        fs::write(root.path().join("home/lib/server/libengine"), image("/usr/lib/libSystem.B.dylib")).unwrap();
        let rpath = |text: &str, library: &str| {
            let mut bytes = image(library);
            let size = (24 + text.len() + 1 + 7) & !7;
            let (count, total) = (u32::from_le_bytes(bytes[16..20].try_into().unwrap()) + 1, u32::from_le_bytes(bytes[20..24].try_into().unwrap()) as usize + size);
            bytes[16..20].copy_from_slice(&count.to_le_bytes());
            bytes[20..24].copy_from_slice(&(total as u32).to_le_bytes());
            let mut command = vec![0; size];
            command[..4].copy_from_slice(&0x8000001cu32.to_le_bytes());
            command[4..8].copy_from_slice(&(size as u32).to_le_bytes());
            command[8..12].copy_from_slice(&12u32.to_le_bytes());
            command[12..12 + text.len()].copy_from_slice(text.as_bytes());
            bytes.extend(command);
            bytes
        };
        fs::write(&program, rpath("@loader_path/../lib", "@rpath/libmain")).unwrap();
        let directory = || RuntimeFolder::BesideReal(Path::new(".."));
        let granted = closure(&program, &[directory()], &[]).unwrap();
        assert!(!granted.read_folders.is_empty());
        assert!(!granted.read_files.iter().any(|file| file.ends_with("libengine")), "an image the folder holds is granted by the folder");
        fs::write(root.path().join("home/lib/libplugin"), image("@rpath/libabsent")).unwrap();
        assert!(closure(&program, &[directory()], &[]).is_err(), "a name no walked folder holds refuses the run");
    }

    #[test]
    fn a_companion_has_its_own_executable_path_and_only_its_exact_execute_grant() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("companion")).unwrap();
        let program = root.path().join("program");
        let companion = root.path().join("companion/launcher");
        fs::write(&program, image("/usr/lib/libSystem.B.dylib")).unwrap();
        fs::write(&companion, image("@executable_path/library")).unwrap();
        fs::set_permissions(&companion, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(root.path().join("companion/library"), image("/usr/lib/libSystem.B.dylib")).unwrap();
        let granted = closure(&program, &[], &["companion/launcher".into()]).unwrap();
        assert_eq!(granted.programs, vec![fs::canonicalize(companion).unwrap()], "exactly the companion may also start");
        assert!(granted.read_folders.is_empty());
        assert!(plain(Path::new("/tmp/a\"b")).is_err());
    }

    #[test]
    fn a_runtime_root_can_follow_the_selected_installation_without_naming_its_prefix_or_version() {
        use std::os::unix::fs::symlink;
        let installed = tempfile::tempdir().unwrap();
        let real = tempfile::tempdir().unwrap();
        fs::create_dir(installed.path().join("bin")).unwrap();
        let executable = real.path().join("runner-v9");
        fs::write(&executable, image("/usr/lib/libSystem.B.dylib")).unwrap();
        let selected = installed.path().join("bin/runner");
        symlink(&executable, &selected).unwrap();
        let modules = installed.path().join("lib/runner-v9/modules");
        fs::create_dir_all(&modules).unwrap();
        fs::write(modules.join("module.txt"), "runtime asset").unwrap();
        let directory = RuntimeFolder::BesideChosen(Path::new("../lib/{executable_name}/modules"));
        let granted = closure(&selected, &[directory], &[]).unwrap();
        assert_eq!(granted.read_folders, vec![fs::canonicalize(modules).unwrap()]);
        assert!(granted.read_files.is_empty() && granted.programs.is_empty());
    }
}
