// crates/computer-sandbox-sbpl/src/spawn.rs: start a tool process inside an SBPL profile (`sandbox-exec -p`) with
// posix_spawn(2), leading a new process group (build-targets.json `tool_sandbox: "sbpl"`).

use super::SANDBOX;
use computer_binding::{Launch, Refused, Started};
use std::{
    fs,
    io,
    os::fd::{AsRawFd, FromRawFd},
};

extern "C" {
    // macOS 10.15 and later (spawn.h); the libc crate does not bind it.
    fn posix_spawn_file_actions_addchdir_np(
        actions: *mut libc::posix_spawn_file_actions_t,
        path: *const libc::c_char,
    ) -> libc::c_int;
}


/// The lowest descriptor a child's end is moved to before the start: above every descriptor a child is given, so
/// placing one end never overwrites another end not yet placed (the engine's process owner stages the ends it gives
/// above the same mark).
const STAGED_FROM: i32 = 64;

/// `file` moved above the descriptors a child is given, close-on-exec in this process.
fn staged(file: fs::File) -> io::Result<fs::File> {
    // SAFETY: F_DUPFD_CLOEXEC returns a new descriptor this process owns, or -1.
    let high = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, STAGED_FROM) };
    if high < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: F_DUPFD_CLOEXEC just returned this descriptor, owned by nothing else.
    Ok(unsafe { fs::File::from_raw_fd(high) })
}

/// A pipe (read end, write end), both close-on-exec in this process. This platform has no atomic pipe2(2), so a
/// process another thread starts between pipe(2) and the flag could inherit the ends; no tool process can, since
/// each starts with only the descriptors it is given (`start`).
fn private_pipe() -> io::Result<(fs::File, fs::File)> {
    let mut ends = [0; 2];
    // SAFETY: `ends` holds the two descriptors pipe(2) writes.
    if unsafe { libc::pipe(ends.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: pipe(2) just returned these two descriptors, owned by nothing else.
    let (read, write) = unsafe { (fs::File::from_raw_fd(ends[0]), fs::File::from_raw_fd(ends[1])) };
    for end in [&read, &write] {
        // SAFETY: a valid descriptor this process owns.
        if unsafe { libc::fcntl(end.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok((read, write))
}

/// Start a launch (`Launch`: its program inside its sandbox profile, in its folder, with exactly its environment) as
/// the leader of a new process group. The process starts with descriptors 0-2 (its input: a pipe when the launch has
/// input, else /dev/null; its output pipes) and each descriptor it is given at its own number (`given`: a secret's
/// pipe, for example; target, this process's end), and nothing else: POSIX_SPAWN_CLOEXEC_DEFAULT closes
/// every other descriptor of this process in the new one, whoever opened it and whether or not it was marked
/// close-on-exec yet, so no other run's secret or pipe reaches it. A computer without the sandbox runs nothing.
pub(super) fn start(launch: &Launch<'_>) -> Result<Started, Refused> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt, ptr};
    if !std::path::Path::new(SANDBOX).is_file() {
        return Err(Refused::Unavailable);
    }
    let Launch { boundary: profile, executable, args, environment, cwd, input, given, run } = launch;
    // Last, so they win over every rule of the profile. A run whose rules cannot be written still starts inside its walls;
    // nobody is then found by them, and its end says that only its group was ended.
    let profile = format!("{profile}{}", run.as_ref().and_then(crate::members::rules).unwrap_or_default());
    let text = |bytes: &[u8]| CString::new(bytes).map_err(|_| Refused::Invalid);
    let mut arguments = vec![text(SANDBOX.as_bytes())?, text(b"-p")?, text(profile.as_bytes())?, text(executable.as_os_str().as_bytes())?];
    for argument in args.iter() {
        arguments.push(text(argument.as_bytes())?);
    }
    let environment = environment.iter().map(|(name, value)| text(format!("{name}={value}").as_bytes()))
        .collect::<Result<Vec<_>, _>>()?;
    let pointers = |list: &[CString]| -> Vec<*mut libc::c_char> {
        list.iter().map(|item| item.as_ptr().cast_mut()).chain(std::iter::once(ptr::null_mut())).collect()
    };
    let (argv, envp) = (pointers(&arguments), pointers(&environment));
    let (program, directory, null) = (text(SANDBOX.as_bytes())?, text(cwd.as_os_str().as_bytes())?, text(b"/dev/null")?);
    let failed = |_| Refused::DidNotStart;
    let input = match input {
        true => {
            let (read, write) = private_pipe().map_err(failed)?;
            Some((staged(read).map_err(failed)?, write))
        }
        false => None,
    };
    let (output_read, output_write) = private_pipe().map_err(failed)?;
    let (errors_read, errors_write) = private_pipe().map_err(failed)?;
    let (output_write, errors_write) = (staged(output_write).map_err(failed)?, staged(errors_write).map_err(failed)?);

    /// The spawn settings, destroyed on every way out.
    struct Settings {
        actions: libc::posix_spawn_file_actions_t,
        attributes: libc::posix_spawnattr_t,
    }
    impl Drop for Settings {
        fn drop(&mut self) {
            // SAFETY: both were initialised before this value was made.
            unsafe {
                libc::posix_spawn_file_actions_destroy(&mut self.actions);
                libc::posix_spawnattr_destroy(&mut self.attributes);
            }
        }
    }
    let check = |code: libc::c_int| if code == 0 { Ok(()) } else { Err(Refused::DidNotStart) };
    // SAFETY: each call gets initialised settings, NUL-terminated strings and descriptors that outlive it;
    // posix_spawn(2) copies everything it keeps before it returns.
    unsafe {
        let mut actions: libc::posix_spawn_file_actions_t = std::mem::zeroed();
        check(libc::posix_spawn_file_actions_init(&mut actions))?;
        let mut attributes: libc::posix_spawnattr_t = std::mem::zeroed();
        if libc::posix_spawnattr_init(&mut attributes) != 0 {
            libc::posix_spawn_file_actions_destroy(&mut actions);
            return Err(Refused::DidNotStart);
        }
        let mut settings = Settings { actions, attributes };
        match &input {
            Some((read, _)) => check(libc::posix_spawn_file_actions_adddup2(&mut settings.actions, read.as_raw_fd(), 0))?,
            None => check(libc::posix_spawn_file_actions_addopen(&mut settings.actions, 0, null.as_ptr(), libc::O_RDONLY, 0))?,
        }
        check(libc::posix_spawn_file_actions_adddup2(&mut settings.actions, output_write.as_raw_fd(), 1))?;
        check(libc::posix_spawn_file_actions_adddup2(&mut settings.actions, errors_write.as_raw_fd(), 2))?;
        for (target, end) in given.iter() {
            check(libc::posix_spawn_file_actions_adddup2(&mut settings.actions, end.as_raw_fd(), *target))?;
        }
        check(posix_spawn_file_actions_addchdir_np(&mut settings.actions, directory.as_ptr()))?;
        // A new group led by the process; SIGPIPE back to its default (this process ignores it) and no signal
        // blocked, as every program expects at its start.
        let mut defaults: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut defaults);
        libc::sigaddset(&mut defaults, libc::SIGPIPE);
        let mut unblocked: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut unblocked);
        check(libc::posix_spawnattr_setsigdefault(&mut settings.attributes, &defaults))?;
        check(libc::posix_spawnattr_setsigmask(&mut settings.attributes, &unblocked))?;
        check(libc::posix_spawnattr_setpgroup(&mut settings.attributes, 0))?;
        let flags = libc::POSIX_SPAWN_SETPGROUP | libc::POSIX_SPAWN_SETSIGDEF | libc::POSIX_SPAWN_SETSIGMASK
            | libc::POSIX_SPAWN_CLOEXEC_DEFAULT;
        check(libc::posix_spawnattr_setflags(&mut settings.attributes, flags as libc::c_short))?;
        let mut pid: libc::pid_t = 0;
        check(libc::posix_spawn(&mut pid, program.as_ptr(), &settings.actions, &settings.attributes, argv.as_ptr(), envp.as_ptr()))?;
        Ok(Started {
            pid: u32::try_from(pid).map_err(|_| Refused::DidNotStart)?,
            stdin: input.map(|(_, write)| write),
            stdout: output_read,
            stderr: errors_read,
        })
    }
}
