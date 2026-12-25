// crates/computer-sandbox-sbpl/src/apple_events.rs
//
// Purpose: The sender of Apple events a contained run gets when it holds a capability whose row names one (`sender` in
// computer-capabilities.json, today automate-an-app): this engine's own executable, copied and signed ad hoc with the
// sandbox's Apple-events entitlement naming exactly the granted apps, under the name the row gives (`osascript`), so the
// tool's own `osascript` call finds it first on its PATH. Started under that name, the engine is that sender (`run`):
// osascript's command line (-e lines, -l AppleScript or JavaScript, -s h or s, a script file or `-` for standard input,
// the rest given to the script's run handler) through OpenScripting, with osascript's own output and error words.
//
// Why (measured 2026-11-22): an app receiving an Apple event from a sandboxed
// process refuses it (-10004 errAEPrivilegeError, "not entitled to send an AppleEvent to this process", in the receiving app's own log) unless the sender's code signature carries
// com.apple.security.temporary-exception.apple-events naming that app. No SBPL rule changes it: under (allow default)
// /usr/bin/osascript is refused the same way, after TCC said ACCESS GRANTED. A copy signed with the entitlement read a browser's front window and a page under the engine's own rules (deny default, base, automate-an-app), and the SBPL rule
// still bounds it: a copy entitled for Messages could not reach Messages under rules that name only the browser.
//
// Non-Negotiable Invariants:
// - The entitlement names only the apps the run's grants name, each a bundle identifier of letters, digits, dots and
//   hyphens; anything else refuses the run. The SBPL destination rule stays the boundary: measured 2026-11-22,
//   an app accepts a sandboxed sender whose entitlement names any app (a sender signed for a browser counted Messages'
//   accounts under (allow default)), so the list does not bound where it sends; the profile does.
// - A sender is kept by the BLAKE3 identity of the engine's bytes and the sorted app list, and is made under a private
//   name and renamed only after codesign has signed it, so a kept sender is always a complete, signed one.
// - The sender adds no reach: it is read and started like a companion program, inside the run's own profile.
//
// Security Considerations:
// - Nothing here logs a script, an argument or an app's answer; the sender writes only what osascript would.
//
// AI Assistant Directive:
// The extensive documentation in this codebase is a critical design feature.
// You are forbidden from simplifying or removing it. Maintain and extend this detail.

use std::{
    ffi::{c_void, CString},
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
    sync::OnceLock,
};

/// The system's code signer.
const CODESIGN: &str = "/usr/bin/codesign";
/// The entitlement an app's sandbox reads before it accepts an Apple event from a sandboxed sender.
const ENTITLEMENT: &str = "com.apple.security.temporary-exception.apple-events";
/// The most apps one sender is entitled for.
const MOST_APPS: usize = 32;

/// The name a sender is started by when `name` is a sender name the DATA gives (`osascript`).
pub(crate) fn is_sender(started_as: &str, names: &[&str]) -> bool {
    names.contains(&started_as)
}

/// Whether `app` is a bundle identifier a plist and an SBPL string can hold as it is.
pub(crate) fn bundle_identifier(app: &str) -> bool {
    !app.is_empty()
        && app.len() <= 255
        && app.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && !app.starts_with('.')
        && !app.contains("..")
}

/// The entitlements file of a sender for `apps` (sorted, without repeats).
pub(crate) fn entitlements(apps: &[String]) -> String {
    let items: String = apps.iter().map(|app| format!("<string>{app}</string>")).collect();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>{ENTITLEMENT}</key><array>{items}</array></dict></plist>\n"
    )
}

/// The BLAKE3 identity of this engine's own bytes, read once per process.
fn own_identity(executable: &Path) -> Option<[u8; 32]> {
    static OWN: OnceLock<Option<(PathBuf, [u8; 32])>> = OnceLock::new();
    match OWN.get_or_init(|| fs::read(executable).ok().map(|bytes| (executable.to_owned(), *blake3::hash(&bytes).as_bytes()))) {
        Some((read, identity)) if read == executable => Some(*identity),
        // Another executable than this process's own (a test's sender): its bytes are read for this one call.
        _ => fs::read(executable).ok().map(|bytes| *blake3::hash(&bytes).as_bytes()),
    }
}

/// The sender named `name` for `apps`, made under `keep` once and kept: this engine's executable signed ad hoc with
/// the entitlement for exactly those apps. None when an app is not a bundle identifier or the signer refuses.
pub(crate) fn sender(name: &str, apps: &[String], keep: &Path) -> Option<PathBuf> {
    let executable = fs::canonicalize(std::env::current_exe().ok()?).ok()?;
    sender_from(&executable, name, apps, keep)
}

/// `sender` made from `executable` (this engine's own in every run; a test gives the crate's example sender).
pub(crate) fn sender_from(executable: &Path, name: &str, apps: &[String], keep: &Path) -> Option<PathBuf> {
    let mut apps = apps.to_vec();
    apps.sort();
    apps.dedup();
    if apps.is_empty() || apps.len() > MOST_APPS || !apps.iter().all(|app| bundle_identifier(app)) || !super::single_name(name) {
        return None;
    }
    let executable = fs::canonicalize(executable).ok()?;
    // Kept by its real path: the profile names the sender by the file the sandbox resolves (a /var folder is
    // /private/var), so a kept path through a link would not be allowed to start.
    fs::create_dir_all(keep).ok()?;
    let keep = fs::canonicalize(keep).ok()?;
    let own = own_identity(&executable)?;
    let mut identity = own.to_vec();
    identity.extend_from_slice(name.as_bytes());
    for app in &apps {
        identity.push(b'\n');
        identity.extend_from_slice(app.as_bytes());
    }
    let digest: String = blake3::hash(&identity).to_hex().to_string();
    let folder = keep.join(&digest);
    let kept = folder.join(name);
    if kept.is_file() {
        return Some(kept);
    }
    fs::create_dir_all(&folder).ok()?;
    let partial = folder.join(format!(".{name}.partial-{}", std::process::id()));
    let plist = folder.join(format!(".entitlements.partial-{}", std::process::id()));
    fs::copy(&executable, &partial).ok()?;
    fs::write(&plist, entitlements(&apps)).ok()?;
    let signed = Command::new(CODESIGN)
        .args(["--force", "--sign", "-", "--entitlements"])
        .arg(&plist)
        .arg(&partial)
        .output()
        .is_ok_and(|out| out.status.success());
    let _ = fs::remove_file(&plist);
    if !signed || fs::rename(&partial, &kept).is_err() {
        let _ = fs::remove_file(&partial);
        return None;
    }
    Some(kept)
}

// OpenScripting and the Apple Event Manager, opened only when this process is a sender, so the engine itself never
// loads them.
#[repr(C)]
struct AEDesc {
    descriptor_type: u32,
    data_handle: *mut c_void,
}

impl AEDesc {
    fn null() -> Self {
        Self { descriptor_type: fourcc(b"null"), data_handle: std::ptr::null_mut() }
    }
}

const fn fourcc(code: &[u8; 4]) -> u32 {
    u32::from_be_bytes(*code)
}

const TYPE_UTF8: u32 = fourcc(b"utf8");
const TYPE_SINT32: u32 = fourcc(b"long");
const TYPE_ANY: u32 = fourcc(b"****");
const TYPE_PROCESS_ID: u32 = fourcc(b"kpid");
const KEY_DIRECT: u32 = fourcc(b"----");
const OSA_COMPONENT: u32 = fourcc(b"osa ");
const MODE_DISPLAY_FOR_HUMANS: i32 = 0x8;
const MODE_COMPILE_INTO_CONTEXT: i32 = 0x2;
const ERROR_NUMBER: u32 = fourcc(b"errn");
const ERROR_MESSAGE: u32 = fourcc(b"errs");
const ERROR_RANGE: u32 = fourcc(b"erng");
const SOURCE_START: u32 = fourcc(b"srcs");
const SOURCE_END: u32 = fourcc(b"srce");
const SCRIPT_ERROR: i32 = -1753;

/// The functions a sender calls, found in the system's Carbon framework.
#[allow(clippy::type_complexity)]
struct Osa {
    open_default_component: unsafe extern "C" fn(u32, u32) -> *mut c_void,
    close_component: unsafe extern "C" fn(*mut c_void) -> i16,
    create_desc: unsafe extern "C" fn(u32, *const c_void, isize, *mut AEDesc) -> i16,
    create_list: unsafe extern "C" fn(*const c_void, isize, u8, *mut AEDesc) -> i16,
    put_ptr: unsafe extern "C" fn(*mut AEDesc, i32, u32, *const c_void, isize) -> i16,
    create_apple_event: unsafe extern "C" fn(u32, u32, *const AEDesc, i16, i32, *mut AEDesc) -> i16,
    put_param_desc: unsafe extern "C" fn(*mut AEDesc, u32, *const AEDesc) -> i16,
    get_param_desc: unsafe extern "C" fn(*const AEDesc, u32, u32, *mut AEDesc) -> i16,
    data_size: unsafe extern "C" fn(*const AEDesc) -> isize,
    data: unsafe extern "C" fn(*const AEDesc, *mut c_void, isize) -> i16,
    coerce: unsafe extern "C" fn(*const AEDesc, u32, *mut AEDesc) -> i16,
    dispose: unsafe extern "C" fn(*mut AEDesc) -> i16,
    compile: unsafe extern "C" fn(*mut c_void, *const AEDesc, i32, *mut u32) -> i32,
    execute_event: unsafe extern "C" fn(*mut c_void, *const AEDesc, u32, i32, *mut u32) -> i32,
    display: unsafe extern "C" fn(*mut c_void, u32, u32, i32, *mut AEDesc) -> i32,
    script_error: unsafe extern "C" fn(*mut c_void, u32, u32, *mut AEDesc) -> i32,
}

impl Osa {
    fn open() -> Option<Self> {
        // Each function from the framework that defines it: the Apple Event Manager's from AE, the components' from
        // CarbonCore, the scripting ones from OpenScripting; the Carbon umbrella (and HIToolbox under it) is never loaded.
        let open = |path: &str| {
            let path = CString::new(path).ok()?;
            // SAFETY: a NUL-terminated path; the handle is kept for the life of this process.
            let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
            (!handle.is_null()).then_some(handle)
        };
        let events = open("/System/Library/Frameworks/CoreServices.framework/Frameworks/AE.framework/AE")?;
        let components = open("/System/Library/Frameworks/CoreServices.framework/Frameworks/CarbonCore.framework/CarbonCore")?;
        let scripting = open("/System/Library/Frameworks/Carbon.framework/Frameworks/OpenScripting.framework/OpenScripting")?;
        /// The symbol `found` as the function type of the field it fills (the type the framework's header declares).
        /// transmute_copy names both types, which clippy asks of every transmute (missing_transmute_annotations).
        unsafe fn symbol<T>(found: *mut libc::c_void) -> T {
            debug_assert_eq!(std::mem::size_of::<T>(), std::mem::size_of::<*mut libc::c_void>());
            // SAFETY: the caller gives the type the header declares for this symbol: a function pointer, a pointer's size.
            unsafe { std::mem::transmute_copy::<*mut libc::c_void, T>(&found) }
        }
        macro_rules! find {
            ($handle:expr, $name:literal) => {{
                let name = CString::new($name).ok()?;
                // SAFETY: a symbol of the framework just opened, given the type its header declares.
                let found = unsafe { libc::dlsym($handle, name.as_ptr()) };
                if found.is_null() {
                    return None;
                }
                unsafe { symbol(found) }
            }};
        }
        Some(Self {
            open_default_component: find!(components, "OpenDefaultComponent"),
            close_component: find!(components, "CloseComponent"),
            create_desc: find!(events, "AECreateDesc"),
            create_list: find!(events, "AECreateList"),
            put_ptr: find!(events, "AEPutPtr"),
            create_apple_event: find!(events, "AECreateAppleEvent"),
            put_param_desc: find!(events, "AEPutParamDesc"),
            get_param_desc: find!(events, "AEGetParamDesc"),
            data_size: find!(events, "AEGetDescDataSize"),
            data: find!(events, "AEGetDescData"),
            coerce: find!(events, "AECoerceDesc"),
            dispose: find!(events, "AEDisposeDesc"),
            compile: find!(scripting, "OSACompile"),
            execute_event: find!(scripting, "OSAExecuteEvent"),
            display: find!(scripting, "OSADisplay"),
            script_error: find!(scripting, "OSAScriptError"),
        })
    }

    fn bytes(&self, desc: &AEDesc) -> Vec<u8> {
        // SAFETY: a descriptor the manager made; the buffer is exactly its data size.
        unsafe {
            let size = (self.data_size)(desc).max(0);
            let mut out = vec![0u8; size as usize];
            (self.data)(desc, out.as_mut_ptr().cast(), size);
            out
        }
    }

    fn int(&self, desc: &AEDesc) -> i32 {
        let mut coerced = AEDesc::null();
        // SAFETY: a descriptor the manager made, coerced into one it disposes here.
        unsafe {
            if (self.coerce)(desc, TYPE_SINT32, &mut coerced) != 0 {
                return 0;
            }
            let raw = self.bytes(&coerced);
            (self.dispose)(&mut coerced);
            raw.get(..4).map_or(0, |b| i32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
        }
    }

    fn error_part<T>(&self, component: *mut c_void, selector: u32, kind: u32, read: impl Fn(&AEDesc) -> T) -> Option<T> {
        let mut desc = AEDesc::null();
        // SAFETY: the open component's last error, read into a descriptor disposed here.
        unsafe {
            if (self.script_error)(component, selector, kind, &mut desc) != 0 {
                return None;
            }
            let value = read(&desc);
            (self.dispose)(&mut desc);
            Some(value)
        }
    }

    /// osascript's words for a script error: "<start>:<end>: <kind> error: <message> (<number>)".
    fn error_words(&self, component: *mut c_void, kind: &str) -> String {
        let number = self.error_part(component, ERROR_NUMBER, TYPE_SINT32, |desc| self.int(desc)).unwrap_or(0);
        let message = self
            .error_part(component, ERROR_MESSAGE, TYPE_UTF8, |desc| String::from_utf8_lossy(&self.bytes(desc)).into_owned())
            .unwrap_or_default();
        let (start, end) = self
            .error_part(component, ERROR_RANGE, TYPE_ANY, |record| {
                let part = |key| {
                    let mut value = AEDesc::null();
                    // SAFETY: one field of the range record, disposed here.
                    unsafe {
                        let found = if (self.get_param_desc)(record, key, TYPE_SINT32, &mut value) == 0 { self.int(&value) } else { 0 };
                        (self.dispose)(&mut value);
                        found
                    }
                };
                (part(SOURCE_START), part(SOURCE_END))
            })
            .unwrap_or((0, 0));
        format!("{start}:{end}: {kind} error: {message} ({number})\n")
    }
}

/// What one sender run answers: its exit code, its standard output and its standard error, as osascript's.
pub(crate) struct Answer {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

fn refused(words: String) -> Answer {
    Answer { code: 1, stdout: Vec::new(), stderr: words.into_bytes() }
}

/// One sender run on osascript's arguments (without the program name). `stdin` is read only for a script file `-`.
pub(crate) fn run(arguments: &[String], stdin: &mut dyn std::io::Read) -> Answer {
    let mut rest = arguments.iter().peekable();
    let (mut lines, mut language, mut source_form) = (Vec::new(), "AppleScript".to_owned(), false);
    while let Some(flag) = rest.peek().map(|flag| flag.as_str()) {
        match flag {
            "-e" | "-l" | "-s" => {
                rest.next();
                let Some(value) = rest.next() else { return refused(format!("osascript: option requires an argument -- {}\n", &flag[1..])) };
                match flag {
                    "-e" => lines.push(value.clone()),
                    "-l" => language = value.clone(),
                    _ => {
                        for letter in value.chars() {
                            match letter {
                                's' => source_form = true,
                                'h' => source_form = false,
                                'o' | 'e' => {}
                                _ => return refused(format!("osascript: unknown output option {letter}\n")),
                            }
                        }
                    }
                }
            }
            "--" => {
                rest.next();
                break;
            }
            _ => break,
        }
    }
    let source = if lines.is_empty() {
        let Some(file) = rest.next() else { return refused("usage: osascript [-l language] [-e script] [-s {ehso}] [programfile] [argument ...]\n".to_owned()) };
        if file == "-" {
            let mut text = String::new();
            if stdin.read_to_string(&mut text).is_err() {
                return refused("osascript: standard input is not text\n".to_owned());
            }
            text
        } else {
            match fs::read_to_string(file) {
                Ok(text) => text,
                Err(_) => return refused(format!("osascript: {file}: No such file or directory\n")),
            }
        }
    } else {
        lines.join("\n")
    };
    let subtype = match language.as_str() {
        "AppleScript" => fourcc(b"ascr"),
        "JavaScript" => fourcc(b"jscr"),
        other => return refused(format!("osascript: invalid language \"{other}\"\n")),
    };
    let given: Vec<&String> = rest.collect();
    let Some(osa) = Osa::open() else { return refused("osascript: this Mac's OpenScripting did not open\n".to_owned()) };
    // SAFETY: every descriptor and script id below is made by the manager and disposed here; every buffer outlives the
    // call that reads it.
    unsafe {
        let component = (osa.open_default_component)(OSA_COMPONENT, subtype);
        if component.is_null() {
            return refused(format!("osascript: the {language} component did not open\n"));
        }
        let finish = |answer: Answer| {
            (osa.close_component)(component);
            answer
        };
        let mut text = AEDesc::null();
        (osa.create_desc)(TYPE_UTF8, source.as_ptr().cast(), source.len() as isize, &mut text);
        let mut script = 0u32;
        let compiled = (osa.compile)(component, &text, MODE_COMPILE_INTO_CONTEXT, &mut script);
        (osa.dispose)(&mut text);
        if compiled == SCRIPT_ERROR {
            return finish(refused(osa.error_words(component, "syntax")));
        }
        if compiled != 0 {
            return finish(refused(format!("osascript: the script did not compile ({compiled})\n")));
        }
        // The run event, its direct parameter the list of the remaining arguments, as osascript gives them.
        let mut list = AEDesc::null();
        (osa.create_list)(std::ptr::null(), 0, 0, &mut list);
        for (index, item) in given.iter().enumerate() {
            (osa.put_ptr)(&mut list, index as i32 + 1, TYPE_UTF8, item.as_ptr().cast(), item.len() as isize);
        }
        // The run event is addressed to this process by its id. A null address crashed AECreateAppleEvent
        // (EXC_BAD_ACCESS at 0x9) when it ran in the engine's own executable, though not in a test process (measured
        // 2026-11-22); addressed by id it ran in both.
        let (mut target, mut event) = (AEDesc::null(), AEDesc::null());
        let pid = std::process::id() as i32;
        (osa.create_desc)(TYPE_PROCESS_ID, (&pid as *const i32).cast(), std::mem::size_of::<i32>() as isize, &mut target);
        (osa.create_apple_event)(fourcc(b"aevt"), fourcc(b"oapp"), &target, -1, 0, &mut event);
        (osa.put_param_desc)(&mut event, KEY_DIRECT, &list);
        (osa.dispose)(&mut list);
        (osa.dispose)(&mut target);
        let mut result = 0u32;
        let ran = (osa.execute_event)(component, &event, script, 0, &mut result);
        (osa.dispose)(&mut event);
        if ran == SCRIPT_ERROR {
            return finish(refused(osa.error_words(component, "execution")));
        }
        if ran != 0 {
            return finish(refused(format!("osascript: the script did not run ({ran})\n")));
        }
        let mut stdout = Vec::new();
        if result != 0 {
            let mut shown = AEDesc::null();
            let mode = if source_form { 0 } else { MODE_DISPLAY_FOR_HUMANS };
            if (osa.display)(component, result, TYPE_UTF8, mode, &mut shown) == 0 {
                stdout = osa.bytes(&shown);
                stdout.push(b'\n');
                (osa.dispose)(&mut shown);
            }
        }
        finish(Answer { code: 0, stdout, stderr: Vec::new() })
    }
}

/// This process as a sender: osascript's arguments in, its answer out, its exit code returned.
pub(crate) fn main(arguments: &[String]) -> i32 {
    let answer = run(arguments, &mut std::io::stdin());
    let _ = std::io::stdout().write_all(&answer.stdout);
    let _ = std::io::stderr().write_all(&answer.stderr);
    answer.code
}
