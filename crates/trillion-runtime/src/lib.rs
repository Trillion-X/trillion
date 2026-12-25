//! Register tools, find them by words, and run them, each allowed only what it needs. README.md beside this file says which part does what.
/// `println!` that never panics: a closed stdout (a parent that went away, a pipe that broke) is not a program failure, so the
/// write's error is ignored and trillion keeps serving. Every print in trillion's own code goes through these four.
#[macro_export]
macro_rules! quiet_println {
    ($($arg:tt)*) => {{ use ::std::io::Write as _; let _ = ::std::writeln!(::std::io::stdout(), $($arg)*); }};
}

/// `print!` that never panics (see `quiet_println`).
#[macro_export]
macro_rules! quiet_print {
    ($($arg:tt)*) => {{ use ::std::io::Write as _; let _ = ::std::write!(::std::io::stdout(), $($arg)*); }};
}

/// `eprintln!` that never panics (see `quiet_println`): a closed stderr does not end trillion.
#[macro_export]
macro_rules! quiet_eprintln {
    ($($arg:tt)*) => {{ use ::std::io::Write as _; let _ = ::std::writeln!(::std::io::stderr(), $($arg)*); }};
}

/// `eprint!` that never panics (see `quiet_println`).
#[macro_export]
macro_rules! quiet_eprint {
    ($($arg:tt)*) => {{ use ::std::io::Write as _; let _ = ::std::write!(::std::io::stderr(), $($arg)*); }};
}

extern crate self as trillion;
#[path = "refusal_cause/cause.rs"]
pub mod refusal_cause;
#[cfg(feature = "extended-errors")]
#[path = "refusal_cause/foreign_causes.rs"]
mod foreign_causes;
#[path = "refusal_cause/foreign_storage_causes.rs"]
mod foreign_storage_causes;
#[cfg(test)]
#[path = "refusal_cause/io_cause_tests.rs"]
mod io_cause_tests;
pub mod tool_runs;
pub mod tool_card_policy;
pub mod installed_artefact;
pub mod registry;
pub mod native;
