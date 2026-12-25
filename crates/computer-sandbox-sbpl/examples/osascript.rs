// crates/computer-sandbox-sbpl/examples/osascript.rs
//
// Purpose: The sender of Apple events (src/apple_events.rs) as its own small program, so this crate's tests can sign it
// for chosen apps and run it inside a profile this binding renders. The engine itself is the sender in every run
// (src/main.rs); this file only lets the tests start the same code under the name `osascript`.
fn main() {
    let mut arguments = std::env::args();
    let started_as = arguments.next().unwrap_or_default();
    let rest: Vec<String> = arguments.collect();
    std::process::exit(computer_sandbox_sbpl::as_sender(&started_as, &rest).unwrap_or(2));
}
