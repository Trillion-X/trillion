// crates/computer-binding/src/trash_source.rs
//
// Purpose: the OS-neutral input and outcome of one native, recoverable Trash action. The authenticated parent, never
// a contained child, supplies the current folder grant and the live authority check.

use std::path::Path;

/// A source to move to the computer's recoverable Trash. The generation is the caller's existing metadata snapshot
/// (the JSON rows it read when it looked at the path), not a content hash or proof of remote recovery bytes.
#[derive(Clone, Copy, Debug)]
pub struct TrashSource<'a> {
    pub path: &'a Path,
    pub expected_generation: &'a str,
}

/// The native outcome. `Unknown` means the OS action may have happened; callers must not retry it automatically.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrashOutcome {
    /// The native command succeeded and the source path is absent afterward.
    Moved,
    /// No effect was attempted, or the failed command left the same source generation in place.
    Refused,
    /// The command's effect cannot be determined safely. Do not retry without a fresh observation.
    Unknown,
}
