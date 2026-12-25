// src/tool_runs/os/parent_pipes_absent.rs: no private parent pipes (build-targets.json `parent_pipes: null`).
//
// The types exist so every caller compiles, but none is ever made: each constructor answers `Error::PipeFailure`, and
// a value that cannot exist needs no behaviour (`match *self {}`). Nothing imitates a pipe.

use super::{ParentPipes, PipeSignal, This};
use crate::native::{Error, PrivateMessage};
use std::{
    fmt,
    sync::{atomic::AtomicBool, Arc},
    time::Duration,
};

impl ParentPipes for This {}
impl PipeSignal for This {}

/// How a parent's lifetime ended, as the posix pipes observe it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParentWatchEnd { Finished, ParentEof, UnexpectedInput, PipeFailure }

/// No private input: never made.
pub enum PrivateInput {}
/// No private output: never made.
pub enum PrivateOutput {}
/// No parent watcher: never made.
pub enum ParentWatcher {}

impl fmt::Debug for PrivateInput {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result { match *self {} }
}
impl fmt::Debug for PrivateOutput {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result { match *self {} }
}
impl fmt::Debug for ParentWatcher {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result { match *self {} }
}

impl PrivateInput {
    pub fn standard() -> Result<Self, Error> { Err(crate::cause!(Error::PipeFailure)) }
    pub fn is_open(&self) -> bool { match *self {} }
    pub fn close(&mut self) { match *self {} }
    pub fn watch_parent(self, _: Arc<AtomicBool>, _: Arc<AtomicBool>) -> Result<ParentWatcher, Error> { match self {} }
    pub fn read_message(&mut self, _: usize, _: Duration) -> Result<PrivateMessage, Error> { match *self {} }
    pub fn wait_message(&mut self, _: usize, _: Duration, _: &AtomicBool) -> Result<PrivateMessage, Error> { match *self {} }
}
impl PrivateOutput {
    pub fn standard() -> Result<Self, Error> { Err(crate::cause!(Error::PipeFailure)) }
    pub fn is_open(&self) -> bool { match *self {} }
    pub fn close(&mut self) { match *self {} }
    pub fn write_message(&mut self, _: &PrivateMessage, _: Duration) -> Result<(), Error> { match *self {} }
    pub fn write_host_result(&mut self, _: &[u8], _: Duration, _: &AtomicBool) -> Result<(), Error> { match *self {} }
}
impl ParentWatcher {
    pub fn finish(self) -> Result<ParentWatchEnd, Error> { match self {} }
}
