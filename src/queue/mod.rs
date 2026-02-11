pub mod input;
pub mod output;

pub use input::InEvent;
pub use output::{OutEvent, ProcessResult};

use std::sync::atomic::{AtomicU64, Ordering};

/// Global sequence counter - the single source of ordering truth
#[derive(Debug)]
pub struct Sequencer(AtomicU64);

impl Sequencer {
    pub fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// Get next sequence number (monotonically increasing)
    pub fn next(&self) -> u64 {
        self.0.fetch_add(1, Ordering::SeqCst)
    }

    /// Get current sequence without incrementing
    pub fn current(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

impl Default for Sequencer {
    fn default() -> Self {
        Self::new()
    }
}
