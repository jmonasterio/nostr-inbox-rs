pub mod memory;
pub mod sqlite;
pub mod hybrid;

use crate::protocol::Event;

pub use memory::MemoryStorage;
pub use sqlite::SqliteStorage;
pub use hybrid::HybridStorage;

/// Storage trait for event persistence
pub trait Storage: Send + Sync {
    /// Store an event with its sequence number
    fn store(&self, event: &Event, seq: u64) -> bool;

    /// Check if an event exists by ID
    fn contains(&self, event_id: &str) -> bool;

    /// Get an event by ID
    fn get(&self, event_id: &str) -> Option<Event>;

    /// Query events matching a filter, ordered by seq
    fn query(&self, filter: &crate::protocol::Filter, limit: usize) -> Vec<Event>;
}
