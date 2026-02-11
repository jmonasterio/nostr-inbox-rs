use std::collections::HashMap;
use parking_lot::RwLock;

use crate::protocol::{Event, Filter};
use super::Storage;

/// In-memory event storage
pub struct MemoryStorage {
    /// Events indexed by ID
    events: RwLock<HashMap<String, (Event, u64)>>,
}

impl MemoryStorage {
    pub fn new() -> Self {
        Self {
            events: RwLock::new(HashMap::new()),
        }
    }
}

impl Default for MemoryStorage {
    fn default() -> Self {
        Self::new()
    }
}

impl Storage for MemoryStorage {
    fn store(&self, event: &Event, seq: u64) -> bool {
        let mut events = self.events.write();
        if events.contains_key(&event.id) {
            return false;
        }
        events.insert(event.id.clone(), (event.clone(), seq));
        true
    }

    fn contains(&self, event_id: &str) -> bool {
        self.events.read().contains_key(event_id)
    }

    fn get(&self, event_id: &str) -> Option<Event> {
        self.events.read().get(event_id).map(|(e, _)| e.clone())
    }

    fn query(&self, filter: &Filter, limit: usize) -> Vec<Event> {
        let events = self.events.read();

        // Collect matching events with their seq
        let mut matches: Vec<_> = events
            .values()
            .filter(|(e, _)| filter.matches(e))
            .collect();

        // Sort by seq (descending - newest first)
        matches.sort_by(|a, b| b.1.cmp(&a.1));

        // Apply limit (default 100 if not specified to prevent memory exhaustion)
        const DEFAULT_LIMIT: usize = 100;
        matches
            .into_iter()
            .take(limit.min(filter.limit.unwrap_or(DEFAULT_LIMIT)))
            .map(|(e, _)| e.clone())
            .collect()
    }
}
