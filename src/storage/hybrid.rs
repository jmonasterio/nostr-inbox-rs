use std::sync::Arc;
use parking_lot::Mutex;
use lru::LruCache;
use std::num::NonZeroUsize;

use crate::protocol::{Event, Filter};
use super::{Storage, SqliteStorage};

/// Hybrid storage: SQLite for persistence + LRU cache for speed
///
/// Design:
/// - New events: stored in both SQLite and memory
/// - Delivered mailbox events: deleted from SQLite, kept in memory (7-day TTL)
/// - Undelivered events: in both (crash recovery)
/// - Memory cache: LRU, fixed size
pub struct HybridStorage {
    sqlite: Arc<SqliteStorage>,
    memory_cache: Arc<Mutex<LruCache<String, Event>>>,
}

impl HybridStorage {
    pub fn new(db_path: &str, ttl_hours: u64, cache_size: usize) -> Result<Self, rusqlite::Error> {
        let sqlite = Arc::new(SqliteStorage::new(db_path, ttl_hours)?);
        let memory_cache = Arc::new(Mutex::new(
            LruCache::new(NonZeroUsize::new(cache_size).unwrap())
        ));

        Ok(Self {
            sqlite,
            memory_cache,
        })
    }

    /// Mark event as delivered - deletes from DB, keeps in memory
    pub fn mark_delivered(&self, event_id: &str, recipient_pubkey: &str) -> Result<(), rusqlite::Error> {
        self.sqlite.mark_delivered(event_id, recipient_pubkey)
        // Memory cache keeps it automatically (LRU will age it out)
    }

    /// Run garbage collection on SQLite
    pub fn gc(&self) -> Result<usize, rusqlite::Error> {
        self.sqlite.gc()
    }
}

impl Storage for HybridStorage {
    fn store(&self, event: &Event, seq: u64) -> bool {
        // Store in SQLite first
        if !self.sqlite.store(event, seq) {
            return false; // Duplicate
        }

        // Also store in memory cache
        self.memory_cache.lock().put(event.id.clone(), event.clone());

        true
    }

    fn contains(&self, event_id: &str) -> bool {
        // Check memory first (faster)
        if self.memory_cache.lock().contains(event_id) {
            return true;
        }

        // Then check SQLite
        self.sqlite.contains(event_id)
    }

    fn get(&self, event_id: &str) -> Option<Event> {
        // Check memory first
        if let Some(event) = self.memory_cache.lock().get(event_id) {
            return Some(event.clone());
        }

        // Then check SQLite
        if let Some(event) = self.sqlite.get(event_id) {
            // Promote to memory cache
            self.memory_cache.lock().put(event.id.clone(), event.clone());
            return Some(event);
        }

        None
    }

    fn query(&self, filter: &Filter, limit: usize) -> Vec<Event> {
        // For now, just query SQLite
        // TODO: Could merge results from memory cache for better coverage
        self.sqlite.query(filter, limit)
    }
}
