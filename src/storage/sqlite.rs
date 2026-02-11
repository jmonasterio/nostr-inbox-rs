use rusqlite::{params, Connection, OptionalExtension};
use std::sync::Arc;
use parking_lot::Mutex;
use tracing::{debug, warn};

use crate::protocol::{Event, Filter};
use super::Storage;

/// SQLite-based persistent storage with mailbox retention
pub struct SqliteStorage {
    conn: Arc<Mutex<Connection>>,
    default_ttl_seconds: u64,
}

impl SqliteStorage {
    /// Create new SQLite storage, initializing schema if needed
    pub fn new(path: &str, default_ttl_hours: u64) -> Result<Self, rusqlite::Error> {
        let conn = Connection::open(path)?;

        // Initialize schema
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY,
                pubkey TEXT NOT NULL,
                kind INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                content TEXT NOT NULL,
                tags TEXT NOT NULL,
                sig TEXT NOT NULL,
                raw_event TEXT NOT NULL,
                expires_at INTEGER,
                mailbox_mode INTEGER DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_events_pubkey ON events(pubkey);
            CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind);
            CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at);
            CREATE INDEX IF NOT EXISTS idx_events_expires ON events(expires_at);
            "#,
        )?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            default_ttl_seconds: default_ttl_hours * 3600,
        })
    }

    /// Detect if event is mailbox mode (has exactly one #p recipient)
    fn is_mailbox_mode(event: &Event) -> Option<String> {
        let p_tags: Vec<_> = event
            .tags
            .iter()
            .filter(|t| t.first().map(|s| s.as_str()) == Some("p"))
            .filter_map(|t| t.get(1))
            .collect();

        if p_tags.len() == 1 {
            Some(p_tags[0].clone())
        } else {
            None
        }
    }

    /// Mark event as delivered - deletes from DB immediately, stays in memory cache
    pub fn mark_delivered(&self, event_id: &str, _recipient_pubkey: &str) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock();

        // Delete from DB immediately on first delivery
        // Memory cache keeps it for TTL (7 days)
        let deleted = conn.execute(
            "DELETE FROM events WHERE id = ? AND mailbox_mode = 1",
            params![event_id],
        )?;

        if deleted > 0 {
            debug!("Delivered {}, removed from DB (kept in memory)", event_id);
        }

        Ok(())
    }

    /// Run garbage collection: delete expired events
    pub fn gc(&self) -> Result<usize, rusqlite::Error> {
        let conn = self.conn.lock();

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        let deleted = conn.execute(
            "DELETE FROM events WHERE expires_at IS NOT NULL AND expires_at < ?",
            params![now],
        )?;

        if deleted > 0 {
            debug!("GC: deleted {} expired events", deleted);
        }

        Ok(deleted)
    }
}

impl Storage for SqliteStorage {
    fn store(&self, event: &Event, _seq: u64) -> bool {
        let conn = self.conn.lock();

        // Check if already exists
        if let Ok(Some(_)) = conn
            .query_row("SELECT 1 FROM events WHERE id = ?", params![&event.id], |_| Ok(()))
            .optional()
        {
            return false; // Duplicate
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        let mailbox_recipient = Self::is_mailbox_mode(event);
        let is_mailbox = mailbox_recipient.is_some();

        // Mailbox events don't expire by TTL (only by delivery)
        let expires_at = if is_mailbox {
            None
        } else {
            Some(now + self.default_ttl_seconds as i64)
        };

        let raw_event = serde_json::to_string(event).unwrap_or_default();
        let tags_json = serde_json::to_string(&event.tags).unwrap_or_default();

        // Insert event
        if let Err(e) = conn.execute(
            "INSERT INTO events (id, pubkey, kind, created_at, content, tags, sig, raw_event, expires_at, mailbox_mode)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                &event.id,
                &event.pubkey,
                event.kind,
                event.created_at as i64,
                &event.content,
                tags_json,
                &event.sig,
                raw_event,
                expires_at,
                if is_mailbox { 1 } else { 0 },
            ],
        ) {
            warn!("Failed to insert event {}: {}", event.id, e);
            return false;
        }

        debug!("Stored event {} (mailbox={}, recipient={:?})", event.id, is_mailbox, mailbox_recipient);
        true
    }

    fn contains(&self, event_id: &str) -> bool {
        let conn = self.conn.lock();
        conn.query_row("SELECT 1 FROM events WHERE id = ?", params![event_id], |_| Ok(()))
            .optional()
            .unwrap_or(None)
            .is_some()
    }

    fn get(&self, event_id: &str) -> Option<Event> {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT raw_event FROM events WHERE id = ?",
            params![event_id],
            |row| {
                let raw: String = row.get(0)?;
                Ok(serde_json::from_str(&raw).ok())
            },
        )
        .ok()
        .flatten()
    }

    fn query(&self, filter: &Filter, limit: usize) -> Vec<Event> {
        let conn = self.conn.lock();

        // Build WHERE clause
        let mut conditions = Vec::new();
        let mut params_vec: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();

        if let Some(ids) = &filter.ids {
            let placeholders = ids.iter().map(|_| "id LIKE ?").collect::<Vec<_>>().join(" OR ");
            conditions.push(format!("({})", placeholders));
            for id in ids {
                params_vec.push(Box::new(format!("{}%", id)));
            }
        }

        if let Some(authors) = &filter.authors {
            let placeholders = authors.iter().map(|_| "pubkey LIKE ?").collect::<Vec<_>>().join(" OR ");
            conditions.push(format!("({})", placeholders));
            for author in authors {
                params_vec.push(Box::new(format!("{}%", author)));
            }
        }

        if let Some(kinds) = &filter.kinds {
            let placeholders = kinds.iter().map(|_| "?").collect::<Vec<_>>().join(",");
            conditions.push(format!("kind IN ({})", placeholders));
            for kind in kinds {
                params_vec.push(Box::new(*kind as i64));
            }
        }

        if let Some(since) = filter.since {
            conditions.push("created_at >= ?".to_string());
            params_vec.push(Box::new(since as i64));
        }

        if let Some(until) = filter.until {
            conditions.push("created_at <= ?".to_string());
            params_vec.push(Box::new(until as i64));
        }

        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };

        let query = format!(
            "SELECT raw_event FROM events {} ORDER BY created_at DESC LIMIT ?",
            where_clause
        );

        params_vec.push(Box::new(limit as i64));

        let params_refs: Vec<&dyn rusqlite::ToSql> = params_vec.iter().map(|b| b.as_ref()).collect();

        let mut stmt = match conn.prepare(&query) {
            Ok(s) => s,
            Err(e) => {
                warn!("Query prepare failed: {}", e);
                return vec![];
            }
        };

        let events = stmt
            .query_map(params_refs.as_slice(), |row| {
                let raw: String = row.get(0)?;
                Ok(serde_json::from_str(&raw).ok())
            })
            .ok()
            .map(|rows| {
                rows.filter_map(|r| r.ok().flatten()).collect()
            })
            .unwrap_or_default();

        events
    }
}
