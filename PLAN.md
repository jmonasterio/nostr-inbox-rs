# Nostr Relay Enhancement Plan

## Overview

Evolve the relay from a basic in-memory implementation to a production-ready personal relay with:
- SQLite persistence
- Mailbox-style retention for DMs
- NIP-42 authentication
- TLS support

## Architecture Principles

1. **Protocol-agnostic** - No hardcoded kind numbers in routing logic
2. **Storage policies** - Smart behavior in storage layer, not routing
3. **Simple rules** - `#p` tag presence determines mailbox vs standard retention

---

## 1. Configuration

```json
{
  "bind_addr": "0.0.0.0:8080",
  "tls_cert": "/path/to/fullchain.pem",
  "tls_key": "/path/to/privkey.pem",
  "database_path": "./relay.db",
  "authorized_pubkeys": [
    "pubkey1hex...",
    "pubkey2hex..."
  ],
  "default_ttl_hours": 168,
  "max_event_size_bytes": 65536
}
```

- `authorized_pubkeys` = pubkeys allowed to write
- `tls_cert`/`tls_key` = optional, enables `wss://`
- Relay reads config on startup

---

## 2. NIP-42 Authentication Flow

```
Client connects wss://relay.example.com
        │
        ▼
Relay issues AUTH challenge with nonce
        │
        ▼
Client signs nonce, sends ["AUTH", signed_event]
        │
        ▼
Relay verifies signature + checks authorized_pubkeys
        │
        ├── ✅ Authorized → allow writes
        │
        └── ❌ Not authorized → reject writes (auth-required)
```

### Event Handling

```python
on_event(event, connection):
    if not connection.authorized:
        send_ok(connection, event.id, false, "auth-required: please authenticate")
        return

    validate_signature(event)
    store_event(event)
    route_to_subscribers(event)
```

- Reads remain unrestricted (subscriptions work without auth)
- Writes require authorization
- Relay stays kind-agnostic

---

## 3. Storage Policy: Mailbox Retention

### Rule

```
IF event has exactly one #p recipient:
    → Mailbox policy (delete after delivery)
ELSE:
    → Standard retention (TTL-based expiry)
```

### What This Covers

| Event Type | Has `#p`? | Policy |
|------------|-----------|--------|
| NIP-04 DM (kind 4) | Yes, one recipient | Mailbox |
| NIP-17 DM (kind 1059 gift wrap) | Yes, one recipient | Mailbox |
| Agent messages with `#p` | Yes, one recipient | Mailbox |
| Kind 1 notes | No | Standard TTL |
| Kind 0 profile | No | Standard TTL |

### Behavior

- Track delivery per recipient pubkey
- Delete event when recipient has received it
- Fallback TTL (7 days) prevents permanent buildup
- Works like a **private mailbox queue** for DMs

---

## 4. SQLite Schema

### events table

```sql
CREATE TABLE events (
    id TEXT PRIMARY KEY,
    pubkey TEXT NOT NULL,
    kind INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    content TEXT NOT NULL,
    tags TEXT NOT NULL,        -- JSON array
    sig TEXT NOT NULL,
    raw_event TEXT NOT NULL,   -- Full JSON for serving
    expires_at INTEGER,        -- TTL expiry timestamp
    mailbox_mode INTEGER DEFAULT 0  -- 1 if has single #p recipient
);

CREATE INDEX idx_events_pubkey ON events(pubkey);
CREATE INDEX idx_events_kind ON events(kind);
CREATE INDEX idx_events_created ON events(created_at);
CREATE INDEX idx_events_expires ON events(expires_at);
```

### event_recipients table (for mailbox mode)

```sql
CREATE TABLE event_recipients (
    event_id TEXT NOT NULL,
    recipient_pubkey TEXT NOT NULL,
    delivered INTEGER DEFAULT 0,
    delivered_at INTEGER,
    PRIMARY KEY (event_id, recipient_pubkey),
    FOREIGN KEY (event_id) REFERENCES events(id) ON DELETE CASCADE
);

CREATE INDEX idx_recipient_lookup ON event_recipients(recipient_pubkey, delivered);
```

---

## 5. Event Lifecycle State Machine

```
    ┌─────────────────────────────────────────────────────────────┐
    │                         INGEST                               │
    │  - Validate signature                                        │
    │  - Check auth (if write)                                     │
    │  - Detect mailbox mode (single #p tag?)                      │
    │  - Store in SQLite                                           │
    │  - Insert into event_recipients if mailbox mode              │
    └─────────────────────────────────────────────────────────────┘
                                 │
                                 ▼
    ┌─────────────────────────────────────────────────────────────┐
    │                          MATCH                               │
    │  - Find subscriptions matching event filters                 │
    │  - Queue event for delivery to each matching connection      │
    └─────────────────────────────────────────────────────────────┘
                                 │
                                 ▼
    ┌─────────────────────────────────────────────────────────────┐
    │                         DELIVER                              │
    │  - Send EVENT message to subscriber                          │
    │  - On success: mark delivered in event_recipients            │
    └─────────────────────────────────────────────────────────────┘
                                 │
                                 ▼
    ┌─────────────────────────────────────────────────────────────┐
    │                       ACKNOWLEDGE                            │
    │  - Update: SET delivered = 1 WHERE event_id AND pubkey       │
    │  - Check: all recipients delivered?                          │
    │  - If yes: event eligible for deletion                       │
    └─────────────────────────────────────────────────────────────┘
                                 │
                                 ▼
    ┌─────────────────────────────────────────────────────────────┐
    │                      GARBAGE COLLECT                         │
    │  Background worker runs periodically:                        │
    │  - Delete mailbox events where all recipients delivered      │
    │  - Delete expired events (expires_at < now)                  │
    │  - Clean orphaned event_recipients                           │
    └─────────────────────────────────────────────────────────────┘
```

---

## 6. Delivery Tracking SQL

### Mark delivered

```sql
UPDATE event_recipients
SET delivered = 1, delivered_at = ?
WHERE event_id = ? AND recipient_pubkey = ?;
```

### Check if deletable

```sql
DELETE FROM events
WHERE id = ?
  AND mailbox_mode = 1
  AND NOT EXISTS (
    SELECT 1 FROM event_recipients
    WHERE event_id = events.id AND delivered = 0
  );
```

### Background cleanup

```sql
-- Delete expired events
DELETE FROM events WHERE expires_at < strftime('%s', 'now');

-- Delete fully-delivered mailbox events
DELETE FROM events
WHERE mailbox_mode = 1
  AND NOT EXISTS (
    SELECT 1 FROM event_recipients
    WHERE event_id = events.id AND delivered = 0
  );
```

---

## 7. Implementation Phases

### Phase 1: SQLite Storage
- [ ] Add SQLite dependency (rusqlite)
- [ ] Create SqliteStorage implementing Storage trait
- [ ] Migrate from MemoryStorage
- [ ] Add TTL-based expiry

### Phase 2: Mailbox Retention
- [ ] Detect `#p` tag on ingest
- [ ] Track recipients in event_recipients table
- [ ] Mark delivered on subscription send
- [ ] Background GC worker

### Phase 3: NIP-42 Authentication
- [ ] Add auth challenge on connect
- [ ] Verify AUTH events
- [ ] Check authorized_pubkeys
- [ ] Gate writes on authorization

### Phase 4: TLS Support
- [ ] Add rustls/native-tls dependency
- [ ] Load cert/key from config
- [ ] Support wss:// connections

### Phase 5: Configuration
- [ ] JSON config file support
- [ ] Environment variable overrides
- [ ] Validate config on startup

---

## 8. File Structure (Planned)

```
src/
├── config.rs          # Config loading (JSON + env)
├── auth/
│   ├── mod.rs
│   └── nip42.rs       # NIP-42 challenge/verify
├── storage/
│   ├── mod.rs
│   ├── memory.rs      # Current (keep for testing)
│   └── sqlite.rs      # New persistent storage
├── policy/
│   ├── mod.rs
│   └── retention.rs   # Mailbox vs TTL logic
└── ...
```

---

## 9. Security Notes

- Authorized pubkeys list = write whitelist
- TLS required for production (prevents MITM)
- NIP-42 prevents impersonation
- Mailbox deletion = forward secrecy for DMs
- SQLite file should have restricted permissions

---

## 10. Future Considerations

- Rate limiting per pubkey
- Storage quotas per pubkey
- Event kind allowlist/blocklist
- Metrics/monitoring endpoint
- Backup/export tools
