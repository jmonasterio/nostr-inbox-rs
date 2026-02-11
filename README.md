# nostr-inbox-rs

[![CI](https://github.com/YOUR_USERNAME/nostr-inbox-rs/workflows/CI/badge.svg)](https://github.com/YOUR_USERNAME/nostr-inbox-rs/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

A lightweight, self-hosted Nostr relay optimized for **personal use** and **AI agent communication** with mailbox-style DM retention.

## Features

- **🔐 NIP-42 Authentication** - Whitelist authorized pubkeys for write access
- **📬 Mailbox Retention** - DMs auto-delete after delivery (keeps storage minimal)
- **💾 SQLite Storage** - Persistent event storage with configurable TTL
- **⚡ Deterministic Ordering** - Guaranteed event sequence for all subscribers
- **🎯 Protocol-Agnostic** - Supports any NIP-01 event kind
- **🔧 Simple Config** - JSON configuration with sensible defaults

## Use Cases

- Private relay for you + your AI agent
- Personal message queue with delivery tracking
- Lightweight relay for small groups (2-10 people)
- Development/testing relay

## Quick Start

### 1. Install Rust

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

### 2. Build

```bash
cargo build --release
```

### 3. Run

```bash
./target/release/nostr-relay
```

Relay starts on `ws://127.0.0.1:8080` by default.

## Configuration

Create `config.json`:

```json
{
  "bind_addr": "0.0.0.0:8080",
  "database_path": "./relay.db",
  "authorized_pubkeys": [
    "your_pubkey_hex_here",
    "ai_agent_pubkey_hex_here"
  ],
  "default_ttl_hours": 168,
  "max_event_size_bytes": 65536
}
```

Then run with:

```bash
./target/release/nostr-relay
```

(If no config file exists, uses defaults)

### Config Options

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `bind_addr` | string | `"127.0.0.1:8080"` | Address to bind relay |
| `database_path` | string | `"./relay.db"` | SQLite database file |
| `authorized_pubkeys` | array | `[]` | Pubkeys allowed to write (empty = all) |
| `default_ttl_hours` | number | `168` | Event expiry (7 days) |
| `max_event_size_bytes` | number | `65536` | Max event content size (64KB) |
| `tls_cert` | string | - | Optional TLS certificate path |
| `tls_key` | string | - | Optional TLS private key path |

## How It Works

### Storage Architecture: Hybrid (SQLite + Memory)

The relay uses a **two-tier storage system**:

```
┌─────────────────────────────────────────────┐
│  Memory Cache (LRU)                         │
│  - All events (delivered + undelivered)     │
│  - Fast deduplication                       │
│  - Expires naturally (LRU eviction)         │
│  - Lost on crash (acceptable)               │
└─────────────────────────────────────────────┘

┌─────────────────────────────────────────────┐
│  SQLite Database                            │
│  - Undelivered events only                  │
│  - Crash recovery                           │
│  - TTL cleanup (7 days)                     │
│  - Minimal disk usage                       │
└─────────────────────────────────────────────┘
```

### Mailbox Retention Policy

Events with exactly one `#p` recipient tag (DMs) follow **mailbox delivery**:

**Mailbox Events:**
- NIP-04 DMs (kind 4)
- NIP-17 DMs (kind 1059 gift wrap)
- Any event with single `#p` tag

**Delivery Behavior:**

1. **New message arrives** → Stored in **SQLite + Memory**
2. **Delivered to recipient** → **Deleted from SQLite**, kept in memory
3. **Memory retention** → Kept for natural LRU eviction (≈7 days worth)
4. **If relay crashes before delivery** → Message still in SQLite, delivers on restart

**Result:**
- ✅ **Minimal disk usage** - Only undelivered messages persist
- ✅ **Crash recovery** - Undelivered messages survive restart
- ✅ **Fast dedup** - Recent messages cached in memory
- ✅ **Predictable** - Memory naturally ages out old events

### Standard Retention (Non-Mailbox)

Events **without** `#p` tags (public posts, profiles):

- Stored in **SQLite + Memory**
- Expire after `default_ttl_hours` (7 days default)
- Both tiers expire together
- Full persistence for TTL window

### Authentication (NIP-42)

If `authorized_pubkeys` is set:

1. Client connects
2. Relay sends `AUTH` challenge
3. Client signs challenge with private key
4. Relay verifies signature and checks pubkey
5. ✅ Authorized → can write | ❌ Not authorized → read-only

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    Client Connections                    │
└──────────────────────┬──────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────┐
│         Network Thread (Listener + Reader)               │
│  - Accept connections                                    │
│  - WebSocket handshake                                   │
│  - Assign sequence numbers                               │
└──────────────────────┬──────────────────────────────────┘
                       │ InEvent (seq, source, payload)
                       ▼
┌─────────────────────────────────────────────────────────┐
│              Processor Thread (Validator)                │
│  - Validate signatures                                   │
│  - Check authorization                                   │
│  - Detect mailbox mode (#p tag)                          │
│  - Store in SQLite                                       │
└──────────────────────┬──────────────────────────────────┘
                       │ ProcessResult (seq, event/sub/unsub)
                       ▼
┌─────────────────────────────────────────────────────────┐
│           Broadcaster Thread (Sequencer)                 │
│  - Reorder by sequence number                            │
│  - Match subscriptions                                   │
│  - Send to connections                                   │
│  - Mark delivered (mailbox events)                       │
└─────────────────────────────────────────────────────────┘
```

## NIPs Supported

- **NIP-01** - Basic protocol (EVENT, REQ, CLOSE, OK, EOSE, NOTICE)
- **NIP-04** - Encrypted Direct Messages (kind 4)
- **NIP-09** - Event deletion (client-requested)
- **NIP-17** - Private Direct Messages (kind 1059 gift wrap)
- **NIP-40** - Expiration timestamps
- **NIP-42** - Authentication (challenge/response)

## Performance

Lightweight enough for:
- **Raspberry Pi** - Runs on ARM
- **Small VPS** - 512MB RAM sufficient
- **Local machine** - Development/testing

Storage estimates:
- 1000 messages/day × 1KB = ~1MB/day
- 30 days = ~30MB (with mailbox deletion)

## Development

### Run Tests

```bash
# Rust unit tests
cargo test

# Python integration tests
python -m pytest tests/ -v
```

### Project Structure

```
src/
├── auth/           # NIP-42 authentication
├── config.rs       # Configuration loading
├── net/            # WebSocket connections
├── protocol/       # Nostr message types
├── queue/          # Event sequencing
├── storage/        # SQLite + in-memory storage
└── worker/         # Processor + Broadcaster threads
```

## Roadmap

- [ ] TLS/SSL support (wss://)
- [ ] Rate limiting per pubkey
- [ ] Storage quotas
- [ ] Metrics/monitoring endpoint
- [ ] Docker image
- [ ] Backup/export tools

## Contributing

Pull requests welcome! Please:

1. Run tests before submitting
2. Follow existing code style
3. Update README if adding features

## License

MIT License - see [LICENSE](LICENSE)

## Related Projects

- [nostr-protocol/nostr](https://github.com/nostr-protocol/nostr) - Nostr protocol spec
- [nostr-rs-relay](https://github.com/scsibug/nostr-rs-relay) - Alternative Rust relay
- [strfry](https://github.com/hoytech/strfry) - High-performance C++ relay

## Acknowledgments

Built with:
- [tungstenite](https://github.com/snapview/tungstenite-rs) - WebSocket protocol
- [rusqlite](https://github.com/rusqlite/rusqlite) - SQLite bindings
- [secp256k1](https://github.com/rust-bitcoin/rust-secp256k1) - Signature verification
