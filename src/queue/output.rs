use crate::net::ConnectionId;
use crate::protocol::Event;

/// Outbound event ready for broadcast
#[derive(Debug)]
pub struct OutEvent {
    /// Same sequence number from InEvent
    pub seq: u64,
    /// Connection that sent this event
    pub source: ConnectionId,
    /// Validated and parsed event
    pub event: Event,
}

impl OutEvent {
    pub fn new(seq: u64, source: ConnectionId, event: Event) -> Self {
        Self { seq, source, event }
    }
}

/// Result after processing an InEvent
#[derive(Debug)]
pub enum ProcessResult {
    /// Valid event to broadcast
    Broadcast(OutEvent),
    /// Duplicate event (already stored)
    Duplicate {
        seq: u64,
        source: ConnectionId,
        event_id: String,
    },
    /// Invalid event (signature, format, etc.)
    Invalid {
        seq: u64,
        source: ConnectionId,
        reason: String,
    },
    /// Subscription request
    Subscribe {
        seq: u64,
        source: ConnectionId,
        subscription_id: String,
        filters: Vec<crate::protocol::Filter>,
    },
    /// Unsubscribe request
    Unsubscribe {
        seq: u64,
        source: ConnectionId,
        subscription_id: String,
    },
    /// Authentication attempt (NIP-42)
    Auth {
        seq: u64,
        source: ConnectionId,
        event: crate::protocol::Event,
    },
}

impl ProcessResult {
    pub fn seq(&self) -> u64 {
        match self {
            Self::Broadcast(e) => e.seq,
            Self::Duplicate { seq, .. } => *seq,
            Self::Invalid { seq, .. } => *seq,
            Self::Subscribe { seq, .. } => *seq,
            Self::Unsubscribe { seq, .. } => *seq,
            Self::Auth { seq, .. } => *seq,
        }
    }
}
