use crate::net::ConnectionId;

/// Inbound event wrapper with sequence number for ordering
#[derive(Debug)]
pub struct InEvent {
    /// Monotonic sequence number assigned at ingestion
    pub seq: u64,
    /// Connection that sent this event
    pub source: ConnectionId,
    /// Raw message bytes (unparsed)
    pub payload: Vec<u8>,
}

impl InEvent {
    pub fn new(seq: u64, source: ConnectionId, payload: Vec<u8>) -> Self {
        Self { seq, source, payload }
    }
}
