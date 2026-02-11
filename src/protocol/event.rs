use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 32-byte event ID (hex-encoded)
pub type EventId = String;

/// 32-byte public key (hex-encoded)
pub type PublicKey = String;

/// 64-byte Schnorr signature (hex-encoded)
pub type Signature = String;

/// Maximum allowed timestamp drift into the future (1 hour)
pub const MAX_FUTURE_SECONDS: u64 = 3600;

/// Maximum event content size (64KB)
pub const MAX_CONTENT_SIZE: usize = 65536;

/// Nostr Event (NIP-01)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub id: EventId,
    pub pubkey: PublicKey,
    pub created_at: u64,
    pub kind: u16,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    pub sig: Signature,
}

impl Event {
    /// Compute the event ID from content (SHA-256 of serialized array)
    pub fn compute_id(&self) -> Result<String, EventError> {
        let serialized = serde_json::to_string(&(
            0u8,
            &self.pubkey,
            self.created_at,
            self.kind,
            &self.tags,
            &self.content,
        ))
        .map_err(|_| EventError::SerializationFailed)?;

        let mut hasher = Sha256::new();
        hasher.update(serialized.as_bytes());
        let hash = hasher.finalize();
        Ok(hex::encode(hash))
    }

    /// Verify the event ID matches the computed ID
    pub fn verify_id(&self) -> Result<bool, EventError> {
        let computed = self.compute_id()?;
        Ok(self.id == computed)
    }

    /// Verify the Schnorr signature
    pub fn verify_signature(&self) -> Result<bool, EventError> {
        use secp256k1::{schnorr, Message, Secp256k1, XOnlyPublicKey};

        let secp = Secp256k1::verification_only();

        // Decode the public key
        let pubkey_bytes =
            hex::decode(&self.pubkey).map_err(|_| EventError::InvalidPublicKey)?;
        if pubkey_bytes.len() != 32 {
            return Err(EventError::InvalidPublicKey);
        }
        let xonly = XOnlyPublicKey::from_slice(&pubkey_bytes)
            .map_err(|_| EventError::InvalidPublicKey)?;

        // Decode the signature
        let sig_bytes = hex::decode(&self.sig).map_err(|_| EventError::InvalidSignature)?;
        if sig_bytes.len() != 64 {
            return Err(EventError::InvalidSignature);
        }
        let sig =
            schnorr::Signature::from_slice(&sig_bytes).map_err(|_| EventError::InvalidSignature)?;

        // Decode the event ID as the message
        let id_bytes = hex::decode(&self.id).map_err(|_| EventError::InvalidEventId)?;
        if id_bytes.len() != 32 {
            return Err(EventError::InvalidEventId);
        }
        let msg = Message::from_digest_slice(&id_bytes).map_err(|_| EventError::InvalidEventId)?;

        // Verify
        Ok(secp.verify_schnorr(&sig, &msg, &xonly).is_ok())
    }

    /// Verify timestamp is not too far in the future
    pub fn verify_timestamp(&self) -> Result<bool, EventError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| EventError::TimestampError)?
            .as_secs();

        // Reject events more than MAX_FUTURE_SECONDS in the future
        if self.created_at > now + MAX_FUTURE_SECONDS {
            return Ok(false);
        }

        Ok(true)
    }

    /// Verify content size is within limits
    pub fn verify_size(&self) -> bool {
        self.content.len() <= MAX_CONTENT_SIZE
    }

    /// Full validation: verify ID, signature, timestamp, and size
    pub fn validate(&self) -> Result<(), EventError> {
        if !self.verify_size() {
            return Err(EventError::ContentTooLarge);
        }
        if !self.verify_id()? {
            return Err(EventError::IdMismatch);
        }
        if !self.verify_signature()? {
            return Err(EventError::SignatureInvalid);
        }
        if !self.verify_timestamp()? {
            return Err(EventError::TimestampInFuture);
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub enum EventError {
    SerializationFailed,
    InvalidEventId,
    InvalidPublicKey,
    InvalidSignature,
    IdMismatch,
    SignatureInvalid,
    TimestampError,
    TimestampInFuture,
    ContentTooLarge,
}

impl std::fmt::Display for EventError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SerializationFailed => write!(f, "failed to serialize event"),
            Self::InvalidEventId => write!(f, "invalid event ID"),
            Self::InvalidPublicKey => write!(f, "invalid public key"),
            Self::InvalidSignature => write!(f, "invalid signature format"),
            Self::IdMismatch => write!(f, "event ID does not match content"),
            Self::SignatureInvalid => write!(f, "signature verification failed"),
            Self::TimestampError => write!(f, "system time error"),
            Self::TimestampInFuture => write!(f, "event timestamp too far in future"),
            Self::ContentTooLarge => write!(f, "event content exceeds size limit"),
        }
    }
}

impl std::error::Error for EventError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_event_id_computation() {
        // Example from NIP-01
        let event = Event {
            id: "".to_string(),
            pubkey: "a".repeat(64),
            created_at: 1234567890,
            kind: 1,
            tags: vec![],
            content: "hello".to_string(),
            sig: "b".repeat(128),
        };

        let id = event.compute_id().unwrap();
        assert_eq!(id.len(), 64);
    }
}
