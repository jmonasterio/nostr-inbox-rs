use rand::Rng;
use crate::protocol::Event;

/// NIP-42 authentication challenge
pub struct AuthChallenge {
    pub challenge: String,
}

impl AuthChallenge {
    /// Generate a random challenge string
    pub fn new() -> Self {
        let mut rng = rand::thread_rng();
        let random_bytes: [u8; 32] = rng.gen();
        Self {
            challenge: hex::encode(random_bytes),
        }
    }

    /// Format as AUTH message to send to client
    pub fn to_message(&self) -> String {
        serde_json::to_string(&["AUTH", &self.challenge]).unwrap()
    }
}

/// Verify an AUTH event against a challenge
/// Returns the authenticated pubkey if valid
pub fn verify_auth_event(
    event: &Event,
    expected_challenge: &str,
    relay_url: &str,
) -> Result<String, AuthError> {
    // Must be kind 22242 (NIP-42 auth)
    if event.kind != 22242 {
        return Err(AuthError::WrongKind);
    }

    // Verify signature
    if !event.verify_signature().unwrap_or(false) {
        return Err(AuthError::InvalidSignature);
    }

    // Extract challenge and relay tags
    let mut found_challenge = None;
    let mut found_relay = None;

    for tag in &event.tags {
        if tag.len() < 2 {
            continue;
        }
        match tag[0].as_str() {
            "challenge" => found_challenge = Some(&tag[1]),
            "relay" => found_relay = Some(&tag[1]),
            _ => {}
        }
    }

    // Verify challenge matches
    let challenge = found_challenge.ok_or(AuthError::MissingChallenge)?;
    if challenge != expected_challenge {
        return Err(AuthError::ChallengeMismatch);
    }

    // Verify relay URL matches (optional but recommended)
    if let Some(relay) = found_relay {
        if !relay.contains(relay_url) && !relay_url.contains(relay) {
            return Err(AuthError::RelayMismatch);
        }
    }

    // Check timestamp is recent (within 10 minutes)
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let age = now.saturating_sub(event.created_at);
    if age > 600 {
        return Err(AuthError::Expired);
    }

    Ok(event.pubkey.clone())
}

#[derive(Debug)]
pub enum AuthError {
    WrongKind,
    InvalidSignature,
    MissingChallenge,
    ChallengeMismatch,
    RelayMismatch,
    Expired,
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WrongKind => write!(f, "event must be kind 22242"),
            Self::InvalidSignature => write!(f, "invalid signature"),
            Self::MissingChallenge => write!(f, "missing challenge tag"),
            Self::ChallengeMismatch => write!(f, "challenge does not match"),
            Self::RelayMismatch => write!(f, "relay URL does not match"),
            Self::Expired => write!(f, "auth event too old"),
        }
    }
}

impl std::error::Error for AuthError {}
