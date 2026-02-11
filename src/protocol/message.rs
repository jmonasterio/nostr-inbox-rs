use serde::Serialize;
use serde_json::Value;

use super::{Event, Filter};

/// Messages from client to relay (NIP-01 + NIP-42)
#[derive(Debug, Clone)]
pub enum ClientMessage {
    /// ["EVENT", <event>]
    Event(Event),
    /// ["REQ", <subscription_id>, <filter1>, <filter2>, ...]
    Req {
        subscription_id: String,
        filters: Vec<Filter>,
    },
    /// ["CLOSE", <subscription_id>]
    Close { subscription_id: String },
    /// ["AUTH", <signed-event>] - NIP-42 authentication
    Auth { event: Event },
}

impl ClientMessage {
    /// Parse a client message from JSON
    pub fn from_json(json: &str) -> Result<Self, MessageError> {
        let arr: Vec<Value> = serde_json::from_str(json).map_err(|_| MessageError::InvalidJson)?;

        if arr.is_empty() {
            return Err(MessageError::EmptyMessage);
        }

        let msg_type = arr[0].as_str().ok_or(MessageError::InvalidMessageType)?;

        match msg_type {
            "EVENT" => {
                if arr.len() < 2 {
                    return Err(MessageError::MissingEventData);
                }
                let event: Event = serde_json::from_value(arr[1].clone())
                    .map_err(|_| MessageError::InvalidEventFormat)?;
                Ok(ClientMessage::Event(event))
            }
            "REQ" => {
                if arr.len() < 3 {
                    return Err(MessageError::MissingSubscriptionData);
                }
                let subscription_id = arr[1]
                    .as_str()
                    .ok_or(MessageError::InvalidSubscriptionId)?
                    .to_string();
                let mut filters = Vec::new();
                for filter_val in arr.iter().skip(2) {
                    let filter: Filter = serde_json::from_value(filter_val.clone())
                        .map_err(|_| MessageError::InvalidFilterFormat)?;
                    filters.push(filter);
                }
                Ok(ClientMessage::Req {
                    subscription_id,
                    filters,
                })
            }
            "CLOSE" => {
                if arr.len() < 2 {
                    return Err(MessageError::MissingSubscriptionId);
                }
                let subscription_id = arr[1]
                    .as_str()
                    .ok_or(MessageError::InvalidSubscriptionId)?
                    .to_string();
                Ok(ClientMessage::Close { subscription_id })
            }
            "AUTH" => {
                if arr.len() < 2 {
                    return Err(MessageError::MissingAuthEvent);
                }
                let event: Event = serde_json::from_value(arr[1].clone())
                    .map_err(|_| MessageError::InvalidAuthEvent)?;
                Ok(ClientMessage::Auth { event })
            }
            _ => Err(MessageError::UnknownMessageType),
        }
    }
}

/// Messages from relay to client (NIP-01 + NIP-42)
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum RelayMessage {
    /// ["EVENT", <subscription_id>, <event>]
    Event {
        subscription_id: String,
        event: Event,
    },
    /// ["OK", <event_id>, <accepted>, <message>]
    Ok {
        event_id: String,
        accepted: bool,
        message: String,
    },
    /// ["EOSE", <subscription_id>]
    Eose { subscription_id: String },
    /// ["CLOSED", <subscription_id>, <message>]
    Closed {
        subscription_id: String,
        message: String,
    },
    /// ["NOTICE", <message>]
    Notice { message: String },
    /// ["AUTH", <challenge>] - NIP-42 authentication challenge
    Auth { challenge: String },
}

impl RelayMessage {
    /// Serialize to JSON array format
    /// Note: These serializations should never fail for valid Rust types,
    /// but we handle errors gracefully by returning an error JSON.
    pub fn to_json(&self) -> String {
        let result = match self {
            RelayMessage::Event {
                subscription_id,
                event,
            } => serde_json::to_string(&("EVENT", subscription_id, event)),
            RelayMessage::Ok {
                event_id,
                accepted,
                message,
            } => serde_json::to_string(&("OK", event_id, accepted, message)),
            RelayMessage::Eose { subscription_id } => {
                serde_json::to_string(&("EOSE", subscription_id))
            }
            RelayMessage::Closed {
                subscription_id,
                message,
            } => serde_json::to_string(&("CLOSED", subscription_id, message)),
            RelayMessage::Notice { message } => serde_json::to_string(&("NOTICE", message)),
            RelayMessage::Auth { challenge } => serde_json::to_string(&("AUTH", challenge)),
        };

        result.unwrap_or_else(|e| {
            format!(r#"["NOTICE","internal error: {}"]"#, e)
        })
    }
}

#[derive(Debug, Clone)]
pub enum MessageError {
    InvalidJson,
    EmptyMessage,
    InvalidMessageType,
    UnknownMessageType,
    MissingEventData,
    InvalidEventFormat,
    MissingSubscriptionData,
    MissingSubscriptionId,
    InvalidSubscriptionId,
    InvalidFilterFormat,
    MissingAuthEvent,
    InvalidAuthEvent,
}

impl std::fmt::Display for MessageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidJson => write!(f, "invalid JSON"),
            Self::EmptyMessage => write!(f, "empty message"),
            Self::InvalidMessageType => write!(f, "invalid message type"),
            Self::UnknownMessageType => write!(f, "unknown message type"),
            Self::MissingEventData => write!(f, "missing event data"),
            Self::InvalidEventFormat => write!(f, "invalid event format"),
            Self::MissingSubscriptionData => write!(f, "missing subscription data"),
            Self::MissingSubscriptionId => write!(f, "missing subscription ID"),
            Self::InvalidSubscriptionId => write!(f, "invalid subscription ID"),
            Self::InvalidFilterFormat => write!(f, "invalid filter format"),
            Self::MissingAuthEvent => write!(f, "missing AUTH event"),
            Self::InvalidAuthEvent => write!(f, "invalid AUTH event format"),
        }
    }
}

impl std::error::Error for MessageError {}
