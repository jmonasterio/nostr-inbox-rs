use std::collections::BTreeMap;
use std::sync::Arc;

use crossbeam_channel::Receiver;
use tracing::{debug, info, trace, warn};

use crate::auth::verify_auth_event;
use crate::net::ConnectionRegistry;
use crate::protocol::{RelayMessage, Subscription};
use crate::queue::ProcessResult;
use crate::storage::{HybridStorage, Storage};

/// Broadcaster - sends events to subscribers in seq order
pub struct Broadcaster {
    output_rx: Receiver<ProcessResult>,
    registry: Arc<ConnectionRegistry>,
    storage: Arc<dyn Storage>,
    hybrid_storage: Arc<HybridStorage>,
    authorized_pubkeys: Vec<String>,
    relay_url: String,
}

impl Broadcaster {
    pub fn new(
        output_rx: Receiver<ProcessResult>,
        registry: Arc<ConnectionRegistry>,
        storage: Arc<dyn Storage>,
        hybrid_storage: Arc<HybridStorage>,
        authorized_pubkeys: Vec<String>,
        relay_url: String,
    ) -> Self {
        Self {
            output_rx,
            registry,
            storage,
            hybrid_storage,
            authorized_pubkeys,
            relay_url,
        }
    }

    /// Run the broadcast loop (blocking)
    pub fn run(&self) {
        info!("Broadcaster started");

        // Reorder buffer to ensure strict seq-order
        let mut pending: BTreeMap<u64, ProcessResult> = BTreeMap::new();
        let mut next_seq: u64 = 0;

        while let Ok(result) = self.output_rx.recv() {
            let seq = result.seq();
            pending.insert(seq, result);

            // Process all consecutive results in order
            while let Some(result) = pending.remove(&next_seq) {
                self.process_in_order(result);
                next_seq += 1;
            }
        }

        info!("Broadcaster stopped");
    }

    fn process_in_order(&self, result: ProcessResult) {
        match result {
            ProcessResult::Broadcast(out_event) => {
                let event = &out_event.event;
                let source = out_event.source;
                trace!("Broadcasting seq={} id={}", out_event.seq, event.id);

                // Send OK to the publisher
                if let Some(conn_arc) = self.registry.get(source) {
                    let conn = conn_arc.read();
                    let ok = RelayMessage::Ok {
                        event_id: event.id.clone(),
                        accepted: true,
                        message: "".to_string(),
                    };
                    if let Err(e) = conn.send(&ok.to_json()) {
                        warn!("Send OK failed to conn {}: {}", conn.id, e);
                    }
                }

                // Send to all matching subscriptions
                for conn_arc in self.registry.all() {
                    let conn = conn_arc.read();

                    // Collect matching subscription IDs
                    let matching_subs: Vec<String> = conn
                        .subscriptions
                        .iter()
                        .filter(|(_, sub)| sub.matches(event))
                        .map(|(sub_id, _)| sub_id.clone())
                        .collect();

                    for sub_id in matching_subs {
                        let msg = RelayMessage::Event {
                            subscription_id: sub_id,
                            event: event.clone(),
                        };

                        if let Err(e) = conn.send(&msg.to_json()) {
                            warn!("Send failed to conn {}: {}", conn.id, e);
                        } else {
                            // Successfully delivered - mark as delivered (deletes from DB if mailbox)
                            if let Some(ref pubkey) = conn.authenticated_pubkey {
                                if let Err(e) = self.hybrid_storage.mark_delivered(&event.id, pubkey) {
                                    warn!("mark_delivered failed: {}", e);
                                }
                            }
                        }
                    }
                }
            }

            ProcessResult::Subscribe {
                source,
                subscription_id,
                filters,
                ..
            } => {
                debug!(
                    "Subscribe conn={} sub_id={}",
                    source, subscription_id
                );

                if let Some(conn_arc) = self.registry.get(source) {
                    let mut conn = conn_arc.write();

                    // Send matching historical events
                    for filter in &filters {
                        let limit = filter.limit.unwrap_or(100);
                        let events = self.storage.query(filter, limit);

                        for event in events {
                            let msg = RelayMessage::Event {
                                subscription_id: subscription_id.clone(),
                                event,
                            };
                            if let Err(e) = conn.send(&msg.to_json()) {
                                warn!("Send failed: {}", e);
                            }
                        }
                    }

                    // Send EOSE
                    let eose = RelayMessage::Eose {
                        subscription_id: subscription_id.clone(),
                    };
                    if let Err(e) = conn.send(&eose.to_json()) {
                        warn!("Send EOSE failed: {}", e);
                    }

                    // Register subscription for future events
                    conn.add_subscription(Subscription::new(subscription_id, filters));
                }
            }

            ProcessResult::Unsubscribe {
                source,
                subscription_id,
                ..
            } => {
                debug!("Unsubscribe conn={} sub_id={}", source, subscription_id);

                if let Some(conn_arc) = self.registry.get(source) {
                    let mut conn = conn_arc.write();
                    conn.remove_subscription(&subscription_id);

                    let msg = RelayMessage::Closed {
                        subscription_id,
                        message: "".to_string(),
                    };
                    let _ = conn.send(&msg.to_json());
                }
            }

            ProcessResult::Duplicate {
                source,
                event_id,
                ..
            } => {
                trace!("Duplicate event id={}", event_id);
                // Send OK with duplicate message
                if let Some(conn_arc) = self.registry.get(source) {
                    let conn = conn_arc.read();
                    let ok = RelayMessage::Ok {
                        event_id,
                        accepted: true,
                        message: "duplicate:".to_string(),
                    };
                    let _ = conn.send(&ok.to_json());
                }
            }

            ProcessResult::Invalid {
                source,
                reason,
                ..
            } => {
                debug!("Invalid message: {}", reason);
                // Send NOTICE for parse errors
                if let Some(conn_arc) = self.registry.get(source) {
                    let conn = conn_arc.read();
                    let notice = RelayMessage::Notice {
                        message: format!("error: {}", reason),
                    };
                    let _ = conn.send(&notice.to_json());
                }
            }

            ProcessResult::Auth {
                source,
                event,
                ..
            } => {
                debug!("AUTH attempt from conn={}", source);

                if let Some(conn_arc) = self.registry.get(source) {
                    let mut conn = conn_arc.write();

                    // Verify AUTH event
                    let challenge = conn.auth_challenge.clone().unwrap_or_default();
                    match verify_auth_event(&event, &challenge, &self.relay_url) {
                        Ok(pubkey) => {
                            // Check if authorized
                            if self.authorized_pubkeys.is_empty() || self.authorized_pubkeys.contains(&pubkey) {
                                conn.set_authenticated(pubkey.clone());
                                debug!("AUTH success: conn={} pubkey={}", source, pubkey);

                                let ok = RelayMessage::Ok {
                                    event_id: event.id.clone(),
                                    accepted: true,
                                    message: "authentication successful".to_string(),
                                };
                                let _ = conn.send(&ok.to_json());
                            } else {
                                warn!("AUTH rejected: conn={} pubkey={} not authorized", source, pubkey);
                                let ok = RelayMessage::Ok {
                                    event_id: event.id.clone(),
                                    accepted: false,
                                    message: "restricted: pubkey not authorized".to_string(),
                                };
                                let _ = conn.send(&ok.to_json());
                            }
                        }
                        Err(e) => {
                            warn!("AUTH failed: conn={} error={}", source, e);
                            let ok = RelayMessage::Ok {
                                event_id: event.id.clone(),
                                accepted: false,
                                message: format!("invalid: {}", e),
                            };
                            let _ = conn.send(&ok.to_json());
                        }
                    }
                }
            }
        }
    }
}
