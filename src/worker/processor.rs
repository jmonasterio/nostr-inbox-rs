use std::sync::Arc;

use crossbeam_channel::{Receiver, Sender};
use lru::LruCache;
use parking_lot::Mutex;
use tracing::{debug, trace};

use crate::net::{ConnectionId, ConnectionRegistry};
use crate::protocol::{ClientMessage, Event};
use crate::queue::{InEvent, OutEvent, ProcessResult};
use crate::storage::Storage;

/// Processing worker - validates events and checks for duplicates
pub struct Processor {
    input_rx: Receiver<InEvent>,
    output_tx: Sender<ProcessResult>,
    storage: Arc<dyn Storage>,
    dedup_cache: Arc<Mutex<LruCache<String, ()>>>,
    registry: Arc<ConnectionRegistry>,
    authorized_pubkeys: Vec<String>,
}

impl Processor {
    pub fn new(
        input_rx: Receiver<InEvent>,
        output_tx: Sender<ProcessResult>,
        storage: Arc<dyn Storage>,
        dedup_cache_size: usize,
        registry: Arc<ConnectionRegistry>,
        authorized_pubkeys: Vec<String>,
    ) -> Self {
        Self {
            input_rx,
            output_tx,
            storage,
            dedup_cache: Arc::new(Mutex::new(LruCache::new(
                std::num::NonZeroUsize::new(dedup_cache_size).unwrap(),
            ))),
            registry,
            authorized_pubkeys,
        }
    }

    /// Run the processing loop (blocking)
    pub fn run(&self) {
        tracing::info!("Processor started");

        while let Ok(in_event) = self.input_rx.recv() {
            let result = self.process(in_event);
            if self.output_tx.send(result).is_err() {
                tracing::error!("Output queue closed");
                break;
            }
        }

        tracing::info!("Processor stopped");
    }

    fn process(&self, in_event: InEvent) -> ProcessResult {
        let seq = in_event.seq;
        let source = in_event.source;

        // Parse as string
        let payload_str = match std::str::from_utf8(&in_event.payload) {
            Ok(s) => s,
            Err(_) => {
                return ProcessResult::Invalid {
                    seq,
                    source,
                    reason: "invalid UTF-8".to_string(),
                };
            }
        };

        trace!("Processing seq={}: {}", seq, payload_str);

        // Parse client message
        let message = match ClientMessage::from_json(payload_str) {
            Ok(m) => m,
            Err(e) => {
                return ProcessResult::Invalid {
                    seq,
                    source,
                    reason: format!("parse error: {}", e),
                };
            }
        };

        match message {
            ClientMessage::Event(event) => {
                // Check authorization if required
                if !self.authorized_pubkeys.is_empty() {
                    if let Some(conn_arc) = self.registry.get(source) {
                        let conn = conn_arc.read();
                        if !conn.is_authorized(&self.authorized_pubkeys) {
                            return ProcessResult::Invalid {
                                seq,
                                source,
                                reason: "restricted: authentication required".to_string(),
                            };
                        }
                    } else {
                        return ProcessResult::Invalid {
                            seq,
                            source,
                            reason: "connection not found".to_string(),
                        };
                    }
                }
                self.process_event(seq, source, event)
            }
            ClientMessage::Req {
                subscription_id,
                filters,
            } => ProcessResult::Subscribe {
                seq,
                source,
                subscription_id,
                filters,
            },
            ClientMessage::Close { subscription_id } => ProcessResult::Unsubscribe {
                seq,
                source,
                subscription_id,
            },
            ClientMessage::Auth { event } => ProcessResult::Auth {
                seq,
                source,
                event,
            },
        }
    }

    fn process_event(&self, seq: u64, source: ConnectionId, event: Event) -> ProcessResult {
        // Validate event ID
        if let Err(e) = event.verify_id() {
            return ProcessResult::Invalid {
                seq,
                source,
                reason: format!("invalid ID: {}", e),
            };
        }

        // Validate signature
        match event.verify_signature() {
            Ok(true) => {}
            Ok(false) => {
                return ProcessResult::Invalid {
                    seq,
                    source,
                    reason: "signature verification failed".to_string(),
                };
            }
            Err(e) => {
                return ProcessResult::Invalid {
                    seq,
                    source,
                    reason: format!("signature error: {}", e),
                };
            }
        }

        // Check dedup cache
        {
            let mut cache = self.dedup_cache.lock();
            if cache.contains(&event.id) {
                debug!("Duplicate event: {}", event.id);
                return ProcessResult::Duplicate {
                    seq,
                    source,
                    event_id: event.id.clone(),
                };
            }
            cache.put(event.id.clone(), ());
        }

        // Store event
        if !self.storage.store(&event, seq) {
            return ProcessResult::Duplicate {
                seq,
                source,
                event_id: event.id.clone(),
            };
        }

        debug!("Accepted event seq={} id={}", seq, event.id);
        ProcessResult::Broadcast(OutEvent::new(seq, source, event))
    }
}
